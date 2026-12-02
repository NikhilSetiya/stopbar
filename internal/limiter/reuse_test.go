package limiter_test

import (
	"testing"
	"time"

	"github.com/NikhilSetiya/stopbar/internal/audit"
	"github.com/NikhilSetiya/stopbar/internal/engine"
	"github.com/NikhilSetiya/stopbar/internal/limiter"
	"github.com/NikhilSetiya/stopbar/internal/model"
	"github.com/NikhilSetiya/stopbar/internal/store"
)

// tenantUSD is the tenant's reserved + committed USD over the last hour.
func tenantUSD(p *pipeline, tenant string) string {
	usd, _, _ := p.lim.Usage(model.EnrichedRequest{Request: model.ActionRequest{Tenant: tenant}}, limiter.ScopeTenant, time.Hour)
	return usd.String()
}

// A reused request ID never rides on another evaluation's reservation (CS-122
// hotfix). Request IDs are client-chosen. Before reservations were keyed by
// (tenant, request ID), a request reusing a live ID got an allow and a token
// for its own bytes, and was charged nothing.
func TestReusedRequestIDGetsNoFreeReservation(t *testing.T) {
	tenantCap := limiter.Rule{Scope: limiter.ScopeTenant, Window: "1h", MaxUSD: "30000"}
	for _, c := range []struct {
		name, tenantB, amountB, wantCode string
	}{
		// B has spent most of its own cap: the reused ID is charged like any request.
		{"cross-tenant", "other", tenthOfBal, engine.CodeCapExceeded},
		// Same tenant, same ID, other bytes: refused outright.
		{"same tenant, different payload", "test", tinyAmount, engine.CodeDuplicateRequest},
		// Same tenant, same ID, same bytes, new nonce: one ID is one evaluation.
		{"same tenant, same payload", "test", tenthOfBal, engine.CodeDuplicateRequest},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := newPipeline(t, openClawWorld(tenantCap), limiter.Config{})
			if a, _ := p.eng.Evaluate(bg, transfer("req_x", "test", tenthOfBal)); a.Outcome != model.Allow {
				t.Fatalf("A: %s %v", a.Outcome, a.Reasons)
			}
			heldA := tenantUSD(p, "test")
			if c.tenantB != "test" {
				if d, _ := p.eng.Evaluate(bg, transfer("req_b0", c.tenantB, tenthOfBal)); d.Outcome != model.Allow {
					t.Fatalf("B's first transfer: %s %v", d.Outcome, d.Reasons)
				}
			}
			heldB := tenantUSD(p, c.tenantB)

			b, _ := p.eng.Evaluate(bg, transfer("req_x", c.tenantB, c.amountB))
			_, codes := reasonIDs(b)
			if b.Outcome != model.Deny || b.Token != "" || len(codes) == 0 || codes[len(codes)-1] != c.wantCode {
				t.Fatalf("B reusing A's request ID: %s %v token=%t, want deny %s and no token", b.Outcome, b.Reasons, b.Token != "", c.wantCode)
			}
			if got := tenantUSD(p, "test"); got != heldA {
				t.Fatalf("A's tenant usage %s, want %s", got, heldA)
			}
			if got := tenantUSD(p, c.tenantB); got != heldB {
				t.Fatalf("B's tenant usage %s, want %s", got, heldB)
			}
			if err := p.eng.Commit(bg, "test", "req_x", "0xabc"); err != nil {
				t.Fatalf("A's commit after the reuse: %v", err)
			}
		})
	}
}

// Scenario B of the CS-122 hotfix: B reuses A's request ID while A's write is
// still in flight, so B's Reserve waits past its stage timeout and the engine
// releases "its" reservation. That late release must not free A's, whose
// token is still outstanding.
func TestLateReleaseDoesNotFreeAnotherEvaluationsReservation(t *testing.T) {
	tenantCap := limiter.Rule{Scope: limiter.ScopeTenant, Window: "1h", MaxUSD: "30000"}
	p := newPipeline(t, openClawWorld(tenantCap), limiter.Config{}, func(c *engine.Config) { c.StageTimeout = 300 * time.Millisecond })
	u := p.db.NewUnit()
	if a, _ := p.eng.Evaluate(store.WithUnit(bg, u), transfer("req_x", "test", tenthOfBal)); a.Outcome != model.Allow {
		t.Fatalf("A: %s %v", a.Outcome, a.Reasons)
	}
	done := make(chan model.Decision, 1)
	go func() {
		d, _ := p.eng.Evaluate(bg, transfer("req_x", "test", tinyAmount))
		done <- d
	}()
	time.Sleep(time.Second) // B's Reserve waits on A's unit and times out
	if err := u.Commit(); err != nil {
		t.Fatal(err)
	}
	b := <-done
	_, codes := reasonIDs(b)
	if b.Outcome != model.Deny || b.Token != "" || codes[len(codes)-1] != engine.CodeLimiter {
		t.Fatalf("B: %s %v, want deny FAIL_CLOSED_LIMITER (reserve timed out)", b.Outcome, b.Reasons)
	}
	time.Sleep(100 * time.Millisecond) // B's abandoned Reserve finishes
	if got := tenantUSD(p, "test"); got == "0" {
		t.Fatal("B's late release freed A's live reservation")
	}
	if d, _ := p.eng.Evaluate(bg, transfer("req_y", "test", tenthOfBal)); d.Outcome != model.Deny {
		t.Fatalf("cap not enforced after the late release: %s %v", d.Outcome, d.Reasons)
	}
	if err := p.eng.Commit(bg, "test", "req_x", "0xabc"); err != nil {
		t.Fatalf("A's commit: %v", err)
	}
	recs, err := audit.Records(p.db, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	ignored := 0
	for _, r := range recs {
		if b, ok := r.Body.(map[string]any); ok && r.Type == model.AuditRelease && b["ignored"] != nil && b["request_id"] == "req_x" {
			ignored++
		}
	}
	if ignored != 1 {
		t.Fatalf("%d audited no-op releases for req_x, want 1", ignored)
	}
}
