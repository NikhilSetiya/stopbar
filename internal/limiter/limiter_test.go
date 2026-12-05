package limiter

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"math/rand/v2"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/NikhilSetiya/stopbar/internal/audit"
	"github.com/NikhilSetiya/stopbar/internal/engine"
	"github.com/NikhilSetiya/stopbar/internal/model"
	"github.com/NikhilSetiya/stopbar/internal/store"
)

var (
	_  engine.Limiter  = (*Limiter)(nil)
	_  engine.Enricher = (*Limiter)(nil)
	bg                 = context.Background()
)

// fakeClock is safe for concurrent use; tests never sleep.
type fakeClock struct{ ns atomic.Int64 }

func newClock() *fakeClock {
	c := &fakeClock{}
	c.ns.Store(time.Date(2026, 11, 2, 10, 0, 0, 0, time.UTC).UnixNano()) // aligned to every sub-bucket
	return c
}
func (c *fakeClock) Now() time.Time          { return time.Unix(0, c.ns.Load()).UTC() }
func (c *fakeClock) Advance(d time.Duration) { c.ns.Add(int64(d)) }

func newLimiter(t testing.TB, c *fakeClock, rules ...Rule) *Limiter {
	t.Helper()
	l, err := New(Config{Rules: rules, Clock: c.Now})
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// req builds an enriched request. usd "" means unpriced.
func req(wallet, dest, usd, units string, known bool) model.EnrichedRequest {
	chain := uint64(8453)
	er := model.EnrichedRequest{
		Request: model.ActionRequest{Tenant: "acme", Actor: model.Actor{AgentID: "agent-" + wallet},
			Action: model.Action{Kind: model.KindEVMTx, ChainID: &chain, From: wallet}},
		Intent:      model.IntentSummary{Kind: "transfer", Amount: units, Destination: dest, Asset: &model.Asset{Address: "0xtoken"}},
		Destination: model.DestinationInfo{Known: known},
		Velocity:    map[string]model.Velocity{},
	}
	if usd != "" {
		zero := "0"
		er.AmountUSD, er.MaxFeeUSD = &usd, &zero
	}
	return er
}

// Value + max fee is what a request can spend; both count against USD caps.
func TestMaxFeeCountsTowardUSDCaps(t *testing.T) {
	l := newLimiter(t, newClock(), Rule{Scope: ScopeWallet, Window: "1h", MaxUSD: "100"})
	er := req(walletA, dest, "10", "1", true)
	fee := "90"
	er.MaxFeeUSD = &fee
	mustReserve(t, l, "r1", er) // 10 + 90 = 100: exactly at the cap
	if got := usd(t, l, er, ScopeWallet); got != "100" {
		t.Fatalf("usage %s, want value+fee 100", got)
	}
	drain := req(walletA, dest, "0", "0", true) // zero value...
	big := "0.000001"
	drain.MaxFeeUSD = &big // ...but any fee at all is over the cap
	wantErr(t, l.Reserve(bg, rk("r2"), drain, time.Minute, nil), engine.ErrCapExceeded)

	unpricedFee := req(walletA, dest, "1", "1", true)
	unpricedFee.MaxFeeUSD = nil // value known, fee price unknown
	wantErr(t, l.Reserve(bg, rk("r3"), unpricedFee, time.Minute, nil), ErrUnpriced)
}

func usd(t testing.TB, l *Limiter, er model.EnrichedRequest, s Scope) string {
	t.Helper()
	v, _, _ := l.Usage(er, s, time.Hour)
	return microToDecimal(v)
}

// rk names tenant "acme"'s reservation id, as the owner (no Eval).
func rk(id string) engine.ReservationRef { return engine.ReservationRef{Tenant: "acme", ID: id} }

func mustReserve(t testing.TB, l *Limiter, id string, er model.EnrichedRequest) {
	t.Helper()
	if err := l.Reserve(bg, engine.ReservationRef{Tenant: er.Request.Tenant, ID: id}, er, time.Minute, nil); err != nil {
		t.Fatalf("reserve %s: %v", id, err)
	}
}

func wantErr(t testing.TB, err, target error) {
	t.Helper()
	if !errors.Is(err, target) {
		t.Fatalf("err = %v, want %v", err, target)
	}
}

const walletA, walletB, dest = "0xaaaa", "0xbbbb", "0xdddd"

// At the cap is allowed; one micro-dollar over is rejected; releasing makes
// exactly that capacity available again.
func TestCapBoundaryExact(t *testing.T) {
	l := newLimiter(t, newClock(), Rule{Scope: ScopeWallet, Window: "1h", MaxUSD: "100"})
	mustReserve(t, l, "r1", req(walletA, dest, "60", "1", true))
	mustReserve(t, l, "r2", req(walletA, dest, "40", "1", true))
	if got := usd(t, l, req(walletA, dest, "", "", true), ScopeWallet); got != "100" {
		t.Fatalf("usage %s", got)
	}
	wantErr(t, l.Reserve(bg, rk("r3"), req(walletA, dest, "0.000001", "1", true), time.Minute, nil), engine.ErrCapExceeded)
	if err := l.Release(bg, rk("r2"), nil); err != nil {
		t.Fatal(err)
	}
	wantErr(t, l.Reserve(bg, rk("r4"), req(walletA, dest, "40.000001", "1", true), time.Minute, nil), engine.ErrCapExceeded)
	mustReserve(t, l, "r5", req(walletA, dest, "40", "1", true))
}

// One key over its cap means nothing is reserved on any key.
func TestAllOrNothingAcrossKeys(t *testing.T) {
	l := newLimiter(t, newClock(),
		Rule{Scope: ScopeWallet, Window: "1h", MaxUSD: "100"},
		Rule{Scope: ScopeTenant, Window: "1h", MaxUSD: "150"})
	mustReserve(t, l, "a1", req(walletA, dest, "90", "1", true))
	mustReserve(t, l, "b1", req(walletB, dest, "50", "1", true))

	// Wallet A would exceed its own cap; tenant has room. Nothing may move.
	wantErr(t, l.Reserve(bg, rk("a2"), req(walletA, dest, "20", "1", true), time.Minute, nil), engine.ErrCapExceeded)
	// Wallet B has room; tenant would exceed. Wallet B must not move.
	wantErr(t, l.Reserve(bg, rk("b2"), req(walletB, dest, "20", "1", true), time.Minute, nil), engine.ErrCapExceeded)

	a, b := req(walletA, dest, "", "", true), req(walletB, dest, "", "", true)
	for _, c := range []struct {
		er    model.EnrichedRequest
		scope Scope
		want  string
	}{{a, ScopeWallet, "90"}, {b, ScopeWallet, "50"}, {a, ScopeTenant, "140"}, {a, ScopeAgent, "90"}, {b, ScopeDestination, "140"}} {
		if got := usd(t, l, c.er, c.scope); got != c.want {
			t.Errorf("%s usage %s, want %s (a rejected reserve leaked)", c.scope, got, c.want)
		}
	}
}

// CS-122 hotfix: reservations are keyed by (tenant, request ID). Reusing a
// tenant's ID, live or finished and whatever the payload, is refused and
// changes nothing; another tenant's same ID is its own reservation.
func TestReservationsKeyedByTenantAndRequestID(t *testing.T) {
	l := newLimiter(t, newClock(), Rule{Scope: ScopeWallet, Window: "1h", MaxUSD: "100"})
	er := req(walletA, dest, "70", "1", true)
	mustReserve(t, l, "r1", er)
	wantErr(t, l.Reserve(bg, rk("r1"), er, time.Minute, nil), ErrDuplicateReservation)                                 // identical retry
	wantErr(t, l.Reserve(bg, rk("r1"), req(walletA, dest, "1", "1", true), time.Minute, nil), ErrDuplicateReservation) // other bytes
	if got := usd(t, l, er, ScopeWallet); got != "70" {
		t.Fatalf("a refused reuse changed usage: %s", got)
	}

	other := req(walletA, dest, "70", "1", true)
	other.Request.Tenant = "other"
	ro := engine.ReservationRef{Tenant: "other", ID: "r1"}
	if err := l.Reserve(bg, ro, other, time.Minute, nil); err != nil {
		t.Fatalf("another tenant's r1: %v", err)
	}
	if err := l.Reserve(bg, rk("r9"), other, time.Minute, nil); err == nil {
		t.Fatal("a ref naming another tenant than its request was accepted")
	}
	if a, ok := l.Owner("acme", "r1"); !ok || a != er.Request.Actor.AgentID {
		t.Fatalf("Owner(acme, r1) = %q %v", a, ok)
	}
	if _, ok := l.Owner("nobody", "r1"); ok {
		t.Fatal("Owner found a reservation for a tenant that has none")
	}
	if err := l.Release(bg, ro, nil); err != nil {
		t.Fatal(err)
	}
	if got := usd(t, l, er, ScopeWallet); got != "70" {
		t.Fatalf("releasing other's r1 freed acme's: %s", got)
	}
	if err := l.Commit(bg, rk("r1"), "0x1", nil); err != nil {
		t.Fatalf("acme's commit: %v", err)
	}
	wantErr(t, l.Reserve(bg, rk("r1"), er, time.Minute, nil), ErrDuplicateReservation) // finished
}

// CS-122 hotfix: a commit or release carrying an evaluation's Eval acts only
// on the reservation that evaluation made. A late release from another
// evaluation that reused the ID changes nothing.
func TestReleaseFromAnotherEvaluationIsANoOp(t *testing.T) {
	l := newLimiter(t, newClock(), Rule{Scope: ScopeWallet, Window: "1h", MaxUSD: "100"})
	er := req(walletA, dest, "70", "1", true)
	a := engine.ReservationRef{Tenant: "acme", ID: "r1", Eval: "eval-a"}
	b := engine.ReservationRef{Tenant: "acme", ID: "r1", Eval: "eval-b"}
	if err := l.Reserve(bg, a, er, time.Minute, nil); err != nil {
		t.Fatal(err)
	}
	wantErr(t, l.Reserve(bg, b, er, time.Minute, nil), ErrDuplicateReservation)
	wantErr(t, l.Release(bg, b, nil), ErrNotThisEvaluation)
	wantErr(t, l.Commit(bg, b, "0x1", nil), ErrNotThisEvaluation)
	if got := usd(t, l, er, ScopeWallet); got != "70" {
		t.Fatalf("B's release freed A's reservation: usage %s", got)
	}
	wantErr(t, l.Reserve(bg, rk("r2"), req(walletA, dest, "70", "1", true), time.Minute, nil), engine.ErrCapExceeded)
	if err := l.Release(bg, a, nil); err != nil {
		t.Fatalf("A's own release: %v", err)
	}
	if got := usd(t, l, er, ScopeWallet); got != "0" {
		t.Fatalf("A's release: usage %s", got)
	}
}

func TestTypedErrorsOnCommitAndRelease(t *testing.T) {
	l := newLimiter(t, newClock(), Rule{Scope: ScopeWallet, Window: "1h", MaxUSD: "100"})
	wantErr(t, l.Commit(bg, rk("nope"), "0x1", nil), ErrUnknownReservation)
	wantErr(t, l.Release(bg, rk("nope"), nil), ErrUnknownReservation)

	mustReserve(t, l, "r1", req(walletA, dest, "10", "1", true))
	if err := l.Release(bg, rk("r1"), nil); err != nil {
		t.Fatal(err)
	}
	if err := l.Release(bg, rk("r1"), nil); err != nil {
		t.Fatalf("second release must be an idempotent no-op: %v", err)
	}
	wantErr(t, l.Commit(bg, rk("r1"), "0x1", nil), ErrUnknownReservation)

	mustReserve(t, l, "r2", req(walletA, dest, "10", "1", true))
	if err := l.Commit(bg, rk("r2"), "0xabc", nil); err != nil {
		t.Fatal(err)
	}
	if err := l.Commit(bg, rk("r2"), "0xabc", nil); err != nil {
		t.Fatalf("repeat commit with the same tx: %v", err)
	}
	wantErr(t, l.Commit(bg, rk("r2"), "0xother", nil), ErrAlreadyCommitted)
	wantErr(t, l.Release(bg, rk("r2"), nil), ErrAlreadyCommitted)
}

// A reservation counts until exactly its expiry, then frees its capacity.
func TestExpiryReleasesAtTheEdge(t *testing.T) {
	c := newClock()
	l := newLimiter(t, c, Rule{Scope: ScopeWallet, Window: "1h", MaxUSD: "100"})
	mustReserve(t, l, "r1", req(walletA, dest, "100", "1", true)) // ttl 1m
	c.Advance(time.Minute - time.Nanosecond)
	wantErr(t, l.Reserve(bg, rk("r2"), req(walletA, dest, "0.000001", "1", true), time.Minute, nil), engine.ErrCapExceeded)
	c.Advance(time.Nanosecond)
	mustReserve(t, l, "r3", req(walletA, dest, "100", "1", true))
	wantErr(t, l.Release(bg, rk("r1"), nil), ErrReservationExpired)
}

// A late commit still records the spend: loss bounding counts what happened.
func TestLateCommitRecordsSpend(t *testing.T) {
	c := newClock()
	l := newLimiter(t, c, Rule{Scope: ScopeWallet, Window: "1h", MaxUSD: "100"})
	mustReserve(t, l, "r1", req(walletA, dest, "80", "1", true))
	c.Advance(2 * time.Minute)
	if got := usd(t, l, req(walletA, dest, "", "", true), ScopeWallet); got != "0" {
		t.Fatalf("lapsed reservation still counted: %s", got)
	}
	wantErr(t, l.Commit(bg, rk("r1"), "0xlate", nil), ErrReservationExpired)
	if got := usd(t, l, req(walletA, dest, "", "", true), ScopeWallet); got != "80" {
		t.Fatalf("late commit not counted: %s", got)
	}
}

// Committed spend leaves a window no earlier than window + one sub-bucket.
func TestWindowRollover(t *testing.T) {
	c := newClock()
	l := newLimiter(t, c, Rule{Scope: ScopeWallet, Window: "1h", MaxUSD: "100"}, Rule{Scope: ScopeWallet, Window: "24h", MaxUSD: "250"})
	mustReserve(t, l, "r1", req(walletA, dest, "100", "1", true))
	if err := l.Commit(bg, rk("r1"), "0x1", nil); err != nil {
		t.Fatal(err)
	}
	c.Advance(time.Hour + time.Minute - time.Nanosecond)
	wantErr(t, l.Reserve(bg, rk("r2"), req(walletA, dest, "0.000001", "1", true), time.Minute, nil), engine.ErrCapExceeded)
	c.Advance(time.Nanosecond)
	mustReserve(t, l, "r3", req(walletA, dest, "100", "1", true))
	if err := l.Commit(bg, rk("r3"), "0x3", nil); err != nil {
		t.Fatal(err)
	}
	// Both spends are still inside 24h: counted once each, no double count.
	v, n, _ := l.Usage(req(walletA, dest, "", "", true), ScopeWallet, 24*time.Hour)
	if microToDecimal(v) != "200" || n != 2 {
		t.Fatalf("24h usage %s / %d", microToDecimal(v), n)
	}
	wantErr(t, l.Reserve(bg, rk("r4"), req(walletA, dest, "50.000001", "1", true), time.Minute, nil), engine.ErrCapExceeded)
	c.Advance(24*time.Hour + 24*time.Minute)
	if v, n, _ := l.Usage(req(walletA, dest, "", "", true), ScopeWallet, 24*time.Hour); v.Sign() != 0 || n != 0 {
		t.Fatalf("spend not dropped after 24h: %s / %d", v, n)
	}
}

// With no price, USD caps fail closed and unit/count caps still bound loss.
func TestUnpricedRequests(t *testing.T) {
	l := newLimiter(t, newClock(), Rule{Scope: ScopeWallet, Window: "1h", MaxUSD: "100"})
	wantErr(t, l.Reserve(bg, rk("r1"), req(walletA, dest, "", "5", true), time.Minute, nil), ErrUnpriced)

	l = newLimiter(t, newClock(),
		Rule{Scope: ScopeWalletAsset, Window: "1h", MaxUnits: "1000"},
		Rule{Scope: ScopeWallet, Window: "1h", MaxCount: 3})
	mustReserve(t, l, "r1", req(walletA, dest, "", "600", true))
	wantErr(t, l.Reserve(bg, rk("r2"), req(walletA, dest, "", "401", true), time.Minute, nil), engine.ErrCapExceeded)
	mustReserve(t, l, "r3", req(walletA, dest, "", "400", true))
	mustReserve(t, l, "r4", req(walletA, dest, "", "0", true))
	wantErr(t, l.Reserve(bg, rk("r5"), req(walletA, dest, "", "0", true), time.Minute, nil), engine.ErrCapExceeded) // 4th tx
}

// Per-transaction caps (CS-123, FR-LIM-1) judge each request on its own: at
// the cap passes, over it is CAP_EXCEEDED, and nothing accumulates.
func TestPerTxCaps(t *testing.T) {
	pct := func(er model.EnrichedRequest, p string) model.EnrichedRequest { er.PctOfBalance = &p; return er }
	cases := []struct {
		name string
		rule Rule
		er   model.EnrichedRequest
		want error
	}{
		{"usd at cap", Rule{Scope: ScopeWallet, Window: WindowTx, MaxUSD: "100"}, req(walletA, dest, "100", "1", true), nil},
		{"usd over cap", Rule{Scope: ScopeWallet, Window: WindowTx, MaxUSD: "100"}, req(walletA, dest, "100.000001", "1", true), engine.ErrCapExceeded},
		{"usd counts the max fee", Rule{Scope: ScopeWallet, Window: WindowTx, MaxUSD: "100"}, func() model.EnrichedRequest {
			er := req(walletA, dest, "99", "1", true)
			fee := "1.5"
			er.MaxFeeUSD = &fee
			return er
		}(), engine.ErrCapExceeded},
		{"usd unpriced fails closed", Rule{Scope: ScopeWallet, Window: WindowTx, MaxUSD: "100"}, req(walletA, dest, "", "1", true), ErrUnpriced},
		{"units at cap", Rule{Scope: ScopeWalletAsset, Window: WindowTx, MaxUnits: "1000"}, req(walletA, dest, "", "1000", true), nil},
		{"units over cap", Rule{Scope: ScopeWalletAsset, Window: WindowTx, MaxUnits: "1000"}, req(walletA, dest, "", "1001", true), engine.ErrCapExceeded},
		{"pct at cap", Rule{Scope: ScopeWallet, Window: WindowTx, MaxPctOfBalance: "0.5"}, pct(req(walletA, dest, "1", "5", true), "0.5"), nil},
		{"pct over cap", Rule{Scope: ScopeWallet, Window: WindowTx, MaxPctOfBalance: "0.5"}, pct(req(walletA, dest, "1", "5", true), "0.500000000000000001"), engine.ErrCapExceeded},
		{"pct unknown fails closed", Rule{Scope: ScopeWallet, Window: WindowTx, MaxPctOfBalance: "0.5"}, req(walletA, dest, "1", "5", true), ErrNoBalance},
		{"pct malformed fails closed", Rule{Scope: ScopeWallet, Window: WindowTx, MaxPctOfBalance: "0.5"}, pct(req(walletA, dest, "1", "5", true), "-1"), nil},
		{"pct ignores a call that moves nothing", Rule{Scope: ScopeWallet, Window: WindowTx, MaxPctOfBalance: "0.5"}, req(walletA, dest, "1", "0", true), nil},
		{"unknown-destination per-tx cap skips known", Rule{Scope: ScopeDestination, Window: WindowTx, MaxUSD: "10", UnknownDestinationsOnly: true}, req(walletA, dest, "50", "1", true), nil},
		{"unknown-destination per-tx cap hits unknown", Rule{Scope: ScopeDestination, Window: WindowTx, MaxUSD: "10", UnknownDestinationsOnly: true}, req(walletA, dest, "50", "1", false), engine.ErrCapExceeded},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l := newLimiter(t, newClock(), c.rule)
			err := l.Reserve(bg, rk("r1"), c.er, time.Minute, nil)
			switch {
			case c.name == "pct malformed fails closed":
				if err == nil || errors.Is(err, engine.ErrCapExceeded) {
					t.Fatalf("err = %v, want a non-domain error (FAIL_CLOSED_LIMITER)", err)
				}
			case c.want == nil && err != nil:
				t.Fatalf("err = %v, want nil", err)
			case c.want != nil:
				wantErr(t, err, c.want)
			}
		})
	}

	// Nothing accumulates: many requests each at the cap all pass.
	l := newLimiter(t, newClock(), Rule{Scope: ScopeWallet, Window: WindowTx, MaxUSD: "100"})
	for i := range 10 {
		mustReserve(t, l, fmt.Sprintf("r%d", i), req(walletA, dest, "100", "1", true))
	}
}

func TestUnknownDestinationCountCap(t *testing.T) {
	l := newLimiter(t, newClock(), Rule{Scope: ScopeDestination, Window: "24h", MaxCount: 2, UnknownDestinationsOnly: true})
	mustReserve(t, l, "u1", req(walletA, dest, "1", "1", false))
	mustReserve(t, l, "u2", req(walletA, dest, "1", "1", false))
	wantErr(t, l.Reserve(bg, rk("u3"), req(walletA, dest, "1", "1", false), time.Minute, nil), engine.ErrCapExceeded)
	for i := range 5 {
		mustReserve(t, l, fmt.Sprintf("k%d", i), req(walletA, "0xknown", "1", "1", true))
	}
}

// The salami soft cap (CS-145, FR-LIM-2a): the 6th transfer in 24h to a new
// destination is flagged soft_cap_exceeded by Enrich (policy escalates it),
// not denied. Reserve lets a flagged request through (policy allowed it, i.e.
// a human approved), but denies an unflagged one that would exceed the cap,
// so a request that raced past Enrich can't cross it. Known destinations and
// requests with no destination are not counted against it.
func TestSoftCapFlagsInsteadOfDenying(t *testing.T) {
	salami := Rule{Scope: ScopeDestination, Window: "24h", MaxCount: 5, UnknownDestinationsOnly: true, Escalate: true}
	c := newClock()
	l := newLimiter(t, c, salami)
	enrich := func(er model.EnrichedRequest) model.EnrichedRequest {
		t.Helper()
		if err := l.Enrich(bg, &er); err != nil {
			t.Fatal(err)
		}
		return er
	}
	flagged := func(er model.EnrichedRequest) bool { return slices.Contains(er.Intent.Flags, FlagSoftCap) }
	for i := range 5 {
		er := enrich(req(walletA, dest, "1", "1", false))
		if flagged(er) {
			t.Fatalf("transfer %d flagged under the cap", i+1)
		}
		id := fmt.Sprintf("s%d", i)
		mustReserve(t, l, id, er)
		if err := l.Commit(bg, rk(id), "0x"+id, nil); err != nil {
			t.Fatal(err)
		}
		c.Advance(time.Minute)
	}
	sixth := enrich(req(walletA, dest, "1", "1", false))
	if !flagged(sixth) {
		t.Fatal("6th transfer to a new destination not flagged")
	}
	// An unflagged copy (as if it raced past Enrich) is denied outright.
	wantErr(t, l.Reserve(bg, rk("raced"), req(walletA, dest, "1", "1", false), time.Minute, nil), engine.ErrCapExceeded)
	// The flagged request reaches Reserve only if policy allowed it (approved).
	mustReserve(t, l, "approved", sixth)

	if er := enrich(req(walletA, "0xknown", "1", "1", true)); flagged(er) {
		t.Fatal("known destination flagged")
	}
	noDest := req(walletA, "", "1", "1", false)
	for i := range 7 {
		er := enrich(noDest)
		if flagged(er) {
			t.Fatal("request with no destination flagged")
		}
		mustReserve(t, l, fmt.Sprintf("nd%d", i), er)
	}
	// After 24h (+ one sub-bucket) the window has rolled over.
	c.Advance(24*time.Hour + 24*time.Minute)
	if er := enrich(req(walletA, dest, "1", "1", false)); flagged(er) {
		t.Fatal("still flagged after the window rolled over")
	}
	// A USD soft cap flags an unpriced request (it can't be shown to be under).
	l2 := newLimiter(t, newClock(), Rule{Scope: ScopeWallet, Window: "1h", MaxUSD: "100", Escalate: true})
	er := req(walletA, dest, "", "1", true)
	if err := l2.Enrich(bg, &er); err != nil || !flagged(er) {
		t.Fatalf("unpriced request under a USD soft cap: flags %v err %v", er.Intent.Flags, err)
	}
}

func TestKeysDoNotCollide(t *testing.T) {
	a, b := req(walletA, dest, "", "", true), req(walletA, dest, "", "", true)
	a.Request.Tenant, a.Request.Actor.AgentID = "t|x", "y"
	b.Request.Tenant, b.Request.Actor.AgentID = "t", "x|y"
	if keys(a)[ScopeAgent] == keys(b)[ScopeAgent] {
		t.Fatalf("agent keys collide: %s", keys(a)[ScopeAgent])
	}
}

func TestEnrichSetsVelocity(t *testing.T) {
	l := newLimiter(t, newClock())
	mustReserve(t, l, "r1", req(walletA, dest, "12.5", "1", true))
	er := req(walletA, dest, "1", "1", true)
	if err := l.Enrich(bg, &er); err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"1m", "1h", "24h"} {
		if v := er.Velocity[w]; v.USD != "12.5" || v.Count != 1 {
			t.Errorf("%s velocity %+v", w, v)
		}
	}
}

func TestRuleValidation(t *testing.T) {
	for name, r := range map[string]Rule{
		"unknown scope":          {Scope: "planet", Window: "1h", MaxCount: 1},
		"odd window":             {Scope: ScopeWallet, Window: "2h", MaxCount: 1},
		"no cap":                 {Scope: ScopeWallet, Window: "1h"},
		"usd too precise":        {Scope: ScopeWallet, Window: "1h", MaxUSD: "1.0000001"},
		"usd not decimal":        {Scope: ScopeWallet, Window: "1h", MaxUSD: "1e3"},
		"units off wallet+asset": {Scope: ScopeWallet, Window: "1h", MaxUnits: "5"},
		"unknown-only off dest":  {Scope: ScopeWallet, Window: "1h", MaxCount: 1, UnknownDestinationsOnly: true},
		"negative count":         {Scope: ScopeWallet, Window: "1h", MaxCount: -1},
		"count on tx":            {Scope: ScopeWallet, Window: WindowTx, MaxCount: 1},
		"pct on a window":        {Scope: ScopeWallet, Window: "1h", MaxPctOfBalance: "0.5"},
		"pct not decimal":        {Scope: ScopeWallet, Window: WindowTx, MaxPctOfBalance: "50%"},
		"no cap on tx":           {Scope: ScopeWallet, Window: WindowTx},
	} {
		if _, err := New(Config{Rules: []Rule{r}}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseUSDRoundsAmountsUp(t *testing.T) {
	v, err := parseUSD("0.0000001", true)
	if err != nil || v.Int64() != 1 {
		t.Fatalf("got %v %v", v, err)
	}
	if _, err := parseUSD("-1", true); err == nil {
		t.Fatal("negative accepted")
	}
}

// ---- durability ----

type failingStore struct{ MemStore }

func (failingStore) Put(Record, *model.AuditEntry) error { return errors.New("disk full") }

// gateStore blocks a commit write until released, so a test can act while
// the write is in flight.
type gateStore struct {
	MemStore
	entered, release chan struct{}
}

func (g gateStore) Put(r Record, _ *model.AuditEntry) error {
	if r.State == StateCommitted {
		close(g.entered)
		<-g.release
	}
	return nil
}

// TestCapacityHeldWhileCommitInFlight: a reservation that lapses while its
// commit is being written keeps its capacity, so nobody else can take it and
// then be joined by the committed spend over the cap.
func TestCapacityHeldWhileCommitInFlight(t *testing.T) {
	c := newClock()
	g := gateStore{entered: make(chan struct{}), release: make(chan struct{})}
	l, err := New(Config{Clock: c.Now, Store: g, Rules: []Rule{{Scope: ScopeWallet, Window: "1h", MaxUSD: "100"}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Reserve(bg, rk("r1"), req(walletA, dest, "60", "1", true), time.Minute, nil); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- l.Commit(bg, rk("r1"), "0xr1", nil) }()
	<-g.entered
	c.Advance(2 * time.Minute) // r1's reservation lapses mid-write
	if err := l.Reserve(bg, rk("r2"), req(walletA, dest, "60", "1", true), time.Minute, nil); !errors.Is(err, engine.ErrCapExceeded) {
		t.Fatalf("r2: %v, want CAP_EXCEEDED while r1's commit is in flight", err)
	}
	close(g.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := usd(t, l, req(walletA, dest, "", "", true), ScopeWallet); got != "60" {
		t.Fatalf("usage %s, want 60 (the committed spend)", got)
	}
}

func TestStoreFailureChangesNothing(t *testing.T) {
	l, err := New(Config{Rules: []Rule{{Scope: ScopeWallet, Window: "1h", MaxUSD: "100"}}, Store: failingStore{}, Clock: newClock().Now})
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Reserve(bg, rk("r1"), req(walletA, dest, "10", "1", true), time.Minute, nil); err == nil || errors.Is(err, engine.ErrCapExceeded) {
		t.Fatalf("err = %v, want a persistence error", err)
	}
	if got := usd(t, l, req(walletA, dest, "", "", true), ScopeWallet); got != "0" {
		t.Fatalf("state changed despite failed write: %s", got)
	}
}

func TestBoltRestartKeepsCaps(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	c := newClock()
	rules := []Rule{{Scope: ScopeWallet, Window: "1h", MaxUSD: "100"}}
	open := func() (*Limiter, *store.DB, *audit.Log) {
		db, err := store.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		lg, err := audit.New(audit.Config{DB: db})
		if err != nil {
			t.Fatal(err)
		}
		s, err := NewBoltStore(db, lg)
		if err != nil {
			t.Fatal(err)
		}
		l, err := New(Config{Rules: rules, Store: s, Clock: c.Now})
		if err != nil {
			t.Fatal(err)
		}
		return l, db, lg
	}
	l, db, _ := open()
	entry := &model.AuditEntry{Type: model.AuditDecision, Body: map[string]any{"request_id": "r1"}}
	if err := l.Reserve(bg, rk("r1"), req(walletA, dest, "60", "1", true), time.Minute, entry); err != nil {
		t.Fatal(err)
	}
	if err := l.Commit(bg, rk("r1"), "0x1", &model.AuditEntry{Type: model.AuditCommit, Body: map[string]any{"request_id": "r1"}}); err != nil {
		t.Fatal(err)
	}
	mustReserve(t, l, "r2", req(walletA, dest, "30", "1", true)) // live
	_ = db.Close()

	l, db, _ = open() // "crash" and restart
	defer func() { _ = db.Close() }()
	if got := usd(t, l, req(walletA, dest, "", "", true), ScopeWallet); got != "90" {
		t.Fatalf("restart reset usage: %s", got)
	}
	wantErr(t, l.Reserve(bg, rk("r3"), req(walletA, dest, "10.000001", "1", true), time.Minute, nil), engine.ErrCapExceeded)
	wantErr(t, l.Reserve(bg, rk("r1"), req(walletA, dest, "1", "1", true), time.Minute, nil), ErrDuplicateReservation)
	c.Advance(time.Minute) // r2 lapses
	if got := usd(t, l, req(walletA, dest, "", "", true), ScopeWallet); got != "60" {
		t.Fatalf("after r2 lapsed: %s", got)
	}
	recs, err := audit.Records(db, 1, 0)
	if err != nil || len(recs) != 2 || recs[0].Type != model.AuditDecision || recs[1].Type != model.AuditCommit {
		t.Fatalf("audit records %+v %v", recs, err)
	}
}

// The reservation and its audit record are one transaction: if the record
// cannot be written, the reservation does not exist either.
func TestReserveAndAuditAreAtomic(t *testing.T) {
	db, err := store.OpenTemp()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	s, err := NewBoltStore(db, nil) // no audit log: every audited write must fail
	if err != nil {
		t.Fatal(err)
	}
	l, err := New(Config{Rules: []Rule{{Scope: ScopeWallet, Window: "1h", MaxUSD: "100"}}, Store: s, Clock: newClock().Now})
	if err != nil {
		t.Fatal(err)
	}
	err = l.Reserve(bg, rk("r1"), req(walletA, dest, "10", "1", true), time.Minute, &model.AuditEntry{Type: model.AuditDecision, Body: 1})
	wantErr(t, err, engine.ErrAuditUnavailable)
	if got := usd(t, l, req(walletA, dest, "", "", true), ScopeWallet); got != "0" {
		t.Fatalf("unaudited reservation exists: %s", got)
	}
	if MemStore.Put(MemStore{}, Record{}, &model.AuditEntry{}) == nil {
		t.Fatal("MemStore silently dropped an audit entry")
	}
}

// ---- property test (the CS-122 acceptance bar) ----

// TestConcurrentReservationsNeverExceedCaps: 1,000 goroutines (20 ops each) reserve random
// amounts on two wallets sharing a tenant cap, then commit, release or let
// the reservation lapse while the clock moves. Every cap is checked inside
// the lock after every state change (so in every state the limiter passes
// through), and by eight observers while the run is in progress, not only at the end. Finally, usage must
// equal an independent ledger exactly: nothing double-counted or dropped.
// slowFlakyStore makes every write take a while (the lock is released for
// it, so other requests interleave) and fails one in ten of them.
type slowFlakyStore struct {
	MemStore
	n atomic.Int64
}

var errFlaky = errors.New("flaky disk")

func (s *slowFlakyStore) Put(Record, *model.AuditEntry) error {
	time.Sleep(20 * time.Microsecond)
	if s.n.Add(1)%10 == 0 {
		return errFlaky
	}
	return nil
}

func TestConcurrentReservationsNeverExceedCaps(t *testing.T) {
	t.Run("instant store", func(t *testing.T) { concurrentCaps(t, MemStore{}) })
	// Writes run outside the limiter lock (group commit, CS-197): capacity is
	// held while a write is in flight and given back when it fails.
	t.Run("slow failing store", func(t *testing.T) { concurrentCaps(t, &slowFlakyStore{}) })
}

func concurrentCaps(t *testing.T, st Store) {
	const workers = 1000
	c := newClock()
	walletCap, tenantCap, countCap := big.NewInt(1_000_000_000), big.NewInt(1_500_000_000), int64(400) // $1,000 / $1,500
	l, err := New(Config{Clock: c.Now, Store: st, Rules: []Rule{
		{Scope: ScopeWallet, Window: "1h", MaxUSD: "1000", MaxCount: countCap},
		{Scope: ScopeTenant, Window: "1h", MaxUSD: "1500"},
		{Scope: ScopeWalletAsset, Window: "1h", MaxUnits: "100000"}}})
	if err != nil {
		t.Fatal(err)
	}
	probeA, probeB := req(walletA, dest, "", "", true), req(walletB, dest, "", "", true)

	type outcome struct {
		wallet string
		usd    *big.Int
		state  string
	}
	var (
		mu     sync.Mutex
		ledger = map[string]*outcome{}
	)
	// Every state, labelled with its cause. The hook runs under the lock after
	// each change to usage. A state over a cap is allowed only if a late
	// commit made it so: spend recorded after its reservation lapsed, for a
	// broadcast that already happened (LLD §7.3a). A reservation granted into
	// or over a cap is the real breach, and so is any grant on a key while a
	// late commit still has it over (no grant until usage is back under).
	type event struct {
		cause, id string
		usd       string
		count     int64
		over      bool
	}
	type watched struct {
		name     string
		usd      *big.Int
		count    int64 // 0: no count cap
		over     bool
		history  []event
		episodes int // times a late commit took it over the cap
	}
	watch := map[string]*watched{
		keys(probeA)[ScopeWallet]: {name: "wallet A", usd: walletCap, count: countCap},
		keys(probeB)[ScopeWallet]: {name: "wallet B", usd: walletCap, count: countCap},
		keys(probeA)[ScopeTenant]: {name: "tenant", usd: tenantCap},
	}
	var (
		transitions, lateCommits, overStates int64
		breaches                             []string
	)
	l.afterChange = func(now time.Time, cause string, e *entry) {
		transitions++
		if cause == CauseLateCommit {
			lateCommits++
		}
		for _, key := range e.Keys {
			w := watch[key]
			if w == nil {
				continue
			}
			u := l.used(key, 1, now)
			over := u.usd.Cmp(w.usd) > 0 || (w.count > 0 && u.count > w.count)
			w.history = append(w.history, event{cause, e.ID, microToDecimal(u.usd), u.count, over})
			if len(w.history) > 40 {
				w.history = w.history[1:]
			}
			breach := ""
			switch {
			case cause == CauseReserve && over:
				breach = "a reservation was granted into or over the cap"
			case over && !w.over && cause != CauseLateCommit:
				breach = "usage went over the cap, and not by a late commit"
			case over && !w.over:
				w.episodes++
			}
			if over {
				overStates++
			}
			w.over = over
			if breach != "" && len(breaches) < 5 {
				var b strings.Builder
				fmt.Fprintf(&b, "%s: %s (cause %s, request %s). History, oldest first:\n", w.name, breach, cause, e.ID)
				for _, h := range w.history {
					fmt.Fprintf(&b, "    %-18s %-14s usd %-12s count %-4d over %v\n", h.cause, h.id, h.usd, h.count, h.over)
				}
				breaches = append(breaches, b.String())
			}
		}
	}

	// Independent observers outside the lock, for a second opinion: they
	// count over-cap samples, which must be explained by late commits.
	stop := make(chan struct{})
	var samples, violations atomic.Int64
	var sampler sync.WaitGroup
	for range 8 {
		sampler.Add(1)
		go func() {
			defer sampler.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				ua, na, unitsA := l.Usage(probeA, ScopeWallet, time.Hour)
				ub, _, _ := l.Usage(probeB, ScopeWallet, time.Hour)
				ut, _, _ := l.Usage(probeA, ScopeTenant, time.Hour)
				if ua.Cmp(walletCap) > 0 || ub.Cmp(walletCap) > 0 || ut.Cmp(tenantCap) > 0 || na > countCap || unitsA.Cmp(big.NewInt(100000)) > 0 {
					violations.Add(1)
				}
				samples.Add(1)
			}
		}()
	}
	const opsPerWorker = 20
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rng := rand.New(rand.NewPCG(uint64(i), 7))
			<-start // all 1,000 contend from the same instant
			for op := range opsPerWorker {
				c.Advance(10 * time.Millisecond) // 20,000 ops ≈ 200s: TTLs lapse mid-run, the 1h window never rolls
				wallet := walletA
				if rng.IntN(2) == 0 {
					wallet = walletB
				}
				cents := 100 + rng.IntN(4000) // $1.00 .. $40.99
				amt := fmt.Sprintf("%d.%02d", cents/100, cents%100)
				id := fmt.Sprintf("req-%d-%d", i, op)
				ttl := time.Duration(30+rng.IntN(90)) * time.Second
				if err := l.Reserve(bg, rk(id), req(wallet, dest, amt, fmt.Sprint(rng.IntN(400)), true), ttl, nil); err != nil {
					if !errors.Is(err, engine.ErrCapExceeded) && !errors.Is(err, errFlaky) {
						t.Errorf("reserve: %v", err)
					}
					continue
				}
				o := &outcome{wallet: wallet, usd: mustUSD(amt), state: StateReserved}
				switch p := rng.IntN(20); {
				case p < 2: // 10% commit; the rest release or lapse, so capacity recycles
					err := l.Commit(bg, rk(id), "0x"+id, nil)
					switch {
					case err == nil, errors.Is(err, ErrReservationExpired): // late commit still records spend
						o.state = StateCommitted
					case errors.Is(err, errFlaky): // not recorded: the reservation lapses
					default:
						t.Errorf("commit: %v", err)
					}
				case p < 11:
					err := l.Release(bg, rk(id), nil)
					switch {
					case err == nil:
						o.state = StateReleased
					case errors.Is(err, ErrReservationExpired), errors.Is(err, errFlaky):
					default:
						t.Errorf("release: %v", err)
					}
				}
				mu.Lock()
				ledger[id] = o
				mu.Unlock()
			}
		}()
	}
	close(start)
	wg.Wait()
	close(stop)
	sampler.Wait()

	l.mu.Lock()
	l.afterChange = nil
	l.mu.Unlock()
	if len(breaches) > 0 {
		t.Fatalf("cap breached:\n%s", strings.Join(breaches, "\n"))
	}
	episodes := 0
	for _, w := range watch {
		episodes += w.episodes
	}
	if violations.Load() > 0 && episodes == 0 {
		t.Fatalf("%d of %d external samples saw a cap exceeded, with no late commit to explain it", violations.Load(), samples.Load())
	}
	if transitions < 1000 || samples.Load() == 0 {
		t.Fatalf("only %d state changes and %d samples observed", transitions, samples.Load())
	}
	t.Logf("labelled states: %d; late commits: %d; over-cap episodes: %d (every one opened by a late commit); over-cap states: %d; external over-cap samples: %d of %d",
		transitions, lateCommits, episodes, overStates, violations.Load(), samples.Load())
	if len(ledger) == 0 || len(ledger) == workers*opsPerWorker {
		t.Fatalf("%d of %d reservations succeeded: caps never bit, or never allowed", len(ledger), workers*opsPerWorker)
	}

	// Exact reconciliation: once every reservation has lapsed (TTL ≤ 2m),
	// usage must equal the committed spend in the ledger, still inside the
	// 1h window (≈200s + 10m have passed).
	c.Advance(10 * time.Minute)
	want := map[string]*big.Int{walletA: new(big.Int), walletB: new(big.Int)}
	for _, o := range ledger {
		if o.state == StateCommitted {
			want[o.wallet].Add(want[o.wallet], o.usd)
		}
	}
	for w, probe := range map[string]model.EnrichedRequest{walletA: probeA, walletB: probeB} {
		got, _, _ := l.Usage(probe, ScopeWallet, time.Hour)
		if got.Cmp(want[w]) != 0 {
			t.Errorf("wallet %s: usage %s, ledger %s (double count or drop)", w, microToDecimal(got), microToDecimal(want[w]))
		}
	}
	t.Logf("%d of %d reservations allowed across %d goroutines; clock +%s",
		len(ledger), workers*opsPerWorker, workers, c.Now().Sub(newClock().Now()))
}

func mustUSD(s string) *big.Int {
	v, err := parseUSD(s, true)
	if err != nil {
		panic(err)
	}
	return v
}

// TestReserveAndCommitInOneUnit: within one evaluation's store.Unit
// (CS-197), reserve then commit do not wait on each other, hold capacity
// until the unit settles, and are undone together if the unit fails: no
// capacity held, no record in memory or on disk. When the unit commits,
// both land.
func TestReserveAndCommitInOneUnit(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	lg, err := audit.New(audit.Config{DB: db})
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewBoltStore(db, lg)
	if err != nil {
		t.Fatal(err)
	}
	c := newClock()
	l, err := New(Config{Rules: []Rule{{Scope: ScopeWallet, Window: "1h", MaxUSD: "100"}}, Store: s, Clock: c.Now})
	if err != nil {
		t.Fatal(err)
	}
	probe := req(walletA, dest, "", "", true)
	run := func(id string, fail bool) error {
		u := db.NewUnit()
		ctx := store.WithUnit(bg, u)
		if err := l.Reserve(ctx, rk(id), req(walletA, dest, "60", "1", true), time.Minute, &model.AuditEntry{Type: model.AuditDecision, Body: map[string]any{"request_id": id}}); err != nil {
			t.Fatal(err)
		}
		if err := l.Commit(ctx, rk(id), "0x"+id, &model.AuditEntry{Type: model.AuditCommit, Body: map[string]any{"request_id": id}}); err != nil {
			t.Fatal(err)
		}
		if got := usd(t, l, probe, ScopeWallet); got != "60" {
			t.Fatalf("%s: usage %s while the unit is open, want 60 (held)", id, got)
		}
		if fail {
			_ = db.Write(ctx, func(*bolt.Tx) error { return errors.New("disk full") }, nil)
		}
		return u.Commit()
	}
	if err := run("r1", true); err == nil {
		t.Fatal("unit with a failing write committed")
	}
	if got := usd(t, l, probe, ScopeWallet); got != "0" {
		t.Fatalf("usage %s after a failed unit, want 0", got)
	}
	if recs, _ := s.Load(); len(recs) != 0 {
		t.Fatalf("%d records on disk after a failed unit", len(recs))
	}
	if err := l.Commit(bg, rk("r1"), "0xr1", nil); !errors.Is(err, ErrUnknownReservation) {
		t.Fatalf("r1 after failed unit: %v", err)
	}
	if err := run("r2", false); err != nil {
		t.Fatal(err)
	}
	if recs, _ := s.Load(); len(recs) != 1 || recs[0].State != StateCommitted {
		t.Fatalf("records after a committed unit: %+v", recs)
	}
	if got := usd(t, l, probe, ScopeWallet); got != "60" {
		t.Fatalf("usage %s after commit, want 60", got)
	}
}

// TestRecordsPastRetentionAreCompacted: a record past retention is deleted
// from the store by the next reservation, in that reservation's own unit (no
// extra fsync), and only state is touched: the audit log keeps every record.
func TestRecordsPastRetentionAreCompacted(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	lg, err := audit.New(audit.Config{DB: db})
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewBoltStore(db, lg)
	if err != nil {
		t.Fatal(err)
	}
	c := newClock()
	l, err := New(Config{Rules: []Rule{{Scope: ScopeWallet, Window: "1h", MaxUSD: "100"}}, Store: s, Clock: c.Now})
	if err != nil {
		t.Fatal(err)
	}
	reserve := func(id string) {
		u := db.NewUnit()
		if err := l.Reserve(store.WithUnit(bg, u), rk(id), req(walletA, dest, "1", "1", true), time.Minute,
			&model.AuditEntry{Type: model.AuditDecision, Body: map[string]any{"request_id": id}}); err != nil {
			t.Fatal(err)
		}
		if err := u.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	reserve("old")
	c.Advance(retention + time.Minute)
	reserve("new")
	recs, _ := s.Load()
	if len(recs) != 1 || recs[0].ID != "new" {
		t.Fatalf("records %+v, want only the new one", recs)
	}
	if a, _ := audit.Records(db, 0, 0); len(a) != 2 {
		t.Fatalf("%d audit records, want 2 (the log is never compacted)", len(a))
	}
}
