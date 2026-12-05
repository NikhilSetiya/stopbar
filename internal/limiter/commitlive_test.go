package limiter

import (
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/NikhilSetiya/stopbar/internal/audit"
	"github.com/NikhilSetiya/stopbar/internal/model"
	"github.com/NikhilSetiya/stopbar/internal/store"
)

// TestCommitLiveNeverCommitsALapsedReservation (CS-197): gatekeeper mode
// commits with CommitLive, because its signed tx has not left stopbard. A
// lapsed reservation is not committed: no spend is recorded, nothing is
// written, and the caller discards the tx. Commit (advisory: the broadcast
// already happened) still records a late commit.
func TestCommitLiveNeverCommitsALapsedReservation(t *testing.T) {
	c := newClock()
	l := newLimiter(t, c, Rule{Scope: ScopeWallet, Window: "1h", MaxUSD: "100"})
	probe := req(walletA, dest, "", "", true)
	for _, id := range []string{"gk", "adv"} {
		if err := l.Reserve(bg, rk(id), req(walletA, dest, "10", "1", true), time.Minute, nil); err != nil {
			t.Fatal(err)
		}
	}
	c.Advance(2 * time.Minute) // both lapse
	if err := l.CommitLive(bg, rk("gk"), "0xgk", nil); !errors.Is(err, ErrLapsedNotCommitted) || !errors.Is(err, ErrReservationExpired) {
		t.Fatalf("CommitLive of a lapsed reservation: %v", err)
	}
	if got := usd(t, l, probe, ScopeWallet); got != "0" {
		t.Fatalf("usage %s after a refused CommitLive, want 0", got)
	}
	if err := l.Commit(bg, rk("adv"), "0xadv", nil); !errors.Is(err, ErrReservationExpired) {
		t.Fatalf("late Commit: %v", err)
	}
	if got := usd(t, l, probe, ScopeWallet); got != "10" {
		t.Fatalf("usage %s after a late advisory commit, want 10 (spend recorded)", got)
	}
}

// TestGatekeeperSequenceNeverCommitsLateUnderASlowStore (CS-197): the
// gatekeeper's reserve and commit join the evaluation's unit back to back,
// before the unit is written. However long the disk then takes (here it
// stalls past the reservation's whole TTL), the reservation is held while
// the write is in flight and is committed on time: no late commit is ever
// recorded, and the committed spend counts.
func TestGatekeeperSequenceNeverCommitsLateUnderASlowStore(t *testing.T) {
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
	l, err := New(Config{Clock: c.Now, Store: s, Rules: []Rule{{Scope: ScopeWallet, Window: "1h", MaxUSD: "100"}}})
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var causes []string
	l.afterChange = func(_ time.Time, cause string, _ *entry) { mu.Lock(); causes = append(causes, cause); mu.Unlock() }

	stalled, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	db.SetFaultForTest(func() error { once.Do(func() { close(stalled); <-release }); return nil })

	u := db.NewUnit()
	ctx := store.WithUnit(bg, u)
	if err := l.Reserve(ctx, rk("gk"), req(walletA, dest, "60", "1", true), time.Minute, &model.AuditEntry{Type: model.AuditDecision, Body: map[string]any{"request_id": "gk"}}); err != nil {
		t.Fatal(err)
	}
	if err := l.CommitLive(ctx, rk("gk"), "0xgk", &model.AuditEntry{Type: model.AuditCommit, Body: map[string]any{"request_id": "gk"}}); err != nil {
		t.Fatalf("CommitLive straight after Reserve: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- u.Commit() }()
	<-stalled
	c.Advance(5 * time.Minute)                                                  // the disk stalls past the reservation's TTL
	_, _, _ = l.Usage(req(walletA, dest, "", "", true), ScopeWallet, time.Hour) // sweeps at the new time
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := usd(t, l, req(walletA, dest, "", "", true), ScopeWallet); got != "60" {
		t.Fatalf("usage %s, want the committed 60", got)
	}
	recs, _ := s.Load()
	if len(recs) != 1 || recs[0].State != StateCommitted {
		t.Fatalf("records %+v, want one committed", recs)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, cause := range causes {
		if cause == CauseLateCommit || cause == CauseLapse {
			t.Fatalf("causes %v: a gatekeeper reservation lapsed or was committed late", causes)
		}
	}
}
