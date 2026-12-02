package limiter

import (
	"path/filepath"
	"testing"
	"time"
)

// TestCraftedIDCannotDeleteAnotherRecord (review finding 5 on #146): a
// request id equal to another record's on-disk key must not let its write or
// compaction delete that record. Writes and compaction delete only the
// record's own key.
func TestCraftedIDCannotDeleteAnotherRecord(t *testing.T) {
	db, s := openStore(t, filepath.Join(t.TempDir(), "state.db"))
	t0 := time.Date(2026, 11, 2, 10, 0, 0, 0, time.UTC)
	victim := Record{ID: "victim", Tenant: "acme", Count: 1, Units: "1", Created: t0, Expires: t0.Add(time.Hour), State: StateCommitted}
	if err := s.Put(victim, nil); err != nil {
		t.Fatal(err)
	}
	crafted := Record{ID: string(recordKey(victim)), Tenant: "acme", Count: 1, Units: "1", Created: t0.Add(time.Second), Expires: t0.Add(time.Hour), State: StateReserved}
	if err := s.Put(crafted, nil); err != nil {
		t.Fatal(err)
	}
	s.DeleteCtx(bg, []Record{crafted})
	if got := onDisk(t, db); len(got) != 1 || got[0] != "acme/victim/committed" {
		t.Fatalf("on disk %v, want the victim's record untouched", got)
	}
}
