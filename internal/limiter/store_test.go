package limiter

import (
	"encoding/binary"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/NikhilSetiya/stopbar/internal/audit"
	"github.com/NikhilSetiya/stopbar/internal/store"
)

func openStore(t *testing.T, path string) (*store.DB, *BoltStore) {
	t.Helper()
	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	lg, err := audit.New(audit.Config{DB: db})
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewBoltStore(db, lg)
	if err != nil {
		t.Fatal(err)
	}
	return db, s
}

func onDisk(t *testing.T, db *store.DB) []string {
	t.Helper()
	var out []string
	if err := db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(boltBucket).ForEach(func(_, v []byte) error {
			var r Record
			if err := json.Unmarshal(v, &r); err != nil {
				return err
			}
			out = append(out, r.Tenant+"/"+r.ID+"/"+r.State)
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestRecordKeysSortByCreationAndTenant (CS-197, CS-122): records are keyed by
// creation time, then tenant and id, so they sort by creation on disk
// whatever their (client-chosen) ids, and two tenants' records with the same
// id and creation time are two records.
func TestRecordKeysSortByCreationAndTenant(t *testing.T) {
	db, s := openStore(t, filepath.Join(t.TempDir(), "state.db"))
	t0 := time.Date(2026, 11, 2, 10, 0, 0, 0, time.UTC)
	for i, r := range []Record{
		{Tenant: "acme", ID: "z-first", Created: t0},
		{Tenant: "acme", ID: "a-second", Created: t0.Add(time.Second)},
		{Tenant: "other", ID: "a-second", Created: t0.Add(time.Second)},
		// a tenant whose name ends where another's id begins: no collision
		{Tenant: "acme/a", ID: "-second", Created: t0.Add(time.Second)},
	} {
		r.Count, r.Units, r.Expires, r.State = 1, "1", t0.Add(time.Hour), StateReserved
		if err := s.Put(r, nil); err != nil {
			t.Fatalf("%d: %v", i, err)
		}
	}
	got := onDisk(t, db)
	// Same creation time: by tenant length, then tenant, then id.
	want := []string{"acme/z-first/reserved", "acme/a-second/reserved", "other/a-second/reserved", "acme/a/-second/reserved"}
	if len(got) != len(want) {
		t.Fatalf("on disk %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("on disk %v, want %v", got, want)
		}
	}
}

// TestMigrateV1Reservations (CS-122): a state file from before reservations
// were keyed by tenant (bucket v1, keyed by created||id or by id alone) is
// migrated into v2 when the store opens, in one transaction. Committed spend
// and live reservations keep counting, so an upgrade neither loses spend nor
// reopens capacity, and the migrated ids stay taken.
func TestMigrateV1Reservations(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	t0 := time.Date(2026, 11, 2, 10, 0, 0, 0, time.UTC)
	er := req(walletA, dest, "", "1", true)
	ks := keys(er)
	keyList := []string{ks[ScopeTenant], ks[ScopeAgent], ks[ScopeWallet], ks[ScopeWalletAsset], ks[ScopeDestination]}
	rec := func(id, state, usd string, expires time.Time) Record {
		return Record{ID: id, Keys: keyList, USDMicro: usd, Count: 1, Units: "1", Created: t0, Expires: expires,
			State: state, Tenant: "acme", Agent: er.Request.Actor.AgentID}
	}
	committed := rec("r-committed", StateCommitted, "40000000", t0.Add(time.Minute)) // $40, keyed by id alone (pre-CS-197)
	live := rec("r-live", StateReserved, "30000000", t0.Add(time.Hour))              // $30, keyed by created||id
	released := rec("r-released", StateReleased, "20000000", t0.Add(time.Hour))      // $20, frees nothing

	db, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucket(boltBucketV1)
		if err != nil {
			return err
		}
		for _, r := range []Record{committed, live, released} {
			v, _ := json.Marshal(r)
			k := []byte(r.ID)
			if r.ID != committed.ID {
				k = append(binary.BigEndian.AppendUint64(nil, uint64(r.Created.UnixNano())), r.ID...)
			}
			if err := b.Put(k, v); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()

	for run := range 2 { // a second open finds nothing left to migrate
		db, s := openStore(t, path)
		if err := db.View(func(tx *bolt.Tx) error {
			if tx.Bucket(boltBucketV1) != nil {
				t.Errorf("run %d: v1 bucket still present", run)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if got := onDisk(t, db); len(got) != 3 {
			t.Fatalf("run %d: migrated %v, want 3 records", run, got)
		}
		l, err := New(Config{Store: s, Clock: func() time.Time { return t0.Add(time.Second) },
			Rules: []Rule{{Scope: ScopeWallet, Window: "1h", MaxUSD: "100"}}})
		if err != nil {
			t.Fatal(err)
		}
		if got := usd(t, l, er, ScopeWallet); got != "70" {
			t.Fatalf("run %d: usage after migration %s, want 70 (committed 40 + live 30)", run, got)
		}
		if a, ok := l.Owner("acme", "r-live"); !ok || a != er.Request.Actor.AgentID {
			t.Fatalf("run %d: Owner(acme, r-live) = %q %v", run, a, ok)
		}
		wantErr(t, l.Reserve(bg, rk("r-committed"), req(walletA, dest, "1", "1", true), time.Minute, nil), ErrDuplicateReservation)
		_ = db.Close()
	}
}
