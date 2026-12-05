// Package limiter bounds loss: sliding-window caps on USD value, transaction
// count and raw token units per scope key, with reserve → commit/release
// accounting so concurrent requests cannot race past a cap (CS-121/122,
// LLD §7).
//
// Guarantees:
//   - All or nothing. One Reserve checks every applicable cap on every key
//     (tenant, agent, wallet, wallet+asset, destination) before it changes
//     anything. A single mutex serialises the checks and in-memory changes of
//     Reserve, Commit and Release, so the usage of every key is within its
//     caps at every instant. The mutex is not held across a durable write.
//   - No floats. USD is integer micro-dollars in big.Int, rounded up from
//     decimal strings. Token amounts are raw units in big.Int.
//   - Durable before acknowledged. Capacity is held in memory from the check
//     on (conservative), and a change is acknowledged only once it is durable.
//     If the write fails, the hold is given back. Restarting a process does
//     not reset its caps.
//   - Time comes only from the injected clock. Expiry is derived from it on
//     every call, so there are no timers or janitor goroutine to race.
//
// Sliding windows use 60 sub-buckets each, counted conservatively: a spend
// stays in a window for up to one sub-bucket (window/60) longer than the
// window itself, and never for less. Rules with window "tx" are hard
// per-transaction caps (USD, units, share of balance; CS-123).
package limiter

import (
	"container/heap"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/NikhilSetiya/stopbar/internal/approval"
	"github.com/NikhilSetiya/stopbar/internal/engine"
	"github.com/NikhilSetiya/stopbar/internal/model"
	"github.com/NikhilSetiya/stopbar/internal/store"
)

// Scope is what a cap is keyed on.
type Scope string

const (
	ScopeTenant      Scope = "tenant"
	ScopeAgent       Scope = "agent"
	ScopeWallet      Scope = "wallet"
	ScopeWalletAsset Scope = "wallet+asset"
	ScopeDestination Scope = "destination"
)

var scopes = []Scope{ScopeTenant, ScopeAgent, ScopeWallet, ScopeWalletAsset, ScopeDestination}

// Windows are the sliding windows every key is tracked over.
var Windows = []time.Duration{time.Minute, time.Hour, 24 * time.Hour}

const subBuckets = 60

// Errors. Cap and circuit errors wrap the engine's domain errors.
var (
	ErrUnpriced             = errors.New("limiter: a USD cap applies but the request has no USD amount")
	ErrUnknownReservation   = engine.ErrUnknownReservation
	ErrReservationExpired   = engine.ErrReservationExpired
	ErrDuplicateReservation = engine.ErrDuplicateRequest
	ErrNotThisEvaluation    = engine.ErrNotThisEvaluation
	ErrAlreadyCommitted     = engine.ErrAlreadyCommitted
	// ErrNoBalance: a max_pct_of_balance cap applies to a request that moves
	// value, but its share of the balance is unknown. It fails closed.
	ErrNoBalance = errors.New("limiter: a balance-share cap applies but the request has no pct_of_balance")
)

// WindowTx is the per-transaction window: a rule with it caps one request on
// its own (CS-123, FR-LIM-1) and accumulates nothing.
const WindowTx = "tx"

// Rule is one cap. At least one of MaxUSD, MaxCount, MaxUnits and
// MaxPctOfBalance must be set.
type Rule struct {
	Scope    Scope  `json:"scope"`
	Window   string `json:"window"`              // "1m", "1h", "24h", or "tx" (per transaction)
	MaxUSD   string `json:"max_usd,omitempty"`   // decimal string, ≤ 6 fractional digits
	MaxCount int64  `json:"max_count,omitempty"` // transactions; not on "tx"
	MaxUnits string `json:"max_units,omitempty"` // raw token units; wallet+asset only
	// MaxPctOfBalance caps one request's share of the wallet's balance of the
	// moved asset (decimal fraction, e.g. "0.5" = 50%). "tx" window only.
	MaxPctOfBalance string `json:"max_pct_of_balance,omitempty"`
	// UnknownDestinationsOnly applies a destination rule only when the
	// destination is not known (salami draining, FR-LIM-2a).
	UnknownDestinationsOnly bool `json:"unknown_destinations_only,omitempty"`
	// CircuitBreaker makes a tenant-scope rule the tenant's outflow circuit
	// breaker (CS-124, FR-LIM-3): a request that would exceed it trips the
	// breaker, and from then on every request for the tenant is denied
	// CIRCUIT_OPEN until a quorum of approvers resets it.
	CircuitBreaker bool `json:"circuit_breaker,omitempty"`
	// Escalate makes the rule a soft cap: a request that would exceed it is
	// flagged soft_cap_exceeded (FlagSoftCap) for policy to escalate, instead
	// of being denied. Reserve still denies an unflagged request that would
	// exceed it (one that raced past the check), so the cap is never crossed
	// without a policy decision that saw the flag.
	Escalate bool `json:"escalate,omitempty"`
}

// FlagSoftCap is the intent flag the limiter adds when a request would exceed
// an Escalate rule. The starter pack escalates on it (soft-cap-exceeded).
const FlagSoftCap = "soft_cap_exceeded"

type rule struct {
	Rule
	window   int // index into Windows; -1 for a per-transaction rule
	perTx    bool
	maxUSD   *big.Int
	maxUnits *big.Int
	maxPct   *big.Rat
}

// DefaultBreakerQuorum is how many distinct approvers must vote to reset a
// tripped breaker when Config.BreakerQuorum is unset.
const DefaultBreakerQuorum = model.MinBreakerQuorum

// Config wires a Limiter.
type Config struct {
	Rules []Rule
	Store Store // nil: in-memory only (tests, dev)
	Clock func() time.Time
	// BreakerQuorum is M in the M-of-N breaker reset: distinct approver
	// OWNERS needed (CS-151). 0 means DefaultBreakerQuorum.
	BreakerQuorum int
	// Approvers is the configured approver public keys (CS-151) a breaker
	// reset's signature is checked against. nil disables breaker reset
	// (ResetBreaker always errors).
	Approvers *approval.KeySet
	// Logger receives the high-severity alert when a breaker trips.
	Logger *slog.Logger
}

// Limiter implements engine.Limiter, engine.Enricher (velocity context) and
// engine.Breaker (the tenant circuit breaker).
type Limiter struct {
	mu    sync.Mutex
	rules []rule
	store Store
	clock func() time.Time
	recs  map[recKey]*entry // by (tenant, request ID): request IDs are client-chosen
	usage map[string]*keyUsage
	// breakers holds every open breaker, by tenant. A closed breaker has no
	// entry. Changes are durable (and audited) before they are applied, except
	// a trip whose write fails, which still opens in memory: failing closed.
	breakers      map[string]*model.BreakerStatus
	quorum        int
	approvers     *approval.KeySet
	log           *slog.Logger
	trips, resets uint64
	// Sweeping is proportional to what lapsed, not to what is retained:
	// live reservations sit in a heap by expiry, and every record in a
	// queue by creation time (retention pruning).
	expiry  expiryHeap
	byTime  []*entry
	forgetQ []Record // records past retention, to compact out of the store (see compact)
	// afterChange, when set (tests only), runs with the lock held after every
	// change to usage, so an invariant can be checked in every state the
	// limiter ever passes through.
	afterChange func(now time.Time, cause string, e *entry)
}

// recKey is what a reservation is keyed by. Records written before owners
// were stored have tenant "": they still count, and no tenant can name them.
type recKey struct{ tenant, id string }

func keyOf(r Record) recKey { return recKey{r.Tenant, r.ID} }

// owned reports whether ref may act on e: an empty Eval is the owner
// settling (scoped by tenant and agent at the gateway), a set one must be the
// evaluation that reserved it.
func owned(e *entry, ref engine.ReservationRef) bool { return ref.Eval == "" || ref.Eval == e.Eval }

// amount is one request's contribution. usd is nil when unpriced.
type amount struct {
	usd   *big.Int
	count int64
	units *big.Int
}

type entry struct {
	Record
	amt     amount
	counted bool // currently included in usage
	// settling is non-nil while writes for this record are in flight
	// (pending of them, all in unit when that is set); it is closed when the
	// last has landed or failed. See lockSettled.
	settling chan struct{}
	pending  int
	unit     *store.Unit
}

type keyUsage struct {
	buckets [3]map[int64]*bucket // per window: sub-bucket index -> totals
}

type bucket struct {
	usd   *big.Int
	count int64
	units *big.Int
}

// New validates the rules and rebuilds state from the store.
func New(cfg Config) (*Limiter, error) {
	l := &Limiter{store: cfg.Store, clock: cfg.Clock, recs: map[recKey]*entry{}, usage: map[string]*keyUsage{},
		breakers: map[string]*model.BreakerStatus{}, quorum: cfg.BreakerQuorum, approvers: cfg.Approvers, log: cfg.Logger}
	if l.store == nil {
		l.store = MemStore{}
	}
	if l.clock == nil {
		l.clock = time.Now
	}
	if l.log == nil {
		l.log = slog.New(slog.DiscardHandler)
	}
	switch {
	case l.quorum == 0:
		l.quorum = DefaultBreakerQuorum
	case l.quorum < model.MinBreakerQuorum:
		return nil, fmt.Errorf("limiter: breaker quorum must be at least %d distinct approvers", model.MinBreakerQuorum)
	}
	open, err := l.store.LoadBreakers()
	if err != nil {
		return nil, fmt.Errorf("limiter: loading breakers: %w", err)
	}
	for _, b := range open {
		b.Quorum = l.quorum // the configured quorum, not the one at trip time
		l.breakers[b.Tenant] = &b
	}
	for i, r := range cfg.Rules {
		cr, err := compile(r)
		if err != nil {
			return nil, fmt.Errorf("limiter: rule %d: %w", i, err)
		}
		l.rules = append(l.rules, cr)
	}
	recs, err := l.store.Load()
	if err != nil {
		return nil, fmt.Errorf("limiter: loading state: %w", err)
	}
	sort.Slice(recs, func(i, j int) bool { return recs[i].Created.Before(recs[j].Created) })
	now := l.clock()
	for _, r := range recs {
		e, err := fromRecord(r)
		if err != nil {
			return nil, fmt.Errorf("limiter: record %q: %w", r.ID, err)
		}
		l.track(e)
		if e.State == StateCommitted || (e.State == StateReserved && now.Before(e.Expires)) {
			l.add(e, CauseLoad)
		}
	}
	l.sweep(now)
	return l, nil
}

func compile(r Rule) (rule, error) {
	cr := rule{Rule: r, window: -1}
	valid := false
	for _, s := range scopes {
		valid = valid || r.Scope == s
	}
	if !valid {
		return cr, fmt.Errorf("unknown scope %q", r.Scope)
	}
	if r.Window == WindowTx {
		cr.perTx = true
		if r.MaxCount != 0 {
			return cr, errors.New("max_count is meaningless on a per-transaction (tx) rule")
		}
	} else {
		d, err := time.ParseDuration(r.Window)
		if err != nil {
			return cr, fmt.Errorf("window: %w", err)
		}
		for i, w := range Windows {
			if w == d {
				cr.window = i
			}
		}
		if cr.window < 0 {
			return cr, fmt.Errorf("window %s: must be one of 1m, 1h, 24h, tx", r.Window)
		}
		if r.MaxPctOfBalance != "" {
			return cr, errors.New("max_pct_of_balance applies to one transaction: use window tx")
		}
	}
	var err error
	if r.MaxPctOfBalance != "" {
		if !reUSD.MatchString(r.MaxPctOfBalance) {
			return cr, fmt.Errorf("max_pct_of_balance %q: not a non-negative decimal string", r.MaxPctOfBalance)
		}
		cr.maxPct, _ = new(big.Rat).SetString(r.MaxPctOfBalance)
	}
	if r.MaxUSD != "" {
		if cr.maxUSD, err = parseUSD(r.MaxUSD, false); err != nil {
			return cr, fmt.Errorf("max_usd: %w", err)
		}
	}
	if r.MaxUnits != "" {
		if r.Scope != ScopeWalletAsset {
			return cr, errors.New("max_units is only meaningful on wallet+asset scope")
		}
		v, ok := new(big.Int).SetString(r.MaxUnits, 10)
		if !ok || v.Sign() < 0 {
			return cr, fmt.Errorf("max_units %q: not a non-negative integer", r.MaxUnits)
		}
		cr.maxUnits = v
	}
	if r.MaxCount < 0 {
		return cr, errors.New("max_count must be ≥ 0")
	}
	if cr.maxUSD == nil && cr.maxUnits == nil && cr.maxPct == nil && r.MaxCount == 0 {
		return cr, errors.New("rule sets no cap")
	}
	if r.UnknownDestinationsOnly && r.Scope != ScopeDestination {
		return cr, errors.New("unknown_destinations_only is only meaningful on destination scope")
	}
	if r.CircuitBreaker && (r.Scope != ScopeTenant || cr.perTx) {
		return cr, errors.New("circuit_breaker is a tenant outflow cap: tenant scope with a 1m, 1h or 24h window")
	}
	if r.CircuitBreaker && r.Escalate {
		return cr, errors.New("circuit_breaker is a hard stop; it cannot also be a soft (escalate) cap")
	}
	return cr, nil
}

var reUSD = regexp.MustCompile(`^[0-9]+(\.[0-9]+)?$`)

// parseUSD converts a decimal string to micro-dollars. Amounts round up
// (never under-count spend). Caps must be exact.
func parseUSD(s string, roundUp bool) (*big.Int, error) {
	if !reUSD.MatchString(s) {
		return nil, fmt.Errorf("%q is not a non-negative decimal string", s)
	}
	r, _ := new(big.Rat).SetString(s)
	r.Mul(r, big.NewRat(1_000_000, 1))
	q, m := new(big.Int).QuoRem(r.Num(), r.Denom(), new(big.Int))
	if m.Sign() != 0 {
		if !roundUp {
			return nil, fmt.Errorf("%q has more than 6 fractional digits", s)
		}
		q.Add(q, big.NewInt(1))
	}
	return q, nil
}

// keys returns the scope key for each scope. Components are quoted, so no
// requester-chosen value (tenant, agent ID) can make two keys collide.
//
// Agent and tenant come from the request and are only as trustworthy as its
// authentication (CS-103). Wallet scopes are bound to the signing address.
func keys(er model.EnrichedRequest) map[Scope]string {
	a := er.Request.Action
	chain := uint64(0)
	if a.ChainID != nil {
		chain = *a.ChainID
	}
	k := func(parts ...string) string {
		q := make([]string, len(parts))
		for i, p := range parts {
			q[i] = strconv.Quote(p)
		}
		return strings.Join(q, "/")
	}
	t, c := er.Request.Tenant, strconv.FormatUint(chain, 10)
	from := strings.ToLower(a.From)
	asset := "native"
	if er.Intent.Asset != nil {
		asset = strings.ToLower(er.Intent.Asset.Address)
	}
	return map[Scope]string{
		ScopeTenant:      k("tenant", t),
		ScopeAgent:       k("agent", t, er.Request.Actor.AgentID),
		ScopeWallet:      k("wallet", t, c, from),
		ScopeWalletAsset: k("wallet+asset", t, c, from, asset),
		ScopeDestination: k("destination", t, c, strings.ToLower(er.Intent.Destination)),
	}
}

func amountOf(er model.EnrichedRequest) (amount, error) {
	amt := amount{count: 1, units: new(big.Int)}
	// USD spend = value moved + the most the tx can pay in fees. Either one
	// unknown makes the request unpriced: a fee drain must not hide behind a
	// missing price.
	if er.AmountUSD != nil && (er.MaxFeeUSD != nil || er.Request.Action.Kind != model.KindEVMTx) {
		v, err := parseUSD(*er.AmountUSD, true)
		if err != nil {
			return amt, fmt.Errorf("limiter: amount_usd: %w", err)
		}
		if er.MaxFeeUSD != nil {
			f, err := parseUSD(*er.MaxFeeUSD, true)
			if err != nil {
				return amt, fmt.Errorf("limiter: max_fee_usd: %w", err)
			}
			v.Add(v, f)
		}
		amt.usd = v
	}
	if er.Intent.Amount != "" {
		v, ok := new(big.Int).SetString(er.Intent.Amount, 10)
		if !ok || v.Sign() < 0 {
			return amt, fmt.Errorf("limiter: intent amount %q is not a non-negative integer", er.Intent.Amount)
		}
		amt.units = v
	}
	return amt, nil
}

// checkTx applies a per-transaction rule to one request on its own: its USD
// spend (value + max fee), its raw units, and its share of the balance. These
// are hard caps: unlike a policy escalation, a human approval cannot lift them.
func checkTx(r rule, amt amount, er model.EnrichedRequest) error {
	if r.maxUSD != nil {
		if amt.usd == nil {
			return fmt.Errorf("%w (%s per-tx cap)", ErrUnpriced, r.Scope)
		}
		if amt.usd.Cmp(r.maxUSD) > 0 {
			return fmt.Errorf("%w: %s per-tx USD cap %s", engine.ErrCapExceeded, r.Scope, microToDecimal(r.maxUSD))
		}
	}
	if r.maxUnits != nil && amt.units.Cmp(r.maxUnits) > 0 {
		return fmt.Errorf("%w: %s per-tx unit cap %s", engine.ErrCapExceeded, r.Scope, r.maxUnits)
	}
	if r.maxPct != nil && amt.units.Sign() > 0 { // a call that moves nothing has no share
		if er.PctOfBalance == nil {
			return fmt.Errorf("%w (%s per-tx cap)", ErrNoBalance, r.Scope)
		}
		if !reUSD.MatchString(*er.PctOfBalance) {
			return fmt.Errorf("limiter: pct_of_balance %q is not a non-negative decimal string", *er.PctOfBalance)
		}
		pct, _ := new(big.Rat).SetString(*er.PctOfBalance)
		if pct.Cmp(r.maxPct) > 0 {
			return fmt.Errorf("%w: %s per-tx balance-share cap %s", engine.ErrCapExceeded, r.Scope, r.MaxPctOfBalance)
		}
	}
	return nil
}

// Reserve implements engine.Limiter: all caps checked on all keys, then all
// keys updated, or nothing. A (tenant, request ID) already reserved, live or
// finished, is ErrDuplicateReservation: a reused ID never shares another
// evaluation's reservation, whatever its payload.
func (l *Limiter) Reserve(ctx context.Context, ref engine.ReservationRef, er model.EnrichedRequest, ttl time.Duration, ae *model.AuditEntry) error {
	if ttl <= 0 {
		return errors.New("limiter: ttl must be positive")
	}
	if ref.ID == "" || ref.Tenant != er.Request.Tenant {
		return errors.New("limiter: reservation must name the request's tenant and ID")
	}
	amt, err := amountOf(er)
	if err != nil {
		return err
	}
	id, k := ref.ID, recKey{ref.Tenant, ref.ID}
	l.lockSettled(ctx, k)
	defer l.mu.Unlock() // re-taken after each durable write
	now := l.clock()
	l.sweep(now)
	if e, ok := l.recs[k]; ok {
		return fmt.Errorf("%w: %s (%s)", ErrDuplicateReservation, id, e.State)
	}
	tenant := er.Request.Tenant
	if b := l.breakers[tenant]; b != nil {
		return fmt.Errorf("%w: tenant %q: %s", engine.ErrCircuitOpen, tenant, b.Reason)
	}
	ks := keys(er)
	flagged := slices.Contains(er.Intent.Flags, FlagSoftCap)
	// Breaker rules first: a request that would push the tenant's outflow
	// over one trips the breaker, whatever other caps it also breaks.
	for _, r := range l.rules {
		if !r.CircuitBreaker {
			continue
		}
		err := l.check(r, er, ks[r.Scope], amt, now)
		if errors.Is(err, engine.ErrCapExceeded) {
			return l.trip(id, tenant, strings.TrimPrefix(err.Error(), engine.ErrCapExceeded.Error()+": ")+" (circuit breaker)", now)
		}
		if err != nil {
			return err
		}
	}
	for _, r := range l.rules {
		if r.CircuitBreaker || !applies(r, er) || (r.Escalate && flagged) {
			continue // a flagged request reached here only because policy allowed it
		}
		if err := l.check(r, er, ks[r.Scope], amt, now); err != nil {
			return err
		}
	}
	keyList := make([]string, 0, len(scopes))
	for _, s := range scopes {
		keyList = append(keyList, ks[s])
	}
	rec := Record{
		ID: id, Keys: keyList, Count: amt.count, Units: amt.units.String(),
		Created: now, Expires: now.Add(ttl), State: StateReserved,
		Tenant: er.Request.Tenant, Agent: er.Request.Actor.AgentID, Eval: ref.Eval,
	}
	if amt.usd != nil {
		rec.USDMicro = amt.usd.String()
	}
	// Hold the capacity before the durable write and release the lock for
	// it, so concurrent requests share one fsync. Checks that run meanwhile
	// count this reservation: conservative. A failed write gives the
	// capacity back. Without a store.Unit in ctx, Reserve returns once the
	// record and its audit entry are durable; with one (the gateway's
	// evaluation, CS-197) the write joins the unit and nothing is answered
	// before the unit commits.
	e := &entry{Record: rec, amt: amt}
	l.track(e)
	l.add(e, CauseReserve)
	l.begin(ctx, e)
	forget := l.forgetQ
	l.forgetQ = nil
	l.mu.Unlock()
	l.compact(ctx, forget)
	err = l.persist(ctx, rec, ae, func(werr error) {
		l.mu.Lock()
		defer l.mu.Unlock()
		if werr != nil {
			l.subtract(e, CauseReserveFailed)
			e.State = StateReleased // in memory only: never written, so never counted again
			if l.recs[k] == e {
				delete(l.recs, k)
			}
		}
		l.settled(e)
	})
	l.mu.Lock()
	return err
}

// compact deletes records past retention from the store: in the caller's
// unit when there is one (no fsync of its own), best effort, never failing
// it (Load prunes past retention too). Only state is compacted, never the
// audit log.
func (l *Limiter) compact(ctx context.Context, recs []Record) {
	if len(recs) == 0 {
		return
	}
	if us, ok := l.store.(UnitStore); ok {
		us.DeleteCtx(ctx, recs)
		return
	}
	_ = l.store.Delete(recs)
}

// begin marks a write for e in flight (l.mu held).
func (l *Limiter) begin(ctx context.Context, e *entry) {
	if e.settling == nil {
		e.settling = make(chan struct{})
	}
	e.pending++
	e.unit = store.UnitFrom(ctx)
}

// settled ends one of e's in-flight writes (l.mu held). Capacity stays held
// while a write is in flight (sweep skips it, so a commit never re-adds
// spend that others took meanwhile); a reservation that lapsed during the
// write stops counting once the last one settles.
func (l *Limiter) settled(e *entry) {
	if e.pending--; e.pending > 0 {
		return
	}
	close(e.settling)
	e.settling, e.unit = nil, nil
	if e.State == StateReserved && e.counted && !l.clock().Before(e.Expires) {
		l.subtract(e, CauseLapse)
	}
}

// lockSettled takes l.mu once no write for k is in flight, so an operation
// on a record never acts on a state that is not yet durable. Writes queued in
// the caller's own unit (the same evaluation: reserve, then commit or
// release) do not block it: they commit or fail together.
func (l *Limiter) lockSettled(ctx context.Context, k recKey) {
	u := store.UnitFrom(ctx)
	l.mu.Lock()
	for {
		e, ok := l.recs[k]
		if !ok || e.settling == nil || (u != nil && e.unit == u) {
			return
		}
		ch := e.settling
		l.mu.Unlock()
		<-ch
		l.mu.Lock()
	}
}

// Commit records that the action was broadcast. Committing after expiry
// still records the spend (loss bounding must count what happened) and
// returns ErrReservationExpired. A ref with an Eval commits only the
// reservation that evaluation made (ErrNotThisEvaluation otherwise).
func (l *Limiter) Commit(ctx context.Context, ref engine.ReservationRef, txRef string, ae *model.AuditEntry) error {
	return l.commit(ctx, ref, txRef, ae, false)
}

// ErrLapsedNotCommitted: CommitLive found the reservation lapsed and recorded
// nothing. It wraps ErrReservationExpired.
var ErrLapsedNotCommitted = fmt.Errorf("%w (not committed)", ErrReservationExpired)

// CommitLive implements engine.Limiter: Commit for a caller that has not
// released anything yet (gatekeeper mode: stopbard holds the signed tx). A
// lapsed reservation is not committed at all: it returns
// ErrLapsedNotCommitted, records no spend and writes nothing, and the caller
// must discard the tx. So a gatekeeper commit is never late (CS-197).
func (l *Limiter) CommitLive(ctx context.Context, ref engine.ReservationRef, txRef string, ae *model.AuditEntry) error {
	return l.commit(ctx, ref, txRef, ae, true)
}

func (l *Limiter) commit(ctx context.Context, ref engine.ReservationRef, txRef string, ae *model.AuditEntry, requireLive bool) error {
	id := ref.ID
	l.lockSettled(ctx, recKey{ref.Tenant, id})
	defer l.mu.Unlock() // re-taken after each durable write
	now := l.clock()
	l.sweep(now)
	e, ok := l.recs[recKey{ref.Tenant, id}]
	if !ok || e.State == StateReleased {
		return fmt.Errorf("%w: %s", ErrUnknownReservation, id)
	}
	if !owned(e, ref) {
		return fmt.Errorf("%w: %s", ErrNotThisEvaluation, id)
	}
	if e.State == StateCommitted {
		if e.TxRef == txRef {
			return nil
		}
		return fmt.Errorf("%w: %s", ErrAlreadyCommitted, id)
	}
	late := !e.counted
	if late && requireLive {
		return fmt.Errorf("%w: %s", ErrLapsedNotCommitted, id)
	}
	rec := e.Record
	rec.State, rec.TxRef = StateCommitted, txRef
	t := now
	rec.CommittedAt = &t
	// The lock is released for the durable write (as in Reserve); a late
	// spend is counted from before the write, so no check misses it. The
	// committed state applies at once (a later write in the same unit sees
	// it) and is reverted if the write fails.
	old := e.Record
	e.Record = rec
	l.begin(ctx, e)
	l.add(e, CauseLateCommit)
	l.mu.Unlock()
	err := l.persist(ctx, rec, ae, func(werr error) {
		l.mu.Lock()
		defer l.mu.Unlock()
		if werr != nil {
			e.Record = old
			if late {
				l.subtract(e, CauseLateCommitFailed)
			}
		}
		l.settled(e)
	})
	l.mu.Lock()
	if err != nil {
		return err
	}
	if late {
		return fmt.Errorf("%w: %s committed after its reservation lapsed; spend recorded", ErrReservationExpired, id)
	}
	return nil
}

// Release frees a live reservation. Releasing one already released is a
// no-op (nothing changes, so nothing is written or audited): retries are safe.
// A ref with an Eval releases only the reservation that evaluation made: a
// late release from another evaluation reusing the ID is ErrNotThisEvaluation
// and changes nothing.
func (l *Limiter) Release(ctx context.Context, ref engine.ReservationRef, ae *model.AuditEntry) error {
	return l.release(ctx, ref, ae, false)
}

// Void implements engine.Limiter: it releases a reservation even if it was
// committed, for an evaluation whose answer never left stopbard (it landed
// after the gateway had answered FAIL_CLOSED_STORE, so the signed tx was
// discarded and nothing was broadcast; CS-197). Unknown, released or lapsed
// records are a no-op. Never reachable over HTTP.
func (l *Limiter) Void(ctx context.Context, ref engine.ReservationRef, ae *model.AuditEntry) error {
	return l.release(ctx, ref, ae, true)
}

func (l *Limiter) release(ctx context.Context, ref engine.ReservationRef, ae *model.AuditEntry, void bool) error {
	id := ref.ID
	l.lockSettled(ctx, recKey{ref.Tenant, id})
	defer l.mu.Unlock() // re-taken after each durable write
	now := l.clock()
	l.sweep(now)
	e, ok := l.recs[recKey{ref.Tenant, id}]
	switch {
	case void && (!ok || e.State == StateReleased || !e.counted):
		return nil
	case !ok:
		return fmt.Errorf("%w: %s", ErrUnknownReservation, id)
	case !owned(e, ref):
		return fmt.Errorf("%w: %s", ErrNotThisEvaluation, id)
	case e.State == StateReleased:
		return nil
	case e.State == StateCommitted && !void:
		return fmt.Errorf("%w: %s", ErrAlreadyCommitted, id)
	case !e.counted:
		return fmt.Errorf("%w: %s", ErrReservationExpired, id)
	}
	rec := e.Record
	rec.State = StateReleased
	// The capacity stays held until the release is durable (conservative).
	l.begin(ctx, e)
	l.mu.Unlock()
	err := l.persist(ctx, rec, ae, func(werr error) {
		l.mu.Lock()
		defer l.mu.Unlock()
		if werr == nil {
			e.Record = rec
			l.subtract(e, CauseRelease)
		}
		l.settled(e)
	})
	l.mu.Lock()
	return err
}

// Owner implements engine.Limiter: the agent a tenant's reservation (live,
// committed or released, while retained) was made for.
func (l *Limiter) Owner(tenant, id string) (agent string, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if tenant == "" {
		return "", false // records written before owners were stored have none: fail closed
	}
	e, ok := l.recs[recKey{tenant, id}]
	if !ok {
		return "", false
	}
	return e.Agent, true
}

// applies reports whether rule r covers request er. Destination rules skip
// a request with no destination (nothing to count per destination), and
// unknown_destinations_only rules skip registered destinations.
func applies(r rule, er model.EnrichedRequest) bool {
	if r.Scope == ScopeDestination && er.Intent.Destination == "" {
		return false
	}
	return !r.UnknownDestinationsOnly || !er.Destination.Known
}

// check returns why adding amt to key would exceed rule r, or nil. A
// per-transaction rule judges the request on its own (checkTx).
func (l *Limiter) check(r rule, er model.EnrichedRequest, key string, amt amount, now time.Time) error {
	if r.perTx {
		return checkTx(r, amt, er)
	}
	used := l.used(key, r.window, now)
	if r.maxUSD != nil {
		if amt.usd == nil {
			return fmt.Errorf("%w (%s %s cap)", ErrUnpriced, r.Scope, r.Window)
		}
		if new(big.Int).Add(used.usd, amt.usd).Cmp(r.maxUSD) > 0 {
			return fmt.Errorf("%w: %s %s USD cap %s", engine.ErrCapExceeded, r.Scope, r.Window, microToDecimal(r.maxUSD))
		}
	}
	if r.MaxCount > 0 && used.count+amt.count > r.MaxCount {
		return fmt.Errorf("%w: %s %s count cap %d", engine.ErrCapExceeded, r.Scope, r.Window, r.MaxCount)
	}
	if r.maxUnits != nil && new(big.Int).Add(used.units, amt.units).Cmp(r.maxUnits) > 0 {
		return fmt.Errorf("%w: %s %s unit cap %s", engine.ErrCapExceeded, r.Scope, r.Window, r.maxUnits)
	}
	return nil
}

// persist writes rec (and its audit entry, in the same transaction). With an
// entry, a failure means the state change AND its record are both absent:
// reported as engine.ErrAuditUnavailable, because the decision cannot be
// recorded.
//
// after(err) runs once the write has landed or failed: before persist
// returns, or, when the write joins the store.Unit in ctx (a store that
// implements UnitStore), when that unit commits.
func (l *Limiter) persist(ctx context.Context, rec Record, ae *model.AuditEntry, after func(error)) error {
	var err error
	if us, ok := l.store.(UnitStore); ok {
		err = us.PutCtx(ctx, rec, ae, after)
	} else {
		err = l.store.Put(rec, ae)
		after(err)
	}
	if err != nil {
		if ae != nil {
			return fmt.Errorf("%w: limiter %s not recorded: %v", engine.ErrAuditUnavailable, rec.State, err)
		}
		return fmt.Errorf("limiter: persist %s: %w", rec.State, err)
	}
	return nil
}

// Enrich implements engine.Enricher: wallet-scope velocity (committed +
// reserved) for the policy context, and FlagSoftCap when the request would
// exceed an Escalate rule (an unpriced request under a USD soft cap counts as
// exceeding it). It must run after the enrichers that set the amount and the
// destination facts.
func (l *Limiter) Enrich(_ context.Context, er *model.EnrichedRequest) error {
	var amt amount
	if er.Request.Action.Kind != model.KindToolCall {
		var err error
		if amt, err = amountOf(*er); err != nil {
			return err
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.clock()
	l.sweep(now)
	ks := keys(*er)
	for i, name := range []string{"1m", "1h", "24h"} {
		u := l.used(ks[ScopeWallet], i, now)
		er.Velocity[name] = model.Velocity{USD: microToDecimal(u.usd), Count: int(u.count)}
	}
	if er.Request.Action.Kind == model.KindToolCall {
		return nil
	}
	for _, r := range l.rules {
		if r.Escalate && applies(r, *er) && l.check(r, *er, ks[r.Scope], amt, now) != nil {
			if !slices.Contains(er.Intent.Flags, FlagSoftCap) {
				er.Intent.Flags = append(slices.Clip(er.Intent.Flags), FlagSoftCap)
			}
			break
		}
	}
	return nil
}

// Usage reports committed + reserved totals for one scope key of a request
// over a window: what caps are checked against. For tests and metrics.
func (l *Limiter) Usage(er model.EnrichedRequest, s Scope, window time.Duration) (usdMicro *big.Int, count int64, units *big.Int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.clock()
	l.sweep(now)
	for i, w := range Windows {
		if w == window {
			u := l.used(keys(er)[s], i, now)
			return u.usd, u.count, u.units
		}
	}
	panic("limiter: unknown window " + window.String())
}

// ---- internals (l.mu held) ----

func granularity(i int) time.Duration { return Windows[i] / subBuckets }

// used sums every sub-bucket that overlaps (now - window, now].
func (l *Limiter) used(key string, w int, now time.Time) bucket {
	out := bucket{usd: new(big.Int), units: new(big.Int)}
	ku, ok := l.usage[key]
	if !ok {
		return out
	}
	g := int64(granularity(w))
	cutoff := now.Add(-Windows[w]).UnixNano()
	for idx, b := range ku.buckets[w] {
		if (idx+1)*g > cutoff {
			out.usd.Add(out.usd, b.usd)
			out.count += b.count
			out.units.Add(out.units, b.units)
		}
	}
	return out
}

// Causes of a usage change, passed to afterChange (the property test labels
// every state it observes with one; LLD §7.4).
const (
	CauseLoad             = "load"               // a record counted when state is reloaded
	CauseReserve          = "reserve"            // a reservation granted after its cap checks
	CauseReserveFailed    = "reserve-failed"     // a granted hold given back: its write failed
	CauseLateCommit       = "late-commit"        // spend recorded after the reservation lapsed: the broadcast already happened
	CauseLateCommitFailed = "late-commit-failed" // a late commit's hold given back: its write failed
	CauseRelease          = "release"
	CauseLapse            = "lapse" // a reservation's TTL passed before any commit
	CauseRetention        = "retention"
)

func (l *Limiter) add(e *entry, cause string)      { l.apply(e, 1, cause) }
func (l *Limiter) subtract(e *entry, cause string) { l.apply(e, -1, cause) }

func (l *Limiter) apply(e *entry, sign int64, cause string) {
	if (sign > 0) == e.counted {
		return
	}
	if l.afterChange != nil {
		defer l.afterChange(l.clock(), cause, e)
	}
	e.counted = sign > 0
	usd := e.amt.usd
	if usd == nil {
		usd = new(big.Int) // unpriced: counts toward count/unit caps only
	}
	for _, key := range e.Keys {
		ku, ok := l.usage[key]
		if !ok {
			ku = &keyUsage{}
			for i := range ku.buckets {
				ku.buckets[i] = map[int64]*bucket{}
			}
			l.usage[key] = ku
		}
		for w := range Windows {
			idx := e.Created.UnixNano() / int64(granularity(w))
			b, ok := ku.buckets[w][idx]
			if !ok {
				b = &bucket{usd: new(big.Int), units: new(big.Int)}
				ku.buckets[w][idx] = b
			}
			if sign > 0 {
				b.usd.Add(b.usd, usd)
				b.units.Add(b.units, e.amt.units)
			} else {
				b.usd.Sub(b.usd, usd)
				b.units.Sub(b.units, e.amt.units)
			}
			b.count += sign * e.amt.count
			if b.count == 0 && b.usd.Sign() == 0 && b.units.Sign() == 0 {
				delete(ku.buckets[w], idx)
			}
		}
	}
}

// retention is how long records are kept: past the longest window plus one
// sub-bucket and the longest TTL, so duplicate IDs stay detectable for as
// long as they could matter.
var retention = Windows[len(Windows)-1] + granularity(len(Windows)-1) + model.MaxTTL

// track indexes a new record. Records arrive in creation order (the clock is
// monotonic per process; Load sorts), so byTime stays sorted.
func (l *Limiter) track(e *entry) {
	l.recs[keyOf(e.Record)] = e
	l.byTime = append(l.byTime, e)
	if e.State == StateReserved {
		heap.Push(&l.expiry, e)
	}
}

// sweep stops counting lapsed reservations and forgets records past
// retention. Expiry is a function of time, so it needs no write: on reload a
// lapsed reservation is simply not counted.
func (l *Limiter) sweep(now time.Time) {
	for len(l.expiry) > 0 && !now.Before(l.expiry[0].Expires) {
		e := heap.Pop(&l.expiry).(*entry)
		if e.State == StateReserved && e.counted && e.settling == nil { // in flight: settled decides
			l.subtract(e, CauseLapse)
		}
	}
	var forget []Record
	n := 0
	for n < len(l.byTime) && now.Sub(l.byTime[n].Created) > retention {
		e := l.byTime[n]
		if e.counted {
			l.subtract(e, CauseRetention) // committed spend older than every window
		}
		if l.recs[keyOf(e.Record)] == e { // not a failed write whose ID was reserved again
			delete(l.recs, keyOf(e.Record))
			forget = append(forget, e.Record)
		}
		n++
	}
	if n == 0 {
		return
	}
	l.byTime = l.byTime[n:]
	l.forgetQ = append(l.forgetQ, forget...) // compacted by the next Reserve, in its own unit
}

// expiryHeap orders reservations by expiry.
type expiryHeap []*entry

func (h expiryHeap) Len() int           { return len(h) }
func (h expiryHeap) Less(i, j int) bool { return h[i].Expires.Before(h[j].Expires) }
func (h expiryHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *expiryHeap) Push(x any)        { *h = append(*h, x.(*entry)) }
func (h *expiryHeap) Pop() any {
	old := *h
	e := old[len(old)-1]
	old[len(old)-1] = nil
	*h = old[:len(old)-1]
	return e
}

func microToDecimal(v *big.Int) string {
	m := big.NewInt(1_000_000)
	ip, fp := new(big.Int).QuoRem(v, m, new(big.Int))
	s := ip.String()
	if frac := strings.TrimRight(fmt.Sprintf("%06s", fp.String()), "0"); frac != "" {
		s += "." + frac
	}
	return s
}
