package signer

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"time"

	"github.com/ethereum/go-ethereum/common/hexutil"

	"github.com/NikhilSetiya/stopbar/internal/approval"
	"github.com/NikhilSetiya/stopbar/internal/auth"
	"github.com/NikhilSetiya/stopbar/internal/decision"
	"github.com/NikhilSetiya/stopbar/internal/engine"
	"github.com/NikhilSetiya/stopbar/internal/model"
)

// CodeAdapter is the reason code when the adapter refuses to sign, or the
// signed transaction cannot be committed.
const CodeAdapter = "FAIL_CLOSED_ADAPTER"

// Engine is the part of engine.Engine the gatekeeper drives.
type Engine interface {
	Evaluate(ctx context.Context, req model.ActionRequest) (model.Decision, error)
	ApproveWith(ctx context.Context, id string, sig approval.SignedEscalation, exec engine.Execute) (model.Decision, error)
	Reject(ctx context.Context, id string, sig approval.SignedEscalation) (model.Decision, error)
	Status(ctx context.Context, id string) (model.EscalationStatus, error)
	PolicyBundleHash() string
	// CommitLive commits only a live reservation: the signed bytes have not
	// left stopbard, so a lapsed reservation is never committed late; the
	// gatekeeper discards them instead (CS-197).
	CommitLive(ctx context.Context, tenant, requestID, txRef string) error
	Release(ctx context.Context, tenant, requestID, reason string) error
}

// Gatekeeper is gatekeeper mode (HLD §3): Stopbar holds the wallet key, so an
// allow comes back as a signed transaction. It implements gateway.Evaluator.
//
// allow → sign → commit the reservation (tx hash as the reference). If the
// adapter refuses, or the commit cannot be recorded, the reservation is
// released with the reason audited, the signed bytes are discarded, and the
// caller gets a deny.
type Gatekeeper struct {
	Engine  Engine
	Adapter *Adapter
	Logger  *slog.Logger
}

func (g *Gatekeeper) log() *slog.Logger {
	if g.Logger == nil {
		return slog.New(slog.DiscardHandler)
	}
	return g.Logger
}

func (g *Gatekeeper) Evaluate(ctx context.Context, req model.ActionRequest) (model.Decision, error) {
	d, err := g.Engine.Evaluate(ctx, req)
	if err != nil || d.Outcome != model.Allow {
		return d, err
	}
	requester, _ := auth.FromContext(ctx) // set by the gateway's auth; zero when auth is off
	return g.execute(ctx, d, req, requester), nil
}

// execute signs an allow and commits its reservation, with the signed tx
// hash (or, for an off-chain signature, its digest) as the reference. A
// refusal or failed commit releases the reservation, discards what was
// signed and turns the allow into a deny.
func (g *Gatekeeper) execute(ctx context.Context, d model.Decision, req model.ActionRequest, requester auth.Identity) model.Decision {
	sign := g.Adapter.SignTx
	offchain := req.Action.Kind == model.KindEVMTypedData || req.Action.Kind == model.KindEVMPersonalSign
	if offchain {
		sign = g.Adapter.SignMessage
	}
	raw, hash, err := sign(ctx, d.Token, req.Action, requester)
	if err != nil {
		g.log().Warn("gatekeeper: adapter refused an allow", "request_id", req.ID, "err", err)
		g.release(ctx, req, "adapter refused: "+adapterCode(err))
		return refused(d)
	}
	if err := g.Engine.CommitLive(ctx, req.Tenant, req.ID, hash.Hex()); err != nil {
		g.log().Error("gatekeeper: commit after signing failed; discarding the signature", "request_id", req.ID, "err", err)
		g.release(ctx, req, "commit failed after signing; signature discarded")
		return refused(d)
	}
	if offchain {
		d.Signature, d.SigningHash = hexutil.Encode(raw), hash.Hex()
	} else {
		d.SignedTx, d.TxHash = hexutil.Encode(raw), hash.Hex()
	}
	return d
}

// Approve re-evaluates a pending escalation (CS-151/152) and, if it now allows,
// signs and commits the transaction exactly as Evaluate does for a fresh allow.
// The token binds the identity that requested the action, not the approver
// in ctx, so that is the identity the adapter checks it against. The engine
// records the final decision (signed tx, or the refusal) as the
// escalation's resolution, so a poll returns it.
func (g *Gatekeeper) Approve(ctx context.Context, id string, sig approval.SignedEscalation) (model.Decision, error) {
	return g.Engine.ApproveWith(ctx, id, sig, g.execute)
}

// Reject denies a pending escalation (CS-151/152); nothing is signed.
func (g *Gatekeeper) Reject(ctx context.Context, id string, sig approval.SignedEscalation) (model.Decision, error) {
	return g.Engine.Reject(ctx, id, sig)
}

// Status reports an escalation's lifecycle (GET /v1/decisions/{id}).
func (g *Gatekeeper) Status(ctx context.Context, id string) (model.EscalationStatus, error) {
	return g.Engine.Status(ctx, id)
}

// PolicyBundleHash is the active policy bundle's hash, which an escalation
// approval signs (spec/approval-signature-v1.md §2).
func (g *Gatekeeper) PolicyBundleHash() string { return g.Engine.PolicyBundleHash() }

func (g *Gatekeeper) release(ctx context.Context, req model.ActionRequest, reason string) {
	if err := g.Engine.Release(context.WithoutCancel(ctx), req.Tenant, req.ID, reason); err != nil {
		g.log().Warn("gatekeeper: release failed; the reservation lapses with its TTL", "request_id", req.ID, "err", err)
	}
}

// adapterCode exposes the spec §4 code (or a fixed category), never internals.
func adapterCode(err error) string {
	var ve *decision.VerifyError
	switch {
	case errors.As(err, &ve):
		return ve.Code
	case errors.Is(err, ErrNoKey):
		return "NO_KEY_FOR_FROM"
	case errors.Is(err, ErrNotBindable):
		return "NOT_BINDABLE"
	case errors.Is(err, ErrDelegatedWallet):
		return "DELEGATED_WALLET"
	case errors.Is(err, ErrDigestMismatch):
		return "DIGEST_MISMATCH"
	default:
		return "SIGNING_FAILED"
	}
}

// refused turns an allow the adapter would not sign into a deny.
func refused(d model.Decision) model.Decision {
	return model.Decision{
		RequestID: d.RequestID, Outcome: model.Deny,
		Reasons:          append(slices.Clone(d.Reasons), model.Reason{Code: CodeAdapter, Message: "signer adapter refused; failing closed"}),
		PolicyBundleHash: d.PolicyBundleHash, PayloadHash: d.PayloadHash,
		Approvals: []model.Approval{}, IssuedAt: d.IssuedAt, ExpiresAt: maxTime(d.ExpiresAt, d.IssuedAt.Add(time.Second)),
	}
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}
