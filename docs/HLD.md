# Stopbar — High-Level Design

| | |
|---|---|
| Version | 0.2 (draft) |
| Date | 2026-11-04 |
| Related | [PRD](PRD.md) · [LLD](LLD.md) |

---

## 1. Design goals

1. **Independent verification of intent** between any requester and any signer.
2. **Unbypassable when it matters** — enforcement modes where the signer cannot act without Stopbar.
3. **Deterministic and replayable** — every decision reproducible from request + policy version + state snapshot.
4. **Small trusted core** — the decision path is minimal; integrations live outside it.

## 2. System context

```mermaid
flowchart LR
    subgraph Requesters["Requesters (untrusted)"]
        A[AI agent]
        S[Internal service]
        U[Operator UI]
    end
    subgraph CS["Stopbar (separate trust domain)"]
        G[Gateway]
        E[Decision engine]
        DS[Decision signer]
    end
    subgraph Signers
        W[Wallet / KMS / MPC]
        SG[On-chain guard]
    end
    H[Human approvers]
    X[(External signals:<br/>prices, deploy events,<br/>workload identity)]
    L[(Audit log)]

    A & S & U -->|ActionRequest| G
    G --> E
    X --> E
    E -->|escalate| H
    H -->|signed approval| E
    E --> DS
    DS -->|countersigned decision| W
    DS -->|countersignature| SG
    E --> L
```

## 3. Enforcement modes

The security of the system depends entirely on which mode is used. This is the most important design decision for each deployment.

| Mode | How it works | Bypass possible? | Use |
|---|---|---|---|
| **Advisory** | Requester asks Stopbar, then calls signer itself | Yes | Dev, shadow-mode rollout |
| **Gatekeeper** | Stopbar holds the signer credential (local key, KMS role, Turnkey API key). Requester never has it. | Only by compromising Stopbar | Phase 1 default for agent wallets |
| **Co-signer** | Signer requires Stopbar's signature: 2-of-2 multisig, Safe Guard contract verifying an EIP-712 decision, or an MPC key share held by Stopbar | Only by compromising Stopbar *and* the requester's key | Phase 4, custody/exchange |

```mermaid
flowchart TB
    subgraph Gatekeeper
        R1[Requester] -->|request| C1[Stopbar]
        C1 -->|holds credential, signs| K1[Signer]
    end
    subgraph CoSigner["Co-signer"]
        R2[Requester] -->|request + partial sig| C2[Stopbar]
        C2 -->|countersignature| K2[Safe Guard / MPC]
        R2 -->|tx| K2
        K2 -->|requires both| Chain[(Chain)]
    end
```

## 4. Components

| Component | Responsibility | Trust level |
|---|---|---|
| **Gateway** | AuthN of requester (mTLS / workload identity / API key), schema validation, nonce + TTL checks, rate-limit on API | Core |
| **Normalizer** | Converts raw inputs (EVM tx, tool call, withdrawal) into canonical `ActionRequest` | Core |
| **Decoder / Intent renderer** | Decodes payload to `IntentSummary` with risk flags; renders plain language with a 6-word checksum phrase per address, shown to approvers with the payload hash (`internal/render`, LLD §6.3) | Core (decoders fuzzed) |
| **Enricher** | Adds USD value (price oracle), balances, velocity counters, provenance, workload deploy age | Core; external inputs treated as untrusted with staleness bounds |
| **Policy engine** | Evaluates Cedar policies over enriched request → allow/deny/escalate + reasons | Core |
| **Limiter** | Stateful sliding-window caps with reserve/commit; circuit breaker | Core |
| **Escalation service** | Routes to approvers, collects M-of-N signed approvals, timeouts | Core |
| **Decision signer** | Signs decision token / countersignature with key in KMS/HSM/TEE | Most sensitive |
| **Signer adapters** | Gatekeeper connections to local key, AWS KMS, Turnkey, Privy | Edge |
| **Audit log** | Hash-chained append-only store; Merkle checkpoints; optional Rekor anchoring | Core |
| **Provenance SDK** | In-agent library labelling inputs and attaching taint to requests | Runs in untrusted requester; its labels are *claims* |
| **Corpus + replay harness** | Attack library; replays against policy bundles in CI | Offline |
| **CLI / Admin** | init, policy test/apply, approvals, audit verify | Operator |
| **Shadow LLM monitor** (Phase 1R) | Scores each request from the agent transcript + proposed action; records a verdict, never blocks in production | Untrusted signal; research only until Phase 1R shows complementarity, then escalate-only |
| **Eval harness** (Phase 1R) | Python; AgentDojo adapter, four arms, adaptive attacker, T4 setting | Offline |

### Trust boundary: harness vs. model

v1 assumes the **harness** (agent framework + Provenance SDK) is trusted and the **model** is not. That covers T1 and T2 (PRD §2.4). It does not cover T3 or T4: a compromised requester or a scheming agent that controls code can forge, strip or launder labels. Against T3/T4 only controls that live inside Stopbar hold: caps, allowlists, circuit breaker, gatekeeper mode.

### Trust boundary: authenticated identity

Who is asking comes from the gateway's authenticator, never the request body. There are two credentials, one per deployment: an API key (sidecar/dev), or, in service mode, an mTLS client certificate whose single SPIFFE ID is mapped to a tenant, agent and scopes by operator configuration, never by the certificate (ADR 0006). In both cases a body whose tenant or agent disagrees with the credential is rejected (CS-103), and so, under mTLS, is a body `workload_identity` other than the certificate's SPIFFE ID. The identity goes into every audit record and into the decision token (decision-token v2), and the gatekeeper adapter refuses a token whose identity is not that of the request it is signing. The credential is the limit: a compromised requester holding its own key is still that caller, so this stops token theft and cross-caller reuse, not T3.

### Note on provenance trust

The Provenance SDK runs inside the requester. A fully compromised requester can lie about taint. Therefore:
- Taint labels can only **add restriction**, never grant permission. Absence of taint is never treated as proof of safety.
- Hard caps and allowlists apply regardless of provenance claims.
- Phase 3 moves taint enforcement into the sandbox binding layer (outside the model's control); Phase 4 adds infrastructure-observed provenance (deploy events, workload identity) that the requester can't forge.

## 5. Decision pipeline

```mermaid
sequenceDiagram
    participant R as Requester
    participant G as Gateway
    participant N as Normalizer/Decoder
    participant En as Enricher
    participant P as Policy engine
    participant Li as Limiter
    participant Es as Escalation
    participant D as Decision signer
    participant A as Audit log

    R->>G: ActionRequest (+ provenance, nonce)
    G->>G: authN, schema, nonce/TTL
    G->>N: raw action
    N->>En: canonical request + IntentSummary
    En->>Li: read counters (no reserve yet)
    En->>P: enriched request
    P-->>En: allow / deny / escalate + reasons
    alt allow
        En->>Li: reserve(value)
        Li-->>En: ok / cap exceeded (→ deny)
    else escalate
        En->>Es: route with IntentSummary
        Es-->>En: M-of-N approved / timeout(deny)
        En->>Li: reserve(value)
    end
    En->>D: sign decision
    D-->>R: decision token (or signed tx in gatekeeper mode)
    En->>A: append(request, decision, reasons)
    R->>G: commit(tx hash) / expiry releases reservation
```

**Ordering rationale:** the limiter reserves only after policy says allow (or approval granted) to avoid denial-of-wallet via reservations, and reservation happens before signing to make caps race-safe.

## 6. Key flows

### 6.1 Agent wallet transfer (Phase 1)

1. Agent reads a tweet / NFT metadata → SDK labels it `untrusted_onchain` (+ `decoded` if model decoded an encoding).
2. Agent proposes `transfer 50,000 DRB → 0xabc…`.
3. SDK attaches context taint; sends to Stopbar.
4. Decoder: ERC-20 transfer, destination never seen before.
5. Policy: `forbid when tainted(untrusted_*) && destination not in allowlist` → **deny**.
6. Audit entry written; agent receives a structured denial reason it can surface to its user.

### 6.2 Code-mode agent (Phase 3)

1. Model writes a script calling `crm.export()` then `email.send(external)`.
2. Sandbox bindings are Stopbar-instrumented; each call is an `ActionRequest` with field-level taint (`crm.export` output labelled `sensitive_internal`).
3. `email.send` with tainted payload to external domain → **deny**, script receives exception.
4. Loop detection: N calls of the same binding in one script counted against velocity caps.

### 6.3 Exchange hot-wallet withdrawal (Phase 4)

1. Withdrawal service (workload identity `spiffe://ex/withdraw`) submits withdrawal.
2. Enricher: deploy events show new code on the signing path 4 hours ago (`minutes_since_code_change = 240`).
3. Policy: high-value withdrawal within 24h of code change → **escalate** to M-of-N.
4. Independently, tenant circuit breaker caps aggregate outflow per hour → a compromised service can't exceed it even if approvals are socially engineered.
5. Co-signer: on-chain guard / MPC share requires Stopbar signature; a compromised container can't produce it.

## 7. Deployment topologies

| Topology | Description | Trust separation | Phase |
|---|---|---|---|
| **Sidecar** | Single binary next to the agent; embedded state (bbolt) | Weak — same host | 1 (dev) |
| **Self-hosted service** | Separate container/VM; Postgres + Redis; agent reaches it via mTLS | Medium — separate runtime and credentials | 1–3 |
| **Isolated trust domain** | Separate cloud account / network; decision key in HSM or TEE (e.g. Nitro Enclave); separate admins; break-glass M-of-N | Strong | 4 |

## 8. Threat model (summary)

Controls are rated by tier (PRD §2.4): T1 injected model, T2 agent error, T3 compromised requester, T4 scheming agent.

| Adversary capability | Example | Primary controls |
|---|---|---|
| Controls agent context | Prompt injection, encoded payloads | Provenance taint, allowlists, caps |
| Controls requester process | Compromised service container (Binance) | Gatekeeper/co-signer mode, caps, circuit breaker, deploy correlation |
| Controls operator UI | Bybit-style UI swap | Independent intent rendering; approvals bound to payload hash |
| Agent error (no adversary) | OpenClaw | % of balance caps, escalation |
| Malicious insider changes policy | Raise caps before attack | M-of-N policy changes, policy-change audit, cooling-off period for cap increases |
| Allowlists its own destination | Compromised requester or insider adds an attacker address (or a look-alike of a payee) to the destination registry | Additions pending until M-of-N Ed25519 approver signatures (no key bound to the requester) approve them, then a cooling-off (default 24h) before they count as known; every look-alike of an existing entry shown to the approver; removals immediate; all changes audited (CS-134, ADR 0004; CS-151, ADR 0005) |
| Forges or steals an approval | A compromised API key (or the requester itself) approves an escalation, resets the breaker or activates a contact | Approvals are Ed25519 signatures from approver keys held only by approvers, never API keys; bound to the exact escalation and payload hash, trip or contact; at most 1h valid; M-of-N distinct owners, at least 2 in production; a key bound to the requester cannot approve (CS-151, ADR 0005, spec/approval-signature-v1.md) |
| Approval outlives the policy it was given under | Votes cast under one policy bundle complete a quorum after the operator restarts `stopbard` on a looser bundle | Escalation approvals sign the active `policy_bundle_hash` (approval object v2); a vote counts only while that bundle is active, old-bundle envelopes are refused `POLICY_CHANGED`, discarded votes are audited, v1 (unbound) signatures are never accepted (CS-153, ADR 0010) |
| Replays old approval | Reuse decision token | Nonce, TTL, payload-hash binding |
| Uses another caller's approval | Present a decision token issued to a different authenticated caller | Token binds the authenticated requester identity; the signer adapter checks it against the request it signs (decision-token v2) |
| Compromises Stopbar host | — | Isolated trust domain, co-signer mode (needs two compromises), minimal surface, external audit |
| Stale/manipulated prices | Oracle attack to under-value transfer | Multiple sources, staleness bound → escalate, caps also on token count |
| DoS on Stopbar | Flood requests | Fail closed (safety over liveness); per-requester API limits; HA in Phase 4 |
| Address poisoning | Look-alike destination | Similarity detection vs. known destinations → escalate |
| Scheming agent (T4) | Hidden side task; launders taint; stays under thresholds | Caps, allowlists, circuit breaker only in v1; field-level taint in sandbox bindings (Phase 3); evaluated in Phase 1R |
| Salami draining | Many sub-threshold transfers | Velocity caps + per-destination count caps |
| Allowed-but-destructive action | Swap via allowlisted DEX with `amountOutMin = 0` | `min_out_zero` / `excessive_slippage` flags → deny/escalate |
| Off-chain signature phishing | "Sign to log in" drainer: a Permit2 max permit, or a Seaport listing for 0 | Off-chain requests (`evm_typed_data`, `evm_personal_sign`) are decoded into the approval or transfer they authorise, with the same flags plus `long_expiry` / `zero_consideration`. Unreadable bytes are `opaque` and escalate. The gatekeeper signs only the digest of the bound payload (CS-514, ADR 0007) |
| Approval fatigue | Approver rubber-stamps | Escalation-rate budget; rendering bound to payload hash |

Full STRIDE table maintained in LLD §14.

## 8a. Research evaluation architecture (Phase 1R)

```mermaid
flowchart LR
    AD[AgentDojo suite<br/>user tasks + injection tasks] --> AG[Agent under test]
    AG -->|tool call| AD2[Defence adapter]
    AD2 -->|ActionRequest tool_call + taint| CS[stopbard]
    AD2 -->|transcript + call| MON[LLM monitor]
    CS -->|verdict| ARB{Arm}
    MON -->|verdict| ARB
    ARB -->|allow| TOOL[AgentDojo tool]
    ARB -->|block → tool error| AG
    CS & MON --> LOG[(Shadow log JSONL)]
    LOG --> AN[Analysis: ASR, utility, disagreement matrix]
```

Arms decide who enforces; shadow logging means both verdicts are recorded in every arm. The same `stopbard` binary serves product and research, so results apply to the shipped engine.

## 9. Failure behaviour

- Any internal error, timeout, stale dependency → **deny** with reason `FAIL_CLOSED_<component>`.
- Break-glass: M-of-N signed override producing a time-boxed allow-policy; loudly audited.
- Limiter store unavailable → deny (never "allow without counting").

## 10. Technology choices

| Area | Choice | Why |
|---|---|---|
| Core service | Go | Simple concurrency, static binary, strong crypto libs, fast to ship solo |
| Policy | Cedar (cedar-go) | Analyzable, deny-overrides semantics, open spec; avoids inventing a DSL |
| State | bbolt (sidecar), Postgres + Redis (service) | Embedded for dev; durable + atomic counters for prod |
| EVM | go-ethereum ABI + 4byte selector DB | Mature decoding |
| SDKs | TypeScript, Python | Where agent builders are |
| Research harness | Python + AgentDojo | Benchmark CaMeL was scored on; comparable results |
| Audit anchoring | Sigstore Rekor (optional) | Public transparency log without a blockchain |
| Keys | Local (dev), AWS KMS, Turnkey; HSM/Nitro Enclave Phase 4 | Progressive hardening |
| Observability | OpenTelemetry, Prometheus | Standard |

## 11. Out of scope for this HLD

Hosted SaaS architecture, billing, multi-region HA (Phase 4+).
