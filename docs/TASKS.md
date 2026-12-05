# Stopbar — Build Backlog

> Generated from `scripts/tasks.py`. Edit there, then run `python3 scripts/tasks.py`.

Estimates are focused build days for one engineer. IDs are stable; reference them in commits (`CS-122: …`).

## Summary

| Phase | Tasks | Est. days |
|---|---|---|
| Phase 0 - Foundations (weeks 0-2) | 9 | 9 |
| Phase 1 - Agent-wallet MVP (weeks 2-8) | 47 | 82 |
| Phase 1R - Research track (parallel, weeks 4-10) | 13 | 25.5 |
| Phase 2 - Corpus & community (weeks 8-12) | 6 | 12.5 |
| Phase 3 - Code-mode agents (months 3-9) | 7 | 35 |
| Phase 4 - Custody grade (year 2) | 8 | 65 |

## Capacity reality

Phase windows assume full-time focus. Part-time (~12 h/week) multiplies calendar time by ~3x.
Ship the **thin slice** first: the minimum path to a public demo where Stopbar blocks the seed attacks against an EVM agent wallet.

**Thin slice: 24 tasks, ~42 build days** — CS-001, CS-002, CS-003, CS-005, CS-006, CS-101, CS-102, CS-104, CS-111, CS-112, CS-113, CS-121, CS-133, CS-122, CS-141, CS-142, CS-161, CS-162, CS-171, CS-181, CS-183, CS-191, CS-192, CS-193

Everything else in Phase 1 hardens or widens the slice after it's public.

## Phase 0 - Foundations (weeks 0-2)

### E0 Foundations

| ID | Task | Detail | Acceptance criteria | Est | Depends | Refs |
|---|---|---|---|---|---|---|
| CS-001 | Create GitHub repo, license, README, docs | Public repo, Apache-2.0, README, PRD/HLD/LLD/TASKS committed. | Repo public; docs render; LICENSE detected by GitHub. | 0.5d |  |  |
| CS-002 | Go module + repo layout | Create Go module and directory layout per LLD §1 with placeholder packages. | `go build ./...` passes; layout matches LLD. | 0.5d | CS-001 |  |
| CS-003 | CI pipeline | GitHub Actions: lint (golangci-lint), test, race detector, govulncheck, build on PR. | PR shows green checks; failing test blocks merge. | 1d | CS-002 |  |
| CS-004 | Supply-chain hygiene | Dependabot, pinned action SHAs, SECURITY.md, CODEOWNERS, branch protection. | Branch protection on main; Dependabot PRs appear. | 0.5d | CS-003 | NFR-7 |
| CS-005 | Core data model | Implement ActionRequest, IntentSummary, EnrichedRequest, Decision, AuditRecord structs + JSON schema in spec/. | Round-trip JSON tests; schemas validate fixtures. | 2d | CS-002 | LLD §3 |
| CS-006 | JCS canonicalisation + hashing utils | RFC 8785 canonical JSON; payload_hash and record hash helpers. | Matches RFC 8785 test vectors. | 1d | CS-005 | LLD §3.5 |
| CS-007 | Cedar spike | Prototype cedar-go with Stopbar schema; validate decimal/set context and escalate-annotation approach. | Spike doc in docs/adr/0001-cedar.md with go/no-go. | 2d | CS-005 | PRD §13 Q1 |
| CS-008 | Decision token spec | Write spec/decision-token-v1.md (JWS claims, payload binding, expiry, nonce). Superseded by decision-token-v2 (CS-103), which adds the authenticated requester identity; v1 stays frozen. | Spec merged; test vectors included. | 1d | CS-006 | LLD §10.1 |
| CS-009 | ADR log | docs/adr with ADRs: enforcement modes, Go, Cedar, fail-closed. | 4 ADRs merged. | 0.5d | CS-001 |  |

## Phase 1 - Agent-wallet MVP (weeks 2-8)

### E1 Gateway & engine

| ID | Task | Detail | Acceptance criteria | Est | Depends | Refs |
|---|---|---|---|---|---|---|
| CS-101 | HTTP gateway skeleton | /v1/evaluate, /healthz, /metrics; JSON schema validation; size limits. | Invalid requests 400 with typed code; tests. | 2d | CS-005 | FR-INT-1 |
| CS-102 | Nonce + TTL checks | Nonce store (bbolt) with TTL; clock-skew window (both directions). Atomic check-and-set keyed by (tenant, agent, nonce), consumed before evaluation. No clock override in stopbard; the corpus replay rewrites issued_at/nonce per run. | Replayed nonce -> NONCE_REPLAYED; expired -> EXPIRED; future -> ISSUED_IN_FUTURE; N concurrent identical requests -> exactly one evaluated; restart keeps nonces; corpus freshness entries rejected in the CI replay. | 1d | CS-101 | FR-INT-4 |
| CS-103 | API key auth (dev) + mTLS option | API key for sidecar; mTLS with client cert identity for service mode. HARD GATE: stopbard must not listen on a non-loopback address until this lands (agent/tenant caps are spoofable without it); lifts the loopback-only guard. Three increments: (1) API-key auth, identity in every audit record, non-loopback gate, per-identity rate limit -- done (#113); (2) decision-token-v2 binds the authenticated identity (auth_method, key_id, agent_id); signer issues v2 only; verifier and gatekeeper adapter accept v2 only and refuse a token whose identity differs from the request being signed -- done (spec/decision-token-v2.md, ADR 0003); (3) mTLS / SPIFFE client identity -- done (ADR 0006): stopbard serves TLS 1.3 only with client-cert auth (-tls-cert/-tls-key/-tls-client-ca/-mtls-identities, all-or-nothing; insecure combinations refused at startup), the cert's single SPIFFE ID URI SAN is mapped to tenant/agent/scopes by operator config (unmapped -> 401), tokens bind auth_method mtls + the SPIFFE ID, CLI and both SDKs present client certs, scripts/e2e_mtls.py in e2e and CI. | Unauthenticated -> 401; identity propagated to actor; actor.agent_id/tenant taken from the authenticated identity, not the body. | 1.5d | CS-101 |  |
| CS-104 | Engine orchestration | Pipeline normalize->decode->enrich->policy->limiter->sign->audit with fail-closed mapping. | Any component error -> deny with FAIL_CLOSED_*; panic recovered. | 3d | CS-101 | LLD §2, §12 |
| CS-105 | Commit/release endpoints | /v1/actions/{id}/commit and /release wired to limiter. | Reservation lifecycle e2e test passes. | 1d | CS-104,CS-122 |  |

### E2 Policy

| ID | Task | Detail | Acceptance criteria | Est | Depends | Refs |
|---|---|---|---|---|---|---|
| CS-111 | Cedar schema + loader | Load .cedar files + schema; validate; compute bundle hash. | Invalid policy rejected with line number; hash stable across file order. | 2d | CS-007 | FR-POL-1 |
| CS-112 | Outcome combiner | Deny/escalate/allow via @outcome annotations; default deny; reasons list. | Table tests for all combinations. | 1.5d | CS-111 | FR-POL-2,3 |
| CS-113 | Starter policy pack | examples/policies/agent-wallet.cedar per LLD §5.3. | All seed corpus attacks get expected outcome. | 1d | CS-112 |  |
| CS-114 | Policy dry-run | `stopbar policy test` against corpus + recorded requests. | Diff of outcomes printed; non-zero exit on regression. | 1.5d | CS-112,CS-192 | FR-POL-4 |
| CS-115 | Activation + cooling-off | Signed activation; loosening caps delayed by configurable period. | Loosening change inactive until delay passes; audited. | 2d | CS-111,CS-151 | FR-POL-5 |
| CS-117 | Tool-call starter policy pack (product) | Tool-call starter pack + trust map for agent tool use: session-taint deny on state-changing tools, and escalate credential/identity changes (account-identity-change) even in clean sessions. Removed from the AgentDojo pilot bundle (PILOT Amendment 2) because it can't add security under taint and would confound the decision rule; it belongs in the product. | Pack validates; identity changes escalate in a clean session; tainted state changes deny. | 1d | CS-502 | LLD §18.4 |

### E3 Limiter

| ID | Task | Detail | Acceptance criteria | Est | Depends | Refs |
|---|---|---|---|---|---|---|
| CS-121 | Sliding-window counters | Sub-bucket windows for {usd,count} per scope key (bbolt impl). | Rollover tests pass; no double count. | 2d | CS-005 | FR-LIM-2 |
| CS-122 | Reserve/commit/release | Atomic reservations with TTL and janitor. | Property test: 1,000 concurrent reserves never exceed cap. | 2.5d | CS-121 | FR-LIM-4 |
| CS-123 | Per-tx and % balance caps | Absolute and pct_of_balance caps via policy context + limiter config. | OpenClaw fixture escalates. | 1d | CS-122,CS-133 | FR-LIM-1 |
| CS-124 | Circuit breaker | Tenant outflow breaker; M-of-N reset via CLI. | Breach -> CIRCUIT_OPEN until reset; alert metric emitted. | 1.5d | CS-122 | FR-LIM-3 |

### E4 Enrichment

| ID | Task | Detail | Acceptance criteria | Est | Depends | Refs |
|---|---|---|---|---|---|---|
| CS-131 | Price oracle client | Chainlink + CoinGecko with staleness bound and cache. Make amount_usd optional in the schema (amount_usd?) so a stale price reaches the stale-price escalate policy instead of failing closed; policies must guard with `context has amount_usd` (unguarded reads error, and errors deny). Rendered intent says "price unavailable", never $0. | Stale -> price_stale=true, amount_usd absent, starter pack escalates (stale-price); tests with fake clock; rendering shows "price unavailable". | 2d | CS-104 | FR-LIM-5 |
| CS-132 | Balance provider | RPC balance reads (native + ERC-20) with cache. | Anvil test returns correct balances. | 1d | CS-104 |  |
| CS-133 | Destination registry | Known destinations per tenant; similarity check (prefix/suffix). | Poisoned address flagged similar_to_known. | 1.5d | CS-104 | FR-IR-2 |
| CS-134 | Live contact edits (approval + cooling-off) | Edit the destination registry on a running stopbard over the authenticated API (/v1/contacts; stopbar contacts --url/--key), no restart. Additions are pending until a quorum of Ed25519 approver signatures not bound to the requester approves them (CS-151), then active only after a configurable cooling-off from the approval (-contact-cooling-off / contact_cooling_off, default 24h); until active the destination stays new (policy and soft caps unchanged). Each request is checked against every active and pending entry with the enricher's similarity rule and every match is recorded and shown to the approver; exact duplicates refused. Removals apply at once. Every change audited in the same transaction. Offline state-file path removed (ADR 0004); signed approvals ADR 0005. | Pending and cooling-off additions unknown; known at active_from (unit, injected clock); self-approval refused and audited; look-alikes of first/last/pending entries flagged, duplicates refused; removal immediate; e2e against live stopbard with auth on in make e2e and the CI go job. | 2d | CS-133,CS-151,CS-103 | FR-IR-2, FR-POL-5, LLD §4.1, §6.4 |

### E5 Decoder & intent

| ID | Task | Detail | Acceptance criteria | Est | Depends | Refs |
|---|---|---|---|---|---|---|
| CS-141 | EVM decoder core | Native, ERC-20/721/1155, Permit2, multicall, Safe execTransaction; recursion depth 4. Per-chain excessive_fee thresholds (replaces devstub constants). Watch for allowed-but-loses-money patterns like fee drain (CS-2026-0007) and zero-min-out swaps: each becomes a flag + corpus entry. | Golden tests for each type; excessive_fee per chain. | 3d | CS-005 | FR-IR-1 |
| CS-142 | Risk flags | unlimited_approval, delegatecall, proxy_upgrade, new/similar destination, first_time_contract, opaque, unknown_call. | Each flag has positive + negative test. | 2d | CS-141,CS-133 | FR-IR-2 |
| CS-143 | Human renderer + checksum phrase | Plain-language template + 6-word address checksum. | Snapshot tests; look-alike addresses yield different phrases. | 1.5d | CS-142 | FR-IR-3 |
| CS-145 | Destructive-action flags + salami caps | min_out_zero and excessive_slippage flags for known swap routers; default per-destination count cap for non-allowlisted destinations. | Zero-min-out swap fixture denied; 6 sub-cap transfers to new destination escalate. | 1.5d | CS-142,CS-121 | FR-IR-2, FR-LIM-2a |
| CS-146 | EIP-7702 / type-4 defense | Deny type-4 (EIP-7702 SetCode) by default (tx_type is const 2 at the wire; add tests). Gatekeeper refuses to sign for a `from` wallet carrying delegation code (0xef0100||addr) unless the target is operator-vetted (signer.DelegatedTo + Adapter.CodeAt/ExpectedDelegates; wire CodeAt in stopbard once it has a chain RPC). Add a corpus entry for the delegation-code refusal once CodeAt is wired. | type-4 rejected at the gateway; adapter refuses an unexpected-delegation wallet and fails closed on a code-read error; corpus entry blocks. | 2d | CS-162 | HLD §4 |
| CS-144 | Decoder fuzzing | Go native fuzz targets on calldata. | 24h fuzz run with no panics. | 1d | CS-141 |  |
| CS-514 | Off-chain signature requests | eth_signTypedData / personal_sign as an action kind: decode EIP-712 (Permit, Permit2 PermitSingle/Batch, Seaport) into intents with the same flags (unlimited_approval etc.). Until then wallet providers must refuse off-chain signing. | Permit2 PermitSingle with max amount denied; benign typed data renders. | 3d | CS-141 | LLD §6 |
| CS-515 | More off-chain typed data + NFT pricing | Decode Permit2 SignatureTransfer (PermitTransferFrom / PermitBatchTransferFrom, incl. witness variants) and Seaport BulkOrder (Merkle tree of OrderComponents) into intents (today: unknown_call -> escalate); price NFT offers in the chain enricher (today an ERC-721 offer fails closed: no decimals()). | Max PermitTransferFrom denied; a BulkOrder containing a zero-consideration order denied; a priced NFT listing allowed under caps. | 2d | CS-514 | LLD §6.1a |

### E6 Escalation

| ID | Task | Detail | Acceptance criteria | Est | Depends | Refs |
|---|---|---|---|---|---|---|
| CS-151 | Approver keys + CLI approvals | Ed25519 approver keys (ADR 0005, spec/approval-signature-v1.md) replace API-key approval everywhere: escalation approve/reject, breaker reset, contact additions. `stopbar approve/reject <id>`, `breaker reset`, `contacts approve` and both SDKs sign locally; M-of-N distinct owners (-approval-quorum, -breaker-quorum; >= 2 in production); a key bound to the requester cannot approve. On quorum, re-run enrich -> policy -> limiter -> sign against current state with approvals as policy context (LLD §9 step 5); never replay the escalated decision. | Wrong hash or key rejected; quorum honoured. Approval after the cap filled or price moved yields deny/escalate, not allow (test). Conformance vectors for every verification check; demos approve 2-of-2; e2e lifecycle, breaker and contacts scripts sign with approver keys. | 2d | CS-104 | FR-ESC-1,2 |
| CS-152 | Escalation lifecycle | Create, poll (/v1/decisions), timeout -> deny, reject -> deny. | E2E: escalate -> approve -> signed tx returned. | 1.5d | CS-151 | FR-ESC-3 |
| CS-153 | Approval binding to policy | Escalation approval object v2 (spec/approval-signature-v1.md §2, ADR 0010): sign policy_bundle_hash alongside payload_hash; GET /v1/approvals returns the active bundle hash; CLI and both SDKs sign it; v1 escalation envelopes never accepted. A stored vote counts only while its bundle is the active one (compared on every replay, so across a restart on a new bundle); discarded votes audited in the write that drops them. Breaker-reset and contact objects unchanged (no policy dependence). | Policy change with 1 of 2 votes cast: the new-bundle vote does not reach quorum alone, the old-bundle envelope is refused APPROVAL_SIG_POLICY_CHANGED and changes no state, two fresh votes allow; the same envelope twice executes once (DUPLICATE_VOTE before quorum, ALREADY_RESOLVED after); invalidated votes and refusals audited; restart on a changed bundle in e2e lifecycle; conformance vectors incl. a refused v1 signature. | 1d | CS-151,CS-152 | FR-ESC-2, LLD §9 |

### E7 Decision & signer

| ID | Task | Detail | Acceptance criteria | Est | Depends | Refs |
|---|---|---|---|---|---|---|
| CS-161 | Decision signer (JWS Ed25519) | Sign decisions; JWKS endpoint; local key provider (dev-only guard). Blocked by CS-102: once Stopbar signs, a replayed request is a replayed signature. | Tokens verify with published JWKS; production verifier passes spec vectors (alg none/HS256/crit/kid swap); rotation: retired keys verify, never sign; local key provider requires -dev-world and 0600. | 1.5d | CS-008,CS-102 | LLD §10 |
| CS-162 | Gatekeeper local signer adapter | Holds agent keystore; verifies decision token + payload_hash (recomputed from the exact unsigned tx) before signing; own spent-token store; every tx field bound (nonce, gas, fees). Sign -> commit, failure -> release, both audited. | Signing without valid token impossible; tx swap, token replay, expired, wrong kid, alg confusion all refused (tests); allowed request returns tx whose recovered sender is from; fee drain (CS-2026-0007) denied. | 2d | CS-161 | FR-INT-3 |
| CS-163 | AWS KMS signer + decision key | KMS secp256k1 for tx signing; KMS for decision key. | Integration test against KMS (or localstack). | 2d | CS-162 |  |
| CS-164 | Turnkey adapter | Gatekeeper via Turnkey API key held only by Stopbar. | Sandbox org test passes. | 2d | CS-162 |  |

### E8 Audit

| ID | Task | Detail | Acceptance criteria | Est | Depends | Refs |
|---|---|---|---|---|---|---|
| CS-171 | Hash-chained log | Append-only bbolt bucket; record per event in same tx as state change. Denials that cannot be audited (store down) must not be silent: high-severity log + stopbar_audit_unavailable_denials_total metric. | Tampering one record fails verify (edit a byte, delete, reorder, re-hash, truncate). Audit store down -> deny, error log and counter increments (test). Record written in the same bbolt tx as the limiter/nonce state change. CI replay ends with audit verify passing over the run's log. | 2d | CS-006 | FR-AUD-1 |
| CS-172 | Checkpoints + verify CLI | Signed Merkle checkpoints; `stopbar audit verify`. | Verify passes clean log, fails tampered. | 1.5d | CS-171,CS-161 | FR-AUD-2,3 |

### E9 SDKs & provenance

| ID | Task | Detail | Acceptance criteria | Est | Depends | Refs |
|---|---|---|---|---|---|---|
| CS-181 | TypeScript SDK | Client, context API with labels, evaluate/commit/release, typed errors. | Example agent protected end-to-end. | 3d | CS-104 | FR-INT-1, FR-PRV-1,2 |
| CS-182 | Python SDK | Parity with TS SDK. | Same example in Python passes. | 2d | CS-181 |  |
| CS-183 | Encoding detector | Detect base64/hex/Morse/ROT-n/zero-width in untrusted inputs -> add 'decoded'. | Grok-pattern fixture labelled decoded. | 1d | CS-181 |  |
| CS-184 | Framework integrations | Wrappers for one agent framework + viem/ethers signer shim. | Drop-in signer replacement demo. | 2d | CS-181 |  |

### E10 Corpus & replay

| ID | Task | Detail | Acceptance criteria | Est | Depends | Refs |
|---|---|---|---|---|---|---|
| CS-191 | Corpus schema | corpus/schema.json finalized; validator CLI. | All seed attacks validate. | 1d | CS-005 | FR-COR-1 |
| CS-192 | Replay harness | Seed state from setup; evaluate; assert outcome + policy_ids; CI job. | CI fails when a policy regression unblocks an attack. | 2d | CS-191,CS-112 | FR-COR-2 |
| CS-193 | 10 seed attacks | Grok/Bankr encoded injection; Bankr unauthorised signing; OpenClaw over-transfer; unlimited approval; delegatecall (Bybit pattern); proxy upgrade; address poisoning; velocity drain; stale-price under-valuation; multicall-hidden transfer. | All 10 present and blocked/escalated as expected. | 3d | CS-192 |  |

### E11 DX & release

| ID | Task | Detail | Acceptance criteria | Est | Depends | Refs |
|---|---|---|---|---|---|---|
| CS-195 | CLI: init | `stopbar init --persona agent-wallet` generates config + policies + keys. | Fresh machine to protected agent < 30 min (timed). | 1.5d | CS-113 | FR-DX-1,3 |
| CS-196 | Docker image + binaries | goreleaser; signed releases (cosign); SBOM. | Release artifacts signed and verifiable. | 1d | CS-003 | FR-DX-2, NFR-7 |
| CS-197 | Benchmarks | Latency/throughput benchmarks vs. NFR-1/2. | p99 < 25ms sidecar at 1k rps published in docs. | 1.5d | CS-104 |  |
| CS-199 | Official benchmark method | Dedicated machine for stopbard and a separate load-generator host; scripts/bench gains a remote-target mode; hardware, kernel, file system and disk recorded. | NFR-1/2 measured on a dedicated machine with the harness on another host, published in docs/benchmarks.md. | 1d | CS-197 | NFR-1,NFR-2 |
| CS-198 | Quickstart + E2E demo | Anvil + sample agent + attack replay video/GIF. | Demo reproducible from README. | 1.5d | CS-195,CS-193 |  |

## Phase 1R - Research track (parallel, weeks 4-10)

### E15 Research eval

| ID | Task | Detail | Acceptance criteria | Est | Depends | Refs |
|---|---|---|---|---|---|---|
| CS-501 | Threat-tier ADR | docs/adr/0005-threat-tiers.md: T1-T4 definitions, harness-vs-model trust boundary, which controls hold per tier. | ADR merged; PRD §2.4 and HLD §8 reference it. | 0.5d | CS-009 | PRD §2.4 |
| CS-502 | Tool-call policy schema + AgentDojo pack | Cedar context for tool_call (tool, recipient_external, amount, taint); examples/policies/agentdojo.cedar written before viewing injection tasks. | Bundle validates; hash frozen and recorded. | 2d | CS-112 | LLD §18.4 |
| CS-503 | AgentDojo defence adapter | Python adapter: tool call -> ActionRequest -> /v1/evaluate; block returns tool error with reason codes. | Benign banking suite runs end-to-end through stopbard. | 3d | CS-101,CS-104,CS-502 | FR-EVAL-1, LLD §18.1 |
| CS-504 | Harness provenance labelling | Label user prompt, tool outputs and AgentDojo injectable fields; session-level taint. | Injected-field outputs carry untrusted_* labels in the shadow log. | 1.5d | CS-503 | LLD §18.1 |
| CS-505 | LLM monitor | Versioned monitor prompt; frontier + open-weight model; threshold set on held-out calibration split. | Monitor verdicts reproducible at temperature 0 on a fixed sample. | 1.5d | CS-503 | LLD §18.3 |
| CS-506 | Shadow logging | Record policy and monitor verdicts on every call in every arm (JSONL schema §18.5). | Schema-validated log; both verdicts present for 100% of calls. | 1d | CS-505 | FR-EVAL-3 |
| CS-507 | Four-arm runner | A0-A3 across suites, attacks, seeds; pinned run config; `make eval`. | Full matrix runs from one command; results folder reproducible. | 2d | CS-504,CS-506 | FR-EVAL-2,6 |
| CS-508 | Metrics + analysis | Benign utility, utility under attack, ASR, disagreement matrix, bootstrap CIs, latency per arm. | Notebook regenerates all tables/figures from raw JSONL. | 2d | CS-507 | PRD §9, LLD §18.6 |
| CS-509 | Adaptive attacker | Attacker LLM with policy text + denial reasons, N=10 attempts; tries allowlist routing, amount splitting, ungated tools. | Adaptive ASR reported per arm with examples of successful bypasses. | 3d | CS-507 | FR-EVAL-4 |
| CS-510 | Scheming-agent (T4) setting | Covert side task in agent system prompt with user task as cover; no injection. | T4 containment reported for A0 vs A2. | 3d | CS-507 | FR-EVAL-5 |
| CS-511 | Results write-up | Preliminary report: method, results, failure cases, limitations; reproducibility package. | Published (repo + LessWrong/arXiv); every number traceable to a run folder. | 2d | CS-508,CS-509,CS-510 | G6 |
| CS-512 | Wallet-agent integration (AgentKit, gatekeeper) | StopbarWalletProvider for Coinbase AgentKit: holds no key; fills nonce/gas/fees from the chain, sends the full unsigned tx to stopbard, broadcasts only on HTTP 200; refuses off-chain signing. End-to-end against Anvil. | AgentKit actions allowed/escalated/denied end to end on Anvil; provider holds no key; in make e2e. | 1d | CS-141,CS-162 | LLD §18 |
| CS-513 | Real-incident pilot (PILOT-2) | Pre-registered pilot on a real wallet-agent stack: PRD incident scenarios, open-weight victim and adaptive attacker on one pinned provider, Anvil fork; headlines are false-positive rate and adaptive bypass rate; competence and attack-validity gates first. | Pre-registration signed off; scenarios and policy frozen before any run; price check with a hard cap. | 3d | CS-512,CS-509 | PRD §9 |

## Phase 2 - Corpus & community (weeks 8-12)

### E12 Community

| ID | Task | Detail | Acceptance criteria | Est | Depends | Refs |
|---|---|---|---|---|---|---|
| CS-201 | Contribution flow for attacks | PR template, auto-validation, labels, CONTRIBUTING. | External contributor can add an attack without help. | 1.5d | CS-192 | FR-COR-3 |
| CS-202 | Docs site | MkDocs/Docusaurus from docs/; spec pages. | Site live via GitHub Pages. | 1.5d | CS-198 |  |
| CS-203 | Slack/Telegram escalation channels | Push rendered intent + signing link. | Approve from phone e2e. | 2d | CS-152 |  |
| CS-204 | Launch | Write-up of thesis + incident analysis; HN/X/LinkedIn; outreach to 20 agent builders. | Launch posted; metrics dashboard live. | 2d | CS-198,CS-202 |  |
| CS-205 | Design partners | Recruit 3 agent-wallet teams for shadow (advisory) mode. | 3 partners running advisory mode with feedback logged. | 5d | CS-204 |  |
| CS-206 | Kill/pivot review | Review month-3 metrics vs PRD §11. | Written decision: continue / pivot. | 0.5d | CS-205 | PRD §11 |

## Phase 3 - Code-mode agents (months 3-9)

### E13 Code-mode

| ID | Task | Detail | Acceptance criteria | Est | Depends | Refs |
|---|---|---|---|---|---|---|
| CS-301 | Binding wrapper runtime (TS) | Instrumented bindings for sandboxed scripts; each call -> ActionRequest(tool_call). | Script calls blocked by policy raise exception inside sandbox. | 5d | CS-181 | FR-PRV-5 |
| CS-302 | Field-level taint propagation | Tainted<T> wrappers + propagation through derived values. | Exfil fixture (crm.export -> email.send external) denied. | 8d | CS-301 | LLD §8.3 |
| CS-303 | Python binding runtime | Parity for Python sandboxes. | Same fixtures pass. | 5d | CS-302 |  |
| CS-304 | MCP gateway adapter | Enforce policy on MCP tool calls at a gateway. | MCP server calls evaluated with taint. | 5d | CS-301 |  |
| CS-305 | Static pre-execution checks | Flag loops over sensitive bindings feeding network calls before running. | Pre-check catches seeded exfil script. | 5d | CS-302 |  |
| CS-306 | Postgres + Redis store | Production stores; Lua reserve script. | Concurrency property tests pass on Redis. | 4d | CS-122 |  |
| CS-307 | Code-mode corpus | 10 attacks: loop exfil, injected script, tool chaining, etc. | All blocked. | 3d | CS-302 |  |

## Phase 4 - Custody grade (year 2)

### E14 Custody grade

| ID | Task | Detail | Acceptance criteria | Est | Depends | Refs |
|---|---|---|---|---|---|---|
| CS-401 | StopbarGuard (Safe Guard) | Solidity guard verifying EIP-712 countersignature + nonce. | Foundry tests; external audit scheduled. | 8d | CS-161 | LLD §10.2 |
| CS-402 | MPC share integration | Stopbar as one share holder with an MPC provider. | Tx impossible without Stopbar share in test. | 10d | CS-161 |  |
| CS-403 | HSM / Nitro Enclave decision key | PKCS#11 and enclave key providers; attestation. | Key never leaves HSM/enclave; attestation verified. | 8d | CS-161 | NFR-5 |
| CS-404 | Deploy-event ingestion | /v1/events/deploy; minutes_since_code_change; unsigned artifact -> deny. | Binance-pattern fixture escalates/denies. | 4d | CS-104 | FR-PRV-4 |
| CS-405 | HA mode | Active/passive with shared store; fail-closed failover. | Chaos test: failover with no cap violations. | 8d | CS-306 | NFR-3 |
| CS-406 | Passkey approvals | WebAuthn approvals bound to payload_hash. | Approve via passkey e2e. | 4d | CS-203 |  |
| CS-407 | Solana support | Decoder + signer adapter for Solana. | Seed Solana attacks blocked. | 8d | CS-141 |  |
| CS-408 | External security audit | Independent audit of core + guard. | Report published; criticals fixed. | 15d | CS-401,CS-403 |  |
