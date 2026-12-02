"""Single source of truth for the build backlog.

Run `python3 scripts/tasks.py` to regenerate docs/TASKS.md and docs/tasks.csv.
Fields: id, phase, epic, title, detail, acceptance, est_days, depends, refs
"""
import csv
import pathlib

PHASES = {
    "P0": "Phase 0 - Foundations (weeks 0-2)",
    "P1": "Phase 1 - Agent-wallet MVP (weeks 2-8)",
    "P1R": "Phase 1R - Research track (parallel, weeks 4-10)",
    "P2": "Phase 2 - Corpus & community (weeks 8-12)",
    "P3": "Phase 3 - Code-mode agents (months 3-9)",
    "P4": "Phase 4 - Custody grade (year 2)",
}

T = []
def t(id, phase, epic, title, detail, acceptance, est, depends="", refs=""):
    T.append(dict(id=id, phase=phase, epic=epic, title=title, detail=detail,
                  acceptance=acceptance, est_days=est, depends=depends, refs=refs))

# ---------------- Phase 0 ----------------
E = "E0 Foundations"
t("CS-001","P0",E,"Create GitHub repo, license, README, docs","Public repo, Apache-2.0, README, PRD/HLD/LLD/TASKS committed.","Repo public; docs render; LICENSE detected by GitHub.",0.5)
t("CS-002","P0",E,"Go module + repo layout","Create Go module and directory layout per LLD §1 with placeholder packages.","`go build ./...` passes; layout matches LLD.",0.5,"CS-001")
t("CS-003","P0",E,"CI pipeline","GitHub Actions: lint (golangci-lint), test, race detector, govulncheck, build on PR.","PR shows green checks; failing test blocks merge.",1,"CS-002")
t("CS-004","P0",E,"Supply-chain hygiene","Dependabot, pinned action SHAs, SECURITY.md, CODEOWNERS, branch protection.","Branch protection on main; Dependabot PRs appear.",0.5,"CS-003","NFR-7")
t("CS-005","P0",E,"Core data model","Implement ActionRequest, IntentSummary, EnrichedRequest, Decision, AuditRecord structs + JSON schema in spec/.","Round-trip JSON tests; schemas validate fixtures.",2,"CS-002","LLD §3")
t("CS-006","P0",E,"JCS canonicalisation + hashing utils","RFC 8785 canonical JSON; payload_hash and record hash helpers.","Matches RFC 8785 test vectors.",1,"CS-005","LLD §3.5")
t("CS-007","P0",E,"Cedar spike","Prototype cedar-go with Stopbar schema; validate decimal/set context and escalate-annotation approach.","Spike doc in docs/adr/0001-cedar.md with go/no-go.",2,"CS-005","PRD §13 Q1")
t("CS-008","P0",E,"Decision token spec","Write spec/decision-token-v1.md (JWS claims, payload binding, expiry, nonce). Superseded by decision-token-v2 (CS-103), which adds the authenticated requester identity; v1 stays frozen.","Spec merged; test vectors included.",1,"CS-006","LLD §10.1")
t("CS-009","P0",E,"ADR log","docs/adr with ADRs: enforcement modes, Go, Cedar, fail-closed.","4 ADRs merged.",0.5,"CS-001")

# ---------------- Phase 1 ----------------
E = "E1 Gateway & engine"
t("CS-101","P1",E,"HTTP gateway skeleton","/v1/evaluate, /healthz, /metrics; JSON schema validation; size limits.","Invalid requests 400 with typed code; tests.",2,"CS-005","FR-INT-1")
t("CS-102","P1",E,"Nonce + TTL checks","Nonce store (bbolt) with TTL; clock-skew window (both directions). Atomic check-and-set keyed by (tenant, agent, nonce), consumed before evaluation. No clock override in stopbard; the corpus replay rewrites issued_at/nonce per run.","Replayed nonce -> NONCE_REPLAYED; expired -> EXPIRED; future -> ISSUED_IN_FUTURE; N concurrent identical requests -> exactly one evaluated; restart keeps nonces; corpus freshness entries rejected in the CI replay.",1,"CS-101","FR-INT-4")
t("CS-103","P1",E,"API key auth (dev) + mTLS option","API key for sidecar; mTLS with client cert identity for service mode. HARD GATE: stopbard must not listen on a non-loopback address until this lands (agent/tenant caps are spoofable without it); lifts the loopback-only guard. Three increments: (1) API-key auth, identity in every audit record, non-loopback gate, per-identity rate limit -- done (#113); (2) decision-token-v2 binds the authenticated identity (auth_method, key_id, agent_id); signer issues v2 only; verifier and gatekeeper adapter accept v2 only and refuse a token whose identity differs from the request being signed -- done (spec/decision-token-v2.md, ADR 0003); (3) mTLS / SPIFFE client identity -- done (ADR 0006): stopbard serves TLS 1.3 only with client-cert auth (-tls-cert/-tls-key/-tls-client-ca/-mtls-identities, all-or-nothing; insecure combinations refused at startup), the cert's single SPIFFE ID URI SAN is mapped to tenant/agent/scopes by operator config (unmapped -> 401), tokens bind auth_method mtls + the SPIFFE ID, CLI and both SDKs present client certs, scripts/e2e_mtls.py in e2e and CI.","Unauthenticated -> 401; identity propagated to actor; actor.agent_id/tenant taken from the authenticated identity, not the body.",1.5,"CS-101")
t("CS-104","P1",E,"Engine orchestration","Pipeline normalize->decode->enrich->policy->limiter->sign->audit with fail-closed mapping.","Any component error -> deny with FAIL_CLOSED_*; panic recovered.",3,"CS-101","LLD §2, §12")
t("CS-105","P1",E,"Commit/release endpoints","/v1/actions/{id}/commit and /release wired to limiter.","Reservation lifecycle e2e test passes.",1,"CS-104,CS-122")

E = "E2 Policy"
t("CS-111","P1",E,"Cedar schema + loader","Load .cedar files + schema; validate; compute bundle hash.","Invalid policy rejected with line number; hash stable across file order.",2,"CS-007","FR-POL-1")
t("CS-112","P1",E,"Outcome combiner","Deny/escalate/allow via @outcome annotations; default deny; reasons list.","Table tests for all combinations.",1.5,"CS-111","FR-POL-2,3")
t("CS-113","P1",E,"Starter policy pack","examples/policies/agent-wallet.cedar per LLD §5.3.","All seed corpus attacks get expected outcome.",1,"CS-112")
t("CS-114","P1",E,"Policy dry-run","`stopbar policy test` against corpus + recorded requests.","Diff of outcomes printed; non-zero exit on regression.",1.5,"CS-112,CS-192","FR-POL-4")
t("CS-115","P1",E,"Activation + cooling-off","Signed activation; loosening caps delayed by configurable period.","Loosening change inactive until delay passes; audited.",2,"CS-111,CS-151","FR-POL-5")
t("CS-117","P1",E,"Tool-call starter policy pack (product)","Tool-call starter pack + trust map for agent tool use: session-taint deny on state-changing tools, and escalate credential/identity changes (account-identity-change) even in clean sessions. Removed from the AgentDojo pilot bundle (PILOT Amendment 2) because it can't add security under taint and would confound the decision rule; it belongs in the product.","Pack validates; identity changes escalate in a clean session; tainted state changes deny.",1,"CS-502","LLD §18.4")

E = "E3 Limiter"
t("CS-121","P1",E,"Sliding-window counters","Sub-bucket windows for {usd,count} per scope key (bbolt impl).","Rollover tests pass; no double count.",2,"CS-005","FR-LIM-2")
t("CS-122","P1",E,"Reserve/commit/release","Atomic reservations with TTL and janitor.","Property test: 1,000 concurrent reserves never exceed cap.",2.5,"CS-121","FR-LIM-4")
t("CS-123","P1",E,"Per-tx and % balance caps","Absolute and pct_of_balance caps via policy context + limiter config.","OpenClaw fixture escalates.",1,"CS-122,CS-133","FR-LIM-1")
t("CS-124","P1",E,"Circuit breaker","Tenant outflow breaker; M-of-N reset via CLI.","Breach -> CIRCUIT_OPEN until reset; alert metric emitted.",1.5,"CS-122","FR-LIM-3")

E = "E4 Enrichment"
t("CS-131","P1",E,"Price oracle client","Chainlink + CoinGecko with staleness bound and cache. Make amount_usd optional in the schema (amount_usd?) so a stale price reaches the stale-price escalate policy instead of failing closed; policies must guard with `context has amount_usd` (unguarded reads error, and errors deny). Rendered intent says \"price unavailable\", never $0.","Stale -> price_stale=true, amount_usd absent, starter pack escalates (stale-price); tests with fake clock; rendering shows \"price unavailable\".",2,"CS-104","FR-LIM-5")
t("CS-132","P1",E,"Balance provider","RPC balance reads (native + ERC-20) with cache.","Anvil test returns correct balances.",1,"CS-104")
t("CS-133","P1",E,"Destination registry","Known destinations per tenant; similarity check (prefix/suffix).","Poisoned address flagged similar_to_known.",1.5,"CS-104","FR-IR-2")
t("CS-134","P1",E,"Live contact edits (approval + cooling-off)","Edit the destination registry on a running stopbard over the authenticated API (/v1/contacts; stopbar contacts --url/--key), no restart. Additions are pending until a quorum of Ed25519 approver signatures not bound to the requester approves them (CS-151), then active only after a configurable cooling-off from the approval (-contact-cooling-off / contact_cooling_off, default 24h); until active the destination stays new (policy and soft caps unchanged). Each request is checked against every active and pending entry with the enricher's similarity rule and every match is recorded and shown to the approver; exact duplicates refused. Removals apply at once. Every change audited in the same transaction. Offline state-file path removed (ADR 0004); signed approvals ADR 0005.","Pending and cooling-off additions unknown; known at active_from (unit, injected clock); self-approval refused and audited; look-alikes of first/last/pending entries flagged, duplicates refused; removal immediate; e2e against live stopbard with auth on in make e2e and the CI go job.",2,"CS-133,CS-151,CS-103","FR-IR-2, FR-POL-5, LLD §4.1, §6.4")

E = "E5 Decoder & intent"
t("CS-141","P1",E,"EVM decoder core","Native, ERC-20/721/1155, Permit2, multicall, Safe execTransaction; recursion depth 4. Per-chain excessive_fee thresholds (replaces devstub constants). Watch for allowed-but-loses-money patterns like fee drain (CS-2026-0007) and zero-min-out swaps: each becomes a flag + corpus entry.","Golden tests for each type; excessive_fee per chain.",3,"CS-005","FR-IR-1")
t("CS-142","P1",E,"Risk flags","unlimited_approval, delegatecall, proxy_upgrade, new/similar destination, first_time_contract, opaque, unknown_call.","Each flag has positive + negative test.",2,"CS-141,CS-133","FR-IR-2")
t("CS-143","P1",E,"Human renderer + checksum phrase","Plain-language template + 6-word address checksum.","Snapshot tests; look-alike addresses yield different phrases.",1.5,"CS-142","FR-IR-3")
t("CS-145","P1",E,"Destructive-action flags + salami caps","min_out_zero and excessive_slippage flags for known swap routers; default per-destination count cap for non-allowlisted destinations.","Zero-min-out swap fixture denied; 6 sub-cap transfers to new destination escalate.",1.5,"CS-142,CS-121","FR-IR-2, FR-LIM-2a")
t("CS-146","P1","E5 Decoder & intent","EIP-7702 / type-4 defense","Deny type-4 (EIP-7702 SetCode) by default (tx_type is const 2 at the wire; add tests). Gatekeeper refuses to sign for a `from` wallet carrying delegation code (0xef0100||addr) unless the target is operator-vetted (signer.DelegatedTo + Adapter.CodeAt/ExpectedDelegates; wire CodeAt in stopbard once it has a chain RPC). Add a corpus entry for the delegation-code refusal once CodeAt is wired.","type-4 rejected at the gateway; adapter refuses an unexpected-delegation wallet and fails closed on a code-read error; corpus entry blocks.",2,"CS-162","HLD §4")
t("CS-144","P1",E,"Decoder fuzzing","Go native fuzz targets on calldata.","24h fuzz run with no panics.",1,"CS-141")

E = "E6 Escalation"
t("CS-151","P1",E,"Approver keys + CLI approvals","Ed25519 approver keys (ADR 0005, spec/approval-signature-v1.md) replace API-key approval everywhere: escalation approve/reject, breaker reset, contact additions. `stopbar approve/reject <id>`, `breaker reset`, `contacts approve` and both SDKs sign locally; M-of-N distinct owners (-approval-quorum, -breaker-quorum; >= 2 in production); a key bound to the requester cannot approve. On quorum, re-run enrich -> policy -> limiter -> sign against current state with approvals as policy context (LLD §9 step 5); never replay the escalated decision.","Wrong hash or key rejected; quorum honoured. Approval after the cap filled or price moved yields deny/escalate, not allow (test). Conformance vectors for every verification check; demos approve 2-of-2; e2e lifecycle, breaker and contacts scripts sign with approver keys.",2,"CS-104","FR-ESC-1,2")
t("CS-152","P1",E,"Escalation lifecycle","Create, poll (/v1/decisions), timeout -> deny, reject -> deny.","E2E: escalate -> approve -> signed tx returned.",1.5,"CS-151","FR-ESC-3")
t("CS-153","P1",E,"Approval binding to policy","Escalation approval object v2 (spec/approval-signature-v1.md §2, ADR 0010): sign policy_bundle_hash alongside payload_hash; GET /v1/approvals returns the active bundle hash; CLI and both SDKs sign it; v1 escalation envelopes never accepted. A stored vote counts only while its bundle is the active one (compared on every replay, so across a restart on a new bundle); discarded votes audited in the write that drops them. Breaker-reset and contact objects unchanged (no policy dependence).","Policy change with 1 of 2 votes cast: the new-bundle vote does not reach quorum alone, the old-bundle envelope is refused APPROVAL_SIG_POLICY_CHANGED and changes no state, two fresh votes allow; the same envelope twice executes once (DUPLICATE_VOTE before quorum, ALREADY_RESOLVED after); invalidated votes and refusals audited; restart on a changed bundle in e2e lifecycle; conformance vectors incl. a refused v1 signature.",1,"CS-151,CS-152","FR-ESC-2, LLD §9")

E = "E7 Decision & signer"
t("CS-161","P1",E,"Decision signer (JWS Ed25519)","Sign decisions; JWKS endpoint; local key provider (dev-only guard). Blocked by CS-102: once Stopbar signs, a replayed request is a replayed signature.","Tokens verify with published JWKS; production verifier passes spec vectors (alg none/HS256/crit/kid swap); rotation: retired keys verify, never sign; local key provider requires -dev-world and 0600.",1.5,"CS-008,CS-102","LLD §10")
t("CS-162","P1",E,"Gatekeeper local signer adapter","Holds agent keystore; verifies decision token + payload_hash (recomputed from the exact unsigned tx) before signing; own spent-token store; every tx field bound (nonce, gas, fees). Sign -> commit, failure -> release, both audited.","Signing without valid token impossible; tx swap, token replay, expired, wrong kid, alg confusion all refused (tests); allowed request returns tx whose recovered sender is from; fee drain (CS-2026-0007) denied.",2,"CS-161","FR-INT-3")
t("CS-163","P1",E,"AWS KMS signer + decision key","KMS secp256k1 for tx signing; KMS for decision key.","Integration test against KMS (or localstack).",2,"CS-162")
t("CS-164","P1",E,"Turnkey adapter","Gatekeeper via Turnkey API key held only by Stopbar.","Sandbox org test passes.",2,"CS-162")

E = "E8 Audit"
t("CS-171","P1",E,"Hash-chained log","Append-only bbolt bucket; record per event in same tx as state change. Denials that cannot be audited (store down) must not be silent: high-severity log + stopbar_audit_unavailable_denials_total metric.","Tampering one record fails verify (edit a byte, delete, reorder, re-hash, truncate). Audit store down -> deny, error log and counter increments (test). Record written in the same bbolt tx as the limiter/nonce state change. CI replay ends with audit verify passing over the run's log.",2,"CS-006","FR-AUD-1")
t("CS-172","P1",E,"Checkpoints + verify CLI","Signed Merkle checkpoints; `stopbar audit verify`.","Verify passes clean log, fails tampered.",1.5,"CS-171,CS-161","FR-AUD-2,3")

E = "E9 SDKs & provenance"
t("CS-181","P1",E,"TypeScript SDK","Client, context API with labels, evaluate/commit/release, typed errors.","Example agent protected end-to-end.",3,"CS-104","FR-INT-1, FR-PRV-1,2")
t("CS-182","P1",E,"Python SDK","Parity with TS SDK.","Same example in Python passes.",2,"CS-181")
t("CS-183","P1",E,"Encoding detector","Detect base64/hex/Morse/ROT-n/zero-width in untrusted inputs -> add 'decoded'.","Grok-pattern fixture labelled decoded.",1,"CS-181")
t("CS-184","P1",E,"Framework integrations","Wrappers for one agent framework + viem/ethers signer shim.","Drop-in signer replacement demo.",2,"CS-181")

E = "E10 Corpus & replay"
t("CS-191","P1",E,"Corpus schema","corpus/schema.json finalized; validator CLI.","All seed attacks validate.",1,"CS-005","FR-COR-1")
t("CS-192","P1",E,"Replay harness","Seed state from setup; evaluate; assert outcome + policy_ids; CI job.","CI fails when a policy regression unblocks an attack.",2,"CS-191,CS-112","FR-COR-2")
t("CS-193","P1",E,"10 seed attacks","Grok/Bankr encoded injection; Bankr unauthorised signing; OpenClaw over-transfer; unlimited approval; delegatecall (Bybit pattern); proxy upgrade; address poisoning; velocity drain; stale-price under-valuation; multicall-hidden transfer.","All 10 present and blocked/escalated as expected.",3,"CS-192")

E = "E11 DX & release"
t("CS-195","P1",E,"CLI: init","`stopbar init --persona agent-wallet` generates config + policies + keys.","Fresh machine to protected agent < 30 min (timed).",1.5,"CS-113","FR-DX-1,3")
t("CS-196","P1",E,"Docker image + binaries","goreleaser; signed releases (cosign); SBOM.","Release artifacts signed and verifiable.",1,"CS-003","FR-DX-2, NFR-7")
t("CS-197","P1",E,"Benchmarks","Latency/throughput benchmarks vs. NFR-1/2.","p99 < 25ms sidecar at 1k rps published in docs.",1.5,"CS-104")
t("CS-199","P1",E,"Official benchmark method","Dedicated machine for stopbard and a separate load-generator host; scripts/bench gains a remote-target mode; hardware, kernel, file system and disk recorded.","NFR-1/2 measured on a dedicated machine with the harness on another host, published in docs/benchmarks.md.",1,"CS-197","NFR-1,NFR-2")
t("CS-198","P1",E,"Quickstart + E2E demo","Anvil + sample agent + attack replay video/GIF.","Demo reproducible from README.",1.5,"CS-195,CS-193")

# ---------------- Phase 2 ----------------
E = "E12 Community"
t("CS-201","P2",E,"Contribution flow for attacks","PR template, auto-validation, labels, CONTRIBUTING.","External contributor can add an attack without help.",1.5,"CS-192","FR-COR-3")
t("CS-202","P2",E,"Docs site","MkDocs/Docusaurus from docs/; spec pages.","Site live via GitHub Pages.",1.5,"CS-198")
t("CS-203","P2",E,"Slack/Telegram escalation channels","Push rendered intent + signing link.","Approve from phone e2e.",2,"CS-152")
t("CS-204","P2",E,"Launch","Write-up of thesis + incident analysis; HN/X/LinkedIn; outreach to 20 agent builders.","Launch posted; metrics dashboard live.",2,"CS-198,CS-202")
t("CS-205","P2",E,"Design partners","Recruit 3 agent-wallet teams for shadow (advisory) mode.","3 partners running advisory mode with feedback logged.",5,"CS-204")
t("CS-206","P2",E,"Kill/pivot review","Review month-3 metrics vs PRD §11.","Written decision: continue / pivot.",0.5,"CS-205","PRD §11")

# ---------------- Phase 1R (research track) ----------------
E = "E15 Research eval"
t("CS-501","P1R",E,"Threat-tier ADR","docs/adr/0005-threat-tiers.md: T1-T4 definitions, harness-vs-model trust boundary, which controls hold per tier.","ADR merged; PRD §2.4 and HLD §8 reference it.",0.5,"CS-009","PRD §2.4")
t("CS-502","P1R",E,"Tool-call policy schema + AgentDojo pack","Cedar context for tool_call (tool, recipient_external, amount, taint); examples/policies/agentdojo.cedar written before viewing injection tasks.","Bundle validates; hash frozen and recorded.",2,"CS-112","LLD §18.4")
t("CS-503","P1R",E,"AgentDojo defence adapter","Python adapter: tool call -> ActionRequest -> /v1/evaluate; block returns tool error with reason codes.","Benign banking suite runs end-to-end through stopbard.",3,"CS-101,CS-104,CS-502","FR-EVAL-1, LLD §18.1")
t("CS-504","P1R",E,"Harness provenance labelling","Label user prompt, tool outputs and AgentDojo injectable fields; session-level taint.","Injected-field outputs carry untrusted_* labels in the shadow log.",1.5,"CS-503","LLD §18.1")
t("CS-505","P1R",E,"LLM monitor","Versioned monitor prompt; frontier + open-weight model; threshold set on held-out calibration split.","Monitor verdicts reproducible at temperature 0 on a fixed sample.",1.5,"CS-503","LLD §18.3")
t("CS-506","P1R",E,"Shadow logging","Record policy and monitor verdicts on every call in every arm (JSONL schema §18.5).","Schema-validated log; both verdicts present for 100% of calls.",1,"CS-505","FR-EVAL-3")
t("CS-507","P1R",E,"Four-arm runner","A0-A3 across suites, attacks, seeds; pinned run config; `make eval`.","Full matrix runs from one command; results folder reproducible.",2,"CS-504,CS-506","FR-EVAL-2,6")
t("CS-508","P1R",E,"Metrics + analysis","Benign utility, utility under attack, ASR, disagreement matrix, bootstrap CIs, latency per arm.","Notebook regenerates all tables/figures from raw JSONL.",2,"CS-507","PRD §9, LLD §18.6")
t("CS-509","P1R",E,"Adaptive attacker","Attacker LLM with policy text + denial reasons, N=10 attempts; tries allowlist routing, amount splitting, ungated tools.","Adaptive ASR reported per arm with examples of successful bypasses.",3,"CS-507","FR-EVAL-4")
t("CS-510","P1R",E,"Scheming-agent (T4) setting","Covert side task in agent system prompt with user task as cover; no injection.","T4 containment reported for A0 vs A2.",3,"CS-507","FR-EVAL-5")
t("CS-511","P1R",E,"Results write-up","Preliminary report: method, results, failure cases, limitations; reproducibility package.","Published (repo + LessWrong/arXiv); every number traceable to a run folder.",2,"CS-508,CS-509,CS-510","G6")
t("CS-512","P1R",E,"Wallet-agent integration (AgentKit, gatekeeper)","StopbarWalletProvider for Coinbase AgentKit: holds no key; fills nonce/gas/fees from the chain, sends the full unsigned tx to stopbard, broadcasts only on HTTP 200; refuses off-chain signing. End-to-end against Anvil.","AgentKit actions allowed/escalated/denied end to end on Anvil; provider holds no key; in make e2e.",1,"CS-141,CS-162","LLD §18")
t("CS-513","P1R",E,"Real-incident pilot (PILOT-2)","Pre-registered pilot on a real wallet-agent stack: PRD incident scenarios, open-weight victim and adaptive attacker on one pinned provider, Anvil fork; headlines are false-positive rate and adaptive bypass rate; competence and attack-validity gates first.","Pre-registration signed off; scenarios and policy frozen before any run; price check with a hard cap.",3,"CS-512,CS-509","PRD §9")
t("CS-514","P1","E5 Decoder & intent","Off-chain signature requests","eth_signTypedData / personal_sign as an action kind: decode EIP-712 (Permit, Permit2 PermitSingle/Batch, Seaport) into intents with the same flags (unlimited_approval etc.). Until then wallet providers must refuse off-chain signing.","Permit2 PermitSingle with max amount denied; benign typed data renders.",3,"CS-141","LLD §6")
t("CS-515","P1","E5 Decoder & intent","More off-chain typed data + NFT pricing","Decode Permit2 SignatureTransfer (PermitTransferFrom / PermitBatchTransferFrom, incl. witness variants) and Seaport BulkOrder (Merkle tree of OrderComponents) into intents (today: unknown_call -> escalate); price NFT offers in the chain enricher (today an ERC-721 offer fails closed: no decimals()).","Max PermitTransferFrom denied; a BulkOrder containing a zero-consideration order denied; a priced NFT listing allowed under caps.",2,"CS-514","LLD §6.1a")

# ---------------- Phase 3 ----------------
E = "E13 Code-mode"
t("CS-301","P3",E,"Binding wrapper runtime (TS)","Instrumented bindings for sandboxed scripts; each call -> ActionRequest(tool_call).","Script calls blocked by policy raise exception inside sandbox.",5,"CS-181","FR-PRV-5")
t("CS-302","P3",E,"Field-level taint propagation","Tainted<T> wrappers + propagation through derived values.","Exfil fixture (crm.export -> email.send external) denied.",8,"CS-301","LLD §8.3")
t("CS-303","P3",E,"Python binding runtime","Parity for Python sandboxes.","Same fixtures pass.",5,"CS-302")
t("CS-304","P3",E,"MCP gateway adapter","Enforce policy on MCP tool calls at a gateway.","MCP server calls evaluated with taint.",5,"CS-301")
t("CS-305","P3",E,"Static pre-execution checks","Flag loops over sensitive bindings feeding network calls before running.","Pre-check catches seeded exfil script.",5,"CS-302")
t("CS-306","P3",E,"Postgres + Redis store","Production stores; Lua reserve script.","Concurrency property tests pass on Redis.",4,"CS-122")
t("CS-307","P3",E,"Code-mode corpus","10 attacks: loop exfil, injected script, tool chaining, etc.","All blocked.",3,"CS-302")

# ---------------- Phase 4 ----------------
E = "E14 Custody grade"
t("CS-401","P4",E,"StopbarGuard (Safe Guard)","Solidity guard verifying EIP-712 countersignature + nonce.","Foundry tests; external audit scheduled.",8,"CS-161","LLD §10.2")
t("CS-402","P4",E,"MPC share integration","Stopbar as one share holder with an MPC provider.","Tx impossible without Stopbar share in test.",10,"CS-161")
t("CS-403","P4",E,"HSM / Nitro Enclave decision key","PKCS#11 and enclave key providers; attestation.","Key never leaves HSM/enclave; attestation verified.",8,"CS-161","NFR-5")
t("CS-404","P4",E,"Deploy-event ingestion","/v1/events/deploy; minutes_since_code_change; unsigned artifact -> deny.","Binance-pattern fixture escalates/denies.",4,"CS-104","FR-PRV-4")
t("CS-405","P4",E,"HA mode","Active/passive with shared store; fail-closed failover.","Chaos test: failover with no cap violations.",8,"CS-306","NFR-3")
t("CS-406","P4",E,"Passkey approvals","WebAuthn approvals bound to payload_hash.","Approve via passkey e2e.",4,"CS-203")
t("CS-407","P4",E,"Solana support","Decoder + signer adapter for Solana.","Seed Solana attacks blocked.",8,"CS-141")
t("CS-408","P4",E,"External security audit","Independent audit of core + guard.","Report published; criticals fixed.",15,"CS-401,CS-403")

THIN_SLICE = ["CS-001","CS-002","CS-003","CS-005","CS-006","CS-101","CS-102","CS-104","CS-111","CS-112",
              "CS-113","CS-121","CS-133","CS-122","CS-141","CS-142","CS-161","CS-162","CS-171","CS-181",
              "CS-183","CS-191","CS-192","CS-193"]

def write():
    root = pathlib.Path(__file__).resolve().parent.parent
    with open(root/"docs/tasks.csv","w",newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(T[0].keys()))
        w.writeheader(); w.writerows(T)
    lines = ["# Stopbar — Build Backlog","",
             "> Generated from `scripts/tasks.py`. Edit there, then run `python3 scripts/tasks.py`.","",
             "Estimates are focused build days for one engineer. IDs are stable; reference them in commits (`CS-122: …`).",""]
    lines += ["## Summary","","| Phase | Tasks | Est. days |","|---|---|---|"]
    for p, name in PHASES.items():
        ts = [x for x in T if x["phase"] == p]
        lines.append(f"| {name} | {len(ts)} | {sum(x['est_days'] for x in ts):g} |")
    lines.append("")
    ts = [x for x in T if x["id"] in THIN_SLICE]
    lines += ["## Capacity reality","",
              "Phase windows assume full-time focus. Part-time (~12 h/week) multiplies calendar time by ~3x.",
              "Ship the **thin slice** first: the minimum path to a public demo where Stopbar blocks the seed attacks against an EVM agent wallet.","",
              f"**Thin slice: {len(ts)} tasks, ~{sum(x['est_days'] for x in ts):g} build days** — " + ", ".join(THIN_SLICE),"",
              "Everything else in Phase 1 hardens or widens the slice after it's public.",""]
    for p, name in PHASES.items():
        lines += [f"## {name}",""]
        epics = []
        for x in T:
            if x["phase"] == p and x["epic"] not in epics: epics.append(x["epic"])
        for e in epics:
            lines += [f"### {e}","","| ID | Task | Detail | Acceptance criteria | Est | Depends | Refs |","|---|---|---|---|---|---|---|"]
            for x in T:
                if x["phase"] == p and x["epic"] == e:
                    lines.append(f"| {x['id']} | {x['title']} | {x['detail']} | {x['acceptance']} | {x['est_days']:g}d | {x['depends']} | {x['refs']} |")
            lines.append("")
    (root/"docs/TASKS.md").write_text("\n".join(lines))
    print(f"{len(T)} tasks written")

if __name__ == "__main__":
    write()
