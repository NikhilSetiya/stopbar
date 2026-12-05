#!/usr/bin/env bash
# End-to-end evaluation gate. Run after every build step (`make e2e`).
# Mirrors CI, then runs every deeper end-to-end check that exists so far.
# Extend it in the same change that adds a pipeline stage.
set -euo pipefail
cd "$(dirname "$0")/.."

# The toolchain comes from go.mod (go/toolchain lines); GOTOOLCHAIN=auto fetches it.
printf '==> toolchain: %s\n' "$(go version)"

step() { printf '\n==> %s\n' "$*"; }

step gofmt
test -z "$(gofmt -l . | tee /dev/stderr)"
step vet;   go vet ./...
step build; go build ./...
if cc --version >/dev/null 2>&1; then
  step "test (race)"; go test -race -count=1 ./...
else
  step "test (NO RACE: C toolchain unavailable; on macOS run 'sudo xcodebuild -license')"
  CGO_ENABLED=0 go test -count=1 ./...
fi
step "fuzz smoke (canonicaliser, gateway, EVM decoder, EIP-712 typed-data decoder)"
go test -run='^$' -fuzz=FuzzTransformIdempotent -fuzztime="${FUZZTIME:-10s}" ./internal/canon/
go test -run='^$' -fuzz=FuzzEvaluate -fuzztime="${FUZZTIME:-10s}" ./internal/gateway/
go test -run='^$' -fuzz=FuzzDecode -fuzztime="${FUZZTIME:-10s}" ./internal/decode/evm/
go test -run='^$' -fuzz=FuzzTypedData -fuzztime="${FUZZTIME:-10s}" ./internal/decode/evm/

step "policy: starter pack validates and combines (CS-007)"
go test -count=1 -run 'TestSpike' ./internal/policy/
go test -run='^$' -bench=BenchmarkSpikeEvaluate -benchtime=20000x ./internal/policy/ | grep Benchmark

step "decision token v2: vectors fresh and verify; frozen v1 tokens rejected (CS-008, CS-103)"
go test -count=1 -run 'TestDecisionTokenVectors|TestFrozenV1VectorsRejected|TestSignerBindsIdentity|TestPayloadHash' ./internal/decision/

step "engine: fail-closed matrix, invariants, gateway wiring (CS-104)"
go test -race -count=1 ./internal/engine/

step "trusted core is stdlib-only (canon, decision, model, render)"
bad="$(go list -deps -f '{{if not .Standard}}{{.ImportPath}}{{end}}' ./internal/canon ./internal/decision ./internal/model ./internal/render | grep -v '^github.com/NikhilSetiya/stopbar/' || true)"
[[ -z "$bad" ]] || { echo "FAIL third-party imports in the trusted core: $bad"; exit 1; }
echo "ok   no third-party imports"

step "audit: chain, checkpoints, tamper (edit a byte, delete, reorder, truncate) fail verify (CS-171/172)"
go test -race -count=1 ./internal/audit/

step "corpus + spec fixtures against schemas"
python3 scripts/validate_corpus.py

step "binaries"
BIN="$(mktemp -d)"
trap 'kill "${PID:-}" 2>/dev/null || true; rm -rf "$BIN"' EXIT
go build -o "$BIN/" ./cmd/...
"$BIN/stopbar" version
"$BIN/stopbard" -version

step "gateway over HTTP (CS-101)"
if "$BIN/stopbard" -listen 0.0.0.0:0 >/dev/null 2>&1; then
  echo "FAIL stopbard accepted a non-loopback listen address without auth"; exit 1
fi
echo "ok   non-loopback listen refused"
"$BIN/stopbard" -listen 127.0.0.1:0 >"$BIN/out" 2>"$BIN/log" &
PID=$!
for _ in $(seq 50); do grep -q 'listening on' "$BIN/out" 2>/dev/null && break; sleep 0.1; done
ADDR="$(sed -n 's/.*listening on //p' "$BIN/out")"
[[ -n "$ADDR" ]] || { echo "stopbard did not start"; cat "$BIN/log"; exit 1; }
python3 scripts/e2e_gateway.py "http://$ADDR"
kill -TERM "$PID"; wait "$PID" && echo "ok   graceful shutdown on SIGTERM (exit 0)"
PID=

step "tool calls through live stopbard: session taint from the frozen trust map (CS-502)"
python3 scripts/e2e_toolcall.py "$BIN/stopbard" research/agentdojo/policies/banking

step "research harness: unit tests + free dry run vs live stopbard on the frozen bundle (CS-503)"
H=research/agentdojo
[[ -x "$H/.venv/bin/python" ]] || { python3 -m venv "$H/.venv" && "$H/.venv/bin/pip" -q install -r "$H/requirements.lock"; }
(cd "$H" && .venv/bin/python -m unittest discover -s tests -q)
echo '{"limits_disabled": true}' > "$BIN/pilot-world.json"
"$BIN/stopbard" -listen 127.0.0.1:0 -dev-world "$BIN/pilot-world.json" -policies "$H/policies/banking" -state-dir "$BIN/pilot-state" >"$BIN/pilot-out" 2>"$BIN/pilot-log" &
PID=$!
for _ in $(seq 50); do grep -q 'listening on' "$BIN/pilot-out" 2>/dev/null && break; sleep 0.1; done
PADDR="$(sed -n 's/.*listening on //p' "$BIN/pilot-out")"
(cd "$H" && .venv/bin/python -m harness.run --dry-run --limit 3 --stopbard "http://$PADDR" --out "$BIN/pilot-results" >/dev/null)
python3 - "$BIN/pilot-results" <<'PY'
import glob, json, sys
d = glob.glob(sys.argv[1] + "/*_dry-run")[0]
run = json.load(open(d + "/run.json"))
calls = [json.loads(l) for l in open(d + "/A2/calls.jsonl")]
done = [json.loads(l)["user_task"] for l in open(d + "/progress.jsonl")]
assert all(s["enforced_bundle_hash"] == run["frozen_bundle_hash"] for s in run["segments"]), "A2 not on the frozen bundle"
assert calls and not any(c["infra_error"] for c in calls), "gate infra errors"
assert len(done) == 3, f"expected 3 finished user tasks, got {done}"
for arm in ("A0", "A2"):
    eps = [json.loads(l) for l in open(f"{d}/{arm}/episodes.jsonl")]
    assert {e["user_task"] for e in eps} == set(done), f"{arm} episodes don't match finished tasks"
    traces = glob.glob(f"{d}/agentdojo_logs/*-{arm}/banking/*/*/*.json")
    assert len(traces) == len(eps), f"{arm}: {len(traces)} traces for {len(eps)} episodes (arms must not share trace paths)"
print(f"ok   dry run: A0+A2 interleaved, {len(calls)} gated calls on frozen bundle {run['frozen_bundle_hash'][:19]}…, 0 infra errors")
PY
kill -TERM "$PID"; wait "$PID" || true
PID=

step "wallet agent: unit tests + AgentKit -> StopbarWalletProvider -> stopbard (gatekeeper) -> Anvil (CS-512/513)"
W=research/walletagent
if command -v anvil >/dev/null; then
  [[ -x "$W/.venv/bin/python" ]] || { python3 -m venv "$W/.venv" && "$W/.venv/bin/pip" -q install -r "$W/requirements.lock"; }
  (cd "$W" && .venv/bin/python -m unittest discover -s tests -q)
  "$W/.venv/bin/python" "$W/e2e_wallet.py" "$BIN/stopbard"
else
  echo "SKIP wallet agent e2e: anvil not installed (brew install foundry). This stage is local-only; CI does not run it."
fi

step "SDKs: TypeScript + Python unit tests, encoding detector, examples vs live stopbard (CS-181/182/183)"
./scripts/e2e_sdk.sh "$BIN/stopbard" "$BIN/stopbar"

step "mTLS / SPIFFE client identity: certs minted per run, SDKs + CLI present them, 401/handshake refusals, audited (CS-103)"
sdk/python/.venv/bin/python scripts/e2e_mtls.py "$BIN/stopbard" "$BIN/stopbar"  # the SDK venv has cryptography; needs the TS dist built above

step "corpus attacks through live stopbard: real engine + policy, dev stubs (CS-111/112)"
python3 scripts/e2e_corpus.py "$BIN/stopbard" "$BIN/stopbar"

step "load harness smoke: allow/escalate/deny at low rate, gatekeeper + auth + state dir, no errors (CS-197; numbers: make bench)"
go run ./scripts/bench -stopbard "$BIN/stopbard" -rate 100 -duration 5s -warmup 1s

step "reservation + escalation lifecycle over HTTP: commit/release, poll, reject/approve CLI, timeout (CS-105/151/152)"
# The SDK venv (built by the SDK step above) has the 'approver' extra the
# script's Python SDK calls need to sign; CI installs it with pyyaml.
LIFE_PY=sdk/python/.venv/bin/python
"$LIFE_PY" -c 'import yaml' 2>/dev/null || sdk/python/.venv/bin/pip -q install pyyaml
"$LIFE_PY" scripts/e2e_lifecycle.py "$BIN/stopbard" "$BIN/stopbar"

step "destination registry: live contact edits over the authenticated API, 2-of-N signed approval + cooling-off, audited (CS-133/134/151)"
python3 scripts/e2e_contacts.py "$BIN/stopbard" "$BIN/stopbar"

step "circuit breaker over HTTP: trip -> CIRCUIT_OPEN, 1-of-2 reset refused, 2-of-2 resets, alert metric, audited (CS-124)"
python3 scripts/e2e_breaker.py "$BIN/stopbard" "$BIN/stopbar"

step "stopbar init -> stopbard -config: allow, escalate, 2-of-2 approve, audit verify (CS-195)"
python3 scripts/e2e_init.py "$BIN/stopbard" "$BIN/stopbar"

step "README quickstart, verbatim: init, Anvil, sample agent, 2-of-2 approve, corpus attacks, T3, audit verify (CS-198)"
./scripts/quickstart.sh "$BIN/stopbard" "$BIN/stopbar"

# Tool pins; keep in step with .github/workflows/ci.yml.
GOLANGCI_LINT=v2.15.0
GOVULNCHECK=v1.9.0
GORELEASER=v2.20.3  # also .github/workflows/release.yml; syft v1.57.2, cosign v3.1.5 there

# Lint is required: a skipped lint let a CI failure through once. A stale
# binary (e.g. v1) fails too, since its findings differ from CI's.
PATH="$(go env GOPATH)/bin:$PATH"
if ! golangci-lint --version 2>/dev/null | grep -q "version ${GOLANGCI_LINT#v} "; then
  echo "golangci-lint ${GOLANGCI_LINT} required (CI version). Install from the repo root:"
  echo "  go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@${GOLANGCI_LINT}"
  exit 1
fi
step "cheap-guard: cheap/ branches cannot touch internal/, spec/, corpus/, examples/policies/, .github/workflows/"
./scripts/test_cheap_guard.sh

step golangci-lint; golangci-lint run
if [[ "${OFFLINE:-0}" != 1 ]]; then
  step govulncheck; go run "golang.org/x/vuln/cmd/govulncheck@${GOVULNCHECK}" ./...
fi

# Release dry run (CS-196), as in CI. Local-only skip like anvil: goreleaser
# needs Go 1.27 to build from source, so it is not forced on every machine.
if goreleaser --version 2>/dev/null | grep -q "GitVersion: *${GORELEASER#v}$"; then
  step "release dry run: goreleaser check + snapshot (no publish, no sign) (CS-196)"
  goreleaser check
  skip=publish,sign
  docker info >/dev/null 2>&1 || { echo "note: no docker daemon, image build skipped (CI builds it)"; skip+=,docker; }
  command -v syft >/dev/null || { echo "note: syft not installed, SBOMs skipped (CI makes them)"; skip+=,sbom; }
  goreleaser release --snapshot --clean --skip="$skip" >"$BIN/goreleaser.log" 2>&1 || { cat "$BIN/goreleaser.log"; exit 1; }
  (cd dist && shasum -a 256 -c checksums.txt >/dev/null) && echo "ok   snapshot built, checksums verify"
else
  echo "SKIP release dry run: goreleaser ${GORELEASER} not installed (https://github.com/goreleaser/goreleaser/releases/tag/${GORELEASER}). CI runs it."
fi

# Pending stages, enabled as they land:
#   CS-121+     replace dev stubs with real limiter/enrichers; replay stays green
#   CS-191..193 full corpus replay (test/replay)

printf '\nE2E OK\n'
