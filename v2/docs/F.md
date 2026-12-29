# Stream F: collector configuration

Fetches signed Fluent Bit, Alloy and OpenTelemetry Collector configuration over
the agent sync API and applies it. Contract notes: `contract-F.md`.

Code: `internal/configsync` (client, verification, apply, `Run`),
`cmd/jobctl/config.go` and `config_serve.go`.

## Run it locally

`agent serve` (stream A) is what calls `configsync.Run`; until it exists, the
backend side can be tried alone. From `v2/`, in bash:

    go build -o . ./cmd/jobctl
    ./jobctl init -dir demo
    ./jobctl config -backend demo/backend.json -dir examples/F/files -out demo/set.json
    ./jobctl serve-sync -backend demo/backend.json -set demo/set.json -addr 127.0.0.1:8443 -log demo/requests.jsonl &
    cd demo
    curl --cacert ca.crt --cert agent.crt --key agent.key -X POST \
         -d '{"agent_id":"a-test0001","hash":""}' https://127.0.0.1:8443/v1/agent/sync | head -c 300
    # 200 with the set; send its hash and the answer is 204:
    H=$(python3 -c "import json;print(json.load(open('set.json'))['hash'])")
    curl --cacert ca.crt --cert agent.crt --key agent.key -X POST -w '%{http_code}\n' \
         -d "{\"agent_id\":\"a-test0001\",\"hash\":\"$H\"}" https://127.0.0.1:8443/v1/agent/sync

In PowerShell:

    go build -o . ./cmd/jobctl
    .\jobctl init -dir demo
    .\jobctl config -backend demo\backend.json -dir examples\F\files -out demo\set.json
    Start-Process .\jobctl -ArgumentList 'serve-sync','-backend','demo\backend.json','-set','demo\set.json','-addr','127.0.0.1:8443'
    # Windows ships curl.exe:
    curl.exe --cacert demo\ca.crt --cert demo\agent.crt --key demo\agent.key -X POST -d '{\"agent_id\":\"a-test0001\",\"hash\":\"\"}' https://127.0.0.1:8443/v1/agent/sync

(The bash commands were run. The PowerShell ones have not: see
`progress/F.md`.)

Bad sets for tests: add `-fault bad-signature|missing-file|extra-file|old-counter|unknown-key|wrong-group|wrong-tenant|expired`
to `jobctl config`. Stream I's end-to-end test points `agent serve` at
`serve-sync` with `sync.url` in `agent.json` and a `collectors` section as in
`examples/F/collectors.linux.json`.

## Tests

    go test ./internal/configsync/... ./cmd/jobctl/...

Fake collectors (the test binary itself, so the same on Linux and Windows)
cover apply, rollback, recovery, refusal and the full exchange over mTLS. The
real-collector test, check 7, needs the three binaries:

    IMAS_TEST_FLUENTBIT=/path/fluent-bit IMAS_TEST_ALLOY=/path/alloy \
    IMAS_TEST_OTELCOL=/path/otelcol IMAS_REQUIRE_COLLECTORS=1 \
    go test -run TestRealCollectors -v ./internal/configsync/

`.github/workflows/v2-F.yml` fetches pinned versions (SHA-256 or image digest
checked) and runs it; it also runs the packages on Windows.
