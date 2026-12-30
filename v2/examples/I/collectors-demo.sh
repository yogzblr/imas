#!/usr/bin/env bash
# The whole configuration path on one Linux machine, with real collectors:
# jobctl signs examples/F/files, "jobctl serve-sync" serves the set, and
# "agent serve" fetches, validates, applies and health-checks it.
#
# From v2/, after the setup in README.md (agent and jobctl on PATH):
#   IMAS_FLUENTBIT=/path/fluent-bit IMAS_ALLOY=/path/alloy \
#   IMAS_OTELCOL=/path/otelcol examples/I/collectors-demo.sh demo-collectors
#
# It uses ports 2020, 8443, 12345 and 13133 on localhost and stops everything it
# started before it exits.
set -euo pipefail
dir=${1:?usage: collectors-demo.sh <new directory>}
: "${IMAS_FLUENTBIT:?}" "${IMAS_ALLOY:?}" "${IMAS_OTELCOL:?}"
[ ! -e "$dir" ] || { echo "$dir already exists" >&2; exit 1; }

jobctl init -dir "$dir"
dir=$(cd "$dir" && pwd)
c=$dir/collectors
mkdir -p "$c/fluent-bit.d" "$c/alloy.d" "$c/otelcol.d" "$dir/logs"

pids=()
stop() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done; wait 2>/dev/null || true; }
trap stop EXIT

# Each collector starts on a small config of its own; the sync then replaces it.
cp examples/F/files/fluent-bit/900-out-null.conf "$c/fluent-bit.d/"
printf '[INPUT]\n    Name dummy\n' > "$c/fluent-bit.d/010-start.conf"
cat > "$dir/fluent-bit.conf" <<CONF
[SERVICE]
    HTTP_Server  On
    HTTP_Listen  127.0.0.1
    HTTP_Port    2020
    Health_Check On
    Hot_Reload   On
@INCLUDE $c/fluent-bit.d/*.conf
CONF
"$IMAS_FLUENTBIT" -c "$dir/fluent-bit.conf" > "$dir/logs/fluent-bit.log" 2>&1 &
pids+=($!); fluentbit=$!

: > "$c/alloy.d/000-start.alloy"
"$IMAS_ALLOY" run "$c/alloy.d" --server.http.listen-addr=127.0.0.1:12345 \
  --storage.path="$dir/alloy-data" > "$dir/logs/alloy.log" 2>&1 &
pids+=($!)

# SIGHUP makes otelcol read the same files again, so it starts with the names
# the set holds.
cp examples/F/files/otel-collector/010-base.yaml "$c/otelcol.d/"
printf 'service:\n  telemetry:\n    logs: {level: info}\n' > "$c/otelcol.d/020-extra.yaml"
"$IMAS_OTELCOL" --config="$c/otelcol.d/010-base.yaml" --config="$c/otelcol.d/020-extra.yaml" \
  > "$dir/logs/otelcol.log" 2>&1 &
pids+=($!); otelcol=$!

python3 - "$dir" "$fluentbit" "$otelcol" "$IMAS_FLUENTBIT" "$IMAS_ALLOY" "$IMAS_OTELCOL" <<'PY'
import json, sys
dir, fbpid, otpid, fb, alloy, otel = sys.argv[1:]
c = dir + "/collectors"
def url(u, method=None):
    return {"url": u} if method is None else {"url": u, "method": method}
def cmd(*a):
    return {"command": list(a)}
cfg = json.load(open(dir + "/agent.json"))
cfg["sync"]["poll_seconds"] = 5
cfg["collectors"] = {
    "fluent-bit": {"config_dir": c + "/fluent-bit.d",
        "validate": cmd(fb, "--dry-run", "-c", "{main}"),
        "reload": cmd("/bin/kill", "-HUP", fbpid),
        "health": url("http://127.0.0.1:2020/api/v1/health")},
    "alloy": {"config_dir": c + "/alloy.d",
        "validate": cmd(alloy, "validate", "{dir}"),
        "reload": url("http://127.0.0.1:12345/-/reload", "POST"),
        "health": url("http://127.0.0.1:12345/-/healthy")},
    "otel-collector": {"config_dir": c + "/otelcol.d",
        "validate": cmd(otel, "validate", "--config={file}"),
        "reload": cmd("/bin/kill", "-HUP", otpid),
        "health": url("http://127.0.0.1:13133/")},
}
json.dump(cfg, open(dir + "/agent.json", "w"), indent=2)
PY

jobctl config -backend "$dir/backend.json" -dir examples/F/files -out "$dir/set.json"
jobctl serve-sync -backend "$dir/backend.json" -set "$dir/set.json" \
  -log "$dir/requests.jsonl" > "$dir/logs/serve-sync.log" 2>&1 &
pids+=($!)
sleep 3 # the collectors come up
agent serve -config "$dir/agent.json" 2> "$dir/logs/agent.log" &
pids+=($!)

# The agent reports what it applied in its next request: the one that carries
# the hash of the set served.
python3 - "$dir" <<'PY'
import json, sys, time
log = sys.argv[1] + "/requests.jsonl"
want = json.load(open(sys.argv[1] + "/set.json"))["hash"]
deadline = time.time() + 120
last = None
while time.time() < deadline:
    try:
        last = json.loads(open(log).read().splitlines()[-1])["request"]
    except (OSError, IndexError, ValueError):
        pass
    if last and (last["state"] in ("failed", "stale") or
                 last["state"] == "applied" and last["hash"] == want):
        break
    time.sleep(1)
for name, s in sorted((last or {}).get("collector_status", {}).items()):
    print(name, s["state"], s["health"], s.get("reason", ""))
if not last or (last["state"], last["hash"]) != ("applied", want):
    sys.exit("not applied: see the logs in " + sys.argv[1] + "/logs")
print("applied")
PY
ls "$c"/*.d
