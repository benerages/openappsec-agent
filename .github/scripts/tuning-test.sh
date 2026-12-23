#!/bin/sh
# Decisions "malicious" of the tuning service must stop the learning, with the types as the service writes them.
#   tuning-test.sh <agent image> <nginx image>
set -eu
agent_image=$1
nginx_image=$2
name=openappsec-tuning-$$
dir=$(mktemp -d)
# shellcheck disable=SC2329  # called by trap
clean() {
  docker rm -f -v "$name-agent" "$name-nginx" "$name-storage" >/dev/null 2>&1 || true
  docker volume rm "$name" >/dev/null 2>&1 || true
  docker network rm "$name" >/dev/null 2>&1 || true
  rm -rf "$dir"
}
trap clean EXIT
trap 'exit 1' INT TERM

mkdir "$dir/policy"
cat > "$dir/policy/local_policy.yaml" <<'EOF'
policies:
  default: {mode: prevent-learn, practices: [webapp], triggers: [log], custom-response: forbidden}
practices:
  - {name: webapp, web-attacks: {minimum-confidence: high, override-mode: prevent-learn}}
log-triggers:
  - {name: log, appsec-logging: {detect-events: true, prevent-events: true, all-web-requests: false},
     log-destination: {cloud: false, stdout: {format: json}}}
custom-responses:
  - {name: forbidden, mode: response-code-only, http-response-code: 403}
EOF
cat > "$dir/nginx.conf" <<'EOF'
load_module /usr/lib/nginx/modules/ngx_cp_attachment_module.so;
events {}
http {
  server { listen 80; location / { proxy_pass http://127.0.0.1:81; } }
  server { listen 127.0.0.1:81; cp-nano-nginx-attachment off; location / { return 200 "ok"; } }
}
EOF
# stands in for the storage: it only has the decisions
cat > "$dir/storage.py" <<'EOF'
import http.server, json
decisions = [("parametername", "lower"), ("parameterName", "camel"), ("parametervalue", "7' or 7=7--"),
             ("url", "/decided"), ("unknown", "other")]
body = json.dumps({"decisions": [{"decision": "malicious", "eventType": t, "eventTitle": v} for t, v in decisions]}).encode()
class Storage(http.server.BaseHTTPRequestHandler):
    def answer(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        found = self.path.endswith("/tuning/decisions.data")
        self.send_response(200 if found else 404)
        self.send_header("Content-Length", str(len(body) if found else 0))
        self.end_headers()
        if found:
            self.wfile.write(body)
    do_GET = do_PUT = do_POST = answer
http.server.ThreadingHTTPServer(("", 80), Storage).serve_forever()
EOF
chmod -R a+rX "$dir"

docker network create "$name" >/dev/null
docker volume create --driver local --opt type=tmpfs --opt device=tmpfs "$name" >/dev/null
docker run -d --name "$name-storage" --network "$name" --network-alias storage \
  -v "$dir/storage.py:/storage.py:ro" --entrypoint python3 "$agent_image" -u /storage.py >/dev/null
# the agent asks for the decisions once at the start, and then only every 30 minutes
i=0
until docker exec "$name-storage" python3 -c 'import socket; socket.create_connection(("127.0.0.1", 80), 1)' 2>/dev/null; do
  i=$((i + 1)); [ "$i" -lt 30 ] || { echo "the storage does not start"; exit 1; }
  sleep 1
done
docker run -d --name "$name-agent" --network "$name" --ipc shareable -e autoPolicyLoad=true -e registered_server=NGINX \
  -e SHARED_STORAGE_HOST=storage -e LEARNING_HOST=storage \
  -v "$name:/dev/shm/check-point" -v "$dir/policy:/ext/appsec" "$agent_image" >/dev/null
i=0
until docker exec "$name-agent" test -S /dev/shm/check-point/cp-nano-attachment-registration; do
  i=$((i + 1)); [ "$i" -lt 60 ] || { echo "the agent does not start"; exit 1; }
  sleep 1
done
docker run -d --name "$name-nginx" --network "$name" --ipc "container:$name-agent" -p 127.0.0.1::80 \
  -v "$name:/dev/shm/check-point" -v "$dir/nginx.conf:/etc/nginx/nginx.conf:ro" "$nginx_image" >/dev/null
address=$(docker port "$name-nginx" 80 | head -n 1)
attack() { curl -s -m 5 -o /dev/null -w '%{http_code}' -G "http://$address$1" --data-urlencode "$2" || true; }
i=0 blocked=0
while [ "$blocked" -lt 4 ]; do
  case $(attack / "id=1' or 1=1--") in 403) blocked=$((blocked + 1)) ;; *) blocked=0 ;; esac
  i=$((i + 1)); [ "$i" -lt 60 ] || { echo "attacks are not blocked"; exit 1; }
  sleep 1
done

i=0
until docker logs "$name-storage" 2>&1 | grep -q 'tuning/decisions.data.* 200 '; do
  i=$((i + 1)); [ "$i" -lt 60 ] || { echo "the agent does not get the decisions"; exit 1; }
  sleep 1
done

# the reason for not learning is only in the debug log
docker exec "$name-agent" sh -c 'open-appsec-ctl --debug --set /tmp/learn.dbg --service http-transaction-handler \
  --flags D_WAAP_LEARN=Debug && open-appsec-ctl --load-config http-transaction-handler' >/dev/null
sleep 3
count() { docker exec "$name-agent" sh -c "cat /tmp/learn.dbg* 2>/dev/null | grep -c '$1'" || true; }
failed=0
expect() {
  tracked=$(count 'needs tracking')
  skipped=$(count 'tuning decision (malicious)')
  attack "$2" "$3" >/dev/null
  sleep 1
  [ "$(count 'needs tracking')" -gt "$tracked" ] || { echo "$3 at $2: the agent does not get to the learning"; failed=1; }
  got=learned
  [ "$(count 'tuning decision (malicious)')" -eq "$skipped" ] || got=skipped
  [ "$got" = "$1" ] || { echo "$3 at $2: $got instead of $1"; failed=1; }
}
expect learned / "none=1' or 1=1--"
expect learned / "other=1' or 1=1--"
expect skipped / "lower=1' or 1=1--"
expect skipped / "camel=1' or 1=1--"
expect skipped / "x=7' or 7=7--"
expect skipped /decided "y=1' or 1=1--"
[ "$failed" = 0 ] && echo "decisions are respected"
exit "$failed"
