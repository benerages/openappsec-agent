#!/bin/sh
# An exception with "skip" for one parameter on one path must leave the rest protected: what it does not inspect must
# not teach the agent either, because the agent learns for the name of a parameter, whatever the path.
#   skip-test.sh <agent image> <nginx image>
set -eu
agent_image=$1
nginx_image=$2
name=openappsec-skip-$$
dir=$(mktemp -d)
# shellcheck disable=SC2329  # called by trap
clean() {
  docker rm -f -v "$name-agent" "$name-nginx" >/dev/null 2>&1 || true
  docker volume rm "$name" >/dev/null 2>&1 || true
  rm -rf "$dir"
}
trap clean EXIT
trap 'exit 1' INT TERM

mkdir "$dir/policy"
cat > "$dir/policy/local_policy.yaml" <<'EOF'
policies:
  default: {mode: prevent-learn, practices: [webapp], triggers: [log], custom-response: forbidden,
    exceptions: [edit, whole, word, address, closed, open]}
  specific-rules:
    - {host: headers.example.com, mode: prevent-learn, practices: [webapp], triggers: [headers],
       custom-response: forbidden, exceptions: [address], source-identifiers: session}
practices:
  - {name: webapp, web-attacks: {minimum-confidence: high, override-mode: prevent-learn}}
log-triggers:
  - {name: log, appsec-logging: {detect-events: true, prevent-events: true, all-web-requests: true},
     log-destination: {cloud: false, stdout: {format: json}}}
  - {name: headers, appsec-logging: {detect-events: true, prevent-events: true, all-web-requests: true},
     extended-logging: {url-path: true, url-query: true, http-headers: true},
     log-destination: {cloud: false, stdout: {format: json}}}
source-identifiers:
  - {name: session, identifiers: [{sourceIdentifier: cookie, value: [session]}]}
custom-responses:
  - {name: forbidden, mode: response-code-only, http-response-code: 403}
exceptions:
  - name: edit
    action: skip
    hostName: ['^a\.example\.com$']
    paramName: ['^content$']
    url: ['^(?!.*(?:^|/)\.{1,2}(?:/|$))(?!.*(?://|[;#\\]|%2[eEfF35]|%5[cC]|%3[bBfF]|%0))/[^/]+/[^/]+/_edit/.+$']
  - {name: whole, action: skip, url: [/whole]}
  - {name: word, action: skip, url: [/word], paramValue: ['.*harmless.*']}
  - {name: address, action: accept, sourceIp: [203.0.113.9]}
  - {name: closed, action: drop, url: [/closed]}
  - {name: open, action: accept, url: ['^(?!.*\.\.)/open/.+$']}
EOF
cat > "$dir/nginx.conf" <<'EOF'
load_module /usr/lib/nginx/modules/ngx_cp_attachment_module.so;
events {}
http {
  set_real_ip_from 0.0.0.0/0;
  real_ip_header X-Test-Address;
  server { listen 80; location / { proxy_pass http://127.0.0.1:81; } }
  server { listen 127.0.0.1:81; cp-nano-nginx-attachment off; location / { return 200 "ok"; } }
}
EOF
chmod -R a+rX "$dir"

docker volume create --driver local --opt type=tmpfs --opt device=tmpfs "$name" >/dev/null
docker run -d --name "$name-agent" --ipc shareable -e autoPolicyLoad=true -e registered_server=NGINX \
  -v "$name:/dev/shm/check-point" -v "$dir/policy:/ext/appsec" "$agent_image" >/dev/null
i=0
until docker exec "$name-agent" test -S /dev/shm/check-point/cp-nano-attachment-registration; do
  i=$((i + 1)); [ "$i" -lt 60 ] || { echo "the agent does not start"; exit 1; }
  sleep 1
done
docker run -d --name "$name-nginx" --ipc "container:$name-agent" -p 127.0.0.1::80 \
  -v "$name:/dev/shm/check-point" -v "$dir/nginx.conf:/etc/nginx/nginx.conf:ro" "$nginx_image" >/dev/null
address=$(docker port "$name-nginx" 80 | head -n 1)
# send <host> <path> <parameter=value> [<source address>]
# As multipart: the agent takes a body with a single urlencoded field for plain text, without the name of the field.
send() {
  curl -s -m 5 -o /dev/null -w '%{http_code}' --path-as-is -H "Host: $1" -H "X-Test-Address: ${4:-198.51.100.7}" \
    --form-string "$3" "http://$address$2" || true
}
a=a.example.com
attack="1' or 1=1--"
i=0 blocked=0
while [ "$blocked" -lt 5 ]; do
  case $(send $a / "id=$attack") in 403) blocked=$((blocked + 1)) ;; *) blocked=0 ;; esac
  i=$((i + 1)); [ "$i" -lt 60 ] || { echo "attacks are not blocked"; exit 1; }
  sleep 1
done

failed=0
status() {
  got=$(send "$2" "$3" "$4" "${5:-}")
  case " $1 " in *" $got "*) ;; *) echo "$4 at $2$3: $got instead of $1"; failed=1 ;; esac
}
edit=/o/r/_edit/main/compose.yaml
comment=/o/r/issues/1/comments
status 200 $a $edit "content=$attack"
status 403 $a $comment "content=$attack"
status 403 $a $edit "other=$attack"
status 403 b.example.com $edit "content=$attack"
status 200 $a /whole "w=$attack"
status 200 $a / "q=$attack" 203.0.113.9
status 200 $a /open/x "q=$attack"
status 403 $a /closed "content=nothing special"
# other ways to write a path must not reach the exception; nginx may refuse them itself
for path in /o/r/_edit/../issues/1/comments /o/r/_edit/%2e%2e/issues/1/comments /o/r/_edit/%2E./issues/1/comments \
  /o/r/_edit//comments /o/r/_edit/..%2fissues/1/comments \
  '/o/r/_edit/..\issues/1/comments' /o/r/_edit/x/.. /o/r/_edit/%252e%252e/issues/1/comments; do
  status '403 400' $a "$path" "content=$attack"
done

# what is learned, values and types, is only in the debug log
docker exec "$name-agent" sh -c 'open-appsec-ctl --debug --set /tmp/learn.dbg --service http-transaction-handler \
  --flags D_WAAP=Trace && open-appsec-ctl --load-config http-transaction-handler' >/dev/null
sleep 3
count() { docker exec "$name-agent" sh -c "cat /tmp/learn.dbg* 2>/dev/null | grep -cE 'registering .* for parameter: body#$1( |\$)' || true"; }
marker=0
# learns <yes|no> <path> <parameter=value> [<source address>]
learns() {
  before=$(count "${3%%=*}")
  send $a "$2" "$3" "${4:-}" >/dev/null
  # once the parameter of a later request is in the log, everything of this one is too
  marker=$((marker + 1)) i=0
  while [ "$(count "marker$marker")" = 0 ]; do
    send $a / "marker$marker=$attack" >/dev/null
    i=$((i + 1)); [ "$i" -lt 30 ] || { echo "the agent does not get to the learning"; exit 1; }
    sleep 1
  done
  got=no
  [ "$(count "${3%%=*}")" = "$before" ] || got=yes
  [ "$got" = "$1" ] || { echo "$3 at $2 is learned: $got instead of $1"; failed=1; }
}
learns yes $comment "content=$attack"
learns yes $edit "other=$attack"
learns yes /word "p=$attack"
learns yes / "q=$attack" 203.0.113.9
learns no $edit "content=$attack"
learns yes $comment "content=hello!"
learns no $edit "content=hello!"
learns no $edit "content=nothing special"  # the parser looks at the type of such a value by itself
learns yes / "w=$attack"  # only parameters that had an attack before are followed
learns no /whole "w=$attack"
learns yes / "v=harmless $attack"
learns no /word "v=harmless $attack"

# what an exception lets through is still in the log, with the exception
send $a /o/r/_edit/loud "content=$attack" >/dev/null
record() { docker logs "$name-agent" 2>&1 | grep -F '"httpUriPath": "/o/r/_edit/loud"' | tail -n 1; }
i=0
until [ -n "$(record)" ]; do
  i=$((i + 1)); [ "$i" -lt 30 ] || { echo "the skipped attack is not in the log"; exit 1; }
  sleep 1
done
case $(record) in
  *exceptionIdList*'"waapOverride": "Ignore"'*) ;;
  *) echo "the log does not name the exception for a skipped attack: $(record)"; failed=1 ;;
esac

# An exception makes the agent log its requests. That must not write down passwords, sessions and tokens, and the
# headers only if the policy asks for them.
secret=Zm9yLXRoZS10ZXN0
for host in $a headers.example.com; do
  curl -s -m 5 -o /dev/null -H "Host: $host" -H "X-Test-Address: 203.0.113.9" -H "Authorization: Bearer $secret" \
    -H "Cookie: theme=dark; session=$secret" -H "X-CSRF-Token: $secret" -H "X-Plain: visible" \
    "http://$address/credentials?auth=$secret&page=2&access_token=$secret" || true
  curl -s -m 5 -o /dev/null -H "Host: $host" -H "X-Test-Address: 203.0.113.9" \
    "http://$address/credentials;v?auth=$secret&page=2" || true
done
# the address in this header is what the agent uses here, also if a cookie follows
curl -s -m 5 -o /dev/null -H "Host: headers.example.com" -H "X-Test-Address: 203.0.113.9" \
  -H "X-Forwarded-For: 198.51.100.77" -H "Cookie: session=$secret" "http://$address/credentials/forwarded" || true
credentials() { docker logs "$name-agent" 2>&1 | grep -F "\"httpUriPath\": \"/credentials$2" | grep -F "\"httpHostName\": \"$1\""; }
for host in $a headers.example.com; do
  i=0
  until [ -n "$(credentials "$host" '"')" ] && [ -n "$(credentials "$host" ';')" ]; do
    i=$((i + 1)); [ "$i" -lt 30 ] || { echo "the request with credentials to $host is not in the log"; exit 1; }
    sleep 1
  done
done
i=0
until [ -n "$(credentials headers.example.com /forwarded)" ]; do
  i=$((i + 1)); [ "$i" -lt 30 ] || { echo "the forwarded request is not in the log"; exit 1; }
  sleep 1
done
case $(credentials headers.example.com /forwarded) in
  *'"httpSourceId": "198.51.100.77"'*) ;;
  *) echo "the address of a forwarded request is not in the log"; failed=1 ;;
esac
if docker logs "$name-agent" 2>&1 | grep -qF "$secret"; then echo "credentials are in the log"; failed=1; fi
case $(credentials $a '"') in
  *httpRequestHeaders*) echo "the headers are in the log although the policy does not ask for them"; failed=1 ;;
esac
case $(credentials headers.example.com '"') in
  *'authorization: ***'*'cookie: ***'*'x-csrf-token: ***'*'x-plain: visible'*) ;;
  *) echo "the headers the policy asks for are not in the log: $(credentials headers.example.com '"')"; failed=1 ;;
esac
case $(credentials $a '"') in
  *'"httpUriQuery": "auth=***&page=2&access_token=***"'*) ;;
  *) echo "the query is not in the log as expected"; failed=1 ;;
esac
case $(credentials $a ';') in
  *'"httpUriPath": "/credentials;v?auth=***&page=2"'*) ;;
  *) echo "the path is not in the log as expected"; failed=1 ;;
esac
case $(credentials headers.example.com '"') in
  *'"httpSourceId": "***"'*) ;;
  *) echo "the source of the request is not in the log as expected"; failed=1 ;;
esac
[ "$failed" = 0 ] && echo "skipped parameters are left out, and only those; no credentials are in the log"
exit "$failed"
