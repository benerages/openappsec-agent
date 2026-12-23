#!/bin/sh
# Check what the agent makes of policies: exceptions with three conditions, broken exceptions, custom responses, protections.
#   policy-test.sh <agent image> <nginx image>
set -eu
agent_image=$1
nginx_image=$2
name=openappsec-policy-$$
dir=$(mktemp -d)
# shellcheck disable=SC2329  # called by trap
clean() {
  for v in v1beta1 v1beta2; do
    docker rm -f -v "$name-$v-agent" "$name-$v-nginx" >/dev/null 2>&1 || true
    docker volume rm "$name-$v" >/dev/null 2>&1 || true
  done
  rm -rf "$dir"
}
trap clean EXIT
trap 'exit 1' INT TERM

mkdir "$dir/v1beta1" "$dir/v1beta2"
# "three" must allow only its path; the exceptions "broken-…" must do nothing, and not harm the rest
cat > "$dir/v1beta1/local_policy.yaml" <<'EOF'
policies:
  default:
    mode: prevent-learn
    practices: [webapp]
    triggers: [log]
    custom-response: teapot
    exceptions: [three, broken-action, broken-key]
  specific-rules:
    - {host: page.example.com, mode: prevent-learn, practices: [webapp], triggers: [log], custom-response: page}
practices:
  - name: webapp
    web-attacks: {minimum-confidence: high, override-mode: prevent-learn,
      protections: {csrf-protection: inactive, error-disclosure: inactive, open-redirect: prevent-learn}}
log-triggers:
  - name: log
    appsec-logging: {detect-events: true, prevent-events: true, all-web-requests: false}
    log-destination: {cloud: false, stdout: {format: json}}
custom-responses:
  - {name: teapot, mode: response-code-only, http-response-code: 418}
  - {name: page, mode: block-page, http-response-code: 406, message-title: Own title, message-body: Own body}
exceptions:
  - {name: three, action: accept, hostName: [a.example.com], sourceIp: [0.0.0.0/0], url: [/allowed]}
  - {name: broken-action, action: acept, url: [/broken]}
  - {name: broken-key, action: accept, urll: [/broken]}
EOF
cat > "$dir/v1beta2/local_policy.yaml" <<'EOF'
apiVersion: v1beta2
policies:
  default:
    mode: prevent-learn
    threatPreventionPractices: [webapp]
    accessControlPractices: [access]
    triggers: [log]
    customResponse: teapot
    sourceIdentifiers: ""
    trustedSources: ""
    exceptions: [three]
  # the agent uses only the first exception of a rule here, so each broken one has a rule of its own
  specificRules:
    - {host: action.example.com, mode: prevent-learn, threatPreventionPractices: [webapp], accessControlPractices: [access],
        triggers: [log], sourceIdentifiers: "", trustedSources: "", customResponse: teapot, exceptions: [broken-action]}
    - {host: key.example.com, mode: prevent-learn, threatPreventionPractices: [webapp], accessControlPractices: [access],
        triggers: [log], sourceIdentifiers: "", trustedSources: "", customResponse: teapot, exceptions: [broken-key]}
    - {host: empty.example.com, mode: prevent-learn, threatPreventionPractices: [webapp], accessControlPractices: [access],
        triggers: [log], sourceIdentifiers: "", trustedSources: "", customResponse: teapot, exceptions: [broken-empty]}
    - {host: none.example.com, mode: prevent-learn, threatPreventionPractices: [webapp], accessControlPractices: [access],
        triggers: [log], sourceIdentifiers: "", trustedSources: "", customResponse: teapot, exceptions: [broken-none]}
    - {host: page.example.com, mode: prevent-learn, threatPreventionPractices: [webapp], accessControlPractices: [access],
        triggers: [log], sourceIdentifiers: "", trustedSources: "", customResponse: page}
    - {host: move.example.com, mode: prevent-learn, threatPreventionPractices: [webapp], accessControlPractices: [access],
        triggers: [log], sourceIdentifiers: "", trustedSources: "", customResponse: move}
threatPreventionPractices:
  - name: webapp
    practiceMode: inherited
    webAttacks: {overrideMode: prevent-learn, minimumConfidence: high,
      protections: {csrfProtection: inactive, errorDisclosure: inactive, openRedirect: prevent-learn}}
    intrusionPrevention: {overrideMode: inactive, maxPerformanceImpact: medium, minSeverityLevel: medium,
      minCveYear: 2016, highConfidenceEventAction: inherited, mediumConfidenceEventAction: inherited,
      lowConfidenceEventAction: detect}
    fileSecurity: {overrideMode: inactive, minSeverityLevel: medium, highConfidenceEventAction: inherited,
      mediumConfidenceEventAction: inherited, lowConfidenceEventAction: detect}
    snortSignatures: {overrideMode: inactive, configmap: [], files: []}
    schemaValidation: {overrideMode: inactive, configmap: [], files: []}
    antiBot: {overrideMode: inactive, injectedUris: [], validatedUris: []}
accessControlPractices:
  - {name: access, practiceMode: inherited, rateLimit: {overrideMode: inactive, rules: []}}
logTriggers:
  - name: log
    accessControlLogging: {allowEvents: false, dropEvents: true}
    appsecLogging: {detectEvents: true, preventEvents: true, allWebRequests: false}
    extendedLogging: {urlPath: true, urlQuery: true, httpHeaders: false, requestBody: false}
    additionalSuspiciousEventsLogging: {enabled: true, minSeverity: high, responseBody: false, responseCode: true}
    logDestination: {cloud: false, stdout: {format: json}}
customResponses:
  - {name: teapot, mode: response-code-only, httpResponseCode: 418}
  - {name: page, mode: block-page, httpResponseCode: 406, messageTitle: Own title, messageBody: Own body}
  - {name: move, mode: redirect, redirectUrl: "https://www.example.com/blocked", redirectAddXEventId: false}
exceptions:
  - name: three
    action: accept
    condition: [{key: hostName, value: a.example.com}, {key: sourceIp, value: 0.0.0.0/0}, {key: url, value: /allowed}]
  - name: broken-action
    action: acept
    condition: [{key: url, value: /broken}]
  - name: broken-key
    action: accept
    condition: [{key: url, value: /broken}, {key: urll, value: /broken}]
  - {name: broken-empty, action: accept, condition: []}
  - {name: broken-none, action: accept}
EOF
cat > "$dir/nginx.conf" <<'EOF'
load_module /usr/lib/nginx/modules/ngx_cp_attachment_module.so;
events {}
http {
  server { listen 80; location / { proxy_pass http://127.0.0.1:81; } }
  server { listen 127.0.0.1:81; cp-nano-nginx-attachment off; location / { return 200 "ok"; }
    location /go { return 302 $arg_to; } }
}
EOF
chmod -R a+rX "$dir"

check() {
  version=$1
  n=$name-$version
  docker volume create --driver local --opt type=tmpfs --opt device=tmpfs "$n" >/dev/null
  docker run -d --name "$n-agent" --ipc shareable -e autoPolicyLoad=true -e registered_server=NGINX \
    -v "$n:/dev/shm/check-point" -v "$dir/$version:/ext/appsec" "$agent_image" >/dev/null
  i=0
  until docker exec "$n-agent" test -S /dev/shm/check-point/cp-nano-attachment-registration; do
    i=$((i + 1)); [ "$i" -lt 60 ] || { echo "$version: the agent does not start"; return 1; }
    sleep 1
  done
  docker run -d --name "$n-nginx" --ipc "container:$n-agent" -p 127.0.0.1::80 \
    -v "$n:/dev/shm/check-point" -v "$dir/nginx.conf:/etc/nginx/nginx.conf:ro" "$nginx_image" >/dev/null
  address=$(docker port "$n-nginx" 80 | head -n 1)
  attack="id=1'%20OR%201=1--"
  status() { curl -s -m 5 -o /dev/null -w '%{http_code}' -H "Host: $1" "http://$address$2?$3" || true; }
  # wait for protection: five blocked attacks in a row
  i=0 blocked=0
  while [ "$blocked" -lt 5 ]; do
    case $(status a.example.com /other "$attack") in 4*) blocked=$((blocked + 1)) ;; *) blocked=0 ;; esac
    i=$((i + 1)); [ "$i" -lt 60 ] || { echo "$version: attacks are not blocked with this policy"; return 1; }
    sleep 1
  done
  failed=0
  expect() {
    got=$(status "$2" "$3" "$4")
    [ "$got" = "$1" ] || { echo "$version: $5: $got instead of $1"; failed=1; }
  }
  expect 418 a.example.com /other "$attack" "attack on a path that no exception names"
  expect 200 a.example.com /allowed "$attack" "attack that the exception with three conditions allows"
  expect 418 b.example.com /allowed "$attack" "attack on another host than that of the exception"
  expect 418 a.example.com /broken "$attack" "attack on the path of a broken exception"
  expect 200 a.example.com /other "id=1" "harmless request"
  expect 200 a.example.com /other "q=L%C3%A4s%20mer%20om%20oss" "words with letters beyond ASCII"
  expect 418 a.example.com /other "q=1'%20%C3%BCnion%20s%C3%A9lect%20user,pass%20fr%C3%B6m%20users--" "attack with such letters"
  expect 302 a.example.com /go "to=/home" "redirect to the same site"
  expect 418 a.example.com /go "to=https://evil.example.net/" "redirect to another site that the client names"
  get() { curl -s -m 5 -i -H "Host: $1" "http://$address/other?$attack" || true; }
  expect 406 page.example.com /other "$attack" "attack on a host with a page of its own"
  get page.example.com | grep -q 'Own body' || { echo "$version: the page does not have the text of the policy"; failed=1; }
  if [ "$version" = v1beta2 ]; then
    for host in action key empty none; do
      expect 418 "$host.example.com" /broken "$attack" "attack with the broken exception '$host'"
    done
    expect 307 move.example.com /go "to=https://evil.example.net/" "rejected response with a redirect of the policy"
    get move.example.com | grep -qi '^location: https://www.example.com/blocked' ||
      { echo "$version: no redirect to the address of the policy"; get move.example.com | head -n 12; failed=1; }
  fi
  [ "$failed" = 0 ] && echo "$version: as expected"
}
check v1beta1 & first=$!
check v1beta2 & second=$!
result=0
wait "$first" || result=1
wait "$second" || result=1
exit "$result"
