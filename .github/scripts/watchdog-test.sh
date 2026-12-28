#!/bin/sh
# entry.sh starts the watchdog once, and again after it has stopped. Installers and watchdog are stand-ins.
#   watchdog-test.sh <agent image> [entry.sh to test instead of the one in the image]
set -eu
agent_image=$1
entry=${2:-}

name=wdog-test-$$
dir=$(mktemp -d)
clean() {
  docker rm -f -v "$name" >/dev/null 2>&1 || true
  rm -rf "$dir"
}
trap clean EXIT
trap 'exit 1' INT TERM

mkdir "$dir/installers" "$dir/watchdog"
for service in nano-agent nano-attachment-registration-manager nano-agent-cache nano-service-http-transaction-handler; do
  printf '#!/bin/sh\n' > "$dir/installers/install-cp-$service.sh"
done
# writes down each start; "other" is a process of the same name that is not the watchdog
cat > "$dir/watchdog/cp-nano-watchdog" <<'EOF2'
#!/bin/sh
[ "${1:-}" = other ] || echo $$ >> /tmp/started
while :; do sleep 1; done
EOF2
# bash runs this function in place of the program: for two seconds the child is still a copy of entry.sh
cat > "$dir/slow-start" <<'EOF2'
function /etc/cp/watchdog/cp-nano-watchdog { sleep 2; exec /etc/cp/watchdog/cp-nano-watchdog "$@"; }
EOF2
chmod -R a+rX "$dir"
chmod a+x "$dir"/installers/* "$dir/watchdog/cp-nano-watchdog"
[ -z "$entry" ] || install -m 755 "$entry" "$dir/entry.sh"

docker run -d --rm --init --name "$name" --memory 256m --memory-swap 256m --tmpfs /tmp -e BASH_ENV=/slow-start \
  -v "$dir/installers:/nano-service-installers:ro" -v "$dir/watchdog:/etc/cp/watchdog" -v "$dir/slow-start:/slow-start:ro" \
  ${entry:+-v "$dir/entry.sh:/entry.sh:ro"} "$agent_image" >/dev/null

run() { docker exec -e BASH_ENV= "$name" "$@"; }
# wait until the watchdog has been started $1 times, then two more rounds of the loop in entry.sh
expect_starts() {
  i=0
  until [ "$(run sh -c 'cat /tmp/started 2>/dev/null | wc -l')" -ge "$1" ]; do
    i=$((i + 1))
    [ "$i" -lt 20 ] || { echo "$2: the watchdog is not started"; run ps; exit 1; }
    sleep 1
  done
  sleep 12
  starts=$(run sh -c 'wc -l < /tmp/started')
  [ "$starts" = "$1" ] || { echo "$2: the watchdog was started $starts times instead of $1"; run ps; exit 1; }
  pid=$(run tail -n 1 /tmp/started)
  run kill -0 "$pid" || { echo "$2: the watchdog does not run"; run ps; exit 1; }
}

expect_starts 1 "start"

run touch /tmp/restart_watchdog
expect_starts 2 "restart requested"
! run test -e /tmp/restart_watchdog || { echo "the request to restart is still there"; exit 1; }

# another process of the same name, with a PID that contains the PID of the watchdog
run sh -c 'while :; do
    /etc/cp/watchdog/cp-nano-watchdog other >/dev/null 2>&1 &
    case $! in *'"$pid"'*) exit;; esac
    kill $!
  done'
run kill -9 "$pid"
expect_starts 3 "watchdog killed"

echo "the watchdog is started once, and again after it has stopped"
