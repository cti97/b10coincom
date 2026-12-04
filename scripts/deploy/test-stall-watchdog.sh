#!/bin/sh
# test-stall-watchdog.sh - the watchdog's decisions, without a node.
#
# Every case below is a /status answer and a stall clock, and what the watchdog
# must do about it. The committee-awareness rule (audit 2026-11-30, F-6) is the
# part that can only be tested this way: reproducing "one seat absent, two
# healthy and level" on a real three-machine committee is not something a test
# suite can arrange.
#
# Run: sh scripts/deploy/test-stall-watchdog.sh
set -u

HERE=$(cd "$(dirname "$0")" 2>/dev/null && pwd || pwd)
SCRIPT="$HERE/stall-watchdog.sh"
[ -f "$SCRIPT" ] || { echo "test: $SCRIPT not found" >&2; exit 1; }

pass=0
fail=0

# run_case NAME STATUS_JSON STALLED_SECONDS EXPECTED_EXIT EXPECTED_LOG_SUBSTRING
# Installs a fake curl that prints STATUS_JSON, seeds the state file so the node
# has been at height 100 for STALLED seconds, and runs the watchdog dry.
run_case() {
  name=$1; json=$2; stalled=$3; want_exit=$4; want_log=$5
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/wdtest.XXXXXX")
  mkdir -p "$tmp/bin"
  printf '%s' "$json" >"$tmp/status.json"
  cat >"$tmp/bin/curl" <<EOF
#!/bin/sh
cat "$tmp/status.json"
EOF
  chmod +x "$tmp/bin/curl"
  now=$(date +%s)
  since=$((now - stalled))
  printf '100\n%s\n0\n\n' "$since" >"$tmp/stall-watchdog.state"

  PATH="$tmp/bin:$PATH" sh "$SCRIPT" --dir "$tmp" --dry-run \
    --max-stall 10 --hard-stall 20 --f2-stall 10 >/dev/null 2>&1
  got_exit=$?
  got_log=$(cat "$tmp/stall-watchdog.log" 2>/dev/null || true)

  ok=1
  [ "$got_exit" -eq "$want_exit" ] || ok=0
  case "$got_log" in *"$want_log"*) ;; *) ok=0 ;; esac
  if [ "$ok" -eq 1 ]; then
    pass=$((pass + 1)); printf 'ok   %s\n' "$name"
  else
    fail=$((fail + 1))
    printf 'FAIL %s\n     exit %s (want %s)\n     log: %s\n     want log to contain: %s\n' \
      "$name" "$got_exit" "$want_exit" "$(printf '%s' "$got_log" | tr '\n' '|')" "$want_log"
  fi
  rm -rf "$tmp"
}

# --- the four shapes -------------------------------------------------------

# A seat behind its peers is the stuck one: restart at the ordinary threshold.
run_case "behind: restarts at max-stall" \
  '{"height":100,"consensus":{"height":100,"round":3,"step":"prevote","peers":[{"seat":0,"height":250},{"seat":1,"height":260}]}}' \
  12 10 "this seat is behind"

# Peers level, only just past max-stall: the committee is split in a way the
# round ladder is still closing. Do NOT restart a healthy seat.
run_case "level: waits past max-stall" \
  '{"height":100,"consensus":{"height":100,"round":3,"step":"prevote","peers":[{"seat":0,"height":100},{"seat":1,"height":100}]}}' \
  12 0 "peers are level at 100"

# Peers level and the hard threshold passed: the committee is stuck together,
# and a coordinated-in-effect restart is the only thing left.
run_case "level: restarts at hard-stall" \
  '{"height":100,"consensus":{"height":100,"round":30,"step":"propose","peers":[{"seat":0,"height":100},{"seat":1,"height":100}]}}' \
  25 10 "peers are level at 100"

# The F-2 split, learned on 2026-12-04: level peers, NO lock, climbing round.
# This is the shape that stood for three hours and closed in three minutes once
# a seat re-entered at round 0 - so it gets 10 minutes, not 30.
run_case "F-2 split: restarts at f2-stall" \
  '{"height":100,"consensus":{"height":100,"round":300,"step":"propose","peers":[{"seat":0,"height":100},{"seat":1,"height":100}]}}' \
  12 10 "round ladders have diverged"

# ...but a seat that HOLDS a lock keeps the hard threshold: restarting a locked
# seat is the one thing that can turn a stall into the F-3 wedge.
run_case "level with a lock: keeps the hard threshold" \
  '{"height":100,"consensus":{"height":100,"round":300,"step":"precommit","lock":{"height":100,"round":299,"block":"c08363b5"},"peers":[{"seat":0,"height":100},{"seat":1,"height":100}]}}' \
  12 0 "peers are level at 100"

# Hearing nobody is a link wedge, not a healthy seat: wait for the hard
# threshold, then re-dial.
run_case "alone: waits at max-stall" \
  '{"height":100,"consensus":{"height":100,"round":3,"step":"prevote","peers":[]}}' \
  12 0 "hears no peers"
run_case "alone: restarts at hard-stall" \
  '{"height":100,"consensus":{"height":100,"round":3,"step":"prevote","peers":[]}}' \
  25 10 "hears no peers"

# A node that runs no consensus (or a release before v0.1.11) has no peers
# key at all: it must read as "alone", never as "level".
run_case "no consensus block reads as alone" \
  '{"height":100}' \
  25 10 "hears no peers"

# A wedged lock shows up in the peers list as absent, and a lock that is held
# while peers are level is the F-3 shape - the line the operator needs must
# name the lock, and the decision must still be "level -> hard threshold".
run_case "level with a lock: waits at max-stall" \
  '{"height":100,"consensus":{"height":100,"round":3,"step":"precommit","lock":{"height":100,"round":2,"block":"c08363b5"},"peers":[{"seat":0,"height":100}]}}' \
  12 0 "peers are level at 100"

# --- the decisions that must never change --------------------------------

# RPC down: the supervisor owns that, the watchdog must not touch it.
tmp=$(mktemp -d "${TMPDIR:-/tmp}/wdtest.XXXXXX")
mkdir -p "$tmp/bin"
printf '#!/bin/sh\nexit 7\n' >"$tmp/bin/curl"; chmod +x "$tmp/bin/curl"
PATH="$tmp/bin:$PATH" sh "$SCRIPT" --dir "$tmp" --dry-run >/dev/null 2>&1
got=$?
if [ "$got" -eq 0 ] && grep -q "rpc unreachable" "$tmp/stall-watchdog.log" 2>/dev/null; then
  pass=$((pass + 1)); printf 'ok   %s\n' "rpc down: leaves the node alone"
else
  fail=$((fail + 1)); printf 'FAIL %s (exit %s)\n' "rpc down: leaves the node alone" "$got"
fi
rm -rf "$tmp"

# A moving chain is never a stall.
run_case "height moving: no action" \
  '{"height":101,"consensus":{"height":101,"round":0,"step":"propose","peers":[{"seat":0,"height":101}]}}' \
  12 0 ""

printf '\n%s passed, %s failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
