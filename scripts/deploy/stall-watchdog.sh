#!/bin/sh
# stall-watchdog.sh - restart this validator when it is wedged at one height.
#
# Why this exists
# ---------------
# A round divergence (seats sitting in different rounds at the same height)
# cannot commit, and the round ladder's tail is minutes to effectively never
# (catching up from round r needs ~r*base + step*r^2/2). The documented
# recovery is: stop the seat, delete `rounds.log` (liveness state ONLY), start
# it again - the seat re-enters at round 0 and the committee converges in
# seconds. On 2026-11-27 that had to be done by hand on three machines, after
# a laptop restart removed a seat for two hours and the chain stopped.
#
# This script makes that recovery automatic and local: each host watches its
# own node and heals itself. No cross-host coordination is needed because a
# restart at round 0 is exactly the state the committee converges from.
#
# Safety
# ------
# * `locks.log` is NEVER touched - it is the double-vote safety record.
# * `rounds.log` is moved aside, not deleted, so the evidence survives.
# * A cooldown stops it from thrashing a chain that is merely slow.
# * If the RPC is unreachable the node is left alone: a dead RPC is a dead
#   process (or a starting one), and the supervisor's job is to restart that,
#   not this script's.
#
# Committee awareness (audit 2026-11-30, F-6)
# -------------------------------------------------
# A local watchdog that restarts on "my height has not moved" restarts HEALTHY
# seats too: when one seat is absent, the other two sit level and stalled, and
# restarting them into round 0 is measurably SLOWER than leaving them alone
# (the audit measured 104 s against 90 s). So the threshold now depends on what
# this node's /status says about its peers:
#
#   this seat is BEHIND a peer     -> restart at --max-stall: it is the stuck one
#   this seat hears NO peers       -> restart at --hard-stall: a relay link can
#                                     wedge silently ("no frame received for
#                                     1m1s"), and only a restart re-dials it
#   peers are LEVEL with this seat -> restart at --hard-stall, once the whole
#                                     committee has been stuck together long
#                                     enough that the round ladder has clearly
#                                     not closed it
#
# ...with one refinement learned on 2026-12-04 (post-mortem §6, RC4). A level
# committee whose seat holds NO LOCK and whose round is climbing is the F-2
# round split: nobody is missing, nobody is locked on a competing block, and the
# ladders simply diverge. That shape does not close by itself - the committee
# stood at one height for three hours - but it closes in under three minutes
# once a seat re-enters at round 0, so it does not deserve the full 30-minute
# wait. It gets --f2-stall (10 min). A seat that HOLDS a lock keeps the hard
# threshold: restarting a locked seat is the one thing that can turn a stall
# into the F-3 wedge.
#
# Usage
#   stall-watchdog.sh [--dry-run] [--max-stall N] [--hard-stall N] [--cooldown N] [--rpc URL] [--dir DIR]
#
#   --max-stall N   seconds at one height before acting   (default 900 = 15 min)
#   --hard-stall N  seconds when the seat is NOT behind   (default 1800 = 30 min)
#   --f2-stall N    seconds when the peers are level, no lock is held and the
#                   round is climbing - the F-2 split (default 600 = 10 min)
#   --cooldown N    minimum seconds between restarts      (default 1800 = 30 min)
#   --rpc URL       node RPC                              (default http://127.0.0.1:8645)
#   --dir DIR       node data dir                         (default /var/lib/b10coin, or
#                                                          ~/b10coin-node on macOS)
#   --dry-run       report what it would do, change nothing
#
# Exit codes: 0 nothing to do, 10 the node was restarted, 1 usage/IO error.

set -u

MAX_STALL=900
HARD_STALL=1800
F2_STALL=600
COOLDOWN=1800
RPC="http://127.0.0.1:8645"
DRY_RUN=0
case "$(uname -s)" in
  Darwin) DIR="$HOME/b10coin-node"; SUPERVISOR="launchd"; LABEL="com.b10coin.node" ;;
  *)      DIR="/var/lib/b10coin";  SUPERVISOR="systemd"; UNIT="b10coin" ;;
esac

while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run)   DRY_RUN=1 ;;
    --max-stall) MAX_STALL="$2"; shift ;;
    --hard-stall) HARD_STALL="$2"; shift ;;
    --f2-stall)   F2_STALL="$2"; shift ;;
    --cooldown)  COOLDOWN="$2"; shift ;;
    --rpc)       RPC="$2"; shift ;;
    --dir)       DIR="$2"; shift ;;
    *) echo "stall-watchdog: unknown argument $1" >&2; exit 1 ;;
  esac
  shift
done

STATE="$DIR/stall-watchdog.state"
LOG="$DIR/stall-watchdog.log"

log() { printf '%s %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >>"$LOG"; }

body=""

status_height() {
  # /status is JSON and this needs the FIRST "height", which is the chain's own
  # (statusResponse puts height right after chain_id). No jq on a default Pi,
  # so grep -o and take the first match.
  #
  # It used to be a greedy sed, which was correct only while /status had one
  # height in it. v0.1.11's consensus block adds one per peer - so the greedy
  # match returned a PEER's height as this node's, and every comparison this
  # script makes ("am I behind? is the chain moving at all?") would have been
  # against a number from a different machine. scripts/deploy/
  # test-stall-watchdog.sh's "behind" case exists to pin the first match.
  body=$(curl -s -m 5 "$RPC/status" 2>/dev/null) || return 1
  [ -n "$body" ] || return 1
  printf '%s' "$body" | grep -o '"height"[[:space:]]*:[[:space:]]*[0-9][0-9]*' | head -1 | sed 's/.*[^0-9]\([0-9][0-9]*\)$/\1/'
}

status_peers() {
  # The peers fragment of /status's consensus block: "seat":N,"height":H pairs.
  # Absent on a node that is not a seat (and on every release before v0.1.11),
  # which reads as "hears no peers" - the safe direction, because it only ever
  # makes the watchdog wait longer.
  body=$(curl -s -m 5 "$RPC/status" 2>/dev/null) || return 1
  [ -n "$body" ] || return 1
  printf '%s' "$body" | sed -n 's/.*"peers"[[:space:]]*:[[:space:]]*\[\([^]]*\)\].*/\1/p' | tail -1
}

now=$(date +%s)
h=$(status_height) || { log "rpc unreachable at $RPC; leaving the node to its supervisor"; exit 0; }
[ -n "${h:-}" ] || { log "rpc answered without a height; leaving the node alone"; exit 0; }

prev_h=""; prev_since="$now"; last_restart=0; note=""
if [ -f "$STATE" ]; then
  prev_h=$(sed -n '1p' "$STATE")
  prev_since=$(sed -n '2p' "$STATE")
  last_restart=$(sed -n '3p' "$STATE")
  note=$(sed -n '4p' "$STATE")
fi
case "$prev_h" in ''|*[!0-9]*) prev_h=$h ;; esac
case "$prev_since" in ''|*[!0-9]*) prev_since=$now ;; esac
case "$last_restart" in ''|*[!0-9]*) last_restart=0 ;; esac

if [ "$h" != "$prev_h" ]; then
  # The chain moved: reset the stall clock and say so if we were timing one.
  if [ "$prev_h" != "" ] && [ "$((now - prev_since))" -ge 120 ]; then
    log "height moved $prev_h -> $h after $((now - prev_since))s"
  fi
  [ "$DRY_RUN" -eq 1 ] || printf '%s\n%s\n%s\n%s\n' "$h" "$now" "$last_restart" "" >"$STATE"
  exit 0
fi

stalled=$((now - prev_since))
if [ "$stalled" -lt "$MAX_STALL" ]; then
  [ "$DRY_RUN" -eq 1 ] || printf '%s\n%s\n%s\n%s\n' "$h" "$prev_since" "$last_restart" "$note" >"$STATE"
  exit 0
fi

# Committee awareness, asked at the moment of decision rather than stored: the
# answer changes while a stall runs, and a stale one would restart exactly the
# seat this rule exists to protect.
peers=$(status_peers) || peers=""
peer_count=$(printf '%s' "$peers" | tr ',' '\n' | grep -c '"seat"')
peer_max=$(printf '%s' "$peers" | tr ',' '\n' | sed -n 's/.*"height"[[:space:]]*:[[:space:]]*\([0-9][0-9]*\).*/\1/p' | sort -n | tail -1)
case "${peer_count:-}" in ''|*[!0-9]*) peer_count=0 ;; esac
case "${peer_max:-}" in ''|*[!0-9]*) peer_max=0 ;; esac

# The F-2 split: peers level, NO lock held, and the round ladder climbing.
# Fetched here rather than reused from status_height(): that runs inside $(...),
# i.e. in a subshell, so any variable it sets is gone by the time this line
# runs - a lesson this script learned the hard way, twice.
body=$(curl -s -m 5 "$RPC/status" 2>/dev/null) || body=""
round=$(printf '%s' "$body" | grep -o '"round"[[:space:]]*:[[:space:]]*[0-9][0-9]*' | head -1 | sed 's/[^0-9]//g')
# grep -c prints a count even when nothing matches (and still exits 1), so the
# "|| echo 0" that looks natural here would produce "0\n0" and break every
# numeric test below it.
lock=$(printf '%s' "$body" | grep -c '"block"[[:space:]]*:[[:space:]]*"[0-9a-f]' 2>/dev/null)
case "${lock:-}" in ''|*[!0-9]*) lock=0 ;; esac
case "${round:-}" in ''|*[!0-9]*) round="" ;; esac

if [ "$peer_max" -gt "$h" ]; then
  need=$MAX_STALL
  why="this seat is behind: a peer is at height $peer_max, this node at $h"
elif [ "$peer_count" -eq 0 ]; then
  need=$HARD_STALL
  why="this seat hears no peers at all"
elif [ "$lock" -eq 0 ] && [ -n "$round" ] && [ "$round" -gt 20 ]; then
  need=$F2_STALL
  why="peers are level at $h, no lock is held and the round is $round: the round ladders have diverged (F-2)"
else
  need=$HARD_STALL
  why="peers are level at $h, so the committee is stuck together (a restart of a healthy seat re-pays the round ladder)"
fi

if [ "$stalled" -lt "$need" ]; then
  # One line per decision, not one per 60 s check: a stall that waits out the
  # hard threshold is half an hour of ticks, and thirty copies of the same
  # sentence bury the line that matters.
  if [ "${note:-}" != "$why" ]; then
    log "stalled ${stalled}s at height $h: $why - not restarting before ${need}s"
    note="$why"
  fi
  [ "$DRY_RUN" -eq 1 ] || printf '%s\n%s\n%s\n%s\n' "$h" "$prev_since" "$last_restart" "$note" >"$STATE"
  exit 0
fi

if [ "$last_restart" -ne 0 ] && [ "$((now - last_restart))" -lt "$COOLDOWN" ]; then
  log "stalled ${stalled}s at height $h ($why), but the last restart was $((now - last_restart))s ago (cooldown ${COOLDOWN}s); waiting"
  exit 0
fi

log "stalled ${stalled}s at height $h ($why); restarting with rounds.log set aside"
if [ "$DRY_RUN" -eq 1 ]; then
  log "dry-run: would stop the node, move $DIR/rounds.log aside and start it again"
  exit 10
fi

stamp=$(date +%s)
if [ -f "$DIR/rounds.log" ]; then
  mv "$DIR/rounds.log" "$DIR/rounds.log.stall-$stamp" && log "rounds.log -> rounds.log.stall-$stamp"
fi

if [ "$SUPERVISOR" = "launchd" ]; then
  # bootout stops it without KeepAlive fighting back; bootstrap starts it again.
  launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null
  sleep 2
  launchctl bootstrap "gui/$(id -u)" "$HOME/Library/LaunchAgents/$LABEL.plist" || { log "bootstrap failed"; exit 1; }
else
  systemctl stop "$UNIT" || { log "systemctl stop failed"; exit 1; }
  sleep 2
  systemctl start "$UNIT" || { log "systemctl start failed"; exit 1; }
fi

printf '%s\n%s\n%s\n%s\n' "$h" "$now" "$now" "" >"$STATE"
log "restarted; next check will see whether the committee converges"
exit 10
