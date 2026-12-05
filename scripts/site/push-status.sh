#!/bin/sh
# Publish a live chain snapshot, from whichever seat this runs on.
# Run by launchd/systemd on every seat, every 15 s. Silent on failure: a page
# with a stale "updated" age is the correct display for a node that is down, and
# a crash-looping pusher would be worse than a missing update.
#
# It POSTs to the relay (https://b10coin.com/publish), which owns the file and
# refuses a snapshot behind the published one. The old version SSHed into the
# VPS and wrote the website directory directly, which made the page depend on
# one particular machine and put a website key on a laptop.
#
# The snapshot carries a measured block rate. The page used to compute one in
# the browser from successive polls, which meant every reload showed "—" until
# it had seen two different heights, and a reader could not tell "not measured
# yet" from "chain stopped". The pusher already knows the previous height and
# when it was taken, so it measures the rate over that window (15 s by default)
# and the page shows a number on the first render. A null rate is a statement:
# the chain has not moved for more than a minute.
set -eu
API=http://127.0.0.1:8645
STATE="$HOME/b10coin-node/push-rate.state"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

curl -fsS -m 4 "$API/status" -o "$work/status.json" || exit 0

python3 - "$work/status.json" "$STATE" > "$work/chain.json" <<'PY'
import json, os, sys, time, urllib.request

st = json.load(open(sys.argv[1]))
state_path = sys.argv[2]
api = "http://127.0.0.1:8645"
blocks = []
head = int(st.get("height", 0))
for h in range(max(0, head - 7), head + 1):
    try:
        with urllib.request.urlopen(f"{api}/block/{h}", timeout=3) as r:
            b = json.load(r)
        blocks.append({
            "height": b.get("height", h),
            "hash": b.get("hash", ""),
            "parent": b.get("parent", ""),
            "tx_count": b.get("tx_count", 0),
            "timestamp": b.get("timestamp", 0),
        })
    except Exception:
        pass
blocks.sort(key=lambda b: b["height"], reverse=True)

now = int(time.time())
rate = None
try:
    with open(state_path) as f:
        prev = json.load(f)
except Exception:
    prev = None

if prev and isinstance(prev.get("height"), int) and isinstance(prev.get("ts"), int):
    dh = head - prev["height"]
    dt = now - prev["ts"]
    if dh > 0 and dt >= 3:
        inst = dh / dt
        prior = prev.get("rate")
        # The window is one push long, so a raw number is noisy; a light EMA
        # keeps the display from flickering between renders.
        rate = inst if not isinstance(prior, (int, float)) or prior <= 0 else 0.6 * prior + 0.4 * inst
    elif dt < 60 and isinstance(prev.get("rate"), (int, float)):
        # No new measurement to take - a quiet window, or two runs closer
        # together than the window needs - so keep the last rate rather than
        # blanking a number that is still a minute-fresh observation.
        rate = prev["rate"]
    # dh == 0 for longer than a minute, or dh < 0 (replay/reorg): null.

out = dict(st)
out["updated"] = now
out["blocks"] = blocks
out["rate"] = round(rate, 1) if isinstance(rate, (int, float)) and rate > 0 else None
json.dump(out, sys.stdout)

tmp = state_path + ".new"
with open(tmp, "w") as f:
    json.dump({"height": head, "ts": now, "rate": rate}, f)
os.replace(tmp, state_path)
PY

# POST, do not SSH (audit: the page must not depend on one particular machine).
# The relay on the VPS owns the file and applies a MONOTONIC guard: a snapshot
# whose height is below the published one is ignored, so a seat that is
# replaying cannot roll the public page back. The token is the same one this
# seat already uses to reach the relay, read from the file the node reads.
#
# HTTPS rather than the relay's raw port: the token travels in a header, and on
# the raw port it would travel in clear.
TOKEN_FILE=${B10_RELAY_TOKEN_FILE:-$HOME/.config/b10coin/relay.token}
if [ ! -r "$TOKEN_FILE" ]; then
  # No credential means no publish; the page keeps its last snapshot and its
  # age, which is the honest display for "this seat cannot report".
  exit 0
fi
TOKEN=$(tr -d '\r\n' < "$TOKEN_FILE")
: "${PUBLISH_URL:=https://b10coin.com/publish}"

# SIGN the body, do not send the token (the relay's own gate works this way for
# the same reason): the endpoint sits behind a proxy whose origin leg may be
# plain HTTP, and a bearer header would be the secret in the clear on that hop.
# The timestamp bounds replay to the relay's five-minute window.
TS=$(date +%s)
SIG=$(python3 - "$TOKEN" "$TS" "$work/chain.json" <<'PY'
import hashlib, hmac, sys
token, ts, path = sys.argv[1], sys.argv[2], sys.argv[3]
body = open(path, "rb").read()
print(hmac.new(token.encode(), ts.encode() + b"." + body, hashlib.sha256).hexdigest())
PY
)
curl -fsS -m 8 -X POST \
  -H "X-B10-Timestamp: $TS" \
  -H "X-B10-Signature: $SIG" \
  -H "Content-Type: application/json" \
  --data-binary @"$work/chain.json" \
  "$PUBLISH_URL" >/dev/null || exit 0
