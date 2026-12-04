#!/bin/sh
# Render the relay's latest stats line as relay.json for the public page.
# Runs from cron once a minute on the relay host. Silent when the relay has not
# logged yet: the page then keeps showing the previous snapshot and its age.
#
# 2026-12-04: the file now also states whether the relay is carrying MORE
# CONNECTIONS THAN THE COMMITTEE HAS SEATS. That is the cheapest possible
# duplicate-seat detector, and it is the tell this incident ran on for three
# days without anyone reading it: `conns=4` on a three-seat network meant one
# seat index was being served by two processes on two machines, and every
# diagnostic taken on either of them described a machine that was not the
# committee. A 4th connection is not suspicious traffic; it is a topology bug.
set -eu
DIR=/usr/share/nginx/b10coin.com/html/live
COMMITTEE=${B10_COMMITTEE_SIZE:-3}
line=$(/usr/bin/sudo -n /usr/bin/journalctl -u b10coin-relay -n 500 --no-pager 2>/dev/null \
  | /usr/bin/grep 'stats:' | /usr/bin/tail -1) || exit 0
[ -n "$line" ] || exit 0
printf '%s' "$line" | /usr/bin/python3 -c '
import json, re, sys, time
s = sys.stdin.read()
out = {k: int(v) for k, v in re.findall(r"(\w+)=([0-9]+)", s)}
out["updated"] = int(time.time())
committee = int(sys.argv[1])
out["committee"] = committee
# `live` is the count of connections that passed the gate; fall back to conns
# when an older relay does not emit it.
live = out.get("live", out.get("conns", 0))
out["over_committee"] = 1 if live > committee else 0
if out["over_committee"]:
    sys.stderr.write("relay.json: live=%d exceeds the committee size %d - more than one node per seat?\n" % (live, committee))
json.dump(out, sys.stdout)
' "$COMMITTEE" > "$DIR/relay.json.new" && mv "$DIR/relay.json.new" "$DIR/relay.json"
