#!/usr/bin/env bash
# Probe Chromium CDP endpoints for unauthenticated control surface.
set -u

for port in 9222 9223 9225 9229; do
  url="http://127.0.0.1:$port/json/version"
  if ! curl -s -m 2 "$url" >/dev/null 2>&1; then
    echo "port $port: closed"
    continue
  fi
  echo "=== port $port ==="
  curl -s -m 2 "$url" | python3 -c '
import json,sys
try:
    d = json.load(sys.stdin)
except Exception as e:
    print("  unparseable:", e); sys.exit()
print("  Browser:", d.get("Browser"))
print("  Protocol:", d.get("Protocol-Version"))
ws = d.get("webSocketDebuggerUrl","")
print("  WS endpoint:", ws)
'
  # list open pages (each is remotely drivable via CDP)
  pages=$(curl -s -m 2 "http://127.0.0.1:$port/json" | python3 -c '
import json,sys
try:
    arr = json.load(sys.stdin)
except Exception:
    arr = []
for t in arr:
    if t.get("type") == "page":
        print("   page:", t.get("title","")[:60], "|", t.get("url","")[:80])
' 2>/dev/null)
  [ -n "$pages" ] && echo "$pages" | head -10
  echo "  note: no auth on CDP; any local process can attach and drive the browser"
done
