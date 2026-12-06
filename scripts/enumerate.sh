#!/usr/bin/env bash
# Attack-surface enumeration for this box. Read-only. Run from repo root:
#   ./scripts/enumerate.sh > findings/surface-$(date +%F).txt
set -u

say() { printf '\n=== %s ===\n' "$1"; }

say "listeners (tcp/udp)"
ss -tlnup 2>/dev/null | awk 'NR==1 || $1 ~ /^(tcp|udp)/' | head -80

say "listening summary by port"
ss -tln 2>/dev/null | awk 'NR>1 {split($4,a,":"); print a[length(a)]}' | sort -n | uniq -c | sort -rn | head -30

say "remote-access services"
systemctl --user list-units --type=service --state=running 2>/dev/null | \
  grep -Ei 'vnc|rdp|x11vnc|wayvnc|sunshine|rustdesk|chrome|remote' || true
systemctl list-units --type=service --state=running 2>/dev/null | \
  grep -Ei 'vnc|rdp|xrdp|ssh|tailscale|zerotier|nomachine' || true

say "tailnet"
command -v tailscale >/dev/null && tailscale status 2>/dev/null | head -20 || echo "tailscale not found"

say "cdp debug ports"
for p in 9222 9223 9225 9229; do
  if curl -s -m 2 "http://127.0.0.1:$p/json/version" >/dev/null 2>&1; then
    echo "port $p: CDP OPEN"
    curl -s -m 2 "http://127.0.0.1:$p/json/version" | head -5
  else
    echo "port $p: closed"
  fi
done

say "agent / editor infra ports"
for p in 44900 11434 11435 8317; do
  if (echo > /dev/tcp/127.0.0.1/$p) 2>/dev/null; then
    echo "port $p: OPEN"
  fi
done

say "privileged + setuid binaries (top 40 by recency)"
find /usr/bin /usr/local/bin /bin /sbin /usr/sbin -perm -4000 -type f 2>/dev/null | head -40

say "agent config dirs present"
for d in ~/.config/devin ~/.config/opencode ~/.claude ~/.config/gh ~/.aws ~/.ssh; do
  [ -d "$d" ] && echo "$d: present ($(find "$d" -maxdepth 1 -type f | wc -l) files)"
done

say "world-writable dirs in PATH"
echo "$PATH" | tr ':' '\n' | while read -r d; do
  [ -d "$d" ] && [ -perm -0002 "$d" ] && echo "world-writable PATH dir: $d"
done

say "kernel + uptime"
uname -a
uptime
