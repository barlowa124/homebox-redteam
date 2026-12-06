# homebox-redteam findings

Purple-team writeup of this machine. Scope is self-owned infrastructure
only. Enumeration ran on 2026-12-05 against the live box. Raw captures
live in `findings/surface-2026-12-05.txt` and `findings/cdp-2026-12-05.txt`.

## Method

- `scripts/enumerate.sh` collects listeners and services. It also
  inventories tailnet peers and debug ports. Setuid binaries and agent
  config dirs round out the sweep.
- `scripts/cdp-check.sh` probes Chromium debug ports and lists pages.
- Findings map to MITRE ATT&CK Enterprise. Technique IDs are best-fit
  approximations.

## Exposure summary

Loopback-only services stay off the LAN but remain reachable by any
local process. The 0.0.0.0 listeners are reachable from the LAN and,
where the tailnet overlaps, from tailnet peers.

### Bound to all interfaces

| Port | Process | Notes |
|------|---------|-------|
| 22 | sshd | password and key auth surface |
| 111 | rpcbind | RPC endpoint mapper |
| 2049 | nfsd | NFS exports, check export list |
| 6767 | Paseo Daemon | remote agent control for the phone app |
| 8002 | uvicorn | unidentified web service |
| 8123 | python3 | unidentified service |

### Bound to tailnet address only

| Port | Process | Notes |
|------|---------|-------|
| 5900 | wayvnc | VNC desktop over tailnet |
| 8766 | python3 | unidentified service |

### Bound to loopback

| Port | Process | Notes |
|------|---------|-------|
| 9222 | chromium | CDP, main browser, logged-in sessions |
| 9223 | chromium | CDP, job-watch browser |
| 9225 | chromium | CDP, third browser instance |
| 9224 | ssh | two forwarded tunnels |
| 44900 | opencode | agent serve API |
| 11434 | ollama | GPU inference |
| 11435 | ollama | CPU inference |
| 5037 | adb | Android debug bridge |
| 631 | cupsd | print service |
| 5902, 5903 | wayvnc | xrdp loopback backends |

## Findings

### F1. Unauthenticated CDP on three browsers

Severity: high. All three Chromium debug ports answer `/json` with
no auth. Any local process can attach over the WebSocket and drive the
page. It can read the DOM and pull cookies through
`Network.getAllCookies`. It can also run JS through `Runtime.evaluate`
and post as the user. Port 9222 holds live sessions for Google Calendar
and Newegg. Stripe Express and Ally sessions are open. A Discord login
page and two Vercel OAuth authorize pages round out the tabs. Port 9223
holds LinkedIn and Wellfound job sessions.

Attack path: any local code execution attaches to CDP and rides
existing cookies. A malicious npm package or hostile mod tool reaches
the same result. No phishing or credential theft needed. OAuth
authorize pages left open are one click from account linking.

ATT&CK: T1552.001 (credentials in browser profile via CDP),
T1185 (browser session abuse), T1059 (scripting through Runtime.evaluate).

Detection: `scripts/cdp-check.sh` run on a schedule. Alert when a CDP
port answers from a non-browser process tree. Auditd execve rules in
`detections/auditd.rules` give the process ancestry for triage.

### F2. Paseo daemon on 0.0.0.0:6767

Severity: high pending auth check. The Paseo service binds all
interfaces while providing phone-driven agent control. If the API
lacks auth or uses a weak pairing token, any LAN host gets remote
agent execution on this box. Even with auth, the listener widens the
perimeter beyond tailnet intent.

ATT&CK: T1219 (remote access software), T1190 (exploit public-facing
app) if unauthenticated, T1059 for the agent actions it brokers.

Detection: confirm bind address and auth in the Paseo config. If
LAN exposure is unintended, bind to the tailnet address only. Alert
on new connections to 6767 via `ss` diff or auditd socket rules.

### F3. NFS and rpcbind exposed to LAN

Severity: medium. Ports 111 and 2049 listen on 0.0.0.0 and [::].
Check `/etc/exports` for world-readable or writable exports. NFSv3
plus rpcbind is a classic LAN foothold. Attackers get showmount
enumeration and misconfiguration checks like no_root_squash and
missing privileged-port enforcement.

ATT&CK: T1021 covers remote services. T1110.003 covers password
spraying against exported services. T1552.005 covers credential
exposure when keys sit on exports.

Detection: `exportfs -v` diff against baseline. Alert on new exports.
Restrict to tailnet or localhost if the share is not needed on LAN.

### F4. SSH on all interfaces

Severity: low-medium. Port 22 is expected on a dev box. Residual risk
is credential attacks and any future CVE in the daemon. Two SSH
forwarded tunnels also hold ports 9224 on loopback.

ATT&CK: T1021.004 (SSH), T1110.001 (password guessing), T1021.001
adjacent via forwarded ports if an SSH session is hijacked.

Detection: auditd execve plus `auth.log` monitoring for repeated
failures. Consider `AllowUsers` and key-only auth review.

### F5. Unidentified 0.0.0.0 web services

Severity: medium. Uvicorn on 8002 and python3 on 8123 bind all
interfaces with no identified owner in `ss`. Each is a LAN-reachable
HTTP or socket surface of unknown provenance.

ATT&CK: T1190 if exploitable, T1505.003 (web shell) if compromised.

Detection: identify the owning units (`systemctl status <pid>`,
`ls -l /proc/<pid>/cwd`), then scope binds to loopback or tailnet.
Add both ports to the `ss` baseline diff.

### F6. Agent config and credential stores readable

Severity: medium. Any local process running as the user reads agent
memory and MCP configs. OAuth tokens and SSH keys sit in the same
reach. F1 converts directly into credential theft through CDP without
touching disk.

ATT&CK: T1552.001, T1005 (local data), T1555 (credentials from
password stores) for keychain-adjacent material.

Detection: auditd watches in `detections/auditd.rules` cover the
config dirs. File-access auditing (fanotify or auditd `-w` on the
dirs) would catch bulk reads. Current rules catch writes only.

### F7. Wayvnc and xrdp remote desktop

Severity: low. Wayvnc binds the tailnet address on 5900. Two
loopback backends feed xrdp sessions. Remote desktop is the intended
perimeter but inherits tailnet device trust. A compromised tailnet
peer or stolen device reaches a full desktop session.

ATT&CK: T1021.005 (VNC), T1110.001 against the VNC password if weak,
T1550 (use of alternate auth material) for session hijack.

Detection: wayvnc auth log review. Alert on connections from new
tailnet peers. `tailscale status` diff catches peer changes.

### F8. Local AI and debug services

Severity: low. Loopback-only services include Ollama and opencode
serve. The adb bridge and CUPS join them. Risk is lateral. Local code
execution reaches model inference and the agent API without network
traversal. The adb bridge is equally exposed.

ATT&CK: T1496 (resource hijacking for inference), T1059 for the
opencode API, T1204 for adb if a device is attached.

Detection: treat loopback services as inside the TCB. The execve
audit stream plus `agent_exec` keying attributes callers.

## Detection coverage

`detections/auditd.rules` implements:

- execve logging for all processes (`agent_exec` key).
- write watches on agent configs, `.ssh`, `.aws`, `~/.config/gh`,
  `~/.gnupg`, `~/.git-credentials`, sudoers, and PATH directories.
- user bin directory watch for new helper scripts.

Gaps to close:

- No file-read auditing on credential stores (writes only today).
- Directory watches do not cover in-place writes to existing files.
  Those need per-file watches or an integrity tool such as AIDE.
- No network-listener diff. Run `scripts/enumerate.sh` on a cron and
  diff the port summary.
- CDP exposure has no preventive control. Consider
  `--remote-debugging-port` only when needed, or a localhost proxy
  that requires a token.

## Priority order

1. F2: verify Paseo auth and rebind to tailnet if unneeded on LAN.
2. F1: close or token-gate CDP when not driving the browser. The
   OAuth pages on 9222 are live account-linking surface.
3. F5: identify uvicorn:8002 and python:8123, then rebind.
4. F3: confirm NFS export scope. Restrict to tailnet if possible.
5. F6-F8: hardening backlog, auditd rules already drafted.
