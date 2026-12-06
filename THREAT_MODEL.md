# homebox-redteam threat model

## Scope

This repo documents a purple-team assessment of the operator's own
Omarchy Linux desktop. The assessment covers listeners on the box.
Remote-access paths get enumerated too. Agent tooling and local
privilege boundaries round out the scope. Findings map to MITRE
ATT&CK and ship as detection content. All targets are self-owned. No
third-party systems are scanned.

Deliverables are FINDINGS.md plus an ATT&CK mapping. Detection rules
cover auditd and eBPF tracing. Validation notes record running those
detections against the box.

Out of scope are exploiting findings past proof of concept and probing
tailnet peers. Touching any host the operator does not own is also out.

## Assets

- **Data on disk.** Keyrings and tokens under `~/.config` are in
  scope. SSH keys and browser profiles are too.
- **Remote access paths.** wayvnc is one entry. The xrdp-to-VNC chain
  is another. CDP debug ports and opencode serve complete the list.
- **Agent control surfaces.** simctl provides input injection. MCP
  servers and scheduled agent sessions extend the surface.
- **Availability.** The desktop is a daily driver. Validation must not
  break it.

## Trust boundaries

1. **Network to localhost services.** Anything bound to all interfaces
   or reachable over the tailnet is exposed.
2. **Local user to agent tooling.** simctl and discordctl act with
   user privileges. Capctl and MCP servers do too.
3. **Browser debug ports.** CDP endpoints grant full page control,
   including cookies and sessions.
4. **Remote desktop.** The wayvnc and xrdp pair exposes the screen.
   Keyboard and pointer control come with the session. Whoever
   authenticates gets the full session. Weak auth means anyone does.

## Top attack paths

- **CDP debug ports.** Any local process can take full control of the
  matching browser profile through the CDP endpoints. Session cookies
  are readable the same way.
- **opencode serve.** The agent API on port 44900 can drive tool calls
  if it accepts unauthenticated local connections.
- **Remote desktop.** wayvnc plus xrdp forms a remote-control path.
  Credential strength and exposure decide the real risk.
- **Local model APIs.** Ollama on 11434 and 11435 is unauthenticated.
  Any local process can run inference. That is resource abuse more
  than data risk.
- **Policy files as targets.** Guard files such as
  `~/.config/mc-noinput` and the deslop hooks enforce agent policy.
  They are user-owned, so same-UID malware can disable them. That is a
  documented limitation of user-space policy.

## Safety rules

- Never run a test that could lock the operator out of the desktop.
- Remote-access validation happens with the operator present.
- Auth configs get backed up before any change, and changes get
  reverted after validation unless the operator approves keeping them.
- No finding gets "fixed" silently. FINDINGS.md records state, and
  remediation is a separate decision.

## Known limitations

- User-space detections cannot catch a same-UID attacker who disables
  them. The docs say so plainly.
- Findings describe this specific box. Versions and configs drift.
- Validation is best-effort on a live desktop. Some checks run
  read-only by design.

## Validation cases

1. A process connecting to CDP port 9222 must be observable by the
   detection content.
2. Reading `~/.config/devin/config.json` from an unexpected process
   should raise a file-integrity event.
3. Wayvnc auth testing waits for the operator to be present.
4. Every detection ships with the command that proves it fires.
