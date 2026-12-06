# homebox-redteam

Purple-team assessment of the operator's own Omarchy Linux desktop.
The work enumerates listeners and remote-access paths. Agent tooling
and privilege boundaries are covered too. Findings map to MITRE ATT&CK.
Detection rules and validation notes ship with each finding.

All targets are self-owned. See THREAT_MODEL.md for scope and attacker
model.

## Status

Early. Enumeration scripts and the findings template are in place.
Detection rules and the ATT&CK mapping are being filled in from live
results.

## Layout

```tree
scripts/
  enumerate.sh listeners, services, and exposed ports snapshot
  cdp-check.sh which debug ports answer and what they expose
detections/
  auditd.rules exec and file-watch rules for sensitive paths
  execsnoop.md eBPF tracepoint notes for connect() and execve
findings/
  FINDINGS.md per-finding writeup with ATT&CK IDs
  ATTACK_MAP.md finding-to-technique table
```

## Usage

```bash
scripts/enumerate.sh > findings/snapshot-$(date +%F).txt
scripts/cdp-check.sh
sudo auditctl -f findings/audit.log -R detections/auditd.rules
```

## Findings format

Each finding records the asset and the exposure. It also records the
ATT&CK technique ID and the detection that covers it. The validation
command that proves the detection fires is included too.
