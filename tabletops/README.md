# OT incident response tabletop exercises

Four discussion-based exercises for OT/ICS incident response teams. Each one has a scenario,
timed injects, facilitator prompts, debrief questions and a mapping to
[MITRE ATT&CK for ICS](https://attack.mitre.org/matrices/ics/). All organisations are fictional.

| # | Exercise | Sector | Length | Level | Core decision |
|---|---|---|---|---|---|
| TT01 | [Ransomware at the IT/OT Boundary](TT01-ransomware-it-to-ot.md) | Water | 2.5–3 h | Foundational | Cut the IT/OT link? Run manual? |
| TT02 | [The Vendor's Remote Session](TT02-vendor-remote-access-setpoint.md) | Water | 2 h | Foundational–intermediate | Stop a trusted access path being abused |
| TT03 | [The Safety System Tripped Twice](TT03-safety-system-tampering.md) | Gas processing | 3 h | Intermediate–advanced | Restart with a possibly compromised SIS? |
| TT04 | [Lights Out at Substation 7](TT04-substation-loss-of-view.md) | Electric distribution | 2.5 h | Intermediate | Restore power with SCADA blind and untrusted |

**Start here:** [Facilitator guide](facilitator-guide.md)

**Templates:** [inject card](templates/inject-card.md) · [participant evaluation](templates/participant-evaluation.md) ·
[after-action report](templates/after-action-report.md)

**Coverage:** [`navigator/ics-ctf-and-tabletops-layer.json`](navigator/ics-ctf-and-tabletops-layer.json). Open it in
[ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) (*Open Existing Layer → Upload from local*) to see which
techniques the tabletops and CTF challenges exercise. CI regenerates and validates it against MITRE's current STIX data.

## Combining with the CTF

TT02, TT03 and TT04 each pair with a CTF challenge. Hand the challenge artifact to the technical
participants as an inject ("here is the capture from the SPAN port") while the rest of the room
keeps working the business decisions. It is a good way to show executives how long analysis takes.
