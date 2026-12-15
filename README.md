# ICS CTF & OT Incident Response Tabletops

[![ci](https://github.com/sarnikp/ics-ctf-and-tabletops/actions/workflows/ci.yml/badge.svg)](https://github.com/sarnikp/ics-ctf-and-tabletops/actions/workflows/ci.yml)

A training pack for **defenders** of industrial control systems:

- **6 self-contained CTF challenges** in network forensics, PLC logic review and historian forensics
  across Modbus/TCP, DNP3, S7comm and IEC 61131-3 Structured Text. Beginner to intermediate, with
  flags, a local flag checker, full write-ups and solver scripts kept in a separate folder.
- **4 OT incident response tabletop exercises** with timed injects, facilitator prompts, debrief
  questions, templates, and a mapping to **MITRE ATT&CK for ICS**, including a Navigator layer.

Everything is synthetic and lab-only: fictional plants, RFC 1918 addresses, and artifacts generated
by code in this repo. Nothing here scans, connects to or attacks anything.

## Challenges

| # | Challenge | Skill | Level | Pts |
|---|---|---|---|---|
| 01 | [Rogue Write](challenges/01-modbus-rogue-write/) | Find an unauthorised Modbus write in a PCAP | Beginner | 100 |
| 02 | [Who's Knocking on 502?](challenges/02-modbus-recon/) | Reconstruct Modbus recon: SYN sweep, device ID, unit-ID sweep | Beginner | 150 |
| 03 | [Breaker 3 Opened Itself](challenges/03-dnp3-direct-operate/) | Spot a spoofed DNP3 master issuing Direct Operate | Intermediate | 200 |
| 04 | [Line 2 Went Quiet](challenges/04-s7comm-plc-stop/) | Trace an S7comm PLC STOP back to its source | Intermediate | 200 |
| 05 | [Vendor Diagnostic Hook](challenges/05-plc-logic-review/) | Review Structured Text for a backdoored safety interlock | Intermediate | 250 |
| 06 | [The Level Was Fine. Until It Wasn't.](challenges/06-historian-forensics/) | Historian and audit-log forensics on spoofed process values | Intermediate | 300 |

## Tabletop exercises

| # | Exercise | Sector | Core decision |
|---|---|---|---|
| TT01 | [Ransomware at the IT/OT Boundary](tabletops/TT01-ransomware-it-to-ot.md) | Water | Cut the IT/OT link? Run in manual? |
| TT02 | [The Vendor's Remote Session](tabletops/TT02-vendor-remote-access-setpoint.md) | Water | Stop abuse of a trusted remote access path |
| TT03 | [The Safety System Tripped Twice](tabletops/TT03-safety-system-tampering.md) | Gas processing | Restart with a possibly compromised SIS? |
| TT04 | [Lights Out at Substation 7](tabletops/TT04-substation-loss-of-view.md) | Electric distribution | Restore power with SCADA blind and untrusted |

See the [facilitator guide](tabletops/facilitator-guide.md) to run one.

## Quick start

**Play locally (Python 3.10+, Wireshark or tshark):**

```bash
git clone https://github.com/sarnikp/ics-ctf-and-tabletops && cd ics-ctf-and-tabletops
python3 tools/ctf.py list
wireshark challenges/01-modbus-rogue-write/files/rogue_write.pcap
python3 tools/ctf.py check 01 'ICSCTF{...}'
```

**Or use the Docker analyst workstation** (tshark, Python and a web flag checker; solutions are not in the image):

```bash
docker compose up -d --build                     # flag checker on http://127.0.0.1:8080
docker compose run --rm workstation bash         # shell with tshark and the challenge files
  tshark -r challenges/03-dnp3-direct-operate/files/substation_dnp3.pcap -Y "dnp3.al.func != 1"
```

**Running an event?** Copy only `challenges/` (or the Docker image) to players. `challenges/flags.json`
holds salted hashes, not flags. Keep `solutions/` for facilitators.

## Repository layout

```
challenges/       player-facing briefs + artifacts (PCAPs, ST files, CSV, logs), flags.json (hashes)
solutions/        write-ups (spoilers) and solvers/ that recover each flag from the artifacts
generators/       deterministic generator for every artifact (pure Python, no dependencies)
tools/            pcaplib + protocol builders, ctf.py flag checker, attack_ics.py validator
tabletops/        TT01–TT04, facilitator guide, templates, ATT&CK Navigator layer
docker/           analyst workstation image
tests/            CI: reproducible artifacts, solvers ⇒ accepted flags
```

## How it's built and verified

- **Reproducible artifacts.** `generators/build_challenges.py` writes every PCAP and log from a fixed
  seed using a ~150-line dependency-free PCAP/TCP writer (`tools/pcaplib.py`) and small Modbus, DNP3
  and S7comm builders (`tools/protocols.py`). CI fails if a committed artifact drifts from the generator.
- **Real dissectors.** CI runs every PCAP through tshark and fails on malformed frames, so what
  players see in Wireshark is decoded properly (correct TCP/IP checksums, DNP3 link CRCs, TPKT/COTP).
- **Solvable by construction.** Each challenge has a solver in `solutions/solvers/` that derives the
  flag from the artifact; CI checks it against the hash the checker accepts.
- **Current ATT&CK.** `tools/attack_ics.py` validates every technique ID and name against MITRE's
  live ICS STIX bundle (catching revoked IDs such as T0855 → T1692.001) and regenerates the Navigator layer.

To add a challenge: add a builder to the generator, a brief under `challenges/NN-name/`, a solver
and write-up under `solutions/`, then add its salted flag hash to `challenges/flags.json`
(`sha256("ics-ctf-and-tabletops-v1:" + flag)`).

## Use with a live lab

The challenges are self-contained, but the scenarios (Modbus PLCs, HMI, historian) mirror a typical
Docker OT lab such as the companion *ot-lab-in-a-box* project. Facilitators can replay the same
attacks there with their own tooling to produce live captures. Only do that on an isolated lab.

## Safety and ethics

This is defensive training material. Read [SAFETY.md](SAFETY.md). Never point any tooling at
equipment or networks you do not own and have explicit permission to test, and never on a live
process.

## License

[MIT](LICENSE)
