# TT03 · The Safety System Tripped Twice

| | |
|---|---|
| **Sector** | Chemical / oil and gas processing (fictional: Northfield Gas Processing) |
| **Duration** | 3 hours (4 modules) |
| **Level** | Intermediate–advanced. Needs process safety and OT engineering in the room |
| **Primary question** | When the safety instrumented system behaves strangely, how fast do we suspect an attacker, and who decides whether the plant keeps running? |
| **Inspired by** | Public analyses of the 2017 TRITON/TRISIS attack on a safety instrumented system |
| **Pairs with CTF** | [Challenge 05 · Vendor Diagnostic Hook](../challenges/05-plc-logic-review/) |

## Objectives

1. Bring process safety, operations and cyber security into one decision process when the SIS misbehaves.
2. Test the policy for running a plant when the integrity of the SIS is in doubt.
3. Exercise forensic acquisition on controllers and engineering workstations without making things worse.
4. Evaluate SIS key-switch, network and change management practices.

## Participants

Operations manager (decision owner) · Process safety engineer · SIS / instrument engineer ·
OT security lead · Control room supervisor · HSE manager · SIS vendor support (role-played) ·
Executive on call. Optional: corporate legal, insurer.

## Setting

Northfield's gas plant has a BPCS (DCS) and a separate SIS from a different vendor. The SIS
engineering workstation sits on the same network segment as the DCS engineering stations for
"convenience". The SIS controller's physical key switch has been left in **PROGRAM** since a
turnaround eight months ago.

## Inject timeline

| # | Time | Inject | Delivered to | ATT&CK for ICS |
|---|---|---|---|---|
| 1 | Sat 02:10 | Unexpected SIS trip on Train 2; plant shuts down safely. Diagnostics show a controller fault, not a process cause. | Control room, SIS engineer | T0816 Device Restart/Shutdown |
| 2 | Sat 09:00 | Vendor support suggests a firmware glitch. Train 2 is restarted Sunday afternoon. | Ops manager, SIS engineer | — |
| 3 | Mon 22:40 | **Second** SIS trip, same controller, same fault type. | Control room | T0816 |
| 4 | Tue 08:30 | SIS engineer finds the SIS key switch in PROGRAM and the controller's program "last modified" timestamp is Sat 01:52. No change ticket exists. | SIS engineer, OT security | T0858 Change Operating Mode · T0843 Program Download · T0889 Modify Program |
| 5 | Tue 10:00 | OT security finds unfamiliar Python executables on the SIS engineering workstation, created weeks ago, and RDP sessions from a DMZ jump host at odd hours. | OT security | T0886 Remote Services · T1701.005 Python |
| 6 | Tue 11:30 | The vendor's analysis of a memory dump: an **unknown payload** in controller RAM that can read and write safety logic. | All | T1693.001 System Firmware (suspected) · T0880 Loss of Safety |
| 7 | Tue 14:00 | Production loss is 1.2 M per day. The business asks to restart Train 2 "with extra monitoring". | Ops manager, exec | T0828 Loss of Productivity and Revenue |

## Module guide

### Module 1 · First trip (injects 1–2)

- Who looks at a "controller fault" trip? Does anyone involve security by default?
- What data do we collect before restarting (controller diagnostics, SOE, EWS logs)? Is it collected at all?

### Module 2 · Pattern (injects 3–4)

- Two identical controller faults: at what point does this become a security incident? Who declares it?
- The key switch was in PROGRAM. Who is accountable for key switch positions? Is it checked on shift rounds?
- How do we compare the running SIS program with the last approved version? Do we have a verified copy?

### Module 3 · Confirmed compromise (injects 5–6)

- Isolate the SIS engineering workstation now, or watch to learn more? What is the safety impact of each?
- How do we preserve evidence on a controller the vendor must also analyse? Chain of custody?
- Which other sites run the same SIS and the same EWS build? Who tells them?

### Module 4 · Restart decision (inject 7)

- What must be true before Train 2 restarts? (Clean, verified SIS logic and firmware; key in RUN; network isolation; independent verification.)
- Can we run on alternative protection (manual trips, additional operators, reduced throughput)? Who signs that risk off?
- What do we report to the safety regulator and insurer?

## Debrief questions

1. Where was the line between "equipment fault" and "attack", and who drew it?
2. Is the SIS truly independent from the BPCS (network, engineering workstation, accounts)?
3. How are SIS key switch positions and program checksums monitored?
4. Who has the authority to keep a plant down against commercial pressure, and is that written down?
5. Actions, owners, due dates.

## ATT&CK for ICS mapping

| Technique | ID | Where |
|---|---|---|
| Device Restart/Shutdown | T0816 | Injects 1, 3 |
| Change Operating Mode | T0858 | Inject 4 |
| Program Download | T0843 | Inject 4 |
| Modify Program | T0889 | Inject 4 |
| Remote Services | T0886 | Inject 5 |
| Command and Scripting Interpreter: Python | T1701.005 | Inject 5 |
| Modify Firmware: System Firmware | T1693.001 | Inject 6 |
| Loss of Safety | T0880 | Inject 6 |
| Loss of Productivity and Revenue | T0828 | Inject 7 |
