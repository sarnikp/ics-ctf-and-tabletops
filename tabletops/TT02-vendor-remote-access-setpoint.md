# TT02 · The Vendor's Remote Session

| | |
|---|---|
| **Sector** | Water treatment (fictional: Riverbend Utilities, chemical dosing) |
| **Duration** | 2 hours (3 modules) |
| **Level** | Foundational–intermediate |
| **Primary question** | Would we notice, and stop, a legitimate remote access path being used to change a process setpoint? |
| **Inspired by** | Public reporting on remote HMI access incidents at small water utilities (e.g. Oldsmar, FL, 2021) |
| **Pairs with CTF** | [Challenge 01 · Rogue Write](../challenges/01-modbus-rogue-write/) |

## Objectives

1. Test the controls and monitoring around third-party remote access to OT.
2. Exercise operator response to an unexpected setpoint change, including process-safety escalation.
3. Practise evidence preservation on HMIs and remote-access gateways.
4. Clarify notification duties (public health regulator, law enforcement, customers).

## Participants

Control room operator + shift lead · Water quality / process engineer · OT engineer · IT security ·
Vendor relationship owner · Plant manager · Comms. Optional: public health liaison.

## Setting

Riverbend's integrator maintains the dosing PLC via a remote-desktop tool installed on the HMI
"for emergencies". The account is shared by the integrator's technicians and has never had MFA.
Sodium hydroxide (caustic) dosing is controlled by a setpoint on the HMI; normal is 100 ppm,
the engineering maximum configured in the HMI is 11,100 ppm (nobody remembers why).

## Inject timeline

| # | Time | Inject | Delivered to | ATT&CK for ICS |
|---|---|---|---|---|
| 1 | Fri 08:00 | Operator sees the mouse moving on HMI-02 and a remote session banner. Assumes it is the vendor. | Operator | T0822 External Remote Services |
| 2 | 13:30 | Mouse moves again. The operator watches the caustic setpoint change from 100 to 11,100 ppm, then the session disconnects. | Operator | T0823 Graphical User Interface · T0836 Modify Parameter |
| 3 | 13:32 | High-dosing pre-alarm is **suppressed** on the alarm summary; operator notices the alarm was shelved 10 minutes earlier. | Operator, shift lead | T0878 Alarm Suppression |
| 4 | 13:40 | The integrator says nobody from their company was connected today. | Vendor owner | T0859 Valid Accounts |
| 5 | 14:15 | Network capture from the SPAN port shows Modbus writes to the dosing PLC from the HMI and **one from an unknown IP** (hand out the Challenge 01 PCAP if time allows) | OT engineer | T1692.001 Unauthorized Message: Command Message · T0831 Manipulation of Control |
| 6 | 16:00 | A reporter calls: "a hacker tried to poison the water". Social media is ahead of you. | Comms | — |

## Module guide

### Module 1 · Normalisation of deviance (injects 1–2)

- Why did nobody question the 08:00 session? Is there a rule that remote access needs a ticket and a phone call?
- At 13:30, what is the operator authorised to do *immediately*? Revert setpoint, disconnect network, switch to local?
- How long would the water take to reach customers? What independent analysers or interlocks would catch high pH?

### Module 2 · Containment and evidence (injects 3–5)

- Who disables the remote access tool, and how do we preserve its logs before we do?
- What evidence do we need from HMI-02 (event logs, alarm journal, the remote tool's connection history)? Who images it, and can the plant run without it?
- Inject 5: how do we tell which writes were legitimate? Do we have a baseline or an allow-list of write sources?

### Module 3 · Public and regulatory (inject 6)

- Who notifies the public health regulator and law enforcement, and within what timeframe?
- What can we confidently say publicly? What must we not say?

## Debrief questions

1. List every remote access path into OT. Which have MFA, session recording and per-person accounts?
2. Should the HMI allow a caustic setpoint of 11,100 ppm? Where should limits live (HMI, PLC, SIS)?
3. Who can shelve alarms, and is shelving logged and reviewed?
4. Did the operator feel empowered to cut remote access without asking permission?
5. Actions, owners, due dates.

## ATT&CK for ICS mapping

| Technique | ID | Where |
|---|---|---|
| External Remote Services | T0822 | Inject 1 |
| Graphical User Interface | T0823 | Inject 2 |
| Modify Parameter | T0836 | Inject 2 |
| Alarm Suppression | T0878 | Inject 3 |
| Valid Accounts | T0859 | Inject 4 |
| Unauthorized Message: Command Message | T1692.001 | Inject 5 |
| Manipulation of Control | T0831 | Inject 5 |
