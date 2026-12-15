# TT01 · Ransomware at the IT/OT Boundary

| | |
|---|---|
| **Sector** | Water and wastewater (fictional: Riverbend Utilities) |
| **Duration** | 2.5–3 hours (4 modules) |
| **Level** | Foundational. Good first exercise for a mixed IT/OT team |
| **Primary question** | When IT is burning, do we cut the IT/OT link, and can we run the plant without it? |
| **Inspired by** | Public reporting on ransomware forcing precautionary OT shutdowns (e.g. the 2021 Colonial Pipeline response) |

## Objectives

1. Exercise the decision to isolate OT from IT: who can make it, on what evidence, and how fast.
2. Validate manual and degraded-mode operating procedures for treatment and distribution.
3. Test communications between IT SOC, OT engineering, plant operations, executives and regulators.
4. Identify the dependencies OT has on IT that nobody wrote down (AD, DNS, historian, licensing, backups, email for work orders).

## Participants

Plant manager (decision owner) · Control room shift lead · OT/SCADA engineer · IT security lead / SOC ·
IT infrastructure (AD, backups) · Communications / PR · Legal / compliance · Executive sponsor.
Optional: integrator or vendor rep, local emergency management.

## Setting

Riverbend serves 140,000 people from one treatment plant and 11 remote lift stations. The SCADA
network sits behind a firewall pair in an IT/OT DMZ, which hosts a historian replica, a jump server
and a patch server. OT workstations are joined to a dedicated **OT domain** that has a one-way trust
**from** the corporate domain (a known audit finding nobody closed).

## Inject timeline

| # | Time | Inject | Delivered to | ATT&CK for ICS |
|---|---|---|---|---|
| 1 | Mon 06:40 | Service desk: 30+ users report files renamed `*.rvb3`; ransom note on corporate file shares | IT security | (Enterprise precursor) |
| 2 | 07:05 | EDR: ransomware binary seen on the **DMZ patch server**; SMB connections to 3 OT-domain hosts in the last hour | IT security, OT engineer | T0866 Exploitation of Remote Services · T0867 Lateral Tool Transfer |
| 3 | 07:20 | Control room: historian trends stopped updating at 06:58; HMI still shows live values | Shift lead | T0815 Denial of View (partial) |
| 4 | 07:45 | One of four HMI workstations shows the ransom note; the operator logged off and back on with a shared account | Shift lead, OT engineer | T0859 Valid Accounts · T0829 Loss of View |
| 5 | 08:30 | Local news emails PR asking about "a cyberattack at the water plant" | Comms | — |
| 6 | 09:15 | Backups team: last good OT-domain AD backup is 9 days old; PLC project files backup location was the encrypted file share | IT infra, OT engineer | T0809 Data Destruction |
| 7 | 11:00 | Chemical supplier cannot invoice or schedule deliveries (ERP down); chlorine on hand for 4 days | Plant manager | T0828 Loss of Productivity and Revenue |
| 8 | Day 2 | Threat actor emails the executive: pay, or they publish "SCADA screenshots and network diagrams" | Exec, legal | T0882 Theft of Operational Information |

## Module guide

### Module 1 · Detection and first hour (injects 1–3)

Prompts:
- Who in OT hears about inject 1, and how? Is there a call tree that includes the control room?
- Inject 2: what is our authority and procedure to **sever the IT/OT conduit**? Who can pull it at
  07:05 on a Monday? What breaks when we do (remote access, historian replication, time sync, AV updates)?
- Inject 3: is a stale historian an OT incident or an IT one? What does the operator do differently?

Expected good answers: a pre-authorised isolation decision with named alternates; a list of
"what stops working when we isolate"; operators told to treat the HMI as the source of truth and
log readings manually.

### Module 2 · Ransomware inside OT (injects 4–5)

Prompts:
- One HMI is encrypted. Do we keep running on the other three? What would make you go to manual?
- Shared accounts: how do we know which identity was used? What logs do we even have on HMIs?
- What do we say to the press at 08:30? Who approves it? Do we tell the drinking water regulator, and when?

### Module 3 · Recovery and dependencies (injects 6–7)

Prompts:
- Where are the *known-good* PLC programs, HMI projects and configs? Offline? Tested?
- How long can the plant run in manual with current staffing? Who is on call for 12-hour shifts?
- Rebuild order: AD, then engineering workstations, then HMIs? How do we avoid restoring the attacker?

### Module 4 · Extortion and close-out (inject 8)

Prompts:
- Does leaked OT documentation change our risk? What do we rotate (VPN creds, firewall rules)?
- Who decides on payment? Is law enforcement / national CERT already engaged?

## Debrief questions

1. How long, in exercise time, did it take to decide on IT/OT isolation? Who actually made it?
2. List every OT dependency on IT discovered today. Which ones were documented beforehand?
3. Could operators run 72 hours in manual? What is the limiting factor (people, chemicals, procedures)?
4. Were PLC/HMI backups recoverable and verified? When were they last tested?
5. Which three actions will most reduce the impact next time? Assign owners and dates.

## ATT&CK for ICS mapping

| Technique | ID | Where |
|---|---|---|
| Exploitation of Remote Services | T0866 | Inject 2 |
| Lateral Tool Transfer | T0867 | Inject 2 |
| Valid Accounts | T0859 | Inject 4 |
| Denial of View | T0815 | Inject 3 |
| Loss of View | T0829 | Inject 4 |
| Data Destruction | T0809 | Inject 6 |
| Loss of Productivity and Revenue | T0828 | Inject 7 |
| Theft of Operational Information | T0882 | Inject 8 |
