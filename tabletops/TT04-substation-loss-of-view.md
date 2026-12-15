# TT04 · Lights Out at Substation 7

| | |
|---|---|
| **Sector** | Electric distribution (fictional: Eastvale Power Cooperative) |
| **Duration** | 2.5 hours (3 modules) |
| **Level** | Intermediate |
| **Primary question** | When breakers operate on their own and SCADA goes blind, how do we restore power safely and stop it happening again? |
| **Inspired by** | Public analyses of the 2015/2016 Ukraine grid attacks and Industroyer/Industroyer2 |
| **Pairs with CTF** | [Challenge 03 · Breaker 3 Opened Itself](../challenges/03-dnp3-direct-operate/) and [Challenge 02 · Who's Knocking on 502?](../challenges/02-modbus-recon/) |

## Objectives

1. Exercise restoration of supply with degraded or untrusted SCADA.
2. Practise dispatching field crews for manual operations, and coordination with the control centre.
3. Test detection of unauthorised control traffic (DNP3/IEC 104) and response to destructive malware.
4. Exercise mutual aid, regulator and public communication for an outage.

## Participants

Distribution control centre supervisor (decision owner) · System operator(s) · Protection and control
engineer · Field operations lead · OT security · IT security · Communications · Executive on call.
Optional: neighbouring utility (mutual aid), regional reliability coordinator.

## Setting

Eastvale's control centre polls 22 substations over DNP3/TCP on a private MPLS WAN. Substation RTUs
accept DNP3 from any IP on the WAN. The OT monitoring sensor at the control centre sees WAN traffic
but its alerts go to an email inbox checked daily.

## Inject timeline

| # | Time | Inject | Delivered to | ATT&CK for ICS |
|---|---|---|---|---|
| 1 | Thu 16:10 | OT sensor email (unread): "new host 10.20.0.99 scanning TCP/20000 across substation subnets" (3 days ago) | OT security | T0846 Remote System Discovery |
| 2 | 17:02 | Feeder breaker 3 at Substation 7 opens. 4,800 customers out. Operator sees no command in the SCADA event list. | Operator | T1692.001 Unauthorized Message: Command Message · T0831 Manipulation of Control |
| 3 | 17:06 | Operator re-closes breaker 3; within 90 seconds it opens again, and breakers at Substations 4 and 9 open too. | Operator, supervisor | T1692.001 · T0827 Loss of Control |
| 4 | 17:15 | Two SCADA HMIs reboot and do not come back: "no bootable device". | Supervisor, IT/OT security | T0809 Data Destruction · T0815 Denial of View |
| 5 | 17:30 | Substation 7 RTU stops answering polls entirely. | P&C engineer | T0814 Denial of Service · T0813 Denial of Control |
| 6 | 18:00 | Customer call volume overwhelms the call centre; outage map is down; a hospital on feeder 3 is on backup generation. | Comms, exec | T0826 Loss of Availability |

## Module guide

### Module 1 · Something is operating our breakers (injects 1–3)

- How would the operator know a command did not come from this control centre?
- Re-close or not? What is the rule when equipment operates without explanation?
- Inject 1: why was the scanning alert not acted on? What should the alert path be?

### Module 2 · Blind (injects 4–5)

- With HMIs wiped and RTUs dark, how do we see the grid? (Field crews, phone, protection relays' local displays.)
- Do we disconnect substations from the WAN? What is the operational cost of running substations locally?
- Who preserves the wiped HMIs' disks and the sensor's PCAP? Do we have the PCAP at all?

### Module 3 · Restoration and communication (inject 6)

- Restoration order: hospital feeder first? Who decides? What does manual switching need (crews, keys, procedures)?
- When do we call mutual aid and the regulator? What do we tell customers?
- Before reconnecting SCADA: what must be rebuilt, what must be verified, and what must change (RTU IP allow-lists, monitoring escalation)?

## Debrief questions

1. How long until the control centre was confident commands were not its own?
2. Do we have the people, keys and procedures to operate every substation manually? For how long?
3. Which network controls would have stopped inject 2 (RTU allow-lists, DNP3 SA, segmentation)?
4. How do OT sensor alerts reach a human 24×7?
5. Actions, owners, due dates.

## ATT&CK for ICS mapping

| Technique | ID | Where |
|---|---|---|
| Remote System Discovery | T0846 | Inject 1 |
| Unauthorized Message: Command Message | T1692.001 | Injects 2, 3 |
| Manipulation of Control | T0831 | Inject 2 |
| Loss of Control | T0827 | Inject 3 |
| Data Destruction | T0809 | Inject 4 |
| Denial of View | T0815 | Inject 4 |
| Denial of Service | T0814 | Inject 5 |
| Denial of Control | T0813 | Inject 5 |
| Loss of Availability | T0826 | Inject 6 |
