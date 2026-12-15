# 03 · Breaker 3 Opened Itself

**Category:** DNP3 network forensics · **Level:** intermediate · **Points:** 200

## Scenario

At 08:02 UTC the distribution control centre saw feeder breaker 3 at Substation 7 open. No operator
issued the command and the SCADA event list shows nothing. A capture from the substation's
WAN router is all you have.

| Host | Role | DNP3 address |
|---|---|---|
| `10.20.0.5` | SCADA master (control centre) | 1 |
| `10.20.1.20` | RTU / outstation, Substation 7 | 10 |

Breakers map to binary inputs and CROB indexes 0–3. The control centre always uses
**select-before-operate** for breaker controls.

## Files

- `files/substation_dnp3.pcap`

## Task

Identify the IP that actually sent the command that opened breaker 3, the CROB index it targeted,
and the CROB control code.

**Flag format:** `ICSCTF{<source_ip>_<crob_index>_<control code as 0xNN>}`

<details><summary>Hint 1</summary>Filter <code>dnp3.al.func != 1 && dnp3.al.func != 129</code> to hide the polling and responses.</details>
<details><summary>Hint 2</summary>Compare the DNP3 link-layer source address with the IP source address. Is DNP3 addressing authenticated here?</details>
<details><summary>Hint 3</summary>Expand "Control Relay Output Block" and read the Control Code byte. Trip + Pulse On has a well-known value.</details>

## ATT&CK for ICS

T1692.001 Unauthorized Message: Command Message · T0848 Rogue Master · T0831 Manipulation of Control · T0826 Loss of Availability
