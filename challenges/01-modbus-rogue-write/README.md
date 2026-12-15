# 01 · Rogue Write

**Category:** Modbus/TCP network forensics · **Level:** beginner · **Points:** 100

## Scenario

Riverbend Utilities' pump station runs two NorthBay PLCs. The night shift reports that pump P-201 was
spinning far faster than normal around 00:03 UTC. Plant IT pulled a five-minute capture from the
SPAN port on the control network switch.

Known-good hosts:

| Host | Role |
|---|---|
| `10.10.20.10` | HMI (polls both PLCs; operators may acknowledge alarms, which writes to PLC B) |
| `10.10.20.50` | Engineering workstation |
| `10.10.30.11` | PLC A, pump station |
| `10.10.30.12` | PLC B, chemical dosing |

The only approved change today is **CHG-1042**: the engineering workstation raises the tank level
setpoint (PLC A holding register 3) from 750 to 780.

PLC A holding register map (0-based):

| HR | Meaning | Normal |
|---|---|---|
| 0 | Tank level (cm) | 150–980 |
| 1 | Flow (L/s) | 35–45 |
| 2 | Pump speed (rpm) | ≤ HR10 |
| 3 | Level setpoint (cm) | 750 → 780 per CHG-1042 |
| 4 / 5 | High / low alarm (cm) | 950 / 200 |
| 10 | Pump maximum speed limit (rpm) | 900 |
| 11 | Mode (1 = auto) | 1 |

## Files

- `files/rogue_write.pcap`

## Task

Find the write to PLC A that nobody approved.

**Flag format:** `ICSCTF{<source_ip>_hr<register>_<value written>}` (register number is 0-based, value in decimal)

<details><summary>Hint 1</summary>Wireshark decodes port 502 as Modbus/TCP. Filter on the function code that writes a single register.</details>
<details><summary>Hint 2</summary><code>modbus.func_code == 6</code>, then look at <em>who</em> sent each write and compare with the change ticket.</details>

## ATT&CK for ICS

T1692.001 Unauthorized Message: Command Message · T0836 Modify Parameter · T0831 Manipulation of Control
