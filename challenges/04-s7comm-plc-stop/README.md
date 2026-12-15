# 04 · Line 2 Went Quiet

**Category:** S7comm network forensics · **Level:** intermediate · **Points:** 200

## Scenario

Packaging line 2 stopped at 08:02 UTC. The PLC front panel shows **STOP** and the maintenance team
swears nobody touched the key switch. The plant has a mirror port on the cell switch.

| Host | Role |
|---|---|
| `10.30.0.10` | HMI (reads DB1 and DB2 continuously) |
| `10.30.0.20` | Engineering workstation |
| `10.30.1.5` | Line 2 PLC (S7-300-class, ISO-on-TCP port 102) |

## Files

- `files/plc_stop.pcap`

## Task

1. Which host put the PLC into STOP, and what S7comm function code did it use?
2. Before stopping the PLC, the same host read one data block to check the line state. Which DB?

**Flag format:** `ICSCTF{<source_ip>_DB<number>_<function code as 0xNN>}`

<details><summary>Hint 1</summary>Wireshark's <code>s7comm</code> dissector works on TCP/102. Try <code>s7comm.param.func</code> as a column.</details>
<details><summary>Hint 2</summary>Job requests are ROSCTR 1. Read Var is 0x04, Setup Communication is 0xF0. One function code appears only once.</details>

## ATT&CK for ICS

T0888 Remote System Information Discovery · T0801 Monitor Process State · T0858 Change Operating Mode · T0816 Device Restart/Shutdown · T0813 Denial of Control
