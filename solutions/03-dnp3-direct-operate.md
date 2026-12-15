# Write-up 03 · Breaker 3 Opened Itself

## Walkthrough

1. Hide the polling (READ, func 1) and responses (func 129):

   ```
   dnp3.al.func != 1 && dnp3.al.func != 129
   ```

   Three frames remain:

   | Frame | IP source | DNP3 src | Function | CROB index | Code |
   |---|---|---|---|---|---|
   | 30 | 10.20.0.5 | 1 | SELECT | 2 | 0x41 (Close, Pulse On) |
   | 32 | 10.20.0.5 | 1 | OPERATE | 2 | 0x41 |
   | 73 | **10.20.0.99** | **1** | **DIRECT OPERATE** | **3** | **0x81 (Trip, Pulse On)** |

2. Frame 73 claims DNP3 source address 1, the master's address, but comes from a different IP on a
   brand-new TCP session. DNP3 addresses are not authentication; without DNP3 Secure Authentication
   anyone who can reach TCP/20000 can impersonate the master.
3. It also used **Direct Operate**, skipping the select-before-operate discipline that the control
   centre always follows. In the next class 0 poll, BI3 flips to 0 and the analog for feeder 3 drops
   to 0.

**Flag:** `ICSCTF{10.20.0.99_3_0x81}`

## Defender takeaways

- Alert on DNP3 control functions (3/4/5/6) from any IP other than the configured master(s), and on
  a DNP3 source address seen from more than one IP.
- Flag DIRECT_OPERATE where the site standard is SBO.
- Restrict TCP/20000 at the outstation (RTU allow-list and firewall) and consider DNP3-SAv5/6 or
  IEC 62351 where the equipment supports it.
