# Write-up 01 · Rogue Write

## Walkthrough

1. Get oriented: *Statistics → Conversations → IPv4*. Four hosts talk to PLC A (`10.10.30.11`)
   on 502, but only three are on the known-good list. `10.10.20.66` already stands out.
2. Show every single-register write:

   ```
   tshark -r rogue_write.pcap -Y "modbus.func_code == 6" \
     -T fields -e frame.number -e ip.src -e ip.dst -e modbus.reference_num -e modbus.data
   ```

   `modbus.data` is the written value in hex (`05aa` = 1450).

   | Frame | Source | Target | Register | Value | Verdict |
   |---|---|---|---|---|---|
   | 75 | 10.10.20.10 (HMI) | PLC B | 7 | 0 | Alarm acknowledge, normal |
   | 142 | 10.10.20.50 (EWS) | PLC A | 3 | 780 | CHG-1042, approved |
   | 436 | **10.10.20.66** | PLC A | **10** | **1450** | Not approved |

3. Context makes it worse: the rogue host *read* all 12 registers first (frame 434), wrote the pump
   speed limit (HR10, normally 900 rpm), then read HR10 back to confirm. That is read, modify,
   verify, typical of someone who knows the register map.
4. The HMI's own polls after frame 436 show HR10 = 1450, so the change persisted.

**Flag:** `ICSCTF{10.10.20.66_hr10_1450}`

## Defender takeaways

- **Detection:** alert on any Modbus write (FC 5/6/15/16/22/23) from a source not on an allow-list
  per PLC, and on writes to registers that should be engineering-only (speed limits, alarm limits).
  Zeek with ICSNPP-Modbus or Suricata's `modbus` keywords can express both.
- **Baseline:** in a healthy plant, the write population is tiny and predictable. Count writes per
  (src, dst, register) per day and alert on new tuples.
- **Hardening:** Modbus has no authentication. Put PLCs behind a conduit that only allows the HMI and
  EWS to reach 502, and enforce limits *in the PLC logic* (clamp speed limit to engineering range).
