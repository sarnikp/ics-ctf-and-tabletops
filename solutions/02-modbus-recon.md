# Write-up 02 · Who's Knocking on 502?

## Walkthrough

1. *Statistics → Conversations → TCP* sorted by count shows dozens of one-packet conversations from
   `10.10.20.77` to `10.10.30.1–50`, all to port 502. That is a SYN sweep.
2. Open ports reply SYN/ACK:

   ```
   tshark -r recon.pcap -Y "tcp.srcport==502 && tcp.flags.syn==1 && tcp.flags.ack==1" -T fields -e ip.src | sort -u
   ```

   → `10.10.30.11`, `10.10.30.12`, `10.10.30.21` (**3**). Hosts `.5`, `.14`, `.40` replied RST
   (alive but closed); everything else stayed silent.
3. The scanner then fingerprinted each open host with **FC 43 / MEI 14 Read Device Identification**:

   ```
   tshark -r recon.pcap -Y "modbus.func_code==43 && ip.dst==10.10.20.77" -T fields -e ip.src -e modbus.object_str_value
   ```

   `.11` and `.12` are NorthBay Automation NB-PLC-220; `.21` is **Kessel Drives** KD-GW-8, a
   serial gateway.
4. Behind the gateway it swept unit IDs 1–10 with FC 3. Units **1, 2 and 4** answered with data;
   the rest returned exception 0x0B *Gateway Target Device Failed to Respond* (**3** units).

**Flag:** `ICSCTF{10.10.20.77_3_KesselDrives_3}`

## Defender takeaways

- Port sweeps of 502/102/20000/44818 from anything but an approved scanner are high-signal in OT.
- FC 43 is rarely used in normal operations; alert on it outside commissioning windows.
- A burst of gateway exceptions (0x0A/0x0B) across consecutive unit IDs is a unit-ID sweep.
- The attacker now knows vendor, model and firmware: exactly what is needed to pick exploits.
  Treat discovery as an incident precursor, not noise.
