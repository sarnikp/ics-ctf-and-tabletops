# 02 · Who's Knocking on 502?

**Category:** Modbus/TCP network forensics · **Level:** beginner · **Points:** 150

## Scenario

The OT monitoring sensor raised a low-severity "new talker" alert on the pump station network
(`10.10.30.0/24`). Before anyone panics, the SOC lead wants to know what the new host actually learned
about the plant.

## Files

- `files/recon.pcap`

## Task

Work out:

1. Which host performed the reconnaissance?
2. How many hosts have Modbus/TCP (port 502) **open**?
3. The device at `10.10.30.21` is a serial gateway. What **VendorName** does it report?
4. How many **unit IDs behind that gateway** actually answered with data?

**Flag format:** `ICSCTF{<scanner_ip>_<open_count>_<VendorName without spaces>_<units_answering>}`

<details><summary>Hint 1</summary>A SYN scan leaves a pattern: lots of SYNs from one host, SYN/ACK replies only from open ports. Try <code>tcp.flags.syn==1 && tcp.flags.ack==1 && tcp.srcport==502</code>.</details>
<details><summary>Hint 2</summary>Function code 43 / MEI type 14 is "Read Device Identification". Wireshark shows the objects in the response.</details>
<details><summary>Hint 3</summary>A gateway that cannot reach a serial slave answers with Modbus exception code 11 (0x0B).</details>

## ATT&CK for ICS

T0846 Remote System Discovery · T0888 Remote System Information Discovery · T0840 Network Connection Enumeration
