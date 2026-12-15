# 05 · Vendor Diagnostic Hook

**Category:** PLC logic review (IEC 61131-3 Structured Text) · **Level:** intermediate · **Points:** 250

## Scenario

Lift Station 3's wet well overflowed during a storm even though the high-high level interlock
should have shut the inlet valve and forced both pumps on. During the investigation the IR team
uploaded the program running on the PLC and pulled the approved revision from change management.

## Files

- `files/LIFT_STATION_approved_r7.st`: approved logic (MOC-2291)
- `files/LIFT_STATION_running_on_plc.st`: logic uploaded from the PLC on 2026-01-06
- `files/change_records.txt`: change management extract

## Task

1. Confirm whether the running logic matches the approved artifact.
2. Find the hidden trigger. What **16-bit value** written to the HMI command word activates it? (decimal)
3. Which **safety interlock variable** does it defeat?
4. Which interlock **limit** was changed without approval, and to what value?

**Flag format:** `ICSCTF{<trigger value, decimal>_<interlock variable name>_<new limit value>}`

<details><summary>Hint 1</summary><code>sha256sum</code> both files and compare against the change record. Then <code>diff -u</code>.</details>
<details><summary>Hint 2</summary>If <code>A XOR K = T</code>, then <code>A = T XOR K</code>.</details>

## ATT&CK for ICS

T0889 Modify Program · T0821 Modify Controller Tasking · T0836 Modify Parameter · T0837 Loss of Protection · T0880 Loss of Safety
