# Write-up 05 · Vendor Diagnostic Hook

## Walkthrough

1. **Integrity check first.**

   ```
   sha256sum *.st
   5790b4af...ce99  LIFT_STATION_approved_r7.st      # matches MOC-2291
   18e96e79...ae6b  LIFT_STATION_running_on_plc.st   # matches nothing
   ```

2. **Diff:** `diff -u LIFT_STATION_approved_r7.st LIFT_STATION_running_on_plc.st` shows four changes:
   - `rHiHiLimit` raised from **95.0** to **99.5**. That is the change MOC-2307 *rejected*.
   - New variables `xDiagMode` and `wDiagKey`, "vendor diagnostics".
   - A "diagnostic hook": `wDiagKey := wHmiCmd XOR 16#1234; IF wDiagKey = 16#ACDB THEN xDiagMode := TRUE;`
     The `ELSIF ... xDiagMode := xDiagMode` branch does nothing; once set it never clears.
   - The interlock condition gained `AND NOT xDiagMode`, and after the inlet valve assignment
     `IF xDiagMode THEN xHighLevelTrip := FALSE;`, so the trip can never latch.
3. **Trigger value:** `0xACDB XOR 0x1234 = 0xBEEF = 48879`. Anyone who can write Modbus HR40 with
   48879 silently disables the **`xHighLevelTrip`** interlock. That interlock also forced both pumps
   on, so the overflow follows directly.

**Flag:** `ICSCTF{48879_xHighLevelTrip_99.5}`

## Defender takeaways

- Periodically upload running logic and compare hashes against the approved baseline; most PLC
  vendors support this, and asset-management tools can automate it.
- Review diffs for: new variables tied to comms-writable inputs, XOR/magic constants, conditions
  added to safety interlocks, and no-op branches.
- Safety functions belong in an independent SIS or hard-wired float, not in the same BPCS program an
  attacker can modify. The independent `xHiHiFloat` here was routed through the same compromised logic.
- A static-analysis linter for ST (see project #9 in this portfolio) can flag several of these
  patterns automatically.
