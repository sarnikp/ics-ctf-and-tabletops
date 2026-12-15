# Write-up 06 · The Level Was Fine. Until It Wasn't.

## Walkthrough

1. **Plot it** (any spreadsheet, or pandas). Before ~02:17 `LIT101.PV` oscillates 640–651 cm as
   `P101.RUN` cycles on and off. That is normal on/off level control around the 650 setpoint.
2. From **02:17:40** `LIT101.PV` is pinned at 651.0 ± 0.1 for the rest of the export, while:
   - `P101.RUN` is 1 for ~99 % of samples and `FIT201.PV` shows ~90 m³/h of inflow;
   - `MV201.POS` (outlet) stays ~50 %, so outflow did not increase.

   Mass balance says the level *must* be rising. The tag is lying (manipulation of view).
3. At **02:19:10** `LIC101.SP` jumps from 650 to **1250 cm**, above the 1200 cm overflow height,
   so the real controller keeps the pump on indefinitely.
4. From ~02:37 `LIT301.PV` (downstream) starts climbing steadily: T-101 is overflowing into T-301.
   It crosses 450 cm at 02:39:40 and the HI alarm fires at 02:40.
5. **Audit log corroboration:**
   - 02:14:27–02:14:40: two failed logins then success for `svc_hist_bkp` from `10.40.9.88`
     (a backup service account logging in interactively from an unusual host).
   - 02:17:38: `TAG_OVERRIDE tag=LIT101.PV mode=SUBSTITUTE` by **svc_hist_bkp**. The first
     substituted historian sample is 02:17:40.
   - 02:19:09: the same account writes `LIC101.SP 650 → 1250` via the HMI.

**Flag:** `ICSCTF{02:17:40_LIT101.PV_svc_hist_bkp}`

## Defender takeaways

- Physics-based consistency checks (pump on + valve steady ⇒ level change) catch spoofed values that
  threshold alarms never will. Even a simple "flat-line while related tags change" rule works.
- Tag overrides/substitutions and setpoint writes outside engineering limits should alarm, and
  service accounts should not have interactive or write privileges.
- Keep an independent level measurement or float switch that does not pass through the historian
  or HMI.
