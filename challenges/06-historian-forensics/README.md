# 06 · The Level Was Fine. Until It Wasn't.

**Category:** historian and log forensics · **Level:** intermediate · **Points:** 300

## Scenario

At 02:40 UTC the HMI raised a high-level alarm on downstream tank T-301. Upstream tank T-101
looked perfectly normal on every trend the operator checked. By morning T-101 had overflowed.

Tags in the export (10-second samples):

| Tag | Meaning |
|---|---|
| `LIT101.PV` | T-101 level (cm). Physical overflow at 1200 cm |
| `LIC101.SP` | T-101 level controller setpoint (cm) |
| `P101.RUN` | Fill pump P-101 running (1/0) |
| `FIT201.PV` | Fill flow into T-101 (m³/h) |
| `MV201.POS` | T-101 outlet valve position (%) |
| `LIT301.PV` | Downstream tank T-301 level (cm). HI alarm at 450 |

## Files

- `files/historian_export.csv`
- `files/audit.log`: merged HMI, EWS and historian audit events

## Task

1. From the **process data alone**, find the first historian sample (UTC time) from which one tag
   stopped reflecting reality. Which tag?
2. Which account made it happen?

**Flag format:** `ICSCTF{<HH:MM:SS of first bad sample>_<tag>_<account>}`

<details><summary>Hint 1</summary>Mass balance: if the fill pump runs and the outlet valve is steady, the level has to move.</details>
<details><summary>Hint 2</summary>Look for a value that becomes suspiciously stable, then corroborate with the audit log.</details>

## ATT&CK for ICS

T0859 Valid Accounts · T0832 Manipulation of View · T1692.002 Unauthorized Message: Reporting Message · T0836 Modify Parameter · T0879 Damage to Property
