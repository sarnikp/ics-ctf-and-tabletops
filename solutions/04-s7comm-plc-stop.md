# Write-up 04 · Line 2 Went Quiet

## Walkthrough

1. Add `s7comm.param.func` as a column and filter job requests: `s7comm.header.rosctr == 1`.
   Almost everything is 0x04 Read Var from the HMI. Ignoring 0x04 leaves:

   | Time (UTC) | Source | Function |
   |---|---|---|
   | 08:00:00 | 10.30.0.10 | 0xF0 Setup Communication |
   | 08:00:42 | 10.30.0.20 | 0xF0 Setup Communication |
   | 08:02:00 | **10.30.0.42** | 0xF0 Setup Communication |
   | 08:02:00 | **10.30.0.42** | **0x29 PLC Stop** (PI service `P_PROGRAM`) |

2. `10.30.0.42`'s full session, in order: COTP connect → setup comm → **SZL read 0x0011**
   (module identification, userdata) → **Read Var DB7** bytes 0–3 → **PLC STOP** → disconnect.
   Read the CPU identity, check the run state, then stop it. All within one second: scripted.
3. The HMI only reads DB1/DB2 and the EWS only DB1, so DB7 is unique to the attacker.

**Flag:** `ICSCTF{10.30.0.42_DB7_0x29}`

## Defender takeaways

- S7comm functions 0x28 (PI service/start), 0x29 (stop), 0x1A–0x1F (download) should only ever come
  from the engineering workstation in a maintenance window. Alert on them from anywhere else.
- SZL reads from a host that never talked to the PLC before are a discovery signal.
- Put the CPU key switch in RUN (not RUN-P/REMOTE) when not maintaining, and use the CPU's
  protection levels/password so STOP and download need credentials.
