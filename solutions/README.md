# Solutions and write-ups

> **Spoilers.** Hand players only the `challenges/` folder. Keep this folder for facilitators.

Each write-up walks the intended path in Wireshark/tshark, gives the flag, and ends with what a
defender should take away (detections, hardening, and what to log). `solvers/` contains
dependency-free Python that recovers every flag from the artifacts; CI runs them on every push.

| # | Write-up | Solver |
|---|---|---|
| 01 | [Rogue Write](01-modbus-rogue-write.md) | [solve_01.py](solvers/solve_01.py) |
| 02 | [Who's Knocking on 502?](02-modbus-recon.md) | [solve_02.py](solvers/solve_02.py) |
| 03 | [Breaker 3 Opened Itself](03-dnp3-direct-operate.md) | [solve_03.py](solvers/solve_03.py) |
| 04 | [Line 2 Went Quiet](04-s7comm-plc-stop.md) | [solve_04.py](solvers/solve_04.py) |
| 05 | [Vendor Diagnostic Hook](05-plc-logic-review.md) | [solve_05.py](solvers/solve_05.py) |
| 06 | [The Level Was Fine. Until It Wasn't.](06-historian-forensics.md) | [solve_06.py](solvers/solve_06.py) |
