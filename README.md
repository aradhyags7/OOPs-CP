# Firewall Rule Engine & Control Center

An educational firewall simulator with a C++17 rule engine and a browser control center. The engine evaluates synthetic IPv4 packets using source and destination addresses, CIDR prefixes, ports, protocol, and direction.

## Start the control center

From the project directory on Windows:

```powershell
.\run_control_center.bat
```

The launcher checks the toolchain, rebuilds the engine if its sources changed, builds the frontend, and opens [Firewall Control Center](http://127.0.0.1:8000/) once the server is ready. If port 8000 is busy, the launcher opens a free local port and prints its address. Keep the terminal open during the demo.

Install GCC with C++17 support, Node.js with npm, and Python before the first launch. Install the Python dependencies with `python -m pip install fastapi uvicorn`. The launcher installs the locked Node dependencies if they are missing. After setup, the dashboard and all scenarios run locally.

## Three-minute presentation

| Show | What to point out |
| --- | --- |
| **Overview → Inspect a packet → HTTPS** | With the supplied policy, TCP destination port 443 matches rule #40. Expand a missed rule to see the conditions the engine checked before stopping at the first failure. |
| **Packet Inspector → Telnet → Inspect packet** | Rule #10 logs the packet and evaluation continues. Rule #20 rejects it. **Audit Logs** shows the resulting terminal decision. |
| **Packet Inspector → ICMP ping → Inspect packet** | No terminal rule matches, so the default policy blocks the sample packet. |
| **Simulations → Overlapping rules → Run scenario** | The inputs are identical. The host allow rule wins first. Moving the subnet block rule to priority 5 changes the verdict. |
| **Benchmarks → Match position → Run study** | The same allow rule moves from position 1 to 128. Every packet is still allowed. Compare the rule visits and median time to show the cost of traversal. |
| **Benchmarks → Packet volume → Run study** | Switch between batch time and throughput. A larger batch can take longer while evaluating a similar number of packets per second. |

Use **Configuration rollback** for a short demonstration of validating a policy before replacing the active rules. The rule editor supports source and destination IPv4/CIDR, single ports and port ranges, protocol, and direction. Lower priority values run first. Every condition in a rule must match.

## How it works

React sends requests to FastAPI, which invokes the C++ engine through its JSON CLI. Packet Inspector renders the actual traversal recorded by the engine. The first matching ALLOW, BLOCK, or REJECT rule determines the verdict. LOG records the event and continues evaluation.

| File | Purpose |
| --- | --- |
| `rules/sample_rules.conf` | Active policy, including rule order, enabled states and conditions |
| `state/engine_stats.conf` | Cumulative dashboard counters and rule hits |
| `firewall_decisions.csv` | Terminal decisions for the dashboard and audit view |
| `firewall_audit.log` | Readable engine log, including non-terminal LOG events |

Scenarios run in an isolated engine process. A–E use their own policies, F checks the saved configuration using a malformed fixture, and G benchmarks the saved policy. Scenario results stay in the lab. The benchmark times the packet evaluation loop with audit output disabled, after the packet batch has been generated.

## Benchmark studies

| Study | What changes | What is held fixed |
| --- | --- | --- |
| Packet volume | Four batch sizes, from one fifth to twice the base count | Saved policy and the seeded traffic sequence |
| Rule count | 8, 32, 128, or 256 rules | Packets and an allow rule reached at the end |
| Match position | Terminal match at position 1, 64, or 128 | The same 128 rules and packets |
| Conditions per rule | One to four matching conditions | One rule and repeated HTTPS packets |
| Traffic profile | Mixed traffic or repeated HTTPS, DNS, Telnet, or ICMP | Saved policy and packet count |

Each case is warmed up and timed in 3, 5, or 7 trials with the order rotated between trials. The performance chart reports the median with observed min–max whiskers. Throughput is measured in million packets per second (Mpps). The rule and condition counts come from a separate pass, outside the timed loop. The verdict graph shows whether an observed speed difference came with a change in filtering outcomes. **Export trial CSV** downloads the raw times, counts, and verdict totals.

## Development and validation

- Build the interactive engine and C++ unit tests with `.uild.bat`. Run `.irewall.exe` for the CLI and `.	est_engine.exe` for the tests. The tests emit audit files in their working directory.
- For frontend development, start `python -m uvicorn backend.app:app --host 127.0.0.1 --port 8000` in the project directory and `npm run dev` in `frontend/`. The development UI is at [port 5173](http://127.0.0.1:5173/) and the [API documentation](http://127.0.0.1:8000/docs) is at port 8000.
- The [technical write-up](Firewall_Rule_Engine_Project_Documentation.md), [OOP notes and viva guide](OOP_Concepts_and_Architecture.md), [research methodology](Research_Gap_and_Methodology.md), and [PDF versions](pdf/) accompany the simulator.
