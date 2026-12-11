# Firewall Rule Engine & Control Center

A C++17 firewall simulator for studying object-oriented programming. Build a policy in the browser, send a synthetic IPv4 packet through it, and see which conditions the engine checked before it reached a verdict. The same evaluator powers the interactive CLI, the packet inspector and five controlled benchmark studies.

The project models a stateless firewall. Each decision depends on the current packet and the ordered rules. All traffic in the simulator is synthetic.

[Case study (Word)](CASE_STUDY_OOP_FIREWALL.docx) · [Presentation (PowerPoint)](Firewall_OOP_Presentation.pptx) · [OOP architecture and viva guide](OOP_Concepts_and_Architecture.md)

## Run the Control Center on Windows

Install Python 3, a C++17-capable `g++`, and Node.js with npm. The locked Vite version accepts Node 20.19+ on the 20.x line or Node 22.12+. Make sure `python`, `g++`, and `npm` are on your PATH. From PowerShell, run:

```powershell
git clone https://github.com/aradhyags7/OOPs-CP.git
cd OOPs-CP
python -m pip install fastapi uvicorn
.\run_control_center.bat
```

The launcher builds the C++ engine when needed, installs the locked frontend dependencies on first use, builds the React app and opens the local server in your browser. It tries port 8000 first and prints the address it selected. Keep the terminal open during the demo and press Ctrl+C when finished.

## Try one packet

Open **Packet Inspector** and select **Telnet**. To reproduce the case study exactly, set the source to `192.168.100.5` and source port to `49152`. Keep the destination at `10.0.0.1`, with inbound TCP. Run these two inspections against the supplied policy:

| Destination port | What the trace shows | Final decision |
| --- | --- | --- |
| 23 | Rules 10 and 20 both match TCP, destination port and direction. Rule 10 logs the packet and continues. Rule 20 ends the search. | REJECT by rule 20 |
| 443 | Rules 10 and 20 fail on the port. Rule 30 requires UDP. All three conditions in rule 40 pass. | ALLOW by rule 40 |

The source address falls inside the subnet blocked by rule 60 in both runs. Neither packet reaches that rule. Expand a failed rule to see where its checks stopped, then open **Audit Logs** to find the terminal decision by packet ID.

## How the policy works

The manager sorts rules by ascending priority. The engine skips disabled rules and checks each enabled rule’s conditions in order. All conditions must pass. A failed condition moves evaluation to the next rule. A matching `LOG` records an event and continues. A matching `ALLOW`, `BLOCK` or `REJECT` ends evaluation. The supplied default is `BLOCK`. A rejection models an unreachable response within the simulator.

The rule editor supports source and destination IPv4 addresses or CIDR prefixes, individual ports or inclusive port ranges, protocol and direction. A saved rule uses the following format. The first three values are the rule ID, priority and enabled flag.

```text
RULE 40 40 1 ALLOW "Allow Inbound HTTPS"
  COND PROTO TCP
  COND PORT DST 443
  COND DIR INBOUND
END_RULE
```

The **Rules** screen writes changes to the [active policy](rules/sample_rules.conf). **Overview** summarizes inspections, **Audit Logs** lists terminal decisions, and **Simulations** runs seven demonstrations covering filtering, overlapping rules, CIDR matching, logging, configuration rollback and batch processing. Simulation results are isolated from the dashboard counters.

## Benchmark studies

Open **Benchmarks**, choose a study, a base packet count and 3, 5 or 7 trials. The engine prepares its packets, warms each case and rotates case order between trials. The timing covers evaluation and statistics updates. Audit output is disabled. A separate pass counts the rules visited and the conditions actually checked.

| Study | Variable | Held fixed |
| --- | --- | --- |
| Packet volume | Batch sizes of 0.2×, 0.5×, 1× and 2× the base count | Saved policy and seeded traffic sequence |
| Rule count | 8, 32, 128 or 256 rules | Packet batch and a terminal match at the end |
| Match position | ALLOW at slot 1, 64 or 128 | 128 rules and the same packet batch |
| Conditions per rule | One to four matching conditions | One terminal rule and repeated HTTPS packets |
| Traffic profile | Mixed, HTTPS, DNS, Telnet or ICMP traffic | Saved policy and packets per case |

**A result from the case study.** Each row below used the same 50,000 packets. All three policies allowed every packet.

| ALLOW position | Rule visits per packet | Total condition checks | Median batch time, 5 trials |
| ---: | ---: | ---: | ---: |
| 1 | 1 | 50,000 | 3.67 ms |
| 64 | 64 | 3,200,000 | 13.16 ms |
| 128 | 128 | 6,400,000 | 21.91 ms |

Moving the match from first to last added **6,350,000 condition checks**. Those counts follow from the controlled policy. The timings are measurements from the case-study machine and will vary on another system. The dashboard plots median time or throughput with minimum–maximum whiskers, work per packet and verdict distribution. **Export trial CSV** provides the individual timings for further analysis.

## Object-oriented design

The React interface sends requests to FastAPI. The adapter runs the native executable with JSON arguments and returns its result. The C++ engine owns the decision logic, so the browser displays the same rule traversal that the CLI reports.

| Component | Responsibility |
| --- | --- |
| [Packet](include/Packet.hpp) | Carries the IPv4 fields for one evaluation. The engine accepts it by const reference. |
| [RuleCondition](include/RuleCondition.hpp) | Declares the virtual matching and description methods. IP, port, protocol and direction conditions implement the common interface. |
| [FirewallRule](include/FirewallRule.hpp) | Combines conditions with one action. A move-only rule owns its conditions through `std::unique_ptr`. |
| [RuleManager](include/RuleManager.hpp) | Stores rules by value and restores priority order after an edit. |
| [FirewallEngine](src/FirewallEngine.cpp) | Traverses the manager’s rules, records log events and returns the terminal decision or default verdict. |
| [ConfigurationManager](src/ConfigurationManager.cpp) | Parses a replacement policy into temporary storage and installs it after validation succeeds. |

The first Telnet rule illustrates runtime polymorphism. The rule calls `matches(pkt)` three times through the same base interface. A protocol object, a port object and a direction object each answer a different question. The engine then uses the rule’s action to decide whether to continue.

## CLI and development

Run these commands from the repository root so the engine can find the policy under `rules/`. On Windows, `.\build.bat` builds the engine and test binary. On a system with Bash and `g++`, use `bash build.sh`, then `./firewall` for the standalone interactive CLI. The browser adapter currently expects `firewall.exe` in the repository root.

```powershell
.\build.bat
.\firewall.exe --json-rules
.\firewall.exe --json-inspect 192.168.100.5 10.0.0.1 49152 23 TCP INBOUND
.\firewall.exe --json-benchmark position 50000 5
```

Running `.\firewall.exe` without arguments opens the interactive menu. Packet inspections update the local audit files and dashboard counters. Benchmark runs leave that state alone.

For frontend development, build the engine first. Run `python -m uvicorn backend.app:app --host 127.0.0.1 --port 8000` from the repository root. In a second terminal, run `npm ci` and `npm run dev` from `frontend/`. Vite serves the UI on port 5173 by default and proxies `/api` to port 8000. FastAPI’s interactive endpoint reference is available at `http://127.0.0.1:8000/docs`.

### Run the checks

The native suite covers address and port boundaries, rule edits, disabled rules, LOG continuation, trace order and default deny. Run it from a scratch directory to keep its audit output separate from demo data.

```powershell
# From the repository root, after building
New-Item -ItemType Directory -Force build/test-run | Out-Null
Push-Location build/test-run
..\..\test_engine.exe
Pop-Location

Push-Location frontend
npm run lint
npm run build
Pop-Location
```

### Local files

| Path | Contents |
| --- | --- |
| `rules/sample_rules.conf` | Active policy shared by the CLI and the Control Center |
| `state/engine_stats.conf` | Cumulative counters and rule hits |
| `firewall_decisions.csv` | Terminal decisions used by the dashboard and audit view |
| `firewall_audit.log` | Human-readable events, including non-terminal LOG matches |

## Project materials

The [case study](CASE_STUDY_OOP_FIREWALL.docx) and [presentation](Firewall_OOP_Presentation.pptx) follow the packet walkthrough and explain the benchmark results. For implementation details, see the [technical report](Firewall_Rule_Engine_Project_Documentation.md), [OOP and viva guide](OOP_Concepts_and_Architecture.md), and [research methodology](Research_Gap_and_Methodology.md).

**Object Oriented Programming, Second Year Computer Engineering** at Vishwakarma Institute of Technology, Pune.

Hariom Saraswat (39), Aradhya Shinde (67) and Shravan Shinde (70), with faculty guide Prof Vidya Gaikwad.
