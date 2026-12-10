#!/usr/bin/env python3
"""
Firewall Control Center - Local FastAPI Engine Adapter
======================================================
Serves as the high-performance local REST API bridge between the
React TypeScript frontend and the Modern C++17 Firewall Rule Engine.
"""

import sys
import csv
import json
import threading
import subprocess
from pathlib import Path
from typing import List, Optional, Dict, Any, Literal

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

# Root repository directory
BASE_DIR = Path(__file__).resolve().parent.parent
EXECUTABLE = BASE_DIR / "firewall.exe"
DECISIONS_CSV = BASE_DIR / "firewall_decisions.csv"
AUDIT_LOG = BASE_DIR / "firewall_audit.log"
RULES_CONF = BASE_DIR / "rules" / "sample_rules.conf"
STATS_CONF = BASE_DIR / "state" / "engine_stats.conf"
FRONTEND_DIST = BASE_DIR / "frontend" / "dist"

app = FastAPI(
    title="Firewall Rule Engine Control Center API",
    version="1.0.0",
    description="Local REST API adapter for the Modern C++17 Firewall Rule Engine"
)

# Mutex to prevent concurrent engine subprocess mutations from racing
engine_lock = threading.RLock()

# Enable CORS for local Vite development server
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def run_engine_command(args: List[str]) -> Dict[str, Any]:
    """Execute firewall.exe with JSON CLI arguments and parse output under thread lock."""
    if not EXECUTABLE.exists():
        raise HTTPException(status_code=500, detail="firewall.exe binary not found. Build it with build.bat.")

    cmd = [str(EXECUTABLE)] + args
    with engine_lock:
        try:
            proc = subprocess.run(
                cmd,
                cwd=str(BASE_DIR),
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=20
            )
            if proc.returncode != 0 and not proc.stdout.strip():
                raise HTTPException(status_code=500, detail=f"Engine returned error: {proc.stderr}")

            result = json.loads(proc.stdout)
            if result.get("status") == "error":
                raise HTTPException(status_code=400, detail=result.get("message", "Engine request failed."))
            if proc.returncode != 0:
                raise HTTPException(status_code=500, detail="Engine exited before completing the operation.")
            return result
        except subprocess.TimeoutExpired:
            raise HTTPException(status_code=504, detail="Engine execution timed out.")
        except json.JSONDecodeError as e:
            raise HTTPException(status_code=500, detail=f"Engine JSON decode error: {e}")


def read_decisions_csv(limit: int = 100) -> List[Dict[str, Any]]:
    """Read decision records from firewall_decisions.csv."""
    if not DECISIONS_CSV.exists():
        return []

    records = []
    try:
        with open(DECISIONS_CSV, "r", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                # Map ALLOWED -> ALLOW, BLOCKED -> BLOCK, REJECTED -> REJECT
                dec = row.get("Decision", "BLOCKED")
                badge_dec = "ALLOW" if "ALLOW" in dec else ("REJECT" if "REJECT" in dec else "BLOCK")
                rule_id = row.get("RuleID", "-1")
                rule_label = f"#{rule_id}" if rule_id != "-1" else "Default Policy"

                records.append({
                    "timestamp": row.get("Timestamp", ""),
                    "time": row.get("Timestamp", "").split(" ")[-1] if " " in row.get("Timestamp", "") else row.get("Timestamp", ""),
                    "packetId": row.get("PacketID", "0"),
                    "protocol": row.get("Protocol", "TCP"),
                    "direction": row.get("Direction", "INBOUND"),
                    "src": f"{row.get('SrcIP', '')}:{row.get('SrcPort', '')}" if row.get("SrcPort", "0") != "0" else row.get("SrcIP", ""),
                    "srcIP": row.get("SrcIP", ""),
                    "srcPort": int(row.get("SrcPort", 0) or 0),
                    "dst": f"{row.get('DstIP', '')}:{row.get('DstPort', '')}" if row.get("DstPort", "0") != "0" else row.get("DstIP", ""),
                    "dstIP": row.get("DstIP", ""),
                    "dstPort": int(row.get("DstPort", 0) or 0),
                    "payloadBytes": int(row.get("PayloadBytes", 0) or 0),
                    "decision": badge_dec,
                    "rule": rule_label,
                    "ruleId": int(rule_id),
                    "reason": row.get("Reason", "")
                })
        # Return newest first
        records.reverse()
        return records[:limit]
    except Exception as e:
        print(f"Error reading CSV: {e}", file=sys.stderr)
        return []


# ==============================================================================
# PYDANTIC DATA MODELS
# ==============================================================================
class PacketInspectRequest(BaseModel):
    srcIP: str = Field(json_schema_extra={"example": "192.168.1.50"})
    dstIP: str = Field(json_schema_extra={"example": "10.0.0.1"})
    srcPort: int = Field(51234, ge=0, le=65535)
    dstPort: int = Field(443, ge=0, le=65535)
    protocol: str = "TCP"
    direction: str = "INBOUND"


class RuleRequest(BaseModel):
    priority: int = Field(ge=-2147483648, le=2147483647)
    action: str = "ALLOW"
    name: str
    protocol: str = "TCP"
    dstPort: int = Field(22, ge=0, le=65535)
    srcCidr: str = "10.0.50.0/24"
    direction: str = "INBOUND"
    conditions: Optional[List[str]] = None

    def engine_args(self) -> List[str]:
        fields = [str(self.priority), self.action.upper(), self.name]
        if self.conditions is not None:
            return [*fields, "--conditions", *self.conditions]
        return [*fields, self.protocol.upper(), str(self.dstPort), self.srcCidr, self.direction.upper()]


class AddRuleRequest(RuleRequest):
    id: int = Field(ge=1, le=2147483647)


class PriorityUpdateRequest(BaseModel):
    priority: int = Field(..., ge=1, le=65535)


class ToggleRuleRequest(BaseModel):
    enabled: bool


# ==============================================================================
# API ROUTE HANDLERS
# ==============================================================================

@app.get("/api/health")
def get_health():
    """Health check endpoint indicating C++ engine status, version, and persistence state."""
    exists = EXECUTABLE.exists()
    return {
        "status": "running" if exists else "stopped",
        "engineConnected": exists,
        "version": "v1.0.0",
        "binary": str(EXECUTABLE),
        "rulesConfig": str(RULES_CONF),
        "stateFile": str(STATS_CONF)
    }


@app.get("/api/dashboard")
def get_dashboard():
    """Fetch live authoritative metrics from C++ engine and CSV records."""
    with engine_lock:
        rules_data = run_engine_command(["--json-rules"])
        stats_data = run_engine_command(["--json-stats"])
        recent = read_decisions_csv(limit=6)

    rules_list = rules_data.get("rules", [])

    total = stats_data.get("packetsProcessed", 0)
    allowed = stats_data.get("packetsAllowed", 0)
    blocked = stats_data.get("packetsBlocked", 0)
    rejected = stats_data.get("packetsRejected", 0)

    if total > 0:
        allowed_pct = round((allowed / total) * 100.0, 1)
        blocked_pct = round((blocked / total) * 100.0, 1)
        rejected_pct = round((rejected / total) * 100.0, 1)
        change_indicator = "Recorded inspections"
    else:
        allowed_pct = 0.0
        blocked_pct = 0.0
        rejected_pct = 0.0
        change_indicator = "Ready (0 Packets)"

    # Rule hit tallies from engine
    engine_hits = stats_data.get("ruleHitCounts", {})

    top_rules = []
    # Build list of rules with hits
    for r in rules_list:
        raw_id = r["id"]
        hits = engine_hits.get(str(raw_id), 0)
        hit_label = f"{hits / 1000.0:.1f}K" if hits >= 1000 else str(hits)
        top_rules.append({
            "ruleId": f"#{raw_id}",
            "rawId": raw_id,
            "name": r["name"],
            "hits": hits,
            "label": hit_label
        })

    # Rules arrive in priority order. The stable sort preserves that order on ties.
    top_rules.sort(key=lambda x: x["hits"], reverse=True)
    top_5_rules = top_rules[:5]

    return {
        "summary": {
            "totalPackets": total,
            "allowed": allowed,
            "allowedPercent": allowed_pct,
            "blocked": blocked,
            "blockedPercent": blocked_pct,
            "rejected": rejected,
            "rejectedPercent": rejected_pct,
            "changeIndicator": change_indicator
        },
        "topRules": top_5_rules,
        "recentDecisions": recent,
        "defaultPolicy": rules_data["defaultPolicy"],
        "enabledRuleCount": sum(rule["enabled"] for rule in rules_list),
        "engineStatus": "Running" if EXECUTABLE.exists() else "Stopped"
    }


@app.get("/api/rules")
def get_rules():
    """Fetch active firewall rules from the engine."""
    return run_engine_command(["--json-rules"])


@app.post("/api/rules")
def add_rule(rule: AddRuleRequest):
    """Add a new security rule to the C++ engine."""
    return run_engine_command(["--json-add-rule", str(rule.id), *rule.engine_args()])


@app.put("/api/rules/{rule_id}")
def edit_rule(rule_id: int, req: RuleRequest):
    """Update conditions and policy attributes of an existing rule."""
    return run_engine_command(["--json-edit-rule", str(rule_id), *req.engine_args()])


@app.patch("/api/rules/{rule_id}/priority")
def set_priority(rule_id: int, req: PriorityUpdateRequest):
    """Update priority for a rule (auto re-sorts)."""
    return run_engine_command(["--json-set-priority", str(rule_id), str(req.priority)])


@app.patch("/api/rules/{rule_id}/toggle")
def toggle_rule(rule_id: int, req: ToggleRuleRequest):
    """Enable or disable an existing rule."""
    val = "1" if req.enabled else "0"
    return run_engine_command(["--json-toggle-rule", str(rule_id), val])


@app.delete("/api/rules/{rule_id}")
def delete_rule(rule_id: int):
    """Delete a rule from the engine."""
    return run_engine_command(["--json-delete-rule", str(rule_id)])


@app.post("/api/packets/inspect")
def inspect_packet(pkt: PacketInspectRequest):
    """Evaluate a single packet against live rules using the C++ engine."""
    args = [
        "--json-inspect",
        pkt.srcIP.strip(),
        pkt.dstIP.strip(),
        str(pkt.srcPort),
        str(pkt.dstPort),
        pkt.protocol.upper(),
        pkt.direction.upper()
    ]
    return run_engine_command(args)


@app.post("/api/stats/reset")
def reset_stats():
    """Reset engine persistent telemetry and clear CSV logs."""
    with engine_lock:
        res = run_engine_command(["--json-reset-stats"])
        if DECISIONS_CSV.exists():
            with open(DECISIONS_CSV, "w", encoding="utf-8") as f:
                f.write("Timestamp,PacketID,Protocol,Direction,SrcIP,SrcPort,DstIP,DstPort,PayloadBytes,Decision,RuleID,Reason\n")
    return res


@app.get("/api/audit")
def get_audit(
    limit: int = Query(100, ge=1, le=5000),
    decision: Optional[str] = Query(None),
    protocol: Optional[str] = Query(None),
    search: Optional[str] = Query(None)
):
    """Fetch structured audit records with optional filtering."""
    with engine_lock:
        records = read_decisions_csv(limit=5000)

    if decision and decision.upper() != "ALL":
        records = [r for r in records if r["decision"].upper() == decision.upper()]

    if protocol and protocol.upper() != "ALL":
        records = [r for r in records if r["protocol"].upper() == protocol.upper()]

    if search:
        s = search.lower()
        records = [
            r for r in records
            if s == r["packetId"] or any(s in r[key].lower() for key in ("src", "dst", "rule", "reason"))
        ]

    return {
        "totalRecords": len(records),
        "records": records[:limit]
    }


@app.post("/api/simulations/{scenario_id}/run")
def run_simulation(scenario_id: str, count: int = Query(50000, ge=10, le=500000)):
    """Run an automated demonstration scenario in the C++ engine."""
    sc_code = scenario_id.upper()
    if sc_code not in ["A", "B", "C", "D", "E", "F", "G"]:
        raise HTTPException(status_code=400, detail="Invalid scenario ID. Valid options: A, B, C, D, E, F, G.")

    return run_engine_command(["--json-scenario", sc_code, str(count)])


@app.post("/api/benchmarks/{study}/run")
def run_benchmark(
    study: Literal["volume", "rules", "position", "conditions", "traffic"],
    packets: int = Query(50000, ge=10000, le=100000),
    trials: int = Query(5),
):
    """Measure a controlled study in the isolated C++ engine."""
    if trials not in (3, 5, 7):
        raise HTTPException(status_code=400, detail="Choose 3, 5 or 7 trials.")
    return run_engine_command(["--json-benchmark", study, str(packets), str(trials)])


if (FRONTEND_DIST / "index.html").is_file():
    app.mount("/", StaticFiles(directory=FRONTEND_DIST, html=True), name="control-center")


if __name__ == "__main__":
    import socket
    import time
    import uvicorn
    import webbrowser

    def serve():
        with socket.socket() as listener:
            host = "127.0.0.1"
            try:
                listener.bind((host, 8000))
            except OSError:
                listener.bind((host, 0))
            port = listener.getsockname()[1]
            url = f"http://{host}:{port}/"
            print(f"Firewall Control Center: {url}", flush=True)
            server = uvicorn.Server(uvicorn.Config(app, host=host, port=port))

            def open_when_ready():
                for _ in range(100):
                    if server.started:
                        webbrowser.open(url)
                        return
                    time.sleep(0.1)

            if "--open" in sys.argv:
                threading.Thread(target=open_when_ready, daemon=True).start()
            server.run(sockets=[listener])

    serve()
