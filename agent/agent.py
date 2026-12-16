import hashlib
import json
import os
import platform
from datetime import datetime, timezone

import httpx
import psutil

SERVER_URL = os.getenv("CASEHUNTER_URL", "http://127.0.0.1:8000")
API_KEY = os.getenv("AGENT_API_KEY", "casehunter-demo-key-2026")
CASE_CODE = os.getenv("CASE_CODE", "CH-2026-001")
COLLECTOR_ID = os.getenv("COLLECTOR_ID", f"agent-{platform.node()}")


def collect_snapshot(case_code: str) -> bytes:
    processes = []
    for proc in psutil.process_iter(["pid", "name", "username", "cmdline"]):
        try:
            processes.append(proc.info)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    connections = []
    try:
        for conn in psutil.net_connections(kind="inet"):
            connections.append({
                "laddr": f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else None,
                "raddr": f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else None,
                "status": conn.status,
                "pid": conn.pid,
            })
    except (psutil.AccessDenied, PermissionError):
        pass

    payload = {
        "case_id": case_code,
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "host": {
            "hostname": platform.node(),
            "os": platform.system(),
            "os_version": platform.version(),
            "architecture": platform.machine(),
        },
        "processes": processes[:150],
        "connections": connections[:150],
        "logs": [],
    }
    return json.dumps(payload, indent=2, default=str).encode("utf-8")


def send_evidence():
    raw_bytes = collect_snapshot(CASE_CODE)
    sha256_hash = hashlib.sha256(raw_bytes).hexdigest()
    filename = f"{CASE_CODE}_{platform.node()}_live_snapshot.json"

    url = f"{SERVER_URL.rstrip('/')}/api/v1/evidence/upload"
    headers = {"x-api-key": API_KEY}
    data = {
        "case_code": CASE_CODE,
        "collector_id": COLLECTOR_ID,
        "expected_sha256": sha256_hash,
    }
    files = {"file": (filename, raw_bytes, "application/json")}

    with httpx.Client(timeout=30.0) as client:
        response = client.post(url, headers=headers, data=data, files=files)
        response.raise_for_status()
        print("تم إرسال الدليل بنجاح:", response.json())


if __name__ == "__main__":
    send_evidence()