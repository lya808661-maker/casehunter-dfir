from datetime import datetime, timezone
from typing import Any

SUSPICIOUS_PORTS = {4444, 1337, 5555, 6666, 9001, 31337}
SUSPICIOUS_KEYWORDS = {
    "nc", "ncat", "netcat", "powershell", "cmd.exe",
    "curl", "wget", "base64", "mshta", "certutil", "whoami"
}


def hunt_evidence_payload(payload: dict[str, Any]) -> dict[str, Any]:
    timeline_events: list[dict[str, Any]] = []
    hunt_findings: list[dict[str, Any]] = []

    collected_at = payload.get("collected_at") or datetime.now(timezone.utc).isoformat()
    host_name = payload.get("host", {}).get("hostname", "unknown-host")

    for proc in payload.get("processes", []):
        pid = proc.get("pid")
        name = (proc.get("name") or "").strip()
        user = proc.get("username") or "unknown"
        cmdline_raw = proc.get("cmdline") or []
        cmdline = " ".join(cmdline_raw) if isinstance(cmdline_raw, list) else str(cmdline_raw)

        target_text = f"{name} {cmdline}".lower()
        hits = [kw for kw in SUSPICIOUS_KEYWORDS if kw in target_text]

        timeline_events.append({
            "timestamp": collected_at,
            "host": host_name,
            "source": "process",
            "summary": f"Process: {name} (PID={pid}) | User: {user} | Cmd: {cmdline[:120]}",
            "flagged": bool(hits),
        })

        if hits:
            severity = "high" if any(k in hits for k in ("nc", "ncat", "netcat", "mshta", "base64")) else "medium"
            hunt_findings.append({
                "timestamp": collected_at,
                "host": host_name,
                "rule_name": "Suspicious Process / Command Execution",
                "severity": severity,
                "reason": f"Detected suspicious keyword(s) [{', '.join(hits)}] in process '{name}' (PID {pid})",
            })

    for conn in payload.get("connections", []):
        laddr = conn.get("laddr") or "N/A"
        raddr = conn.get("raddr") or "N/A"
        status = conn.get("status") or "UNKNOWN"
        pid = conn.get("pid")

        remote_port = None
        if ":" in raddr:
            try:
                remote_port = int(raddr.rsplit(":", 1)[1])
            except ValueError:
                remote_port = None

        is_suspicious = remote_port in SUSPICIOUS_PORTS

        timeline_events.append({
            "timestamp": collected_at,
            "host": host_name,
            "source": "network",
            "summary": f"Network: {laddr} -> {raddr} [{status}] (PID={pid})",
            "flagged": is_suspicious,
        })

        if is_suspicious:
            hunt_findings.append({
                "timestamp": collected_at,
                "host": host_name,
                "rule_name": "Suspicious Remote Port Connection",
                "severity": "critical",
                "reason": f"Outbound/active connection to flagged port {remote_port} ({raddr}) by PID {pid}",
            })

    for log_entry in payload.get("logs", []):
        ts = log_entry.get("timestamp") or collected_at
        msg = log_entry.get("message") or ""
        level = (log_entry.get("level") or "info").lower()
        is_alert = level in ("warning", "error", "critical", "alert") or "failed" in msg.lower()

        timeline_events.append({
            "timestamp": ts,
            "host": host_name,
            "source": "security_log",
            "summary": f"Log [{level.upper()}]: {msg}",
            "flagged": is_alert,
        })

        if is_alert:
            hunt_findings.append({
                "timestamp": ts,
                "host": host_name,
                "rule_name": "Suspicious Security Log Event",
                "severity": "high",
                "reason": msg,
            })

    timeline_events.sort(key=lambda item: item["timestamp"])

    return {
        "host": host_name,
        "timeline_events": timeline_events,
        "hunt_findings": hunt_findings,
    }