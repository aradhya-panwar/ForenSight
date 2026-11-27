"""Log parser and normalizer for ForenSight.

Converts arbitrary synthetic JSON security logs into normalized SecurityEvent instances.
"""

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from forensight.schema import SecurityEvent

PORT_SERVICE_MAP: Dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "TELNET",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    139: "NETBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    1433: "MSSQL",
    3306: "MYSQL",
    3389: "RDP",
    5432: "POSTGRESQL",
    8080: "HTTP-ALT",
    8443: "HTTPS-ALT",
    9000: "DEV-SERVICE",
}


def parse_timestamp(val: Union[str, int, float, datetime]) -> datetime:
    """Parse various timestamp representations into a timezone-aware UTC datetime."""
    if isinstance(val, datetime):
        if val.tzinfo is None:
            return val.replace(tzinfo=timezone.utc)
        return val.astimezone(timezone.utc)

    if isinstance(val, (int, float)):
        # Treat as epoch seconds
        return datetime.fromtimestamp(val, tz=timezone.utc)

    if isinstance(val, str):
        val = val.strip()
        # Handle trailing 'Z'
        if val.endswith("Z"):
            val = val[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(val)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except ValueError:
            # Fallback for standard formats
            for fmt in (
                "%Y-%m-%d %H:%M:%S",
                "%Y-%m-%d %H:%M:%S%z",
                "%Y/%m/%d %H:%M:%S",
                "%b %d %H:%M:%S",
            ):
                try:
                    dt = datetime.strptime(val, fmt)
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=timezone.utc)
                    return dt.astimezone(timezone.utc)
                except ValueError:
                    continue

    raise ValueError(f"Unable to parse timestamp: {val}")


def extract_field(item: Dict[str, Any], candidates: List[str], default: Any = None) -> Any:
    """Extract the first matching key from item given a list of candidate names."""
    for c in candidates:
        if c in item and item[c] is not None:
            return item[c]
    return default


def normalize_event(raw: Dict[str, Any]) -> SecurityEvent:
    """Normalize a raw dictionary into a canonical SecurityEvent."""
    ts_val = extract_field(raw, ["timestamp", "time", "@timestamp", "datetime", "date"])
    if ts_val is None:
        raise ValueError("Missing timestamp in security event log entry")
    ts = parse_timestamp(ts_val)

    source_ip = str(extract_field(raw, ["source_ip", "src_ip", "source", "source_address", "client_ip", "attacker_ip"], "0.0.0.0")).strip()
    destination_ip = str(extract_field(raw, ["destination_ip", "dst_ip", "target_ip", "destination", "dest_ip", "server_ip"], "0.0.0.0")).strip()

    dst_port_raw = extract_field(raw, ["destination_port", "dst_port", "port", "target_port"])
    dst_port = int(dst_port_raw) if dst_port_raw is not None and str(dst_port_raw).isdigit() else None

    src_port_raw = extract_field(raw, ["source_port", "src_port", "client_port"])
    src_port = int(src_port_raw) if src_port_raw is not None and str(src_port_raw).isdigit() else None

    protocol = str(extract_field(raw, ["protocol", "proto", "transport"], "TCP")).upper()

    service = extract_field(raw, ["service", "app", "application"])
    if not service and dst_port and dst_port in PORT_SERVICE_MAP:
        service = PORT_SERVICE_MAP[dst_port]
    elif not service:
        service = "UNKNOWN"
    else:
        service = str(service).upper()

    event_type = str(extract_field(raw, ["event_type", "type", "category", "action"], "generic")).lower()

    status_field = extract_field(raw, ["status", "result", "outcome", "disposition"])
    if status_field is None:
        action_val = extract_field(raw, ["action"])
        if action_val and str(action_val).strip().lower() in (
            "failure", "failed", "fail", "error", "auth_failed", "auth_failure",
            "success", "successful", "ok", "allowed", "accept", "accepted",
            "rejected", "reject", "refused", "reset", "dropped", "drop", "block", "blocked", "denied"
        ):
            status_field = action_val
    status_raw = str(status_field if status_field is not None else "unknown").strip().lower()

    if status_raw in ("success", "successful", "ok", "allowed", "accept", "accepted") or status_raw.startswith("success"):
        status = "success"
    elif (
        status_raw in ("failure", "failed", "fail", "error", "auth_failed", "auth_failure")
        or status_raw.startswith(("fail", "auth_fail"))
    ):
        status = "failure"
    elif status_raw in ("rejected", "reject", "refused", "reset"):
        status = "rejected"
    elif status_raw in ("dropped", "drop", "block", "blocked", "denied"):
        status = "dropped"
    else:
        status = status_raw

    user_val = extract_field(raw, ["user", "username", "account", "login"])
    user = str(user_val).strip() if user_val is not None else None

    message = str(extract_field(raw, ["message", "msg", "raw_log", "details"], "")).strip()

    return SecurityEvent(
        timestamp=ts,
        source_ip=source_ip,
        destination_ip=destination_ip,
        destination_port=dst_port,
        source_port=src_port,
        protocol=protocol,
        service=service,
        event_type=event_type,
        status=status,
        user=user,
        message=message,
        raw=raw,
    )


def load_events_from_json(
    source: Union[str, Path, bytes, bytearray, List[Dict[str, Any]], Any]
) -> List[SecurityEvent]:
    """
    Load and normalize events from a JSON file path, JSON string, bytes,
    file-like buffer (e.g. Streamlit UploadedFile), or list of dictionaries.
    Returns chronologically sorted events.
    """
    data: List[Dict[str, Any]]

    if isinstance(source, (bytes, bytearray)):
        source = source.decode("utf-8")

    if hasattr(source, "read") and callable(source.read):
        if hasattr(source, "seek") and callable(source.seek):
            source.seek(0)
        raw_read = source.read()
        if isinstance(raw_read, bytes):
            raw_read = raw_read.decode("utf-8")
        source = raw_read

    if isinstance(source, Path):
        with open(source, "r", encoding="utf-8") as f:
            content = json.load(f)

    elif isinstance(source, str):
        stripped = source.lstrip()

        # Uploaded JSON content: parse directly if it starts with JSON container tokens
        if stripped.startswith(("[", "{")):
            content = json.loads(source)
        else:
            # Check safely whether the string is a filesystem path without triggering
            # OSError: [Errno 63] File name too long on large strings.
            is_file = False
            if len(source) < 1024 and "\n" not in source:
                try:
                    p = Path(source)
                    is_file = p.is_file()
                except OSError:
                    is_file = False

            if is_file:
                with open(Path(source), "r", encoding="utf-8") as f:
                    content = json.load(f)
            else:
                # Otherwise attempt JSON string parsing
                content = json.loads(source)

    elif isinstance(source, list):
        content = source

    else:
        raise ValueError(f"Unsupported source type: {type(source)}")

    if isinstance(content, list):
        data = content
    elif isinstance(content, dict):
        # Support common wrapper keys: events, records, logs, items, data
        for key in ("events", "records", "logs", "items", "data"):
            if key in content and isinstance(content[key], list):
                data = content[key]
                break
        else:
            data = [content]
    else:
        data = [content]

    events: List[SecurityEvent] = []

    for item in data:
        if not isinstance(item, dict):
            continue
        try:
            event = normalize_event(item)
            events.append(event)
        except Exception:
            # Preserve existing behavior: skip invalid event rows.
            continue

    events.sort(key=lambda e: e.timestamp)
    return events
