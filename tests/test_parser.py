"""Tests for the SecurityEvent parser and normalizer."""

from datetime import datetime, timezone
from forensight.parser import load_events_from_json, normalize_event, parse_timestamp


def test_parse_timestamp():
    dt1 = parse_timestamp("2026-10-26T14:00:00Z")
    assert dt1 == datetime(2026, 10, 26, 14, 0, 0, tzinfo=timezone.utc)

    dt2 = parse_timestamp(1761487200)
    assert dt2.tzinfo is not None

    dt3 = parse_timestamp("2026-10-26 14:00:00")
    assert dt3.year == 2026 and dt3.month == 10 and dt3.day == 26


def test_normalize_event_flexible_keys():
    raw = {
        "time": "2026-10-26T12:00:00Z",
        "src_ip": "10.0.0.1",
        "dst_ip": "10.0.0.2",
        "port": 22,
        "action": "auth_attempt",
        "result": "failed",
        "username": "root",
        "msg": "Failed SSH authentication",
    }
    event = normalize_event(raw)
    assert event.source_ip == "10.0.0.1"
    assert event.destination_ip == "10.0.0.2"
    assert event.destination_port == 22
    assert event.service == "SSH"
    assert event.status == "failure"
    assert event.user == "root"


def test_load_sample_files(tmp_path):
    import json
    from pathlib import Path

    sample_path = Path("/Users/aradhyapanwar/.gemini/antigravity-ide/scratch/forensight/data/samples/benign_traffic.json")
    events = load_events_from_json(sample_path)
    assert len(events) == 6
    # Verify sorting
    assert all(events[i].timestamp <= events[i + 1].timestamp for i in range(len(events) - 1))


def test_load_events_from_valid_json_string():
    """Verify loading from a raw JSON string array (simulating uploaded file)."""
    import json
    raw = json.dumps([
        {"timestamp": "2026-10-26T12:00:00Z", "source_ip": "1.2.3.4", "destination_ip": "5.6.7.8", "status": "failure"},
        {"timestamp": "2026-10-26T12:00:05Z", "source_ip": "1.2.3.4", "destination_ip": "5.6.7.8", "status": "success"},
    ])
    events = load_events_from_json(raw)
    assert len(events) == 2
    assert events[0].source_ip == "1.2.3.4"
    assert events[1].status == "success"


def test_load_events_from_bytes_and_file_like_buffer():
    """Verify loading from bytes and file-like objects (simulating Streamlit UploadedFile)."""
    import io
    import json
    payload = json.dumps([
        {"timestamp": "2026-10-26T12:00:00Z", "source_ip": "10.0.0.1", "destination_ip": "10.0.0.2", "port": 22, "status": "failure"}
    ])
    
    # Bytes test
    ev_bytes = load_events_from_json(payload.encode("utf-8"))
    assert len(ev_bytes) == 1
    assert ev_bytes[0].service == "SSH"

    # BytesIO file-like buffer test
    buf = io.BytesIO(payload.encode("utf-8"))
    ev_buf = load_events_from_json(buf)
    assert len(ev_buf) == 1
    assert ev_buf[0].source_ip == "10.0.0.1"


def test_load_events_from_wrapper_dict():
    """Verify loading JSON dicts containing 'events', 'records', or 'data' arrays."""
    import json
    payload = json.dumps({
        "events": [
            {"timestamp": "2026-10-26T10:00:00Z", "source_ip": "1.1.1.1", "destination_ip": "2.2.2.2"},
            {"timestamp": "2026-10-26T10:01:00Z", "source_ip": "1.1.1.1", "destination_ip": "2.2.2.2"}
        ]
    })
    events = load_events_from_json(payload)
    assert len(events) == 2


def test_load_events_malformed_json_raises():
    """Verify that malformed JSON raises JSONDecodeError."""
    import pytest
    import json
    with pytest.raises(json.JSONDecodeError):
        load_events_from_json("invalid json {[ missing bracket")


def test_load_events_long_non_path_string_does_not_raise_oserror():
    """Verify that a long string that does not start with JSON tokens does not trigger [Errno 63] File name too long."""
    import pytest
    import json
    long_malformed = "not_json_" * 500
    with pytest.raises(json.JSONDecodeError):
        load_events_from_json(long_malformed)

