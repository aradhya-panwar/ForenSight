"""Unit tests for the optional Gemini LLM investigation module using mocked responses.

All tests are fully offline and require no network access or live API key.
"""

import json
import os
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest

from forensight.llm.client import (
    DEFAULT_MODEL,
    InvestigationReport,
    _get_timeout_ms,
    build_investigation_prompt,
    get_gemini_client,
    investigate_incident,
    parse_investigation_response,
    sanitize_error_message,
)
from forensight.schema import DetectionAlert, Incident, SecurityEvent


@pytest.fixture
def sample_incident():
    ev1 = SecurityEvent(
        timestamp=datetime(2026, 10, 26, 14, 0, 0, tzinfo=timezone.utc),
        source_ip="198.51.100.42",
        destination_ip="10.10.1.5",
        destination_port=22,
        service="SSH",
        event_type="auth_attempt",
        status="failure",
        user="root",
        message="Failed password for root",
    )
    ev2 = SecurityEvent(
        timestamp=datetime(2026, 10, 26, 14, 0, 30, tzinfo=timezone.utc),
        source_ip="198.51.100.42",
        destination_ip="10.10.1.5",
        destination_port=22,
        service="SSH",
        event_type="auth_attempt",
        status="success",
        user="deploy",
        message="Accepted password for deploy",
    )
    alert = DetectionAlert(
        alert_id="alert-123",
        rule_name="SSH Brute-Force Detector",
        severity="CRITICAL",
        timestamp=ev2.timestamp,
        source_ip="198.51.100.42",
        target_ip="10.10.1.5",
        description="Repeated SSH authentication failures followed by a successful login",
        mitre_technique_id="T1110.001",
        mitre_tactic="Credential Access",
        evidence_count=2,
    )
    return Incident(
        incident_id="INC-198-51-100-42-TEST",
        source_ip="198.51.100.42",
        target_ips=["10.10.1.5"],
        start_time=ev1.timestamp,
        end_time=ev2.timestamp,
        alerts=[alert],
        events=[ev1, ev2],
        risk_score=77.0,
        risk_level="CRITICAL",
        score_factors=[{"factor": "Alert: SSH Brute-Force", "points": 45.0}],
        mitre_techniques=["T1110.001"],
    )


def test_missing_api_key_raises_value_error(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    with pytest.raises(ValueError, match="GEMINI_API_KEY environment variable is not set"):
        get_gemini_client()


def test_build_investigation_prompt_guardrails(sample_incident):
    prompt = build_investigation_prompt(sample_incident)
    assert "DO NOT invent events" in prompt
    assert "DO NOT treat successful authentication following failed attempts as confirmed proof of compromise" in prompt
    assert "DO NOT change, override, or recalculate the deterministic risk score (77.0)" in prompt
    assert "198.51.100.42" in prompt
    assert "10.10.1.5" in prompt
    assert "T1110.001" in prompt


def test_parse_investigation_response_valid_json():
    mock_json = json.dumps({
        "summary": "Suspicious login attempts observed against host 10.10.1.5.",
        "event_sequence": ["Step 1: Failed login", "Step 2: Accepted login"],
        "confirmed_observations": ["User 'deploy' authenticated at 14:00:30 UTC"],
        "hypotheses_and_uncertainties": ["Possibility of legitimate admin typo vs compromised credentials"],
        "recommended_steps": ["Verify with user deploy if login was legitimate"],
    })
    report = parse_investigation_response(mock_json, model_used="test-model")
    assert isinstance(report, InvestigationReport)
    assert report.summary == "Suspicious login attempts observed against host 10.10.1.5."
    assert len(report.event_sequence) == 2
    assert len(report.confirmed_observations) == 1
    assert len(report.hypotheses_and_uncertainties) == 1
    assert len(report.recommended_steps) == 1
    assert report.model_used == "test-model"


def test_parse_investigation_response_markdown_wrapped_json():
    wrapped_json = """```json
    {
      "summary": "Markdown wrapped test summary.",
      "event_sequence": ["Action 1"],
      "confirmed_observations": ["Fact 1"],
      "hypotheses_and_uncertainties": ["Hypothesis 1"],
      "recommended_steps": ["Step 1"]
    }
    ```"""
    report = parse_investigation_response(wrapped_json, model_used="gemini-2.5-flash")
    assert report.summary == "Markdown wrapped test summary."
    assert report.model_used == "gemini-2.5-flash"


def test_parse_investigation_response_malformed_json():
    with pytest.raises(ValueError, match="Malformed investigation output"):
        parse_investigation_response("not valid json at all", model_used="test")

    with pytest.raises(ValueError, match="missing or empty 'summary'"):
        parse_investigation_response(json.dumps({"event_sequence": []}), model_used="test")


def test_investigate_incident_mock_success(sample_incident):
    mock_client = MagicMock()
    mock_response = MagicMock()
    mock_response.text = json.dumps({
        "summary": "Automated incident investigation summary.",
        "event_sequence": ["Probe on port 22", "Authentication attempt"],
        "confirmed_observations": ["Single failed login then success"],
        "hypotheses_and_uncertainties": ["Credentials may be compromised"],
        "recommended_steps": ["Reset credentials for user deploy"],
    })
    mock_client.models.generate_content.return_value = mock_response

    report = investigate_incident(sample_incident, client=mock_client, model="custom-gemini-test")
    assert report.summary == "Automated incident investigation summary."
    assert report.model_used == "custom-gemini-test"
    mock_client.models.generate_content.assert_called_once()


def test_investigate_incident_respects_gemini_model_env(sample_incident, monkeypatch):
    monkeypatch.setenv("GEMINI_MODEL", "gemini-test-env-model")
    mock_client = MagicMock()
    mock_response = MagicMock()
    mock_response.text = json.dumps({
        "summary": "Env model test summary.",
        "event_sequence": [],
        "confirmed_observations": [],
        "hypotheses_and_uncertainties": [],
        "recommended_steps": [],
    })
    mock_client.models.generate_content.return_value = mock_response

    report = investigate_incident(sample_incident, client=mock_client)
    assert report.model_used == "gemini-test-env-model"
    call_args = mock_client.models.generate_content.call_args
    assert call_args.kwargs["model"] == "gemini-test-env-model"


def test_api_error_sanitization_and_redaction():
    secret_key = "AIzaSyFakeSecretKeyForTestingPurpose1234"
    err = Exception(f"Failed to authenticate with key {secret_key}: PermissionDenied")
    sanitized = sanitize_error_message(err, api_key=secret_key)
    assert secret_key not in sanitized
    assert "[REDACTED_API_KEY]" in sanitized


# ---------------------------------------------------------------------------
# Timeout and API failure tests
# ---------------------------------------------------------------------------

def test_get_timeout_ms_default(monkeypatch):
    """Default timeout is 90 s (90 000 ms) when env var is absent."""
    monkeypatch.delenv("LLM_TIMEOUT_SECONDS", raising=False)
    assert _get_timeout_ms() == 90_000


def test_get_timeout_ms_custom(monkeypatch):
    """LLM_TIMEOUT_SECONDS env var overrides the default."""
    monkeypatch.setenv("LLM_TIMEOUT_SECONDS", "30")
    assert _get_timeout_ms() == 30_000


def test_get_timeout_ms_invalid_env_falls_back_to_default(monkeypatch):
    """Non-integer LLM_TIMEOUT_SECONDS falls back to 90 s."""
    monkeypatch.setenv("LLM_TIMEOUT_SECONDS", "not-a-number")
    assert _get_timeout_ms() == 90_000


def test_investigate_incident_timeout_builtin(sample_incident):
    """Built-in TimeoutError from the SDK transport raises sanitized RuntimeError."""
    mock_client = MagicMock()
    mock_client.models.generate_content.side_effect = TimeoutError("connection timed out")

    with pytest.raises(RuntimeError, match="timed out"):
        investigate_incident(sample_incident, client=mock_client, model="test-model")

    # The raw TimeoutError must not propagate
    with pytest.raises(RuntimeError):
        investigate_incident(sample_incident, client=mock_client, model="test-model")


def test_investigate_incident_timeout_sdk_variant(sample_incident):
    """SDK-style timeout exceptions (name contains 'timeout') are also caught."""

    class FakeReadTimeout(Exception):
        """Simulates httpx.ReadTimeout or similar."""
        pass

    mock_client = MagicMock()
    mock_client.models.generate_content.side_effect = FakeReadTimeout("ReadTimeout after 90s")

    with pytest.raises(RuntimeError, match="timed out"):
        investigate_incident(sample_incident, client=mock_client, model="test-model")


def test_investigate_incident_generic_api_failure_sanitized(sample_incident):
    """Generic API errors are wrapped in a sanitized RuntimeError; no key leakage."""
    secret_key = "AIzaSyFakeSecretKeyForTestingPurpose1234"

    mock_client = MagicMock()
    mock_client.models.generate_content.side_effect = Exception(
        f"Request failed with API key {secret_key}: 403 Forbidden"
    )

    with patch.dict(os.environ, {"GEMINI_API_KEY": secret_key}):
        with pytest.raises(RuntimeError) as exc_info:
            investigate_incident(sample_incident, client=mock_client, model="test-model")

    error_text = str(exc_info.value)
    assert secret_key not in error_text, "API key must not appear in RuntimeError message"
    assert "Gemini API generation failed" in error_text


def test_investigate_incident_no_key_leak_in_timeout_message(sample_incident, monkeypatch):
    """Timeout error messages must never contain the API key."""
    secret_key = "AIzaSyFakeSecretKeyForTestingPurpose1234"
    monkeypatch.setenv("GEMINI_API_KEY", secret_key)

    mock_client = MagicMock()
    mock_client.models.generate_content.side_effect = TimeoutError(
        f"timeout with key={secret_key}"
    )

    with pytest.raises(RuntimeError) as exc_info:
        investigate_incident(sample_incident, client=mock_client, model="test-model")

    assert secret_key not in str(exc_info.value), "API key must not appear in timeout message"
