"""report_scan() posts a scan report to the website log (no live backend)."""

import json

import pytest
import requests

from ..client import (AuthError, BackendClient, ValidationError,
                      build_scan_report_payload)
from ..scanner.engine import ScanResult
from ..scanner.findings import Finding, summarize


def _response(status, payload=None, raw=None):
    resp = requests.Response()
    resp.status_code = status
    if payload is not None:
        resp._content = json.dumps(payload).encode()
        resp.headers["Content-Type"] = "application/json"
    else:
        resp._content = (raw or "").encode()
    return resp


def _authed_client():
    client = BackendClient("http://127.0.0.1:1")
    client._authed = True
    client.session.cookies.set("csrf_token", "test-csrf")
    return client


def _finding(name, severity="High"):
    return Finding(name, "Sensitive files", severity, "medium", "suspected",
                   f"Explanation for {name}", f"Evidence for {name}",
                   "http://127.0.0.1:9/.env", "impact", "remediation")


def _result(n=2):
    findings = [_finding(f"Finding {i}") for i in range(n)]
    return ScanResult(
        target="http://127.0.0.1:9/", started_at="2026-10-29T22:00:00",
        finished_at="2026-10-29T22:00:05", findings=findings,
        summary=summarize(findings), requests_made=31, stopped=False,
        errors=[], timeline=[], limitations=[])


def test_report_scan_posts_payload(monkeypatch):
    client = _authed_client()
    seen = {}

    def fake_post(url, **kwargs):
        seen["url"] = url
        seen["payload"] = kwargs.get("json")
        seen["headers"] = kwargs.get("headers")
        return _response(200, {"scan_event_id": 7,
                               "finding_event_ids": [8, 9], "queued": 3})

    monkeypatch.setattr(client.session, "post", fake_post)
    result = client.report_scan({"target": "http://127.0.0.1:9/",
                                 "findings": []})
    assert result["queued"] == 3
    assert seen["url"] == "http://127.0.0.1:1/api/security/scan-report"
    assert seen["payload"]["target"] == "http://127.0.0.1:9/"
    assert seen["headers"]["X-CSRF-Token"] == "test-csrf"


def test_report_scan_requires_authentication():
    client = BackendClient("http://127.0.0.1:1")
    with pytest.raises(AuthError, match="not logged in"):
        client.report_scan({"target": "http://127.0.0.1:9/", "findings": []})


def test_report_scan_422_maps_to_validation_error(monkeypatch):
    client = _authed_client()
    monkeypatch.setattr(
        client.session, "post",
        lambda url, **kw: _response(422, {"detail": "unknown severity"}))
    with pytest.raises(ValidationError):
        client.report_scan({"target": "http://127.0.0.1:9/", "findings": []})


def test_build_scan_report_payload():
    payload = build_scan_report_payload(_result(2))
    assert payload["target"] == "http://127.0.0.1:9/"
    assert payload["scanner"] == "security-lab-exe"
    assert len(payload["findings"]) == 2
    assert payload["findings"][0]["name"] == "Finding 0"
    assert payload["findings"][0]["severity"] == "High"
    assert payload["total_findings"] == 2
    assert payload["requests_made"] == 31
    assert payload["duration_ms"] == 5000
    assert payload["scanned_at"] == "2026-10-29T22:00:05"


def test_build_scan_report_payload_caps_findings():
    payload = build_scan_report_payload(_result(250))
    assert len(payload["findings"]) == 200
    assert payload["total_findings"] == 250
