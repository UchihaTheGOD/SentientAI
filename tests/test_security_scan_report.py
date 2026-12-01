"""Security Lab (.exe) scan reports land in the website log and the AI
automation queue.

One security event per finding plus one scan summary; every event is
auto-enqueued by log_event, so the Automation Center AI-analyses each
reported finding. Admin-only; invalid payloads are rejected.
"""
from __future__ import annotations


def _finding(name="Missing security header", severity="High",
             category="Security headers"):
    return {
        "name": name, "category": category, "severity": severity,
        "confidence": "high", "status": "suspected",
        "explanation": f"Explanation for {name}",
        "evidence": f"Evidence for {name}",
        "url": "http://127.0.0.1:9/",
        "impact": "impact", "remediation": "remediation",
        "reference": "",
    }


def _payload(findings, target="http://127.0.0.1:9/"):
    return {
        "target": target, "scanner": "security-lab-exe",
        "findings": findings,
        "summary": {"High": 1, "Low": 1, "total": 2},
        "requests_made": 31,
        "scanned_at": "2026-10-29T22:00:05",
        "total_findings": len(findings),
    }


def test_scan_report_creates_events_and_queues_jobs(admin_client, db):
    from app.database import SessionLocal
    from app.models.attact_assessment import SecurityEvent
    from app.models.automation import AutomationJob

    findings = [_finding("Exposed .env file", "High", "Sensitive files"),
                _finding("Missing security header", "Low", "Security headers")]
    r = admin_client._client.post(
        "/api/security/scan-report", json=_payload(findings),
        headers={"X-CSRF-Token": admin_client._csrf()})
    assert r.status_code == 200, r.text[:500]
    data = r.json()
    assert data["scan_event_id"]
    assert len(data["finding_event_ids"]) == 2
    assert data["queued"] == 3

    s = SessionLocal()
    try:
        found = s.query(SecurityEvent).filter(
            SecurityEvent.id.in_(data["finding_event_ids"])).all()
        assert len(found) == 2
        assert {f.event_type for f in found} == {"attact.finding"}
        assert all(f.source == "security-lab-exe" for f in found)
        # The reporting admin (the "person") is recorded on each event.
        assert all(f.user_id is not None for f in found)
        scan = s.query(SecurityEvent).filter(
            SecurityEvent.id == data["scan_event_id"]).first()
        assert scan is not None
        assert scan.event_type == "attact.scan"
        assert "127.0.0.1:9" in (scan.evidence or "")
        # Automation jobs: one per event (log_event auto-enqueues).
        for eid in data["finding_event_ids"] + [data["scan_event_id"]]:
            assert s.query(AutomationJob).filter(
                AutomationJob.event_id == eid).count() == 1
    finally:
        s.close()

    # And the events show in the website's own event log.
    r2 = admin_client._client.get(
        "/api/security/events?source=security-lab-exe",
        headers={"X-CSRF-Token": admin_client._csrf()})
    assert r2.status_code == 200
    ids = {item["id"] for item in r2.json()["items"]}
    assert set(data["finding_event_ids"]) | {data["scan_event_id"]} <= ids


def test_scan_report_clean_scan_still_logged(admin_client, db):
    from app.database import SessionLocal
    from app.models.attact_assessment import SecurityEvent

    r = admin_client._client.post(
        "/api/security/scan-report", json=_payload([]),
        headers={"X-CSRF-Token": admin_client._csrf()})
    assert r.status_code == 200, r.text[:500]
    data = r.json()
    assert data["finding_event_ids"] == []
    assert data["queued"] == 1
    s = SessionLocal()
    try:
        scan = s.query(SecurityEvent).filter(
            SecurityEvent.id == data["scan_event_id"]).first()
        assert scan is not None
        assert scan.event_type == "attact.scan"
        assert scan.severity == "info"
        assert "0 finding(s)" in (scan.evidence or "")
    finally:
        s.close()


def test_scan_report_requires_admin(auth_client, db):
    r = auth_client._client.post(
        "/api/security/scan-report", json=_payload([_finding()]),
        headers={"X-CSRF-Token": auth_client._csrf()})
    assert r.status_code == 403


def test_scan_report_rejects_bad_severity(admin_client, db):
    bad = _finding()
    bad["severity"] = "Severe"
    r = admin_client._client.post(
        "/api/security/scan-report", json=_payload([bad]),
        headers={"X-CSRF-Token": admin_client._csrf()})
    assert r.status_code == 422


def test_scan_report_rejects_too_many_findings(admin_client, db):
    findings = [_finding(f"Finding {i}") for i in range(201)]
    r = admin_client._client.post(
        "/api/security/scan-report", json=_payload(findings),
        headers={"X-CSRF-Token": admin_client._csrf()})
    assert r.status_code == 422


def test_scan_report_rejects_bad_target(admin_client, db):
    r = admin_client._client.post(
        "/api/security/scan-report", json=_payload([_finding()], target="not-a-url"),
        headers={"X-CSRF-Token": admin_client._csrf()})
    assert r.status_code == 422
