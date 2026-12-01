"""Security Lab (.exe) general event bridge: every local .exe event lands
in the website log and the AI automation queue.

One security event per reported local event (backend, settings, case,
lab, diagnostics, inference, evaluation, user-admin, report...); every
event is auto-enqueued by log_event, so the Automation Center
AI-analyses it. Admin-only; invalid payloads are rejected. "scan"
events are not sent here — the scan-report endpoint covers them.
"""
from __future__ import annotations


def _payload(event="user-admin", detail="created user alice",
             source="users", severity="info", category=None):
    body = {"event": event, "detail": detail, "source": source,
            "severity": severity}
    if category is not None:
        body["category"] = category
    return body


def test_lab_event_creates_event_and_queues_job(admin_client, db):
    from app.database import SessionLocal
    from app.models.attact_assessment import SecurityEvent
    from app.models.automation import AutomationJob

    r = admin_client._client.post(
        "/api/security/event", json=_payload(),
        headers={"X-CSRF-Token": admin_client._csrf()})
    assert r.status_code == 200, r.text[:500]
    data = r.json()
    assert data["event_id"]
    assert data["queued"] is True

    s = SessionLocal()
    try:
        ev = s.query(SecurityEvent).filter(
            SecurityEvent.id == data["event_id"]).first()
        assert ev is not None
        assert ev.event_type == "lab.user-admin"
        assert ev.source == "security-lab-exe"
        assert ev.category == "user-admin"
        assert ev.severity == "info"
        # The reporting admin (the "person") is recorded on the event.
        assert ev.user_id is not None
        assert "created user alice" in (ev.evidence or "")
        # Automation job: log_event auto-enqueued this event.
        assert s.query(AutomationJob).filter(
            AutomationJob.event_id == ev.id).count() == 1
    finally:
        s.close()

    # And the event shows in the website's own event log.
    r2 = admin_client._client.get(
        "/api/security/events?source=security-lab-exe",
        headers={"X-CSRF-Token": admin_client._csrf()})
    assert r2.status_code == 200
    ids = {item["id"] for item in r2.json()["items"]}
    assert data["event_id"] in ids


def test_lab_event_requires_admin(auth_client, db):
    r = auth_client._client.post(
        "/api/security/event", json=_payload(),
        headers={"X-CSRF-Token": auth_client._csrf()})
    assert r.status_code == 403


def test_lab_event_rejects_bad_severity(admin_client, db):
    r = admin_client._client.post(
        "/api/security/event",
        json=_payload(severity="Severe"),
        headers={"X-CSRF-Token": admin_client._csrf()})
    assert r.status_code == 422


def test_lab_event_rejects_empty_event(admin_client, db):
    r = admin_client._client.post(
        "/api/security/event", json=_payload(event=""),
        headers={"X-CSRF-Token": admin_client._csrf()})
    assert r.status_code == 422


def test_lab_event_caps_detail(admin_client, db):
    from app.database import SessionLocal
    from app.models.attact_assessment import SecurityEvent

    r = admin_client._client.post(
        "/api/security/event", json=_payload(detail="x" * 5000),
        headers={"X-CSRF-Token": admin_client._csrf()})
    assert r.status_code == 200, r.text[:500]
    s = SessionLocal()
    try:
        ev = s.query(SecurityEvent).filter(
            SecurityEvent.id == r.json()["event_id"]).first()
        assert ev is not None
        assert len(ev.evidence or "") <= 2000
    finally:
        s.close()
