"""General event bridge: every local .exe log_event is also reported to
the website log, best-effort and non-blocking.

The local timeline is the durable copy: a dead website, a missing
admin session, or a skipped event type must never lose the local log
or raise. "scan" is skipped here — the scan-report endpoint covers it
in full detail.
"""

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import json
import time

import pytest
import requests

from ..cases import CaseStore
from ..client import AuthError, BackendClient, ValidationError
from ..config import Settings
from ..gui.context import AppContext
from ..timeline import Timeline


# -- BackendClient.report_event --------------------------------------------


def _response(status, payload=None):
    resp = requests.Response()
    resp.status_code = status
    if payload is not None:
        resp._content = json.dumps(payload).encode()
        resp.headers["Content-Type"] = "application/json"
    else:
        resp._content = b""
    return resp


def _authed_client():
    client = BackendClient("http://127.0.0.1:1")
    client._authed = True
    client.session.cookies.set("csrf_token", "test-csrf")
    return client


def test_report_event_posts_payload(monkeypatch):
    client = _authed_client()
    seen = {}

    def fake_post(url, **kwargs):
        seen["url"] = url
        seen["payload"] = kwargs.get("json")
        seen["headers"] = kwargs.get("headers")
        return _response(200, {"event_id": 12, "queued": True})

    monkeypatch.setattr(client.session, "post", fake_post)
    result = client.report_event("user-admin", "created user alice",
                                 "users")
    assert result["queued"] is True
    assert seen["url"] == "http://127.0.0.1:1/api/security/event"
    assert seen["payload"] == {"event": "user-admin",
                               "detail": "created user alice",
                               "source": "users"}
    assert seen["headers"]["X-CSRF-Token"] == "test-csrf"


def test_report_event_requires_authentication():
    client = BackendClient("http://127.0.0.1:1")
    with pytest.raises(AuthError, match="not logged in"):
        client.report_event("user-admin", "created user alice")


def test_report_event_422_maps_to_validation_error(monkeypatch):
    client = _authed_client()
    monkeypatch.setattr(
        client.session, "post",
        lambda url, **kw: _response(422, {"detail": "unknown severity"}))
    with pytest.raises(ValidationError):
        client.report_event("user-admin", "created user alice")


# -- AppContext.log_event bridge -------------------------------------------


@pytest.fixture(scope="module")
def qapp():
    from PySide6.QtWidgets import QApplication

    app = QApplication.instance()
    return app or QApplication([])


class FakeBackend:
    def __init__(self, settings):
        self.settings = settings

    @property
    def running(self):
        return False

    def stop(self):
        return True, "stopped"


class FakeClient:
    api_base = "http://127.0.0.1:8000"


class FakeAdminClient:
    """Not signed in: no is_authenticated flag, no report_event."""
    pass


class FakeAdminClientDown:
    """Signed in as admin, but the website is unreachable."""

    is_authenticated = True

    def report_event(self, event, detail, source=""):
        from ..client import BackendError

        raise BackendError("website down")


class FakeAdminClientUp:
    """Signed in as admin; the website accepts the event."""

    is_authenticated = True

    def __init__(self):
        self.reported = []

    def report_event(self, event, detail, source=""):
        self.reported.append({"event": event, "detail": detail,
                              "source": source})
        return {"event_id": 12, "queued": True}


def _ctx_with_admin(tmp_path, admin_client):
    settings = Settings()
    return AppContext(
        settings=settings, data_dir=tmp_path,
        backend=FakeBackend(settings), client=FakeClient(),
        admin_client=admin_client,
        cases=CaseStore(tmp_path / "cases.json"),
        timeline=Timeline(tmp_path / "timeline.jsonl"),
        dirs={"reports": tmp_path / "reports", "logs": tmp_path / "logs",
              "history": tmp_path / "history"})


def _timeline_events(ctx):
    return ctx.timeline.read_all()


def _wait_for_report(admin, qapp, timeout_s=5.0):
    """Pump the Qt event loop until the fake admin records a report."""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        qapp.processEvents()
        if admin.reported:
            return True
        time.sleep(0.05)
    qapp.processEvents()
    return bool(admin.reported)


def test_log_event_reports_to_website_when_admin(qapp, tmp_path):
    """Admin signed in: the local event is also reported to the website."""
    admin = FakeAdminClientUp()
    ctx = _ctx_with_admin(tmp_path, admin)
    ctx.log_event("user-admin", "created user alice", "users")

    assert _wait_for_report(admin, qapp)
    assert admin.reported[0] == {"event": "user-admin",
                                 "detail": "created user alice",
                                 "source": "users"}
    # And the local timeline still has it.
    assert any(e.get("event") == "user-admin"
               for e in _timeline_events(ctx))


def test_log_event_skips_scan(qapp, tmp_path):
    """Scans are not double-reported: the scan-report endpoint owns them."""
    admin = FakeAdminClientUp()
    ctx = _ctx_with_admin(tmp_path, admin)
    ctx.log_event("scan", "http://127.0.0.1:9/: 2 findings", "scanner")

    time.sleep(0.3)
    qapp.processEvents()
    assert admin.reported == []
    assert any(e.get("event") == "scan" for e in _timeline_events(ctx))


def test_log_event_keeps_local_when_website_down(qapp, tmp_path):
    """Website down: the local log still works and nothing raises."""
    ctx = _ctx_with_admin(tmp_path, FakeAdminClientDown())
    ctx.log_event("settings", "control-center settings saved",
                  "control-center")

    time.sleep(0.3)
    qapp.processEvents()
    assert any(e.get("event") == "settings"
               for e in _timeline_events(ctx))


def test_log_event_skips_when_not_admin(qapp, tmp_path):
    """Not signed in as admin: no report is attempted, local log kept."""
    ctx = _ctx_with_admin(tmp_path, FakeAdminClient())
    ctx.log_event("case", "case #1 -> open", "cases")

    time.sleep(0.3)
    qapp.processEvents()
    assert any(e.get("event") == "case" for e in _timeline_events(ctx))
