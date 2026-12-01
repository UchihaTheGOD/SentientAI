"""Scanner page "Block IP" action: explicit, confirmed, backgrounded.

Blocking is an admin-only, operator-confirmed action: the IP is typed
or pre-filled from the selected finding, the user confirms, and the
block runs in a background thread. A refused IP or a dead website
never touches the scan or the findings table.
"""

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import time

import pytest
from PySide6.QtWidgets import QApplication

from ..cases import CaseStore
from ..client import BackendError
from ..config import Settings
from ..gui import dialogs
from ..gui.context import AppContext
from ..gui.page_scanner import ScannerPage
from ..scanner.engine import ScanResult
from ..scanner.findings import Finding, summarize
from ..timeline import Timeline


class FakeBackend:
    def __init__(self, settings):
        self.settings = settings
        self.started_by_gui = False
        self.log_lines = []

    @property
    def running(self):
        return False

    def stop(self):
        return True, "stopped"


class FakeClient:
    api_base = "http://127.0.0.1:8000"


class FakeAdminClient:
    """Signed in as admin; block_ip records the call."""

    is_authenticated = True

    def __init__(self):
        self.blocked = []

    def block_ip(self, ip, ttl_minutes=30, reason=""):
        self.blocked.append((ip, ttl_minutes, reason))
        return {"id": 5, "kind": "ip", "value": ip, "active": True}


class FakeAdminClientDown(FakeAdminClient):
    def block_ip(self, ip, ttl_minutes=30, reason=""):
        raise BackendError("website down")


class FakeAdminClientAnon:
    is_authenticated = False


@pytest.fixture(scope="module")
def qapp():
    app = QApplication.instance()
    return app or QApplication([])


def _ctx(tmp_path, admin_client):
    settings = Settings()
    return AppContext(
        settings=settings, data_dir=tmp_path,
        backend=FakeBackend(settings), client=FakeClient(),
        admin_client=admin_client,
        cases=CaseStore(tmp_path / "cases.json"),
        timeline=Timeline(tmp_path / "timeline.jsonl"),
        dirs={"reports": tmp_path / "reports", "logs": tmp_path / "logs",
              "history": tmp_path / "history"})


def _wait_for_status(page, text, qapp, timeout_s=5.0):
    """Pump the Qt event loop until the status line carries `text`."""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        qapp.processEvents()
        if text in page.status_label.text():
            return True
        time.sleep(0.05)
    qapp.processEvents()
    return text in page.status_label.text()


def _finding(url="http://8.8.8.8/admin"):
    return Finding("Exposed admin panel", "Sensitive files", "High",
                   "medium", "suspected", "Explanation", "Evidence",
                   url, "impact", "remediation")


def _page_with_result(ctx, finding=None):
    page = ScannerPage(ctx)
    finding = finding or _finding()
    result = ScanResult(
        target="http://8.8.8.8/", started_at="2026-10-29T22:00:00",
        finished_at="2026-10-29T22:00:05", findings=[finding],
        summary=summarize([finding]), requests_made=5, stopped=False,
        errors=[], timeline=[], limitations=[])
    page._result = result
    page._render_table()
    return page


def test_block_ip_from_selected_finding(qapp, tmp_path, monkeypatch):
    """Pre-filled from the finding's public IP, confirmed, blocked."""
    admin = FakeAdminClient()
    ctx = _ctx(tmp_path, admin)
    page = _page_with_result(ctx)
    page.table.selectRow(0)
    seen = {}
    monkeypatch.setattr(
        dialogs, "ask_text",
        lambda *a, **k: seen.setdefault("default", k.get("default", "")) or "8.8.8.8")
    monkeypatch.setattr(dialogs, "confirm", lambda *a, **k: True)
    page._block_ip()

    assert _wait_for_status(page, "Blocked 8.8.8.8 for 30 min", qapp)
    assert seen["default"] == "8.8.8.8"  # pre-filled from the finding URL
    assert admin.blocked == [
        ("8.8.8.8", 30, "blocked from Security Lab scanner")]
    assert "(block #5)" in page.status_label.text()
    # The block itself is logged locally (and bridged to the website).
    assert any(e.get("event") == "user-admin"
               and "blocked IP 8.8.8.8" in e.get("detail", "")
               for e in ctx.timeline.read_all())
    assert page._result is not None  # the scan is untouched


def test_block_ip_prefill_empty_for_hostname(qapp, tmp_path, monkeypatch):
    """A hostname finding offers no pre-fill; the operator types the IP."""
    admin = FakeAdminClient()
    ctx = _ctx(tmp_path, admin)
    page = _page_with_result(ctx, _finding("https://example.com/admin"))
    page.table.selectRow(0)
    seen = {}
    monkeypatch.setattr(
        dialogs, "ask_text",
        lambda *a, **k: seen.setdefault("default", k.get("default", "")) or "8.8.8.8")
    monkeypatch.setattr(dialogs, "confirm", lambda *a, **k: True)
    page._block_ip()

    assert _wait_for_status(page, "Blocked 8.8.8.8 for 30 min", qapp)
    assert seen["default"] == ""


def test_block_ip_refuses_private_ip(qapp, tmp_path, monkeypatch):
    """A private IP never reaches the website; no confirm is shown."""
    admin = FakeAdminClient()
    ctx = _ctx(tmp_path, admin)
    page = _page_with_result(ctx)
    monkeypatch.setattr(dialogs, "ask_text", lambda *a, **k: "192.168.1.1")
    confirmed = []
    monkeypatch.setattr(
        dialogs, "confirm",
        lambda *a, **k: confirmed.append(True) or True)
    page._block_ip()

    assert "Cannot block 192.168.1.1" in page.status_label.text()
    assert confirmed == []
    assert admin.blocked == []


def test_block_ip_cancelled(qapp, tmp_path, monkeypatch):
    admin = FakeAdminClient()
    ctx = _ctx(tmp_path, admin)
    page = _page_with_result(ctx)
    monkeypatch.setattr(dialogs, "ask_text", lambda *a, **k: None)
    monkeypatch.setattr(dialogs, "confirm", lambda *a, **k: True)
    page._block_ip()

    assert page.status_label.text() == ""
    assert admin.blocked == []


def test_block_ip_declined(qapp, tmp_path, monkeypatch):
    admin = FakeAdminClient()
    ctx = _ctx(tmp_path, admin)
    page = _page_with_result(ctx)
    monkeypatch.setattr(dialogs, "ask_text", lambda *a, **k: "8.8.8.8")
    monkeypatch.setattr(dialogs, "confirm", lambda *a, **k: False)
    page._block_ip()

    assert admin.blocked == []


def test_block_ip_requires_admin(qapp, tmp_path, monkeypatch):
    """Not signed in as admin: no dialog is shown at all."""
    ctx = _ctx(tmp_path, FakeAdminClientAnon())
    page = _page_with_result(ctx)
    asked = []
    monkeypatch.setattr(
        dialogs, "ask_text",
        lambda *a, **k: asked.append(True) or "8.8.8.8")
    page._block_ip()

    assert asked == []
    assert "Sign in as admin" in page.status_label.text()


def test_block_ip_website_down_keeps_scan(qapp, tmp_path, monkeypatch):
    """Website down: the block fails honestly and the scan is kept."""
    admin = FakeAdminClientDown()
    ctx = _ctx(tmp_path, admin)
    page = _page_with_result(ctx)
    monkeypatch.setattr(dialogs, "ask_text", lambda *a, **k: "8.8.8.8")
    monkeypatch.setattr(dialogs, "confirm", lambda *a, **k: True)
    page._block_ip()

    assert _wait_for_status(page, "Block failed for 8.8.8.8", qapp)
    assert "website down" in page.status_label.text()
    assert page._result is not None
    assert page.table.rowCount() == 1
