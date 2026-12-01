"""GUI tests for the Tunnel Manager on the Control Center page.

The tunnel URL arrives from tunnel.py's background reader thread, so
the page must route it through a Qt signal (thread-safe, queued) and
never let the reader touch a widget directly. These tests drive that
path: the on_url callback is invoked from a worker thread and the
label must still update on the GUI thread.
"""

import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import threading
import time
from types import SimpleNamespace

import pytest
from PySide6.QtWidgets import QApplication, QMessageBox

from ..cases import CaseStore
from ..config import Settings
from ..gui import page_control as pc
from ..gui.context import AppContext
from ..gui.page_control import ControlCenterPage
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
    pass


@pytest.fixture(scope="module")
def qapp():
    app = QApplication.instance()
    return app or QApplication([])


@pytest.fixture
def ctx(tmp_path):
    settings = Settings()
    return AppContext(
        settings=settings, data_dir=tmp_path,
        backend=FakeBackend(settings), client=FakeClient(),
        admin_client=FakeAdminClient(),
        cases=CaseStore(tmp_path / "cases.json"),
        timeline=Timeline(tmp_path / "timeline.jsonl"),
        dirs={"reports": tmp_path / "reports", "logs": tmp_path / "logs",
              "history": tmp_path / "history"})


def _fake_tunnel():
    return SimpleNamespace(provider="ngrok", mode="temporary",
                          local_url="http://127.0.0.1:8000",
                          public_url="", pid=1234, running=True,
                          failure_reason="",
                          stop=lambda: None)


def _wait_for_label(page, text, qapp, timeout_s=5.0):
    """Pump the Qt event loop until the label carries `text`."""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        qapp.processEvents()
        if text in page.lbl_tunnel_url.text():
            return True
        time.sleep(0.05)
    qapp.processEvents()
    return text in page.lbl_tunnel_url.text()


def test_tunnel_page_builds_and_lists_providers(qapp, ctx):
    """The ported Tunnel Manager section exists and reports providers."""
    page = ControlCenterPage(ctx)
    assert page.cb_tunnel_provider.count() == 4
    assert page.cb_tunnel_mode.count() == 2
    # detect_providers runs at construction; ssh (Pinggy) is present in
    # this VM, the rest are not — either way the label is populated.
    assert "pinggy" in page.lbl_tunnel_providers.text()
    assert page.lbl_tunnel_url.text() == "No tunnel running."
    page._tunnel_watchdog.stop()


def test_tunnel_url_from_reader_thread_updates_label(qapp, ctx, monkeypatch):
    """on_url fired from a non-GUI thread must still update the label.

    Regression test for the threading bug: the old code passed a lambda
    that called lbl_tunnel_url.setText() directly, and tunnel.py invokes
    on_url from its background reader thread — updating a Qt widget
    from a non-GUI thread is undefined behaviour. The callback now
    emits a signal (queued to the GUI thread) instead.
    """
    page = ControlCenterPage(ctx)
    page.cb_tunnel_provider.setCurrentText("ngrok")
    assert page._tunnel is None
    captured = {}

    def fake_start(provider, mode, local_url, tunnel_name="", token="",
                   on_url=None, on_failure=None):
        captured["on_url"] = on_url
        return _fake_tunnel()

    monkeypatch.setattr(pc, "start_tunnel", fake_start)
    monkeypatch.setattr(QMessageBox, "question",
                        lambda *a, **k: QMessageBox.Yes)
    page._start_tunnel()
    assert page._tunnel is not None
    assert captured["on_url"] is not None
    assert "Waiting for the provider" in page.lbl_tunnel_url.text()

    # Simulate tunnel.py's reader thread reporting the URL.
    t = threading.Thread(
        target=lambda: captured["on_url"]("https://abc.ngrok-free.app"))
    t.start()
    t.join()

    assert _wait_for_label(page, "https://abc.ngrok-free.app", qapp)
    assert "ngrok" in page.lbl_tunnel_url.text()
    page._tunnel_watchdog.stop()


def test_tunnel_ngrok_token_refused_until_saved(qapp, ctx, monkeypatch):
    """A pasted ngrok token must not be silently ignored on start."""
    page = ControlCenterPage(ctx)
    page.cb_tunnel_provider.setCurrentText("ngrok")
    page.ed_tunnel_token.setText("tok123")
    started = []
    monkeypatch.setattr(pc, "start_tunnel",
                        lambda *a, **k: started.append(True))
    monkeypatch.setattr(QMessageBox, "question",
                        lambda *a, **k: QMessageBox.Yes)
    page._start_tunnel()
    assert started == []
    assert "not used for ngrok" in page.lbl_tunnel_url.text()
    page._tunnel_watchdog.stop()
