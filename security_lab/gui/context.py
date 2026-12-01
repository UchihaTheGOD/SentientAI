"""Shared application context handed to every page.

Pages never construct their own backend/client objects: they use the
ones here, so tests can substitute stubs and the GUI stays consistent
(a settings change updates the live objects, not a copy).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from ..backend import BackendManager
from ..cases import CaseStore
from ..client import BackendClient
from ..config import Settings, ensure_data_dirs
from ..timeline import Timeline


@dataclass
class AppContext:
    settings: Settings
    data_dir: Path
    backend: BackendManager
    client: BackendClient
    admin_client: BackendClient
    cases: CaseStore
    timeline: Timeline
    navigate: Callable[[str], None] | None = None
    dirs: dict[str, Path] = field(default_factory=dict)
    # In-flight website-report workers, kept alive until they finish.
    # (A QThread with no live reference may be collected mid-run.)
    _report_workers: list = field(default_factory=list, repr=False)

    @classmethod
    def create(cls, settings: Settings,
               data_dir: Path | None = None) -> "AppContext":
        from ..config import user_data_dir

        base = data_dir or user_data_dir()
        dirs = ensure_data_dirs(base)
        backend = BackendManager(settings, base)
        client = BackendClient(settings.api_base)
        admin_client = BackendClient(settings.api_base)
        return cls(
            settings=settings, data_dir=base, backend=backend,
            client=client, admin_client=admin_client,
            cases=CaseStore(base / "cases.json"),
            timeline=Timeline(base / "timeline.jsonl"),
            dirs=dirs,
        )

    def apply_settings(self) -> None:
        """Push edited settings into the live backend/client objects."""
        self.backend.settings = self.settings
        self.client.api_base = self.settings.api_base
        self.admin_client.api_base = self.settings.api_base

    def log_event(self, event: str, detail: str = "", source: str = "") -> None:
        try:
            self.timeline.append(event, detail, source)
        except Exception:
            pass
        # General event bridge: the same event also goes to the website
        # log, so everything the .exe does shows there — not just scans.
        # "scan" is skipped: the scan-report endpoint already covers it
        # in full detail (one event per finding + summary).
        if event == "scan":
            return
        self._report_event_to_website(event, detail, source)

    def _report_event_to_website(self, event: str, detail: str,
                                 source: str) -> None:
        """Best-effort: report one local event to the website log.

        Runs in a background thread so the UI never blocks; a failed
        or skipped report never fails the local log — the timeline is
        the durable copy. Only attempted when the admin session is
        authenticated; otherwise skipped silently.
        """
        try:
            admin = self.admin_client
            if not getattr(admin, "is_authenticated", False):
                return
            if not hasattr(admin, "report_event"):
                return
            from PySide6.QtWidgets import QApplication
            from .workers import InferenceWorker
            if QApplication.instance() is None:
                return
            worker = InferenceWorker(
                lambda: admin.report_event(event, detail, source))
        except Exception:
            return
        self._report_workers.append(worker)
        worker.finished.connect(
            lambda _d, w=worker: self._drop_report_worker(w))
        worker.error.connect(
            lambda _m, w=worker: self._drop_report_worker(w))
        try:
            worker.start()
        except Exception:
            self._drop_report_worker(worker)

    def _drop_report_worker(self, worker) -> None:
        try:
            self._report_workers.remove(worker)
        except ValueError:
            pass
