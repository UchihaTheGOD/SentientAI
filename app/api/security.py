"""Security admin API — ATTACT, events, triage + demo."""
from __future__ import annotations
import json
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session
from pydantic import BaseModel
from app.database import get_db
from app.services.auth_service import require_admin
from app.models.user import User
from app.models.attact_assessment import AttactAssessment, AttactFinding, SecurityEvent
from app.models.sentinel_incident import SentinelIncident
from app.services import audit as audit_svc

router = APIRouter(prefix="/api/security", tags=["security"])

class AttactRunBody(BaseModel):
    target: str = "http://127.0.0.1:8000"
    checks: list[str] | None = None
    timeout: float = 6.0
    max_requests: int = 120
    allowlist: list[str] | None = None

@router.post("/attact/run")
def attact_run(body: AttactRunBody, request: Request, db: Session = Depends(get_db), user: User = Depends(require_admin)):
    from ATTACT.scope import ScopeError
    from app.services.attact_runner import run_and_persist
    cid = getattr(request.state, "correlation_id", None)
    try:
        assessment, report = run_and_persist(
            db=db, target_url=body.target, allowlist=body.allowlist,
            confirm_authorized=True, checks=body.checks, timeout=body.timeout,
            max_requests=body.max_requests, created_by=user.id, request=request, correlation_id=cid,
        )
    except ScopeError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e)[:500])
    audit_svc.record(db, "moderation.action", user=user, target_type="attact_assessment", target_id=str(assessment.id), detail=f"attact run {assessment.run_id}", request=request)
    return {"assessment_id": assessment.id, "run_id": assessment.run_id, "target": assessment.target, "request_count": assessment.request_count, "findings": len(report.findings), "status": assessment.status}


# -- Security Lab (.exe) scan reports --------------------------------------
# The desktop scanner runs entirely on the operator's PC and never talks
# to the website on its own, so its findings used to live only in the
# .exe's local timeline. This endpoint is the bridge: the .exe reports
# each finished scan here, the website persists one security event per
# finding (plus one scan summary), and those events show in the website
# logs and dashboard. log_event() auto-enqueues every persisted event
# into the AI automation queue, so the Automation Center AI-analyses
# each reported finding; nothing here runs the AI inline.
_SCAN_SEVERITIES = ("Critical", "High", "Medium", "Low", "Informational")
_SCAN_CONFIDENCES = ("high", "medium", "low")
_SCAN_STATUSES = ("suspected", "verified", "inconclusive")
_SEVERITY_RANK = {s: i for i, s in enumerate(_SCAN_SEVERITIES)}
_MAX_SCAN_FINDINGS = 200


class ScanReportFinding(BaseModel):
    name: str
    category: str
    severity: str
    confidence: str
    status: str
    explanation: str = ""
    evidence: str = ""
    url: str = ""
    impact: str = ""
    remediation: str = ""
    reference: str = ""


class ScanReportBody(BaseModel):
    target: str
    scanner: str = "security-lab-exe"
    findings: list[ScanReportFinding] = []
    summary: dict[str, int] | None = None
    requests_made: int = 0
    duration_ms: int | None = None
    scanned_at: str | None = None
    total_findings: int | None = None


def _valid_scan_target(target: str) -> bool:
    from urllib.parse import urlparse
    try:
        parts = urlparse(target)
    except Exception:
        return False
    return parts.scheme in ("http", "https") and bool(parts.netloc)


@router.post("/scan-report")
def scan_report(body: ScanReportBody, request: Request, db: Session = Depends(get_db), user: User = Depends(require_admin)):
    from app.services.security_events import log_event
    if not _valid_scan_target(body.target):
        raise HTTPException(status_code=422, detail="target must be an http(s) URL")
    if len(body.findings) > _MAX_SCAN_FINDINGS:
        raise HTTPException(status_code=422, detail=f"at most {_MAX_SCAN_FINDINGS} findings per report")
    if body.requests_made < 0:
        raise HTTPException(status_code=422, detail="requests_made must be >= 0")
    for f in body.findings:
        if f.severity not in _SCAN_SEVERITIES:
            raise HTTPException(status_code=422, detail=f"unknown severity: {f.severity}")
        if f.confidence not in _SCAN_CONFIDENCES:
            raise HTTPException(status_code=422, detail=f"unknown confidence: {f.confidence}")
        if f.status not in _SCAN_STATUSES:
            raise HTTPException(status_code=422, detail=f"unknown status: {f.status}")
    # One security event per finding — comprehensively, nothing is
    # dropped: every finding the .exe reports is logged and queued.
    finding_ids: list[int] = []
    for f in body.findings:
        parts = [p for p in ((f.evidence or "").strip(),
                             (f.explanation or "").strip()) if p]
        ev = log_event(
            db, event_type="attact.finding",
            category=(f.category or "")[:60],
            severity=f.severity, confidence=f.confidence,
            source="security-lab-exe", request=request, user_id=user.id,
            evidence=" | ".join(parts)[:2000],
            meta={"target": body.target, "check": (f.name or "")[:500],
                  "url": (f.url or "")[:500], "status": f.status,
                  "scanner": (body.scanner or "security-lab-exe")[:200],
                  "impact": (f.impact or "")[:500],
                  "remediation": (f.remediation or "")[:500],
                  "reference": (f.reference or "")[:500]})
        finding_ids.append(ev.id)
    total = body.total_findings if body.total_findings is not None else len(body.findings)
    omitted = max(0, total - len(body.findings))
    top = "info"
    if body.findings:
        top = min(body.findings, key=lambda f: _SEVERITY_RANK[f.severity]).severity
    summary_text = (f"Scan of {body.target}: {len(body.findings)} finding(s), "
                    f"{body.requests_made} request(s)")
    if omitted:
        summary_text += (f" ({omitted} finding(s) omitted by the "
                         f"{_MAX_SCAN_FINDINGS}-finding cap)")
    scan_ev = log_event(
        db, event_type="attact.scan", category="scan", severity=top,
        source="security-lab-exe", request=request, user_id=user.id,
        evidence=summary_text[:2000],
        meta={"target": body.target, "summary": body.summary or {},
              "requests_made": body.requests_made,
              "duration_ms": body.duration_ms,
              "scanned_at": body.scanned_at,
              "scanner": (body.scanner or "security-lab-exe")[:200],
              "total_findings": total})
    # Every persisted event was auto-enqueued by log_event, so the
    # queued count is the number of events written.
    return {"scan_event_id": scan_ev.id, "finding_event_ids": finding_ids,
            "queued": len(finding_ids) + 1}

# -- Security Lab (.exe) general event bridge ------------------------------
# The .exe logs everything it does locally (backend, settings, cases,
# lab, diagnostics, inference, evaluation, user-admin, report...).
# This endpoint is the general bridge: the .exe reports each local
# event here, the website persists one security event, and it shows in
# the website log and dashboard. "scan" events are NOT sent here —
# the scan-report endpoint above already covers scans in full detail.
_LAB_EVENT_SEVERITIES = ("info", "low", "medium", "high", "critical")


class LabEventBody(BaseModel):
    event: str
    detail: str = ""
    source: str = ""
    category: str | None = None
    severity: str = "info"


@router.post("/event")
def lab_event(body: LabEventBody, request: Request, db: Session = Depends(get_db), user: User = Depends(require_admin)):
    from app.services.security_events import log_event
    event = (body.event or "").strip()
    if not event:
        raise HTTPException(status_code=422, detail="event is required")
    if body.severity not in _LAB_EVENT_SEVERITIES:
        raise HTTPException(status_code=422, detail=f"unknown severity: {body.severity}")
    ev = log_event(
        db, event_type=f"lab.{event[:80]}",
        category=(body.category or event)[:60],
        severity=body.severity, confidence="high",
        source="security-lab-exe", request=request, user_id=user.id,
        evidence=(body.detail or "")[:2000],
        meta={"lab_event": event[:80],
              "lab_source": (body.source or "")[:200]})
    # log_event auto-enqueued this event into the AI automation queue.
    return {"event_id": ev.id, "queued": True}

@router.get("/assessments")
def list_assessments(db: Session = Depends(get_db), user: User = Depends(require_admin)):
    rows = db.query(AttactAssessment).order_by(AttactAssessment.created_at.desc()).limit(50).all()
    return {"items": [{"id": r.id, "run_id": r.run_id, "target": r.target, "created_at": r.created_at.isoformat() if r.created_at else None, "request_count": r.request_count, "status": r.status} for r in rows]}

@router.get("/assessments/{aid}/export")
def export_assessment(aid: int, db: Session = Depends(get_db), user: User = Depends(require_admin)):
    row = db.query(AttactAssessment).filter(AttactAssessment.id == aid).first()
    if not row:
        raise HTTPException(status_code=404, detail="not found")
    data = json.loads(row.report_json) if row.report_json else {}
    return JSONResponse(data)

@router.get("/events")
def list_events(category: str | None = None, severity: str | None = None, source: str | None = None, ip: str | None = None, db: Session = Depends(get_db), user: User = Depends(require_admin)):
    q = db.query(SecurityEvent).order_by(SecurityEvent.created_at.desc()).limit(200)
    rows = q.all()
    if category:
        rows = [r for r in rows if r.category == category]
    if severity:
        rows = [r for r in rows if r.severity == severity]
    if source:
        rows = [r for r in rows if r.source == source]
    if ip:
        rows = [r for r in rows if (r.ip_address or "") == ip]
    return {"items": [{"id": r.id, "created_at": r.created_at.isoformat() if r.created_at else None, "event_type": r.event_type, "category": r.category, "severity": r.severity, "source": r.source, "evidence": r.evidence} for r in rows]}

@router.get("/events/export")
def export_events(db: Session = Depends(get_db), user: User = Depends(require_admin)):
    rows = db.query(SecurityEvent).order_by(SecurityEvent.created_at.desc()).limit(500).all()
    return {"items": [{"id": r.id, "event_type": r.event_type, "evidence": r.evidence} for r in rows]}


class TriageBody(BaseModel):
    status: str
    note: str | None = None


@router.post("/findings/{fid}/triage")
def triage_finding(fid: int, body: TriageBody, request: Request, db: Session = Depends(get_db), user: User = Depends(require_admin)):
    from datetime import datetime, timezone
    row = db.query(AttactFinding).filter(AttactFinding.id == fid).first()
    if not row:
        raise HTTPException(status_code=404, detail="not found")
    if body.status not in ("fixed", "false_positive", "open"):
        raise HTTPException(status_code=400, detail="invalid status")
    row.triage_status = body.status
    row.triage_note = (body.note or "")[:2000]
    row.triage_by = user.id
    row.triage_at = datetime.now(timezone.utc)
    db.commit()
    audit_svc.record(db, "moderation.action", user=user, target_type="attact_finding", target_id=str(fid), detail=f"triage {body.status}", request=request)
    return {"id": row.id, "triage_status": row.triage_status}


@router.post("/demo/run/{case_id}")
def demo_run(case_id: str, request: Request, db: Session = Depends(get_db), user: User = Depends(require_admin)):
    from app.services.demo_cases import get_case
    from app.services.classifier import classify_log, fuse_classification
    from app.services.security_events import log_event, redact
    case = get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="unknown case")
    from app.main import create_app
    from starlette.testclient import TestClient
    app = create_app()
    c = TestClient(app)
    path = case["path"]
    method = case.get("method", "GET")
    c.get("/")
    csrf = c.cookies.get("csrf_token", "")
    if not path.startswith("/"):
        path = "/" + path
    try:
        if method == "GET":
            resp = c.get(path)
        elif method == "POST":
            payload = case.get("payload")
            if case_id == "csrf-01":
                resp = c.post(path, json={"log_text": "test"}, headers={})
            else:
                if payload:
                    resp = c.post(path, data=payload, headers={"X-CSRF-Token": csrf})
                else:
                    resp = c.post(path, headers={"X-CSRF-Token": csrf})
        elif method == "OPTIONS":
            resp = c.options(path)
        else:
            resp = c.get(path)
        resp_status = resp.status_code
        resp_text = resp.text[:3000] if hasattr(resp, "text") else ""
        resp_headers = dict(resp.headers) if hasattr(resp, "headers") else {}
    except Exception as e:
        resp_status = 500
        resp_text = str(e)[:2000]
        resp_headers = {}
    evidence = f"case {case_id} {method} {path} -> {resp_status} hdrs={list(resp_headers.keys())[:8]} body={resp_text[:600]}"
    evidence = redact(evidence) or evidence
    try:
        inference = classify_log(evidence, kind="log", max_new_tokens=64)
        fusion = fuse_classification(evidence, inference)
    except Exception as e:
        inference = {"source": "cyberllm", "status": "error", "error": str(e)[:300], "classification": "needs_review", "confidence": "low"}
        fusion = {"fused_verdict": "needs_review", "fused_score": 50, "error": str(e)[:500], "rules": {"evidence": []}}
    inc_id = None
    try:
        from datetime import datetime as _dt, timezone as _tz, timedelta as _td
        from app.services.incident_service import create_incident
        recent = db.query(SentinelIncident).filter(SentinelIncident.created_at >= _dt.now(_tz.utc) - _td(minutes=10)).all()
        dup = next((r for r in recent if r.log_text and evidence[:200] in (r.log_text or "")), None)
        if dup:
            inc_id = dup.id
        else:
            inc = create_incident(db, log_text=evidence, ip_address="127.0.0.1", fused={"fused_score": fusion.get("fused_score", 50), "fused_verdict": fusion.get("fused_verdict", "needs_review"), "rules": {"evidence": fusion.get("rules", {}).get("evidence", []) if isinstance(fusion.get("rules"), dict) else []}}, classification=inference)
            inc_id = inc.id
    except Exception:
        pass
    try:
        log_event(db, event_type="demo.run", category=case.get("category"), severity="info", confidence="high", source="demo", request=request, route=path, http_status=resp_status, evidence=evidence, meta={"case_id": case_id, "fusion": fusion.get("fused_verdict"), "incident_id": inc_id})
    except Exception:
        pass
    return {"case_id": case_id, "app_status": resp_status, "ground_truth": case.get("ground_truth", ""), "evidence": evidence, "fusion": fusion, "classification": inference, "incident_id": inc_id, "limitations": inference.get("limitations", [])}
