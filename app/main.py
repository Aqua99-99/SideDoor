"""PerimeterProof 대시보드 백엔드 (FastAPI, 127.0.0.1:8000).

- 발견 / 점검 / 검증 / 보고서 API를 제공한다.
- 검증·모드 전환은 사람 승인(approved=true)이 있어야 실행된다.
- 대상은 로컬 목업(127.0.0.1/localhost)으로만 제한된다.
"""
from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, PlainTextResponse
from pydantic import BaseModel

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scanner.checks import run_checks  # noqa: E402
from scanner.config import validate_base_url  # noqa: E402
from scanner.discovery import discover  # noqa: E402
from scanner.report import build_report  # noqa: E402
from scanner.risk import score_all  # noqa: E402
from scanner.verify import verify  # noqa: E402

app = FastAPI(title="PerimeterProof MVP")
BASE_URL = "http://127.0.0.1:8001"
STATE: dict = {"assets": [], "findings": [], "verify": None, "report_path": None}


class BaseUrlIn(BaseModel):
    base_url: str = BASE_URL


class ApproveIn(BaseModel):
    approved: bool = False


class ModeIn(BaseModel):
    patched: bool
    approved: bool = False


@app.get("/")
def index():
    return FileResponse(ROOT / "app" / "static" / "index.html")


@app.get("/api/health")
def health():
    return {"status": "ok", "base_url": BASE_URL, "assets": len(STATE["assets"]),
            "findings": len(STATE["findings"])}


@app.post("/api/discover")
def api_discover(body: BaseUrlIn):
    try:
        assets = discover(body.base_url)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    STATE["assets"] = assets
    return {"assets": assets, "count": len(assets)}


@app.post("/api/scan")
def api_scan(body: BaseUrlIn):
    try:
        findings = score_all(run_checks(body.base_url))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    STATE["findings"] = findings
    return {"findings": findings,
            "vuln_count": sum(1 for f in findings if f["vulnerable"])}


@app.post("/api/verify")
def api_verify(body: ApproveIn):
    if not body.approved:
        raise HTTPException(status_code=400, detail="검증은 사람 승인이 필요합니다. approved=true로 보내세요.")
    result = verify(BASE_URL)
    STATE["verify"] = {k: v for k, v in result.items() if k in
                       ("before_vuln", "after_vuln", "before_pp01_status",
                        "patched_pp01_status", "conclusion")}
    # 대시보드는 현재(패치 후) 상태를, 보고서는 점검 당시(패치 전) 발견을 보여준다.
    STATE["scan_findings"] = result["before"]
    STATE["findings"] = result["after"]
    return STATE["verify"]


@app.post("/api/mode")
def api_mode(body: ModeIn):
    if not body.approved:
        raise HTTPException(status_code=400, detail="모드 전환은 사람 승인이 필요합니다.")
    import httpx
    from scanner.config import ADMIN_TOKEN
    with httpx.Client(timeout=5, trust_env=False) as client:
        r = client.post(f"{BASE_URL}/admin/mode", json={"patched": body.patched},
                        headers={"X-Admin-Token": ADMIN_TOKEN})
        r.raise_for_status()
    return {"patched": body.patched}


@app.get("/api/report", response_class=PlainTextResponse)
def api_report():
    # 보고서 본문은 점검 당시 발견(패치 전)을 기준으로 하고, 검증 섹션에 전후 비교를 싣는다.
    findings = STATE.get("scan_findings") or STATE["findings"]
    md = build_report(BASE_URL, STATE["assets"], findings, STATE["verify"])
    outdir = ROOT / "outputs" / "reports"
    outdir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    path = outdir / f"report-{ts}.md"
    path.write_text(md, encoding="utf-8")
    (outdir / "latest.md").write_text(md, encoding="utf-8")
    STATE["report_path"] = str(path)
    return md


@app.get("/api/state")
def api_state():
    return STATE
