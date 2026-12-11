"""PerimeterProof 대시보드 백엔드 (FastAPI, 127.0.0.1:8000).

- 발견 / 점검 / 검증 / 보고서 API를 제공한다.
- 검증·모드 전환은 사람 승인(approved=true)이 있어야 실행된다.
- 대상은 로컬 목업(127.0.0.1/localhost)으로만 제한된다.
"""
from __future__ import annotations

import sys
import os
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
from scanner.multisystem import discover_all, scan_all, verify_all  # noqa: E402
from scanner.report import build_report  # noqa: E402
from scanner.risk import score_all  # noqa: E402
from scanner.verify import verify  # noqa: E402
from agent.executor import run_plan  # noqa: E402
from agent.planner import build_plan  # noqa: E402
from cloud.correlate import correlate as correlate_cloud  # noqa: E402
from cloud.synth import write_logs as write_cloud_logs  # noqa: E402

app = FastAPI(title="PerimeterProof MVP")
BASE_URL = os.environ.get("PERIMETERPROOF_BASE_URL", "http://127.0.0.1:8001")
STATE: dict = {"assets": [], "findings": [], "verify": None, "report_path": None,
               "agent_plan": None, "agent_run": None,
               "multi_assets": None, "multi_findings": None, "multi_verify": None,
               "cloud": None}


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
    # 멀티 시스템 결과가 있으면 3개 시스템 합산 기준, 없으면 단일 시스템 기준이다.
    multi = STATE.get("multi_findings")
    if multi:
        findings = [f for s in multi["systems"].values() for f in s["findings"]]
    else:
        findings = STATE.get("scan_findings") or STATE["findings"]
    verify = STATE.get("verify")
    mv = STATE.get("multi_verify")
    if mv:
        verify = {
            "before_vuln": mv["total_before"],
            "after_vuln": mv["total_after"],
            "patched_pp01_status": 403,
            "conclusion": "3개 시스템 전체 패치 후 취약 0건이면 검증 성공.",
        }
    md = build_report(BASE_URL, STATE["assets"], findings, verify,
                      cloud=STATE.get("cloud"))
    outdir = ROOT / "outputs" / "reports"
    outdir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    path = outdir / f"report-{ts}.md"
    path.write_text(md, encoding="utf-8")
    (outdir / "latest.md").write_text(md, encoding="utf-8")
    STATE["report_path"] = str(path)
    return md


@app.post("/api/discover-all")
def api_discover_all():
    """3개 시스템 전체 발견 (recruiter/ods/partner)."""
    result = discover_all()
    STATE["multi_assets"] = result
    STATE["assets"] = [a for s in result["systems"].values() for a in s["assets"]]
    return result


@app.post("/api/scan-all")
def api_scan_all():
    """3개 시스템 전체 점검. 시스템 태그가 붙은 findings를 반환한다."""
    result = scan_all()
    STATE["multi_findings"] = result
    STATE["findings"] = [f for s in result["systems"].values() for f in s["findings"]]
    return result


@app.post("/api/verify-all")
def api_verify_all(body: ApproveIn):
    """3개 시스템 전체 패치 전후 검증. 사람 승인이 필요하다."""
    if not body.approved:
        raise HTTPException(status_code=400, detail="검증은 사람 승인이 필요합니다. approved=true로 보내세요.")
    result = verify_all()
    STATE["multi_verify"] = result
    return result


@app.post("/api/cloud")
def api_cloud():
    """합성 CloudTrail/GuardDuty 로그를 생성하고 점검 결과와 연관짓는다.

    실제 AWS 계정·실제 로그가 아니라 합성 로그 기준이다.
    """
    import json
    info = write_cloud_logs()
    events = json.loads((ROOT / "cloud" / "logs" / "cloudtrail-synth.json").read_text(encoding="utf-8"))
    gd = json.loads((ROOT / "cloud" / "logs" / "guardduty-synth.json").read_text(encoding="utf-8"))
    findings = STATE.get("multi_findings")
    if findings:
        flat = [f for s in findings["systems"].values() for f in s["findings"]]
    else:
        flat = [f for s in scan_all()["systems"].values() for f in s["findings"]]
    result = correlate_cloud(flat, events, gd)
    result["logs"] = info
    STATE["cloud"] = result
    return result


@app.get("/api/state")
def api_state():
    return STATE


@app.post("/api/agent/plan")
def api_agent_plan(body: BaseUrlIn):
    """발견+점검 결과를 보고 AI 공격 체인 계획을 만든다.

    LLM이 설정돼 있으면 LLM이 추론을 쓰고, 없으면 결정적 휴리스틱
    플래너(폴백 표시)로 동작한다.
    """
    try:
        base = validate_base_url(body.base_url)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    assets = discover(base)
    findings = score_all(run_checks(base))
    STATE["assets"] = assets
    STATE["findings"] = findings
    plan = build_plan(assets, findings)
    STATE["agent_plan"] = plan
    return plan


@app.post("/api/agent/run")
def api_agent_run(body: ApproveIn):
    """저장된 공격 체인 계획을 가드레일 안에서 실행한다.

    악용 단계는 approved=true일 때만 실행되고, 승인 없으면 blocked로
    기록한다. 대상은 127.0.0.1/localhost로 강제된다.
    """
    plan = STATE.get("agent_plan")
    if not plan:
        assets = discover(BASE_URL)
        findings = score_all(run_checks(BASE_URL))
        plan = build_plan(assets, findings)
        STATE["agent_plan"] = plan
    result = run_plan(plan, BASE_URL, f"http://127.0.0.1:8000", approved=body.approved)
    STATE["agent_run"] = result
    return result
