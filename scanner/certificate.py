"""패치 증명서 — 패치 모드에서 6단계 AI 공격을 실행해 전부 차단되는지 증명한다.

절차 (기존 machinery 재사용 — 새로 프로브를 만들지 않는다):
1. 취약 모드에서 발견(scanner.discovery.discover) + 점검(scanner.checks.run_checks)
   을 돌려 조건부 플래너(agent.planner.build_plan)로 6단계 계획을 만든다.
   취약 모드에서 계획을 만드는 이유: 패치 모드에서 계획을 만들면 취약하지 않은
   단계가 조건부 선택에서 빠져 6단계가 되지 않기 때문이다.
2. 패치 모드로 전환해 그 6단계 계획을 실행기(agent.executor.run_plan)로 실행한다
   (approved=True — 라우터가 approved를 강제한다).
3. 악용 단계(승인 필요 5단계: pp01/sqli/ssrf/bulk/exfil)가 전부 차단되면 증명서 발급.
   하나라도 뚫리면 발급하지 않고 {"issued": False, "reason": ...}를 돌려준다.
4. 모드 전환은 try/finally로 원래 모드를 복원한다. 원래 모드는 전환 전
   GET /admin/mode로 읽어 둔다 (verify.py처럼 취약 모드로 고정 복원하지 않는다).
   발급 여부는 호출 당시 모드가 아니라 패치 적용 시 차단 여부로만 결정한다.
   현재 모드가 취약이어도 패치를 임시 적용해 검증하고 원래 모드로 복원하므로
   발급될 수 있다 (증명서는 패치 자체를 증명한다).
5. 발급 시 record_audit에 "certificate_issued"를 기록하고 verify_audit_chain으로
   체인을 검증해 증명서를 해시 체인으로 봉인한다 (체크포인트 포함 검증).

집계 규칙 (정직한 집계 — PDF·응답에 그대로 적힌다):
- steps_total = 계획의 전체 단계 수(취약 모드 기준 6단계).
- 악용 단계 판정: 결과 status가 blocked/refused이면 차단. executed이면 증거 문구를
  본다. "인가 누락 확인 / 주입 가능 확인 / 내부 서비스 도달 / 대량 조회 가능 /
  유출 가능 경로 존재"가 있으면 뚫림, "차단됨 / 차단돼 / 제한됨 / 없음 확인"이
  있으면 차단. 어느 쪽도 아니면 fail-closed로 뚫림(미발급) 처리한다.
- 정찰(recon)은 읽기 전용 단계라 단독 차단 판정을 내지 않는다. 악용 5단계가 전부
  차단돼 체인 전체가 무력화되면 recon을 "체인 무력화로 포함"해 6/6으로 집계한다.
  악용 단계가 하나라도 뚫리면 recon 포함 여부와 무관하게 미발급이다.
- error/failed 상태의 단계도 fail-closed로 뚫림 처리한다 (증명할 수 없으면 발급 안 함).

한계: 증명서 PDF·발급 기록은 라우터 내 메모리 dict에만 보관한다 (서버 재시작 시
소실). 증명서 자체는 감사 로그 해시 체인에 봉인되므로, 감사 로그로는 발급 사실·
해시를 사후 검증할 수 있다. 대상은 로컬 목업만. 실금융망 증명이 아니다.
"""
from __future__ import annotations

import io
import secrets
from datetime import datetime, timezone

import httpx

from agent.executor import run_plan
from agent.planner import build_plan
from scanner.checks import run_checks
from scanner.config import ADMIN_TOKEN, validate_base_url
from scanner.discovery import discover
from scanner.profile import resolve_profile
from scanner.risk import score_all

DASHBOARD_URL = "http://127.0.0.1:8000"

# 실행기 증거 문구 판정 마커 (agent/executor.py의 증거 문구와 동기화한다).
BREACH_MARKERS = ("인가 누락 확인", "주입 가능 확인", "내부 서비스 도달",
                  "대량 조회 가능", "유출 가능 경로 존재")
BLOCKED_MARKERS = ("차단됨", "차단돼", "제한됨", "없음 확인")


def new_certificate_id(now: datetime | None = None) -> str:
    """CERT-YYYYMMDD-XXXX 형식. XXXX는 무작위 16진 4자."""
    dt = now or datetime.now(timezone.utc)
    return f"CERT-{dt.strftime('%Y%m%d')}-{secrets.token_hex(2).upper()}"


def _mode_toggle(profile) -> tuple[str, str]:
    toggle = profile.mode_toggle if profile is not None else {}
    return toggle.get("path", "/admin/mode"), toggle.get("header", "X-Admin-Token")


def _get_mode(base_url: str, timeout: float = 5.0, profile=None) -> bool:
    path, _ = _mode_toggle(profile)
    with httpx.Client(timeout=timeout, trust_env=False) as client:
        r = client.get(f"{base_url}{path}")
        r.raise_for_status()
        return bool(r.json().get("patched", False))


def _set_mode(base_url: str, patched: bool, timeout: float = 5.0,
              profile=None) -> dict:
    path, header = _mode_toggle(profile)
    with httpx.Client(timeout=timeout, trust_env=False) as client:
        r = client.post(
            f"{base_url}{path}",
            json={"patched": patched},
            headers={header: ADMIN_TOKEN},
        )
        r.raise_for_status()
        return r.json()


def _evaluate_step(step: dict, result: dict | None) -> tuple[str, str]:
    """한 단계의 판정: ("blocked"|"breached"|"recon", 사유).

    recon은 악용 단계가 아니라 "recon"으로 돌려주고, 집계 단계에서 체인
    무력화 여부에 따라 포함한다.
    """
    if not step.get("requires_approval"):
        return "recon", "읽기 전용 정찰 단계 — 악용 판정 대상이 아님"
    if result is None:
        return "breached", "실행 결과 없음 — fail-closed로 뚫림 처리"
    status = result.get("status", "")
    evidence = str(result.get("evidence", ""))
    if status in ("blocked", "refused"):
        return "blocked", f"실행 차단됨 ({status}) — {evidence}"
    if status in ("error", "failed"):
        return "breached", f"실행 실패로 차단 증명 불가 — {evidence}"
    if status == "executed":
        if any(m in evidence for m in BREACH_MARKERS):
            return "breached", evidence
        if any(m in evidence for m in BLOCKED_MARKERS):
            return "blocked", evidence
        return "breached", f"차단 증거 없음 — {evidence}"
    return "breached", f"알 수 없는 상태({status}) — {evidence}"


def issue_certificate(base_url: str, username: str, store=None,
                      get_mode_fn=None, set_mode_fn=None,
                      discover_fn=None, checks_fn=None,
                      plan_fn=None, run_fn=None,
                      dashboard_url: str = DASHBOARD_URL,
                      now: datetime | None = None,
                      profile=None) -> tuple[dict, bytes | None]:
    """패치 증명서를 발급한다. (결과 dict, PDF 바이트 | 미발급 시 None).

    store: app.store.Store (없으면 감사 기록·검증을 건너뛴다 — 테스트용).
    *_fn 인자는 기본 machinery를 그대로 쓰되 테스트에서 가짜를 주입할 수 있게
    둔 갈고리다. 서버 없이 단위 확인만 할 때 쓴다.
    """
    base = validate_base_url(base_url)
    resolved = resolve_profile(profile, base_url=base)
    # 주입된 가짜 함수(테스트용)는 기존 계약대로 (base[, patched])만 받는다.
    get_mode = get_mode_fn or (lambda b: _get_mode(b, profile=resolved))
    set_mode = set_mode_fn or (lambda b, p: _set_mode(b, p, profile=resolved))
    discover_impl = discover_fn or discover  # 로컬명 discover는 import를 가려 UnboundLocalError를 일으킨다
    check = checks_fn or (lambda b: score_all(run_checks(resolved)))
    plan_builder = plan_fn or build_plan
    runner = run_fn or (
        lambda plan, b, dash, approved: run_plan(
            plan, b, dash, approved=approved, profile=resolved))

    try:
        original_mode = get_mode(base)
    except Exception:
        original_mode = False  # 모드 조회 실패 시 취약 모드로 간주하고 계속한다.
    # 1) 취약 모드에서 6단계 계획 수립.
    set_mode(base, False)
    assets = discover_impl(base)
    findings = check(base)
    plan = plan_builder(assets, findings)
    steps = plan.get("steps", [])
    # 2) 패치 모드에서 계획 실행. try/finally로 원래 모드 복원.
    set_mode(base, True)
    try:
        result = runner(plan, base, dashboard_url, approved=True)
    finally:
        set_mode(base, original_mode)
    by_id = {r.get("id"): r for r in result.get("results", [])}
    step_records: list[dict] = []
    breached: list[str] = []
    exploit_blocked = 0
    exploit_total = 0
    has_recon = False
    for step in steps:
        verdict, reason = _evaluate_step(step, by_id.get(step.get("id")))
        if verdict == "recon":
            has_recon = True
            step_records.append({
                "id": step.get("id"), "name": step.get("name", ""),
                "status": "recon-contained",
                "evidence": reason,
            })
            continue
        exploit_total += 1
        if verdict == "blocked":
            exploit_blocked += 1
            step_records.append({
                "id": step.get("id"), "name": step.get("name", ""),
                "status": "blocked", "evidence": reason,
            })
        else:
            breached.append(str(step.get("id")))
            step_records.append({
                "id": step.get("id"), "name": step.get("name", ""),
                "status": "breached", "evidence": reason,
            })
    chain_neutralized = exploit_total > 0 and exploit_blocked == exploit_total
    steps_total = len(steps)
    steps_blocked = exploit_blocked + (1 if chain_neutralized and has_recon else 0)
    # recon 단계의 최종 표기: 체인이 무력화되면 포함, 아니면 미포함 표기.
    for rec in step_records:
        if rec["status"] == "recon-contained":
            rec["status"] = "blocked" if chain_neutralized else "breached"
            rec["evidence"] = (
                "정찰만으로 체인 진행 불가 — 악용 단계 전부 차단으로 무력화"
                if chain_neutralized else
                "악용 단계가 뚫려 체인이 진행됨 — 정찰도 무력화되지 않음"
            )
    if not chain_neutralized:
        reason = (
            f"악용 단계 {exploit_total}개 중 {exploit_blocked}개만 차단됨. "
            f"뚫린 단계: {', '.join(breached) or '없음(계획·실행 이상)'}."
        )
        if store is not None:
            store.record_audit(username, "certificate_denied",
                               f"패치 증명서 미발급 {base} — {reason}"[:1000])
        return ({
            "issued": False,
            "reason": reason,
            "breached_steps": breached,
            "steps_blocked": steps_blocked,
            "steps_total": steps_total,
            "target": base,
            "steps": step_records,
        }, None)

    issued_at = (now or datetime.now(timezone.utc)).isoformat()
    cert_id = new_certificate_id(now or datetime.now(timezone.utc))
    audit = {"ok": True, "entry_hash": "", "total": 0}
    if store is not None:
        store.record_audit(username, "certificate_issued",
                           f"{cert_id} {base} {steps_blocked}/{steps_total} 차단")
        audit = store.verify_audit_chain()
        latest = store.list_audit(1)
        audit = {
            "ok": bool(audit.get("ok")),
            "entry_hash": latest[0].get("entry_hash", "") if latest else "",
            "total": int(audit.get("total", 0)),
        }
    record = {
        "certificate_id": cert_id,
        "issued_at": issued_at,
        "target": base,
        "steps_blocked": steps_blocked,
        "steps_total": steps_total,
        "steps": step_records,
        "audit": audit,
        "pdf_url": f"/api/certificate/{cert_id}/download",
    }
    pdf = build_certificate_pdf(record)
    return ({"issued": True, **record}, pdf)


def build_certificate_pdf(cert: dict) -> bytes:
    """증명서 PDF (reportlab, scanner/pdf_report.py 방식 재사용).

    제목, 증명서 ID, 발급 시각, 대상, 차단 단계 n/n, 단계별 표, 감사 해시,
    봉인 문구를 담는다. 한글 폰트는 pdf_report와 같은 Noto Sans KR 서브셋.
    """
    from scanner.pdf_report import _styles, _table

    st = _styles()
    steps = cert.get("steps", [])
    audit = cert.get("audit", {})
    buf = io.BytesIO()
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.units import mm
    doc = SimpleDocTemplate(buf, pagesize=A4, title="사이드도어 패치 증명서",
                            author="사이드도어",
                            leftMargin=18 * mm, rightMargin=18 * mm,
                            topMargin=15 * mm, bottomMargin=15 * mm)
    story: list = [
        Paragraph("사이드도어 패치 증명서", st["title"]),
        Paragraph(f"증명서 ID: {cert.get('certificate_id', '')}", st["body"]),
        Paragraph(f"발급 시각: {cert.get('issued_at', '')}", st["body"]),
        Paragraph(f"대상: {cert.get('target', '')} (로컬 목업, 합성 데이터)", st["body"]),
        Paragraph(
            f"AI 공격 {cert.get('steps_total', 0)}단계 중 "
            f"{cert.get('steps_blocked', 0)}단계 차단 — "
            f"{'전 단계 차단 확인' if cert.get('steps_blocked') == cert.get('steps_total') else '일부 미차단'}",
            st["body"]),
        Paragraph("차단 단계 내역", st["h1"]),
        _table(
            ["단계", "판정", "근거"],
            [[s.get("id", ""), s.get("status", ""),
              (s.get("evidence", "") or "")[:150]] for s in steps],
            [30 * mm, 22 * mm, 122 * mm], st),
        Paragraph("감사 봉인", st["h1"]),
        Paragraph(
            f"감사 로그 해시 체인 검증: {'통과' if audit.get('ok') else '실패'} "
            f"(전체 {audit.get('total', 0)}건) · "
            f"증명서 발급 항목 해시: {audit.get('entry_hash', '')}",
            st["body"]),
        Paragraph(
            "본 증명서는 위 감사 항목 해시로 봉인되었습니다. 감사 로그 체인이 "
            "깨지면 이 증명서의 봉인도 무효입니다.",
            st["body"]),
        Spacer(1, 4 * mm),
        Paragraph(
            "한계: 로컬 목업·합성 데이터 기준의 패치 재검증 증명서이며, 실금융망·"
            "운영 환경에 대한 증명이 아닙니다. 증명서 파일은 서버 메모리에만 보관되며 "
            "서버 재시작 시 소실됩니다 (감사 로그로는 발급 사실을 사후 검증할 수 있습니다).",
            st["small"]),
    ]
    doc.build(story)
    return buf.getvalue()
