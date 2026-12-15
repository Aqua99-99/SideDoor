"""P2 핵심 3기능 라우터 — 사고 재현 모드 / 인가 지도 / 패치 증명서.

- 신규 파일만으로 구성한다. app/main.py는 건드리지 않는다. 코디네이터가
  main.py에 아래 2줄을 추가해 연결한다 (배선 조각은 이 파일 하단 주석 참고).
- 인증: 조회는 require_viewer, 실행·발급은 require_operator (routers_engines.py와 동일).
- 대상은 등록된 대상(allowlist) + 로컬 목업으로만 제한한다. 미등록 URL은 403,
  로컬이 아닌 호스트는 400이다 (routers_engines._require_allowed_target과 동일 규칙).
- 발급된 증명서는 이 모듈의 CERTIFICATES 메모리 dict에만 보관한다.
  서버 재시작 시 소실된다 (한계 — scanner/certificate.py docstring 참고).
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel

from app.auth import get_store, require_operator, require_viewer
from app import settings
from scanner import authz_map as authz
from scanner import certificate as cert_mod
from scanner import incidents as incidents_mod
from scanner.config import validate_base_url
from scanner.profile import ProfileError, resolve_profile

router = APIRouter(tags=["core"])

# 발급된 증명서 보관소 (메모리 dict — 서버 재시작 시 소실됨).
# {certificate_id: {"pdf": bytes, "meta": dict}}
CERTIFICATES: dict[str, dict] = {}


class ReplayIn(BaseModel):
    scenario_id: str
    approved: bool = False
    base_url: str = settings.BASE_URL
    # 타겟 프로파일 이름(profiles/<name>.yaml). 없으면 기본 프로파일.
    profile: str | None = None


class CertificateIn(BaseModel):
    approved: bool = False
    base_url: str = settings.BASE_URL
    profile: str | None = None


def _require_allowed_target(base_url: str) -> dict:
    """routers_engines._require_allowed_target과 같은 허용목록 규칙."""
    try:
        base = validate_base_url(base_url)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    target = get_store().get_target_by_url(base)
    if not target:
        raise HTTPException(
            status_code=403,
            detail="승인되지 않은 대상입니다. /api/targets에 먼저 등록하세요.")
    if not target.get("enabled"):
        raise HTTPException(status_code=403,
                            detail=f"대상 '{target['name']}'이(가) 비활성화됐습니다.")
    return target


# --- 1) 사고 재현 모드 ---
@router.get("/api/incidents/scenarios")
def list_incident_scenarios(user: dict = Depends(require_viewer)):
    """사고 시나리오 목록 (사실은 FINAL_REPORT.md 23장 기준)."""
    return {"scenarios": incidents_mod.list_scenarios()}


@router.post("/api/incidents/replay")
def replay_incident(body: ReplayIn, user: dict = Depends(require_operator)):
    """사고 공격 경로를 목업 대상으로 재현한다. approved=true 필수."""
    if not body.approved:
        raise HTTPException(
            status_code=400,
            detail="사람 승인(approved=true)이 필요합니다. 승인 없이 사고 재현을 실행하지 않습니다.")
    _require_allowed_target(body.base_url)
    try:
        profile = resolve_profile(body.profile, base_url=body.base_url)
    except ProfileError as e:
        raise HTTPException(status_code=400, detail=str(e))
    try:
        result = incidents_mod.replay_scenario(
            body.scenario_id, body.base_url, profile=profile)
    except ValueError as e:
        raise HTTPException(status_code=404, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"재현 실행 실패: {e}")
    get_store().record_audit(
        user.get("username", ""), "incident_replay",
        f"{body.scenario_id} 재현 verdict={result['verdict']} "
        f"(대상 {result['target']})")
    return result


# --- 2) 인가 지도 ---
@router.get("/api/authz/map")
def get_authz_map(user: dict = Depends(require_viewer)):
    """등록 대상 + 최근 스캔 findings를 인가 지도 그래프로 돌려준다."""
    store = get_store()
    targets = store.list_targets(enabled_only=True)
    findings: list[dict] = []
    scan_id: int | None = None
    scans = store.list_scans(1)
    if scans:
        scan = store.get_scan(scans[0]["id"])
        if scan:
            scan_id = scan["id"]
            findings = scan.get("findings", [])
    return authz.build_authz_map(targets, findings, scan_id=scan_id)


# --- 3) 패치 증명서 ---
@router.post("/api/certificate/issue")
def issue_certificate(body: CertificateIn, user: dict = Depends(require_operator)):
    """목업을 패치 모드로 전환해 6단계 AI 공격을 실행하고, 전부 차단되면
    증명서를 발급해 해시 체인으로 봉인한다. approved=true 필수.
    하나라도 뚫리면 발급하지 않고 {"issued": False, ...}를 돌려준다."""
    if not body.approved:
        raise HTTPException(
            status_code=400,
            detail="사람 승인(approved=true)이 필요합니다. 승인 없이 증명서 발급을 실행하지 않습니다.")
    _require_allowed_target(body.base_url)
    try:
        profile = resolve_profile(body.profile, base_url=body.base_url)
    except ProfileError as e:
        raise HTTPException(status_code=400, detail=str(e))
    try:
        result, pdf = cert_mod.issue_certificate(
            body.base_url, user.get("username", ""), store=get_store(),
            profile=profile)
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"증명서 발급 실행 실패: {e}")
    if result.get("issued") and pdf is not None:
        CERTIFICATES[result["certificate_id"]] = {"pdf": pdf, "meta": result}
    return result


@router.get("/api/certificate/{certificate_id}/download")
def download_certificate(certificate_id: str, user: dict = Depends(require_operator)):
    """발급된 증명서 PDF를 돌려준다. 메모리 dict에만 있어 재시작 시 소실된다."""
    entry = CERTIFICATES.get(certificate_id)
    if entry is None:
        raise HTTPException(status_code=404, detail=f"증명서를 찾을 수 없습니다: {certificate_id}")
    return Response(
        content=entry["pdf"],
        media_type="application/pdf",
        headers={"Content-Disposition":
                 f'attachment; filename="sidedoor-{certificate_id}.pdf"'},
    )


# --- main.py 배선 (코디네이터 통합용 — 이 파일이 직접 실행하지 않는다) ---
# from app.routers_core import router as core_router  # noqa: E402
# app.include_router(core_router)
