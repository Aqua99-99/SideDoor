"""외부 엔진 연동 라우터 — Nuclei 호환 러너 (내장 실행기).

- Nuclei 바이너리를 쓰지 않는다. scanner/nuclei.py가 자사 템플릿
  (rules/nuclei/*.yaml)만 읽어 Python으로 실행한다.
- app/main.py는 건드리지 않는다. 이 라우터는 코디네이터가
  app.include_router(router)로 연결한다.
- 실행은 operator 이상, 상태 조회는 viewer 이상이다.
- 대상은 등록된 대상(allowlist) + 로컬 목업으로만 제한한다.
  미등록 URL은 403, 로컬이 아닌 호스트는 400이다.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from app.auth import get_store, require_operator, require_viewer
from scanner import nuclei as nuclei_runner
from scanner.config import validate_base_url

router = APIRouter(prefix="/api/engines/nuclei", tags=["engines"])


class NucleiRunIn(BaseModel):
    base_url: str


def _require_allowed_target(base_url: str) -> dict:
    """main._require_allowed_target과 같은 허용목록 규칙.

    로컬 호스트 검증 + DB 등록 + 활성화 확인.
    """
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


@router.get("/status")
def nuclei_status(user: dict = Depends(require_viewer)):
    """Nuclei 호환 러너 상태. 바이너리 연동이 아니라 내장 실행기다.

    rejected에는 로드 단계에서 거부된 템플릿의 파일명과 사유가 들어간다 (N2).
    """
    templates, rejected = nuclei_runner.load_templates_with_rejected()
    return {
        "runner": nuclei_runner.RUNNER_NAME,
        "binary_installed": False,
        "templates": len(templates),
        "version": nuclei_runner.RUNNER_VERSION,
        "rejected": rejected,
    }


@router.post("/run")
def nuclei_run(body: NucleiRunIn, user: dict = Depends(require_operator)):
    """자사 Nuclei 호환 템플릿을 대상에 실행한다 (GET/HEAD, 읽기 전용)."""
    target = _require_allowed_target(body.base_url)
    templates = nuclei_runner.load_templates()
    findings = nuclei_runner.run_nuclei_templates(body.base_url, templates)
    get_store().record_audit(
        user.get("username", ""), "nuclei_run",
        f"{target['name']} Nuclei 호환 템플릿 {len(templates)}종 실행, "
        f"취약 {sum(1 for f in findings if f['vulnerable'])}건 "
        "(내장 러너, PP 룰 아님)")
    return {
        "findings": findings,
        "vuln_count": sum(1 for f in findings if f["vulnerable"]),
        "templates": len(templates),
    }
