"""검증 샌드박스 — 패치 전 뚫림 / 패치 후 403 차단 재현.

격리 원칙 (이 VM에는 Docker가 없어 로컬 격리로 구현):
- 대상은 127.0.0.1 목업뿐이다 (config.validate_base_url이 강제).
- 검증은 정해진 플레이북(PP-01 재공격) 범위 안에서만 수행한다.
- 모드 전환은 로컬 전용 토큰으로만, 샌드박스 서버 프로세스 안에서만 일어난다.
- 외부 네트워크 요청을 하지 않는다. 모든 요청은 localhost로만 간다.

절차: 취약 모드 점검 → 패치 모드 전환 → 동일 룰셋 재점검 → 취약 모드로 복원.
점검 값(경로·토큰)은 타겟 프로파일에서 오고, 모드 전환 엔드포인트도
프로파일 mode_toggle이 정한다(기본 /admin/mode). 모드 전환 자체는
목업 전용 machinery다 — 실제 대상에는 이런 스위치가 없다.
"""
from __future__ import annotations

import httpx

from .checks import run_checks
from .config import ADMIN_TOKEN, validate_base_url
from .profile import resolve_profile
from .risk import score_all


def _set_mode(base_url: str, patched: bool, timeout: float = 5.0,
              profile=None) -> dict:
    toggle = resolve_profile(profile, base_url=base_url).mode_toggle
    path = toggle.get("path", "/admin/mode")
    header = toggle.get("header", "X-Admin-Token")
    with httpx.Client(timeout=timeout, trust_env=False) as client:
        r = client.post(
            f"{base_url}{path}",
            json={"patched": patched},
            headers={header: ADMIN_TOKEN},
        )
        r.raise_for_status()
        return r.json()


def _pp01_status(base_url: str, timeout: float = 5.0, profile=None) -> int:
    """프로파일 PP-01 자원/행위자로 타인 조회 상태 코드를 직접 확인한다."""
    resolved = resolve_profile(profile, base_url=base_url)
    cfg = resolved.check("PP-01")
    if cfg is None:
        raise ValueError("프로파일에 PP-01 점검이 없어 PP-01 상태를 확인할 수 없습니다.")
    path = resolved.resource(cfg["resource"])["path"]
    with httpx.Client(timeout=timeout, trust_env=False) as client:
        r = client.get(f"{base_url}{path}",
                       headers=resolved.auth_headers(cfg["actor"], client))
        return r.status_code


def verify(base_url: str, profile=None) -> dict:
    base = validate_base_url(base_url)
    resolved = resolve_profile(profile, base_url=base)
    # 1) 패치 전 (취약 모드)
    _set_mode(base, False, profile=resolved)
    before = score_all(run_checks(resolved))
    before_vuln = sum(1 for f in before if f["vulnerable"])
    before_pp01 = _pp01_status(base, profile=resolved)
    # 2) 패치 후 (동일 룰셋·동일 프로파일 재점검)
    _set_mode(base, True, profile=resolved)
    try:
        after = score_all(run_checks(resolved))
        after_vuln = sum(1 for f in after if f["vulnerable"])
        after_pp01 = _pp01_status(base, profile=resolved)
    finally:
        # 3) 복원: 데모 기본값인 취약 모드로 되돌린다
        _set_mode(base, False, profile=resolved)
    conclusion = (
        "패치 후 PP-01이 403으로 차단되고 취약 건수가 줄면 검증 성공."
        if after_pp01 == 403 and after_vuln < before_vuln
        else "검증 실패 — 패치 후에도 취약이 남았으니 룰셋/패치를 다시 확인해야 한다."
    )
    return {
        "before": before,
        "after": after,
        "before_vuln": before_vuln,
        "after_vuln": after_vuln,
        "before_pp01_status": before_pp01,
        "patched_pp01_status": after_pp01,
        "conclusion": conclusion,
    }
