"""검증 샌드박스 — 패치 전 뚫림 / 패치 후 403 차단 재현.

격리 원칙 (이 VM에는 Docker가 없어 로컬 격리로 구현):
- 대상은 127.0.0.1 목업뿐이다 (config.validate_base_url이 강제).
- 검증은 정해진 플레이북(PP-01 재공격) 범위 안에서만 수행한다.
- 모드 전환은 로컬 전용 토큰으로만, 샌드박스 서버 프로세스 안에서만 일어난다.
- 외부 네트워크 요청을 하지 않는다. 모든 요청은 localhost로만 간다.

절차: 취약 모드 점검 → 패치 모드 전환 → 동일 룰셋 재점검 → 취약 모드로 복원.
"""
from __future__ import annotations

import httpx

from .checks import run_checks
from .config import ADMIN_TOKEN, validate_base_url
from .risk import score_all


def _set_mode(base_url: str, patched: bool, timeout: float = 5.0) -> dict:
    with httpx.Client(timeout=timeout, trust_env=False) as client:
        r = client.post(
            f"{base_url}/admin/mode",
            json={"patched": patched},
            headers={"X-Admin-Token": ADMIN_TOKEN},
        )
        r.raise_for_status()
        return r.json()


def _pp01_status(base_url: str, timeout: float = 5.0) -> int:
    with httpx.Client(timeout=timeout, trust_env=False) as client:
        r = client.get(f"{base_url}/recruiter/loans/75", headers={"X-Recruiter-Token": "token-a"})
        return r.status_code


def verify(base_url: str) -> dict:
    base = validate_base_url(base_url)
    # 1) 패치 전 (취약 모드)
    _set_mode(base, False)
    before = score_all(run_checks(base))
    before_vuln = sum(1 for f in before if f["vulnerable"])
    before_pp01 = _pp01_status(base)
    # 2) 패치 후 (동일 룰셋 재점검)
    _set_mode(base, True)
    try:
        after = score_all(run_checks(base))
        after_vuln = sum(1 for f in after if f["vulnerable"])
        after_pp01 = _pp01_status(base)
    finally:
        # 3) 복원: 데모 기본값인 취약 모드로 되돌린다
        _set_mode(base, False)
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
