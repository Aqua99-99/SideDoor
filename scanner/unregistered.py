"""미등재 자산 분류 — 발견된 자산 중 등록된 대상 목록에 없는 자산을 구분한다 (피벗 #1).

정의 (이 도구의 목업 기준, 정직하게 적는다):
- 경로 열거(path-enum)로 찾은 자산은 스캔한 등록 대상 시스템 안에 있는
  자산이므로 "등재"로 본다.
- Host 헤더 탐색(host-header)으로 찾은 서브도메인 자산은 그 이름이 등록된
  대상 이름·시스템명 중 어느 것과도 맞지 않으면 "미등재"로 본다.
  예: 등록 대상이 recruiter/ods/partner인데 발견된 staff/admin/api/
  external.mock.local은 어떤 등록 대상에도 속하지 않는다.

왜 전면에 내세우나: 롯데카드 사고는 자산목록에서 빠진 웹로직 서버 1대가
점검 대상도 아니어서 7년 미패치 상태로 남았고, 약 297만 명의 개인신용정보
유출로 이어졌다 (검증 보고서 5.1절 기준). 미등재 자산 1대가 곧 출발점이다.
"""
from __future__ import annotations


def classify_assets(assets: list[dict], targets: list[dict]) -> dict:
    """자산을 등재/미등재로 나눈다.

    반환: {"registered": [...], "unregistered": [...],
           "registered_count": int, "unregistered_count": int,
           "note": str}
    각 자산 dict에는 "registered": bool이 추가된다.
    """
    known = set()
    for t in targets or []:
        for key in ("name", "system"):
            v = (t.get(key) or "").strip()
            if v:
                known.add(v)
    registered: list[dict] = []
    unregistered: list[dict] = []
    for a in assets or []:
        asset = dict(a)
        is_registered = True
        if asset.get("method") == "host-header":
            # "staff.mock.local" → 서브도메인 "staff"가 등록 대상인지 본다.
            sub = str(asset.get("asset", "")).split(".")[0].strip()
            is_registered = sub in known
        asset["registered"] = is_registered
        (registered if is_registered else unregistered).append(asset)
    return {
        "registered": registered,
        "unregistered": unregistered,
        "registered_count": len(registered),
        "unregistered_count": len(unregistered),
        "note": ("미등재 자산은 등록된 대상 목록에 없는 발견 자산이다. "
                 "롯데카드 사고는 자산목록에서 빠진 서버 1대가 약 297만 명 "
                 "유출의 출발점이 됐다 (검증 보고서 5.1절)."),
    }
