"""발견 lifecycle — 스캔 결과를 운영 케이스로 동기화한다 (B단계, TRENDS.md P2).

상태 흐름: 신규 → 담당자 지정 → 조치 중 → 해결 → 재스캔 검증 → 종료
- 스캔에서 취약이 나온 룰+시스템에 케이스가 없으면 '신규'로 만든다.
- 이미 종료/재스캔 검증된 케이스가 다시 취약으로 나오면 '신규'로 재오픈한다.
- 해결을 주장한 뒤(해결) 재스캔에서 여전히 취약이면 '조치 중'으로 되돌린다.
- 열려 있는 케이스의 룰이 재스캔에서 양호가 되면 '재스캔 검증'으로 옮긴다
  (재스캔 자체가 검증 증거이며, 종료는 사람이 직접 닫는다).
- SLA 기한은 심각도별 기본값(심각 2일/높음 7일/보통 30일/낮음 90일,
  TRENDS.md 인용 가이드 — 한국 금융권 권고값은 미확인)이다.
- MTTR은 최초 발견(first_seen_at)부터 종료까지의 시간이다.

수동 전이는 API에서 TRANSITIONS 표로 검증한다.
"""
from __future__ import annotations

from app.store import Store

# 수동 전이 허용표 (API용). 재오픈(종료 → 신규)은 재발 시에만 허용한다.
TRANSITIONS: dict[str, set[str]] = {
    "신규": {"담당자 지정", "조치 중", "종료"},
    "담당자 지정": {"조치 중", "신규", "종료"},
    "조치 중": {"해결", "담당자 지정", "종료"},
    "해결": {"재스캔 검증", "조치 중", "종료"},
    "재스캔 검증": {"종료", "조치 중"},
    "종료": {"신규"},
}

OPEN_STATUSES = ("신규", "담당자 지정", "조치 중", "해결")


def sync_from_scan(store: Store, scan_id: int, findings: list[dict],
                   unseen: list[dict] | None = None) -> list[dict]:
    """스캔 1회의 findings를 케이스로 동기화한다. 변경된 케이스 목록을 반환한다.

    A-14: 이번 스캔에 등장하지 않은 열린 케이스(종료 제외)는 `unseen` 목록에
    따로 담는다. 호출자가 리스트를 넘기면 채워주고, 넘기지 않으면 무시한다.
    (스캔에서 사라진 룰의 케이스는 자동으로 닫지 않는다 — 룰 제거·대상 변경
    때문일 수 있어 사람이 확인해야 한다.)
    """
    changed: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for f in findings:
        rule = f.get("rule", "")
        system = f.get("system", "")
        if not rule:
            continue
        seen.add((rule, system))
        case = store.get_finding_case_by_rule(rule, system)
        if f.get("vulnerable"):
            if case is None:
                changed.append(store.upsert_finding_case(
                    rule, system, f.get("title", ""), f.get("severity", ""),
                    "신규", scan_id))
            elif case["status"] in ("종료", "재스캔 검증"):
                changed.append(store.upsert_finding_case(
                    rule, system, f.get("title", ""), f.get("severity", ""),
                    "신규", scan_id))
            elif case["status"] == "해결":
                # 해결을 주장했는데 재스캔에서 여전히 취약 → 조치 중으로 되돌림
                changed.append(store.upsert_finding_case(
                    rule, system, f.get("title", ""), f.get("severity", ""),
                    "조치 중", scan_id))
            else:
                store.upsert_finding_case(
                    rule, system, f.get("title", ""), f.get("severity", ""),
                    case["status"], scan_id)
        else:
            # 양호: 열려 있는 케이스가 있으면 재스캔 검증으로 이동
            if case is not None and case["status"] in OPEN_STATUSES:
                changed.append(store.upsert_finding_case(
                    rule, system, f.get("title", ""), f.get("severity", ""),
                    "재스캔 검증", scan_id))
    # A-14: seen에 없는 열린 케이스(종료 제외)를 별도 표시한다. 스캔 결과에
    # 아예 나오지 않게 된 룰(룰 제거·대상 변경)의 케이스가 영원히 방치되는
    # 것을 막기 위한 것으로, 자동 종료는 하지 않는다.
    if unseen is not None:
        for case in store.list_finding_cases():
            if case["status"] == "종료":
                continue
            if (case["rule"], case["system"]) not in seen:
                unseen.append(dict(case, not_in_scan=True))
    return changed


def sync_from_verify(store: Store, before: list[dict], after: list[dict]) -> list[dict]:
    """패치 전후 검증 결과를 lifecycle과 연결한다.

    검증은 '해결' 상태 케이스에 대한 재스캔 증거다. 패치 전 취약 → 패치 후
    양호가 된 룰은 '재스캔 검증'으로, 여전히 취약이면 '조치 중'으로 옮긴다.
    """
    changed: list[dict] = []
    # A-13: 키를 (rule, system) 튜플로 한다. 룰만 키로 쓰면 같은 룰이 여러
    # 시스템에 있을 때 마지막 시스템의 결과가 이겨 다른 시스템의 케이스를
    # 잘못 옮긴다 (예: recruiter PP-01은 취약인데 partner PP-01이 양호면
    # recruiter '해결' 케이스가 잘못 '재스캔 검증'으로 이동).
    after_by_rule_system = {(f.get("rule"), f.get("system")): f for f in after}
    for f in before:
        rule = f.get("rule", "")
        system = f.get("system", "")
        case = store.get_finding_case_by_rule(rule, system) if rule else None
        if not case or case["status"] != "해결":
            continue
        aft = after_by_rule_system.get((rule, system))
        if aft is None:
            continue
        target = "재스캔 검증" if not aft.get("vulnerable") else "조치 중"
        changed.append(store.upsert_finding_case(
            rule, system, f.get("title", ""), f.get("severity", ""), target, 0))
    return changed


def can_transition(from_status: str, to_status: str) -> bool:
    return to_status in TRANSITIONS.get(from_status, set())
