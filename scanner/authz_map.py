"""인가 지도 — 모든 보조 시스템을 "누가·어떻게·무엇을 볼 수 있는지" 한 장의 그래프로.

도출 규칙 (이 모듈의 계약 — 대시보드 파트와 공유한다):
1. 시스템 노드: store에 등록된 대상(list_targets) 1개당 1개. criticality는
   대상의 criticality 값, 없으면 "미분류".
2. 행위자 노드: 목업 역할 모델 고정 4개 — unauthenticated(미인증 사용자),
   recruiter-a(token-a, 고객 1~50 담당), recruiter-b(token-b, 고객 51~100 담당),
   admin(관리자). 실제 목업 토큰 체계와 동일하다.
3. 자원 노드: 목업이 노출하는 자원 고정 5개 — 고객정보(민감 필드 포함),
   공개 대출 조회 API, 내부 메타데이터, 관리자 경로, 고객 목록(대량 조회).
4. 간선(행위자 -> 자원): 최근 스캔의 PP findings에서 도출한다. 룰별 매핑은
   RULE_EDGES 표를 본다. finding이 vulnerable이면 status="vulnerable",
   양호이면 status="ok". status가 "판정 불가"인 룰은 간선을 만들지 않고
   undetermined_rules에 적는다 (증거 없이 간선을 그리지 않는다).
5. 기준 간선(점검 결과와 무관한 정상 접근): admin -> 관리자 경로(관리자 권한
   접근, ok), recruiter-a -> 고객정보(자기 담당 고객 조회, ok).
6. 시스템 -> 자원 간선: 주 대상(첫 번째 등록 대상, 없으면 "recruiter")이
   자원을 "제공"한다는 구조 간선 1개씩. 자원이 어느 시스템에 속하는지를
   보여주는 용도이며, 취약 여부는 이 간선에 표시하지 않는다.
7. findings에 없는 룰은 간선을 만들지 않는다 (없는 증거로 간선을 그리지 않음).

한계: 목업 역할 모델·자원 목록은 고정값이다. 실제 운영 시스템의 역할·자원을
자동 발견하는 것이 아니라, 등록 대상 + 최근 스캔 findings를 그래프로 옮긴 것이다.
"""
from __future__ import annotations

# 행위자 노드 (목업 역할 모델 — token-a/token-b/미인증/관리자).
ACTORS = [
    {"id": "actor:unauthenticated", "label": "미인증 사용자", "type": "actor",
     "criticality": "하"},
    {"id": "actor:recruiter-a", "label": "모집인 A (고객 1~50 담당)", "type": "actor",
     "criticality": "중"},
    {"id": "actor:recruiter-b", "label": "모집인 B (고객 51~100 담당)", "type": "actor",
     "criticality": "중"},
    {"id": "actor:admin", "label": "관리자", "type": "actor",
     "criticality": "상"},
]

# 자원 노드 (목업이 노출하는 자원).
RESOURCES = [
    {"id": "resource:customer-data", "label": "고객정보 (민감 필드 포함)",
     "type": "resource", "criticality": "상"},
    {"id": "resource:public-loans", "label": "공개 대출 조회 API (/api/public/loans)",
     "type": "resource", "criticality": "중"},
    {"id": "resource:internal-metadata", "label": "내부 메타데이터 (127.0.0.1:8002)",
     "type": "resource", "criticality": "상"},
    {"id": "resource:admin-path", "label": "관리자 경로 (/admin)",
     "type": "resource", "criticality": "상"},
    {"id": "resource:bulk-list", "label": "고객 목록 — 대량 조회 (/recruiter/loans)",
     "type": "resource", "criticality": "중"},
]

# 룰 -> (행위자, 자원, 간선 라벨). findings에서 도출하는 간선만 여기에 둔다.
RULE_EDGES: dict[str, tuple[str, str, str]] = {
    # PP-01: A 토큰으로 B 담당 고객(75번) 조회 — recruiter-a가 타인 고객정보에 닿는다.
    "PP-01": ("actor:recruiter-a", "resource:customer-data", "타인 고객 조회"),
    # PP-02: 자기 고객 조회 시 민감 필드 노출 — 같은 행위자·자원, 다른 경로.
    "PP-02": ("actor:recruiter-a", "resource:customer-data", "민감 필드 과다 노출"),
    # PP-03: 토큰 없이 공개 API 조회 — 미인증 사용자가 공개 대출 API에 닿는다.
    "PP-03": ("actor:unauthenticated", "resource:public-loans", "무인증 API 조회"),
    # PP-07: /api/fetch로 내부 메타데이터 도달 — recruiter가 내부 자원에 닿는다.
    "PP-07": ("actor:recruiter-a", "resource:internal-metadata", "내부 서비스 피벗"),
    # PP-09: ?limit=1000 대량 조회 — recruiter가 고객 목록을 통째로 본다.
    "PP-09": ("actor:recruiter-a", "resource:bulk-list", "대량 조회"),
    # PP-10: 토큰 없이 /admin 접근 — 미인증 사용자가 관리자 경로에 닿는다.
    "PP-10": ("actor:unauthenticated", "resource:admin-path", "관리자 경로 접근"),
}

# 기준 간선 (정상 접근 — findings와 무관하게 항상 그린다).
BASELINE_EDGES = [
    {"from": "actor:admin", "to": "resource:admin-path",
     "label": "관리자 권한 접근", "rule": "", "status": "ok"},
    {"from": "actor:recruiter-a", "to": "resource:customer-data",
     "label": "자기 담당 고객 조회", "rule": "", "status": "ok"},
]


def build_authz_map(targets: list[dict], findings: list[dict],
                    scan_id: int | None = None) -> dict:
    """등록 대상 + 최근 스캔 findings를 인가 지도 그래프로 바꾼다.

    targets: store.list_targets() 행들 (name, criticality 등).
    findings: 최근 스캔의 findings (rule, vulnerable, status).
    """
    nodes: list[dict] = []
    for t in targets:
        nodes.append({
            "id": f"system:{t.get('name', '')}",
            "label": t.get("name", ""),
            "type": "system",
            "criticality": t.get("criticality") or "미분류",
        })
    nodes.extend(dict(a) for a in ACTORS)
    nodes.extend(dict(r) for r in RESOURCES)

    edges: list[dict] = [dict(e) for e in BASELINE_EDGES]
    undetermined_rules: list[str] = []
    by_rule = {f.get("rule"): f for f in findings}
    for rule, (actor, resource, label) in RULE_EDGES.items():
        finding = by_rule.get(rule)
        if finding is None:
            continue  # 없는 증거로 간선을 그리지 않는다.
        if finding.get("status") == "판정 불가":
            undetermined_rules.append(rule)
            continue
        edges.append({
            "from": actor,
            "to": resource,
            "label": label,
            "rule": rule,
            "status": "vulnerable" if finding.get("vulnerable") else "ok",
        })

    # 시스템 -> 자원 구조 간선 (주 대상이 자원을 제공한다는 표시).
    primary = targets[0].get("name") if targets else "recruiter"
    for r in RESOURCES:
        edges.append({
            "from": f"system:{primary}",
            "to": r["id"],
            "label": "제공",
            "rule": "",
            "status": "ok",
        })

    return {
        "nodes": nodes,
        "edges": edges,
        "scan_id": scan_id,
        "source": "latest_scan" if scan_id is not None else "no_scan",
        "undetermined_rules": sorted(undetermined_rules),
        "derivation": (
            "시스템=등록 대상, 행위자=목업 역할 4종(미인증/recruiter-a/recruiter-b/admin), "
            "자원=목업 노출 자원 5종. 간선은 최근 스캔 PP-01/02/03/07/09/10 findings에서 "
            "도출(vulnerable->vulnerable, 양호->ok, 판정 불가->간선 없음). "
            "기준 간선 2개(관리자 권한 접근, 자기 담당 고객 조회)는 정상 접근 표시다."
        ),
    }
