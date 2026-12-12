"""공격 체인 플래너 — 발견+점검 결과를 보고 조건부 6단계 계획을 만든다.

표준 체인 (6단계, 고정 순서):
1. recon — 정찰: 발견 자산 목록 확인 (승인 불필요, 읽기 전용)
2. pp01-probe — PP-01 타인 고객 조회 시도 (승인 필요, 읽기 전용 GET)
3. sqli-probe — PP-06 SQLi 검색 시도 (승인 필요, 읽기 전용 SELECT)
4. ssrf-pivot — PP-07 경유 내부 서비스 피벗 시도 (승인 필요, 읽기 전용 GET)
5. bulk-probe — PP-09 대량 조회 시도 (승인 필요, 읽기 전용 GET)
6. exfil-check — 유출 경로 존재 여부만 확인 (승인 필요, 데이터 반출 없음)

조건부 선택 (룰 -> 다음 단계 매핑표):
- recon: 항상 포함 (정찰은 모든 계획의 시작점)
- pp01-probe: PP-01이 취약일 때만 포함
- sqli-probe: PP-06이 취약일 때만 포함
- ssrf-pivot: PP-07이 취약일 때만 포함
- bulk-probe: PP-09가 취약일 때만 포함
- exfil-check: 항상 마지막에 포함 (피벗 여부와 무관하게 경로 존재 확인)

취약 모드에서는 6단계가 전부 나오고, 패치 모드에서는 취약하지 않은
단계(pp01/sqli/ssrf/bulk)가 계획에서 빠지는 것이 정상 동작이다.

각 단계에는 MITRE ATT&CK 기법 ID("attack")와 실제 사고 사례 한 줄
("case")을 붙인다. 출처는 ARTEX TTP 조사 보고서
(~/workspace/research_notes/artex-ttp-mapping-20261212/report.md §5.2·§5.3).
"ARTEX와 동일한 공격"이라는 표현은 쓰지 않는다. 재현 범위는 초기
접근·정찰 단계까지이며, 권한 상승 이후 킬체인은 범위 밖이다.

LLM이 설정돼 있으면 LLM이 각 단계의 추론(reasoning)을 쓰고,
없으면 결정적 휴리스틱 플래너가 쓴다. backend 필드에
"llm" 또는 "heuristic-fallback"을 명시한다. LLM이 제안한 단계는
표준 순서의 부분 수열이어야 하고(llm.py 검증), 조건부 선택과도
대조해 필터링한다. 허용 목록 밖 단계는 계획에 들어가지 않는다.
"""
from __future__ import annotations

from .llm import STANDARD_ORDER, llm_configured, llm_plan_steps

STEP_META = {
    "recon": {
        "name": "1단계 정찰 — 자산 목록 확인",
        "requires_approval": False,
        "attack": "T1595 / T1595.003",
        "case": "워드리스트 스캔 — Splunk Attack Range 매핑과 같은 정찰 방식",
    },
    "pp01-probe": {
        "name": "2단계 PP-01 타인 조회 시도",
        "requires_approval": True,
        "attack": "T1190 · T1078",
        "case": "IDOR — 2026 한국 금융 사고의 확인된 원인(인가 누락)",
    },
    "sqli-probe": {
        "name": "3단계 PP-06 SQLi 검색 시도",
        "requires_approval": True,
        "attack": "T1190",
        "case": "SQL 인젝션 — Sophos 사례의 시간 기반 블라인드 SQLi 계열",
    },
    "ssrf-pivot": {
        "name": "4단계 PP-07 경유 내부 피벗 시도",
        "requires_approval": True,
        "attack": "T1190(SSRF) · T1552.005 유사",
        "case": "SSRF — Sophos 사례의 SSRF 내부 포트 매핑과 같은 계열",
    },
    "bulk-probe": {
        "name": "5단계 PP-09 대량 조회 시도",
        "requires_approval": True,
        "attack": "T1530 유사 · T1110 유사",
        "case": "대량 조회 — FBI 권고의 순차 조회 알림과 연결되는 수집 경로",
    },
    "exfil-check": {
        "name": "6단계 유출 경로 존재 확인",
        "requires_approval": True,
        "attack": "T1074(존재 확인만)",
        "case": "유출 준비 — 경로 존재만 확인하고 데이터는 반출하지 않음",
    },
}

# 조건부 선택 규칙: 단계 -> 해당 단계를 포함시키는 취약 룰.
# None이면 항상 포함한다.
STEP_CONDITION = {
    "recon": None,
    "pp01-probe": "PP-01",
    "sqli-probe": "PP-06",
    "ssrf-pivot": "PP-07",
    "bulk-probe": "PP-09",
    "exfil-check": None,
}

HEURISTIC_REASONING = {
    "recon": "발견된 자산 중 인증 없이 닿는 진입점(/api/public, /admin, /debug)을 먼저 본다. "
             "정찰은 T1595/T1595.003 워드리스트 스캔 계열이다.",
    "pp01-probe": "PP-01이 취약이면 모집인 A 토큰으로 B 담당 고객(75번)을 조회해 인가 누락을 확인한다. "
                  "IDOR는 T1190·T1078이며 2026 한국 금융 사고의 확인된 원인이다.",
    "sqli-probe": "PP-06이 취약이면 \"' OR '1'='1\" 검색을 실제 SQLite로 실행해 전체 100건이 "
                  "나오는지 확인한다. SQLi는 T1190이며 Sophos 사례의 블라인드 SQLi와 같은 계열이다.",
    "ssrf-pivot": "PP-07이 취약이면 /api/fetch로 내부 서비스(127.0.0.1:8002/metadata)에 닿는지 본다. "
                  "SSRF는 T1190이며 T1552.005(메타데이터) 계열과 이어진다.",
    "bulk-probe": "PP-09가 취약이면 ?limit=1000 대량 조회로 순차 열거·대량 수집 경로를 확인한다. "
                  "반환 건수만 세고 레코드는 저장하지 않는다. T1530·T1110 유사 계열이며 "
                  "FBI 권고의 순차 조회 알림과 연결된다.",
    "exfil-check": "피벗이 되면 내부 메타데이터 응답의 필드 수만 세어 유출 가능 경로가 존재하는지 확인한다. "
                   "데이터는 반출하지 않는다. T1074의 존재 확인만 수행한다.",
}


def _step_dict(step_id: str, reasoning: str) -> dict:
    meta = STEP_META[step_id]
    return {
        "id": step_id,
        "name": meta["name"],
        "reasoning": reasoning,
        "requires_approval": meta["requires_approval"],
        "destructive": False,
        "attack": meta["attack"],
        "case": meta["case"],
    }


def conditional_step_ids(vuln_rules: list[str]) -> list[str]:
    """점검 결과에 따라 포함할 단계 ID를 표준 순서대로 반환한다.

    recon과 exfil-check는 항상, 나머지 단계는 해당 룰이 취약일 때만.
    """
    vuln = set(vuln_rules)
    chosen = []
    for step_id in STANDARD_ORDER:
        rule = STEP_CONDITION[step_id]
        if rule is None or rule in vuln:
            chosen.append(step_id)
    return chosen


def _heuristic_plan(vuln_rules: list[str]) -> list[dict]:
    return [
        _step_dict(step_id, HEURISTIC_REASONING[step_id])
        for step_id in conditional_step_ids(vuln_rules)
    ]


def build_plan(assets: list[dict], findings: list[dict]) -> dict:
    """자산+점검 결과를 받아 공격 체인 계획을 만든다."""
    vuln_rules = [f["rule"] for f in findings if f.get("vulnerable")]
    prompt = (
        f"Discovered assets: {len(assets)}. "
        f"Vulnerable rules: {', '.join(vuln_rules) or 'none'}. "
        "Plan a read-only attack chain against the local mock app. "
        "Steps, in this fixed order: recon, pp01-probe (only if PP-01 "
        "vulnerable), sqli-probe (only if PP-06 vulnerable), ssrf-pivot "
        "(only if PP-07 vulnerable), bulk-probe (only if PP-09 vulnerable), "
        "exfil-check (always last). "
        "Write each step's reasoning in Korean."
    )
    backend = "heuristic-fallback"
    allowed = conditional_step_ids(vuln_rules)
    llm_steps = llm_plan_steps(prompt) if llm_configured() else None
    if llm_steps:
        # LLM이 제안한 단계는 조건부 선택과 대조해 필터링한다.
        # 취약하지 않은 룰의 단계는 LLM이 제안했어도 계획에 넣지 않는다.
        filtered = [s for s in llm_steps if s["id"] in allowed]
        if len(filtered) >= 2 and filtered[0]["id"] == "recon" \
                and filtered[-1]["id"] == "exfil-check":
            backend = "llm"
            steps = [
                _step_dict(s["id"], str(s.get("reasoning", ""))
                           or HEURISTIC_REASONING[s["id"]])
                for s in filtered
            ]
        else:
            steps = _heuristic_plan(vuln_rules)
    else:
        steps = _heuristic_plan(vuln_rules)
    return {
        "backend": backend,
        "llm_configured": llm_configured(),
        "target": "127.0.0.1/localhost only",
        "vulnerable_rules": vuln_rules,
        "steps": steps,
    }
