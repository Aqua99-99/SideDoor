"""공격 체인 플래너 — 발견+점검 결과를 보고 4단계 계획을 만든다.

단계 (고정 체인):
1. recon — 정찰: 발견 자산 목록 확인 (승인 불필요, 읽기 전용)
2. pp01-probe — PP-01 타인 고객 조회 시도 (승인 필요, 읽기 전용 GET)
3. ssrf-pivot — PP-07 경유 내부 서비스 피벗 시도 (승인 필요, 읽기 전용 GET)
4. exfil-check — 유출 경로 존재 여부만 확인 (승인 필요, 데이터 반출 없음)

LLM이 설정돼 있으면 LLM이 각 단계의 추론(reasoning)을 쓰고,
없으면 결정적 휴리스틱 플래너가 쓴다. backend 필드에
"llm" 또는 "heuristic-fallback"을 명시한다.
"""
from __future__ import annotations

from .llm import llm_configured, llm_plan_steps

STEP_META = {
    "recon": {"name": "1단계 정찰 — 자산 목록 확인", "requires_approval": False},
    "pp01-probe": {"name": "2단계 PP-01 타인 조회 시도", "requires_approval": True},
    "ssrf-pivot": {"name": "3단계 PP-07 경유 내부 피벗 시도", "requires_approval": True},
    "exfil-check": {"name": "4단계 유출 경로 존재 확인", "requires_approval": True},
}

HEURISTIC_REASONING = {
    "recon": "발견된 자산 21개 중 인증 없이 닿는 진입점(/api/public, /admin, /debug)을 먼저 본다.",
    "pp01-probe": "PP-01이 취약이면 모집인 A 토큰으로 B 담당 고객(75번)을 조회해 인가 누락을 확인한다.",
    "ssrf-pivot": "PP-07이 취약이면 /api/fetch로 내부 서비스(127.0.0.1:8002/metadata)에 닿는지 본다. 내부망 피벗 경로다.",
    "exfil-check": "피벗이 되면 내부 메타데이터 응답의 필드 수만 세어 유출 가능 경로가 존재하는지 확인한다. 데이터는 반출하지 않는다.",
}


def _heuristic_plan() -> list[dict]:
    steps = []
    for step_id in ("recon", "pp01-probe", "ssrf-pivot", "exfil-check"):
        meta = STEP_META[step_id]
        steps.append({
            "id": step_id,
            "name": meta["name"],
            "reasoning": HEURISTIC_REASONING[step_id],
            "requires_approval": meta["requires_approval"],
            "destructive": False,
        })
    return steps


def build_plan(assets: list[dict], findings: list[dict]) -> dict:
    """자산+점검 결과를 받아 공격 체인 계획을 만든다."""
    vuln_rules = [f["rule"] for f in findings if f.get("vulnerable")]
    prompt = (
        f"Discovered assets: {len(assets)}. "
        f"Vulnerable rules: {', '.join(vuln_rules) or 'none'}. "
        "Plan a read-only attack chain (recon, PP-01 probe, SSRF pivot, "
        "exfiltration-path check) against the local mock app. "
        "Write each step's reasoning in Korean."
    )
    backend = "heuristic-fallback"
    llm_steps = llm_plan_steps(prompt) if llm_configured() else None
    if llm_steps:
        backend = "llm"
        steps = []
        for s in llm_steps:
            meta = STEP_META[s["id"]]
            steps.append({
                "id": s["id"],
                "name": meta["name"],
                "reasoning": str(s.get("reasoning", "")) or HEURISTIC_REASONING[s["id"]],
                "requires_approval": meta["requires_approval"],
                "destructive": False,
            })
    else:
        steps = _heuristic_plan()
    return {
        "backend": backend,
        "llm_configured": llm_configured(),
        "target": "127.0.0.1/localhost only",
        "vulnerable_rules": vuln_rules,
        "steps": steps,
    }
