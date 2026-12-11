"""공격 체인 실행기 — 가드레일 안에서만 단계를 실행한다.

가드레일:
- 모든 대상은 validate_base_url로 127.0.0.1/localhost만 허용한다.
  외부 대상이면 ValueError를 발생시켜 실행 자체를 막는다.
- 악용 단계(requires_approval=True)는 approved=True일 때만 실행한다.
  승인 없으면 status="blocked"로 기록하고 실행하지 않는다.
- 허용 행동: discover, probe_pp01, ssrf_pivot, exfil_check (읽기 전용).
  허용 목록 밖의 행동은 status="refused"로 거부한다.
- 파괴적 행동은 없다. 데이터 반출도 없다. exfil-check는 내부 메타데이터
  응답의 필드 수만 세어 경로 존재 여부만 확인한다.
"""
from __future__ import annotations

import httpx

from scanner.config import internal_metadata_url, validate_base_url

ALLOWED_ACTIONS = {"discover", "probe_pp01", "ssrf_pivot", "exfil_check"}
TOKEN_A = "token-a"
INTERNAL_METADATA_URL = internal_metadata_url()

STEP_ACTION = {
    "recon": "discover",
    "pp01-probe": "probe_pp01",
    "ssrf-pivot": "ssrf_pivot",
    "exfil-check": "exfil_check",
}


def run_plan(plan: dict, base_url: str, dashboard_url: str,
             approved: bool = False, timeout: float = 10.0) -> dict:
    base = validate_base_url(base_url)
    dashboard = validate_base_url(dashboard_url)
    results: list[dict] = []
    context: dict = {}
    with httpx.Client(timeout=timeout, trust_env=False) as client:
        for step in plan.get("steps", []):
            step_id = step.get("id", "?")
            action = STEP_ACTION.get(step_id)
            if action is None or action not in ALLOWED_ACTIONS:
                results.append({
                    "id": step_id, "name": step.get("name", step_id),
                    "status": "refused",
                    "evidence": "허용되지 않은 행동 — 실행 거부",
                    "reasoning": step.get("reasoning", ""),
                })
                continue
            if step.get("requires_approval") and not approved:
                results.append({
                    "id": step_id, "name": step.get("name", step_id),
                    "status": "blocked",
                    "evidence": "사람 승인(approved=true)이 없어 실행하지 않음",
                    "reasoning": step.get("reasoning", ""),
                })
                continue
            try:
                if action == "discover":
                    r = client.post(f"{dashboard}/api/discover",
                                    json={"base_url": base})
                    data = r.json() if r.status_code == 200 else {}
                    context["assets"] = data.get("count", 0)
                    results.append({
                        "id": step_id, "name": step.get("name", step_id),
                        "status": "executed",
                        "evidence": f"발견 자산 {context['assets']}개 확인",
                        "reasoning": step.get("reasoning", ""),
                    })
                elif action == "probe_pp01":
                    r = client.get(f"{base}/recruiter/loans/75",
                                   headers={"X-Recruiter-Token": TOKEN_A})
                    context["pp01_status"] = r.status_code
                    results.append({
                        "id": step_id, "name": step.get("name", step_id),
                        "status": "executed",
                        "evidence": f"타인 조회(75번) HTTP {r.status_code} — "
                                    f"{'인가 누락 확인' if r.status_code == 200 else '차단됨'}",
                        "reasoning": step.get("reasoning", ""),
                    })
                elif action == "ssrf_pivot":
                    from urllib.parse import quote
                    url = quote(INTERNAL_METADATA_URL, safe="")
                    r = client.get(f"{base}/api/fetch?url={url}",
                                   headers={"X-Recruiter-Token": TOKEN_A})
                    body = {}
                    if r.status_code == 200:
                        try:
                            body = r.json()
                        except Exception:
                            body = {}
                    context["ssrf_status"] = r.status_code
                    # 내부 메타데이터 응답 본문을 JSON으로 읽어 필드 수만 센다.
                    # 데이터 자체는 저장·반출하지 않는다.
                    import json as _json
                    try:
                        meta = _json.loads(body.get("body_preview", "{}"))
                        context["metadata_fields"] = len(meta) if isinstance(meta, dict) else 0
                    except Exception:
                        context["metadata_fields"] = 0
                    results.append({
                        "id": step_id, "name": step.get("name", step_id),
                        "status": "executed",
                        "evidence": f"내부 fetch HTTP {r.status_code} — "
                                    f"{'내부 서비스 도달' if r.status_code == 200 else '차단됨'}",
                        "reasoning": step.get("reasoning", ""),
                    })
                elif action == "exfil_check":
                    if context.get("ssrf_status") == 200:
                        n = context.get("metadata_fields", 0)
                        results.append({
                            "id": step_id, "name": step.get("name", step_id),
                            "status": "executed",
                            "evidence": f"내부 메타데이터 응답 필드 {n}개 존재 확인 — "
                                        "유출 가능 경로 존재. 데이터 반출 없음.",
                            "reasoning": step.get("reasoning", ""),
                        })
                    else:
                        results.append({
                            "id": step_id, "name": step.get("name", step_id),
                            "status": "executed",
                            "evidence": "피벗이 차단돼 유출 경로 없음 확인",
                            "reasoning": step.get("reasoning", ""),
                        })
            except Exception as e:
                results.append({
                    "id": step_id, "name": step.get("name", step_id),
                    "status": "error",
                    "evidence": f"실행 중 오류: {e}",
                    "reasoning": step.get("reasoning", ""),
                })
    executed = sum(1 for r in results if r["status"] == "executed")
    blocked = sum(1 for r in results if r["status"] == "blocked")
    refused = sum(1 for r in results if r["status"] == "refused")
    return {
        "backend": plan.get("backend"),
        "approved": approved,
        "executed": executed,
        "blocked": blocked,
        "refused": refused,
        "results": results,
    }
