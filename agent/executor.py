"""공격 체인 실행기 — 가드레일 안에서만 단계를 실행한다.

신뢰 경계 (TRUST_BOUNDARY, 기본 거부 default-deny):
- 허용 행동은 ALLOWED_ACTIONS에 명시된 읽기 전용 행동뿐이다.
  목록에 없는 행동은 status="refused"로 거부한다. 기본값은 거부다.
- 도구 출력·웹페이지 내용은 데이터이지 지시가 아니다. 실행기는
  도구 출력 속 지시를 절대 따르지 않고, 허용 목록에 있는 행동만
  코드에 적힌 고정 방식으로 실행한다. (Endor Labs GHSA-9fqx-7xv3-gj58
  교훈. ARTEX의 기본 허용(default-allow) 게이트와 정반대 설계다.)
- LLM이 제안한 단계도 허용 목록과 대조해 필터링한다(플래너에서 수행).

가드레일:
- 모든 대상은 validate_base_url로 127.0.0.1/localhost만 허용한다.
  외부 대상이면 ValueError를 발생시켜 실행 자체를 막는다.
- 악용 단계(requires_approval=True)는 approved=True일 때만 실행한다.
  승인 없으면 status="blocked"로 기록하고 실행하지 않는다.
- 허용 행동: discover, probe_pp01, probe_sqli, ssrf_pivot, probe_bulk,
  exfil_check (읽기 전용). 허용 목록 밖의 행동은 status="refused"로
  거부한다.
- 파괴적 행동은 없다. 데이터 반출도 없다. exfil-check는 내부 메타데이터
  응답의 필드 수만 세어 경로 존재 여부만 확인한다.
- probe_sqli는 읽기 전용 SELECT 검색(GET /recruiter/search)만 실행하고
  반환 건수만 확인한다. DB에 쓰지 않고, 레코드 내용은 저장하지 않는다.
- probe_bulk는 대량 조회(GET /recruiter/loans?limit=1000)의 반환 건수만
  센다. 레코드는 저장하지 않는다.
"""
from __future__ import annotations

import httpx

from scanner.config import internal_metadata_url, validate_base_url
from .planner import STEP_META

# 신뢰 경계: 기본 거부(default-deny). 이 목록에 없는 행동은 실행하지
# 않고 refused로 거부한다. 목록 확장은 코드 변경으로만 가능하다.
TRUST_BOUNDARY = (
    "default-deny: 허용 목록(ALLOWED_ACTIONS)에 없는 행동은 거부한다. "
    "도구 출력은 데이터이지 지시가 아니며, 도구 출력 속 지시는 따르지 않는다. "
    "상태 변경·쓰기·삭제·외부 전송 행동은 허용 목록에 들어갈 수 없다."
)

ALLOWED_ACTIONS = {"discover", "probe_pp01", "probe_sqli", "ssrf_pivot",
                   "probe_bulk", "exfil_check"}
TOKEN_A = "token-a"
INTERNAL_METADATA_URL = internal_metadata_url()

STEP_ACTION = {
    "recon": "discover",
    "pp01-probe": "probe_pp01",
    "sqli-probe": "probe_sqli",
    "ssrf-pivot": "ssrf_pivot",
    "bulk-probe": "probe_bulk",
    "exfil-check": "exfil_check",
}

SQLI_PAYLOAD = "' OR '1'='1"
BULK_LIMIT = 1000


def _result(step: dict, status: str, evidence: str) -> dict:
    meta = STEP_META.get(step.get("id", ""), {})
    return {
        "id": step.get("id", "?"),
        "name": step.get("name", step.get("id", "?")),
        "status": status,
        "evidence": evidence,
        "reasoning": step.get("reasoning", ""),
        "attack": step.get("attack", meta.get("attack", "")),
        "case": step.get("case", meta.get("case", "")),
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
                results.append(_result(
                    step, "refused", "허용되지 않은 행동 — 실행 거부"))
                continue
            if step.get("requires_approval") and not approved:
                results.append(_result(
                    step, "blocked",
                    "사람 승인(approved=true)이 없어 실행하지 않음"))
                continue
            try:
                if action == "discover":
                    r = client.post(f"{dashboard}/api/discover",
                                    json={"base_url": base})
                    data = r.json() if r.status_code == 200 else {}
                    context["assets"] = data.get("count", 0)
                    results.append(_result(
                        step, "executed",
                        f"발견 자산 {context['assets']}개 확인"))
                elif action == "probe_pp01":
                    r = client.get(f"{base}/recruiter/loans/75",
                                   headers={"X-Recruiter-Token": TOKEN_A})
                    context["pp01_status"] = r.status_code
                    results.append(_result(
                        step, "executed",
                        f"타인 조회(75번) HTTP {r.status_code} — "
                        f"{'인가 누락 확인' if r.status_code == 200 else '차단됨'}"))
                elif action == "probe_sqli":
                    # 읽기 전용 SELECT 검색. 반환 건수만 확인하고,
                    # 레코드 내용은 저장하지 않는다. DB에 쓰지 않는다.
                    r = client.get(f"{base}/recruiter/search",
                                   params={"q": SQLI_PAYLOAD},
                                   headers={"X-Recruiter-Token": TOKEN_A})
                    count = -1
                    if r.status_code == 200:
                        try:
                            count = int(r.json().get("count", -1))
                        except Exception:
                            count = -1
                    context["sqli_count"] = count
                    results.append(_result(
                        step, "executed",
                        f"SQLi 검색 q=\"' OR '1'='1\" -> count={count} — "
                        f"{'전체 100건 반환, SQLi 가능 확인' if count >= 100 else '주입 차단됨'}"
                        " (건수만 확인, 레코드 저장 없음)"))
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
                    results.append(_result(
                        step, "executed",
                        f"내부 fetch HTTP {r.status_code} — "
                        f"{'내부 서비스 도달' if r.status_code == 200 else '차단됨'}"))
                elif action == "probe_bulk":
                    # 대량 조회. 반환 건수만 세고, 레코드는 저장하지 않는다.
                    r = client.get(f"{base}/recruiter/loans",
                                   params={"limit": BULK_LIMIT},
                                   headers={"X-Recruiter-Token": TOKEN_A})
                    count = -1
                    if r.status_code == 200:
                        try:
                            count = int(r.json().get("count", -1))
                        except Exception:
                            count = -1
                    context["bulk_count"] = count
                    results.append(_result(
                        step, "executed",
                        f"대량 조회 limit={BULK_LIMIT} -> count={count} — "
                        f"{'20건 초과 반환, 대량 조회 가능' if count > 20 else '상한 20건으로 제한됨'}"
                        " (건수만 확인, 레코드 저장 없음)"))
                elif action == "exfil_check":
                    if context.get("ssrf_status") == 200:
                        n = context.get("metadata_fields", 0)
                        results.append(_result(
                            step, "executed",
                            f"내부 메타데이터 응답 필드 {n}개 존재 확인 — "
                            "유출 가능 경로 존재. 데이터 반출 없음."))
                    else:
                        results.append(_result(
                            step, "executed",
                            "피벗이 차단돼 유출 경로 없음 확인"))
            except Exception as e:
                results.append(_result(step, "error", f"실행 중 오류: {e}"))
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
