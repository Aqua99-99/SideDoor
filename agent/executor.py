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
- probe_sqli는 읽기 전용 SELECT 검색(프로파일 PP-06 경로)만 실행하고
  반환 건수만 확인한다. DB에 쓰지 않고, 레코드 내용은 저장하지 않는다.
  판정은 scanner/checks.py의 베이스라인 비교와 동일하다
  (is_sqli_vulnerable — checks.py의 판정 헬퍼를 그대로 쓴다.
  경로·토큰·페이로드·베이스라인·limit·임계값은 타겟 프로파일
  (profiles/*.yaml)이 단일 기준점이다.)
- probe_bulk는 대량 조회(프로파일 PP-09 경로·limit)의 반환 건수만
  센다. 레코드는 저장하지 않는다.
- recon은 대시보드 HTTP(/api/discover)를 경유하지 않고
  scanner.discovery.discover()를 프로세스 안에서 직접 호출한다 (H-03).
  /api/discover는 require_operator 인증을 요구하므로 인증 없는 내부
  호출은 항상 401이 돼 자산 0건을 거짓으로 기록했었다. 인증을 풀지 않고
  직접 호출로 바꾼다. 자산이 0개면 executed가 아니라 failed로 기록한다.
"""
from __future__ import annotations

from urllib.parse import urlparse

import httpx

from scanner.checks import is_sqli_vulnerable
from scanner.config import ALLOWED_HOSTS, internal_metadata_url, validate_base_url
from scanner.discovery import discover as discover_assets
from scanner.profile import resolve_profile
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

STEP_ACTION = {
    "recon": "discover",
    "pp01-probe": "probe_pp01",
    "sqli-probe": "probe_sqli",
    "ssrf-pivot": "ssrf_pivot",
    "bulk-probe": "probe_bulk",
    "exfil-check": "exfil_check",
}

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


def _check_cfg(profile, rule: str) -> dict:
    cfg = profile.check(rule)
    if cfg is None:
        raise ValueError(f"프로파일 {profile.name}에 {rule} 점검이 없어 실행할 수 없습니다.")
    return cfg


def run_plan(plan: dict, base_url: str, dashboard_url: str,
             approved: bool = False, timeout: float = 10.0,
             profile=None) -> dict:
    """공격 체인 계획을 실행한다. 경로·토큰·페이로드는 타겟 프로파일에서
    온다(profile이 없으면 기본 프로파일에 base_url만 교체)."""
    base = validate_base_url(base_url)
    resolved = resolve_profile(profile, base_url=base)
    # dashboard_url은 스캔 대상이 아니다. H-03 수정으로 recon이 대시보드
    # HTTP를 경유하지 않으므로(발견 모듈 직접 호출), 대시보드 포트 8000에
    # 대한 validate_base_url의 포트 제한을 적용하지 않고 스킴·호스트만
    # 확인한다. 대시보드 주소 자체가 로컬이 아니면 실행을 막는다.
    _dash = urlparse(dashboard_url)
    if _dash.scheme not in {"http", "https"} \
            or (_dash.hostname or "").lower() not in ALLOWED_HOSTS:
        raise ValueError(f"허용되지 않은 대시보드 주소: {dashboard_url}")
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
            # L-5: 승인 여부는 계획 dict의 requires_approval을 신뢰하지 않고
            # STEP_META에서 다시 조회한다. 계획 dict의 값은 무시한다.
            # (계획이 서버 안에서만 만들어져 당장 악용 경로는 없지만,
            #  향후 계획 제출 API가 생기면 즉시 우회 경로가 되므로 방어 심화.)
            # STEP_META에 없는 단계는 위에서 refused로 이미 걸러졌으므로
            # 여기까지 오면 조회가 항상 성공한다. 기본값 True는 fail-closed.
            requires_approval = STEP_META.get(step_id, {}).get(
                "requires_approval", True)
            if requires_approval and not approved:
                results.append(_result(
                    step, "blocked",
                    "사람 승인(approved=true)이 없어 실행하지 않음"))
                continue
            try:
                if action == "discover":
                    # H-03: 대시보드 HTTP 경유 대신 발견 모듈을 직접 호출한다.
                    # /api/discover는 require_operator 인증을 요구하므로 인증
                    # 없는 내부 호출은 항상 401이 돼 자산 0건을 기록했다.
                    # /api/discover의 인증은 절대 풀지 않는다.
                    try:
                        assets = discover_assets(base)
                    except Exception as e:
                        context["assets"] = 0
                        results.append(_result(
                            step, "failed", f"정찰 실패: {e}"))
                    else:
                        context["assets"] = len(assets)
                        if context["assets"] > 0:
                            results.append(_result(
                                step, "executed",
                                f"발견 자산 {context['assets']}개 확인"))
                        else:
                            results.append(_result(
                                step, "failed",
                                "발견 자산 0개 — 정찰 실패 (자산을 찾지 못함)"))
                elif action == "probe_pp01":
                    cfg01 = _check_cfg(resolved, "PP-01")
                    path01 = resolved.resource(cfg01["resource"])["path"]
                    r = client.get(f"{base}{path01}",
                                   headers=resolved.auth_headers(cfg01["actor"], client))
                    context["pp01_status"] = r.status_code
                    tail = path01.rstrip("/").rsplit("/", 1)[-1]
                    label01 = f"{tail}번" if tail.isdigit() else path01
                    results.append(_result(
                        step, "executed",
                        f"타인 조회({label01}) HTTP {r.status_code} — "
                        f"{'인가 누락 확인' if r.status_code == 200 else '차단됨'}"))
                elif action == "probe_sqli":
                    # 읽기 전용 SELECT 검색. 반환 건수만 확인하고,
                    # 레코드 내용은 저장하지 않는다. DB에 쓰지 않는다.
                    # 판정은 checks.py와 같은 베이스라인 비교
                    # (is_sqli_vulnerable)이다 — count >= 100 고정을 쓰지 않는다.
                    cfg06 = _check_cfg(resolved, "PP-06")
                    headers06 = resolved.auth_headers(cfg06["actor"], client)
                    param06 = cfg06.get("param", "q")
                    rb = client.get(f"{base}{cfg06['path']}",
                                    params={param06: cfg06["baseline_query"]},
                                    headers=headers06)
                    r = client.get(f"{base}{cfg06['path']}",
                                   params={param06: cfg06["payload"]},
                                   headers=headers06)
                    count = -1
                    base_count = -1
                    count_field06 = cfg06.get("count_field", "count")
                    if rb.status_code == 200:
                        try:
                            base_count = int(rb.json().get(count_field06, -1))
                        except Exception:
                            base_count = -1
                    if r.status_code == 200:
                        try:
                            count = int(r.json().get(count_field06, -1))
                        except Exception:
                            count = -1
                    context["sqli_count"] = count
                    context["sqli_baseline"] = base_count
                    _sqli_vuln = is_sqli_vulnerable(count, base_count)
                    results.append(_result(
                        step, "executed",
                        f"SQLi 검색 q=\"{cfg06['payload']}\" -> count={count} "
                        f"(baseline={base_count}) — "
                        f"{'주입 가능 확인' if _sqli_vuln else '주입 차단됨'}"
                        " (건수만 확인, 레코드 저장 없음)"))
                elif action == "ssrf_pivot":
                    from urllib.parse import quote
                    cfg07 = _check_cfg(resolved, "PP-07")
                    target07 = cfg07.get("target_url") or internal_metadata_url()
                    url = quote(target07, safe="")
                    r = client.get(
                        f"{base}{cfg07['path']}?{cfg07.get('param', 'url')}={url}",
                        headers=resolved.auth_headers(cfg07["actor"], client))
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
                    cfg09 = _check_cfg(resolved, "PP-09")
                    r = client.get(f"{base}{cfg09['path']}",
                                   params={cfg09.get("limit_param", "limit"): cfg09["limit"]},
                                   headers=resolved.auth_headers(cfg09["actor"], client))
                    count = -1
                    if r.status_code == 200:
                        try:
                            count = int(r.json().get(cfg09.get("count_field", "count"), -1))
                        except Exception:
                            count = -1
                    context["bulk_count"] = count
                    threshold09 = cfg09["threshold"]
                    results.append(_result(
                        step, "executed",
                        f"대량 조회 limit={cfg09['limit']} -> count={count} — "
                        f"{f'{threshold09}건 초과 반환, 대량 조회 가능' if count > threshold09 else f'상한 {threshold09}건으로 제한됨'}"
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
