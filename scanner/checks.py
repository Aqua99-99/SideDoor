"""점검 엔진 — PP 룰셋 (기획서 6장).

구현 룰: PP-01~PP-11 전종 (11종).
대상별 값(경로·계정 토큰·소유자 매핑·민감 필드·페이로드·임계값 등)은
코드가 아니라 타겟 프로파일(profiles/*.yaml, scanner/profile.py)에
있다. run_checks(profile)가 프로파일의 checks 목록 순서대로 실행한다.
기본 프로파일은 profiles/sidedoor-mock.yaml(로컬 목업)이며, 기존
run_checks(base_url) 문자열 호출은 기본 프로파일에 주소만 교체하는
호환 경로로 계속 동작한다(resolve_profile 참고).

룰 의미 구조 (프로파일이 표현해야 하는 것):
- PP-01: 교차 계정 — actor가 owner_of가 다른 자원을 조회하면 취약.
- PP-02: 자기 자원 응답에 sensitive_fields가 노출되면 취약.
- PP-03/PP-10: 토큰 없이 경로 조회가 200이면 취약(로그인 페이지 제외).
- PP-04: 무해한 마커 파일을 실제로 업로드하고 목록에서 저장 여부를
  확인한다. 200으로 받으면 취약, 415면 양호.
- PP-05: 디버그 경로가 200이면 취약.
- PP-06: 주입 검색 결과를 무의미한 기준 검색어(베이스라인, 0건 기대)와
  비교한다. 베이스라인보다 많으면 취약 (절대 건수 임계값이 아님).
- PP-07: fetch 파라미터로 내부 서비스 URL을 실제 요청해 200이면 취약,
  400 차단이면 양호. 루프백/내부 호스트 외 대상은 프로파일 검증에서
  거부되며 요청하지 않는다.
- PP-08: required_headers 누락 시 취약.
- PP-09: limit 요청에 threshold 초과 반환 시 취약.
- PP-11: 정적 파일 경로들을 GET으로 가져와 비밀정보 패턴을 검사한다.
  Gitleaks/Betterleaks 기법의 네이티브 Python 구현(바이너리 없음).
  evidence에는 패턴 이름과 파일명만 적고, 비밀정보 값 자체는 절대
  적지 않는다. 파일이 없으면(404) 양호.
공통:
- 스캐너는 리다이렉트를 추종하지 않는다 (follow_redirects=False).
  3xx 응답은 "취약"이 아니라 리다이렉트 상태로 기록한다.
- 요청 실패·5xx는 "양호"가 아니라 status="판정 불가"로 분리한다 (E4).
"""
from __future__ import annotations

import re

import httpx

from .config import internal_metadata_url, validate_base_url
from .constants import RULE_TITLES
from .profile import TargetProfile, extract_token_path, resolve_profile
from .risk import WEIGHT  # A5: 심각도 가중치는 risk.WEIGHT가 단일 기준점이다.

SEVERITY = {
    # A5: 심각도 라벨·가중치는 risk.WEIGHT와 scanner/nuclei.py의
    # SEVERITY_MAP 값과 동기화해야 한다. 가중치는 WEIGHT에서 가져와
    # 한 곳에서만 관리한다. 룰 제목은 scanner/constants.py의
    # RULE_TITLES가 단일 기준점이다.
    "PP-01": ("심각", WEIGHT["심각"]),
    "PP-02": ("높음", WEIGHT["높음"]),
    "PP-03": ("심각", WEIGHT["심각"]),
    "PP-04": ("높음", WEIGHT["높음"]),
    "PP-05": ("보통", WEIGHT["보통"]),
    "PP-06": ("심각", WEIGHT["심각"]),
    "PP-07": ("높음", WEIGHT["높음"]),
    "PP-08": ("낮음", WEIGHT["낮음"]),
    "PP-09": ("높음", WEIGHT["높음"]),
    "PP-10": ("높음", WEIGHT["높음"]),
    "PP-11": ("높음", WEIGHT["높음"]),
}


# PP-11 비밀정보 패턴 (Gitleaks/Betterleaks 기법의 네이티브 Python 구현 —
# 바이너리를 쓰지 않고 정규식으로 검사한다).
# - api_key/secret/token/password는 "키워드 + 할당/구분자 + 따옴표로 감싼
#   8자 이상 값" 형태일 때만 매치한다. 키워드 단독 언급은 매치하지 않는다.
#   실제 JS에는 password 입력 필드, getToken, csrf_token 같은 식별자가
#   일상적이라, 키워드만으로 매치하면 거의 항상 오탐이 되기 때문이다.
# - aws_access_key/slack_token/private_key는 형식 기반 패턴이다.
#   테스트는 합성 샘플로만 한다 (AWS 문서 예시 키 등 실제 키 아님).
# evidence에는 패턴 이름과 파일명만 적고, 비밀정보 값 자체는 절대 적지
# 않는다 (값 유출 방지).
SECRET_PATTERNS: dict[str, re.Pattern] = {
    "api_key": re.compile(r"api[_-]?key\s*[:=]\s*[\"'][^\"']{8,}[\"']", re.IGNORECASE),
    "secret": re.compile(r"secret\s*[:=]\s*[\"'][^\"']{8,}[\"']", re.IGNORECASE),
    "token": re.compile(r"token\s*[:=]\s*[\"'][^\"']{8,}[\"']", re.IGNORECASE),
    "password": re.compile(r"passw(?:or)?d\s*[:=]\s*[\"'][^\"']{8,}[\"']", re.IGNORECASE),
    "private_key": re.compile(r"BEGIN (?:RSA|EC|OPENSSH|PGP) PRIVATE KEY"),
    "aws_access_key": re.compile(r"AKIA[0-9A-Z]{16}"),
    "slack_token": re.compile(r"xox[baprs]-"),
}


def find_secret_patterns(text: str) -> list[str]:
    """본문에서 매치되는 비밀정보 패턴 '이름'만 반환한다. 값은 반환하지 않는다."""
    return sorted(name for name, pat in SECRET_PATTERNS.items() if pat.search(text))


def _finding(rule: str, vulnerable: bool, evidence: str, detail: str = "") -> dict:
    label, _ = SEVERITY[rule]
    return {
        "rule": rule,
        "title": RULE_TITLES[rule],
        "severity": label,
        "vulnerable": vulnerable,
        "status": "취약" if vulnerable else "양호",
        "evidence": evidence,
        "detail": detail,
    }


def _indeterminate(rule: str, evidence: str, detail: str = "") -> dict:
    """요청 실패·5xx 등으로 판정을 내릴 수 없을 때의 finding (E4).

    vulnerable=False이지만 status는 "양호"가 아니라 "판정 불가"다.
    보고서·대시보드는 status 문자열을 그대로 표시하므로 렌더링이 깨지지
    않으며, lifecycle은 vulnerable 플래그만 보므로 케이스가 열리지 않는다.
    """
    f = _finding(rule, False, evidence, detail)
    f["status"] = "판정 불가"
    return f


def _looks_like_login_page(text: str) -> bool:
    """응답 본문이 로그인 페이지인지 본다 (리다이렉트 후 200 오탐 방지).

    password 입력 필드가 있거나, 로그인 폼(<form> + login)이 있으면
    로그인 페이지로 본다. 고객 데이터 JSON에는 해당 문자열이 없다.
    """
    low = (text or "").lower()
    if 'type="password"' in low or "type='password'" in low:
        return True
    return "<form" in low and "login" in low


def is_sqli_vulnerable(inj_count: int, baseline_count: int) -> bool:
    """PP-06 순수 판정 (베이스라인 비교, H-05).

    주입 문자열 결과가 베이스라인보다 많고 0건 초과면 취약.
    (50, 0) -> 취약, (0, 0) -> 양호, (100, 100) -> 양호.
    절대 건수 임계값(count >= 100)을 쓰지 않으므로 DB 규모에 종속되지 않는다.
    """
    return inj_count > baseline_count and inj_count > 0


def _unwrap(data, data_path: str | None):
    """{status, data: {...}} 같은 래퍼 응답에서 실제 자원 dict를 꺼낸다.

    data_path가 없으면 최상위를 그대로 쓴다(목업 프로파일 기존 동작).
    외부 앱(Juice Shop 등)은 자원을 data 아래에 감싸 돌려주는 경우가
    많아, 프로파일 resource.data_path로 그 위치를 지정한다.
    """
    if not data_path:
        return data
    return extract_token_path(data, data_path)


def _parse_count(resp, field: str = "count", count_path: str | None = None) -> int:
    """검색·조회 응답의 건수를 읽는다. 200이 아니거나 파싱 실패면 -1.

    기본은 최상위 count_field 정수(목업). count_path를 주면 그 점 표기
    위치의 값을 읽는데, 목록이면 길이, 정수면 그 값을 건수로 쓴다
    (Juice Shop 검색/목록처럼 {data: [...]}로 돌려주는 외부 앱용).
    """
    if resp.status_code != 200:
        return -1
    try:
        data = resp.json()
        value = extract_token_path(data, count_path) if count_path \
            else data.get(field, -1)
        if isinstance(value, list):
            return len(value)
        return int(value)
    except Exception:
        return -1


def _detail(cfg: dict, default: str) -> str:
    return str(cfg.get("detail") or default)


def _check_pp01(client, base: str, profile: TargetProfile, cfg: dict) -> dict:
    # PP-01 IDOR/BOLA: actor가 남(owner_of != actor)의 자원을 조회하면?
    # 200이어도 본문에 실제 자원 데이터(identity_fields)가 있어야 취약이다.
    # 3xx는 리다이렉트 상태로 기록하고 취약이 아니다.
    resource = profile.resource(cfg["resource"])
    path = resource["path"]
    identity = resource.get("identity_fields") or ["id", "name"]
    r = client.get(f"{base}{path}",
                   headers=profile.auth_headers(cfg["actor"], client))
    vuln = False
    note = ""
    if r.status_code == 200:
        try:
            data = _unwrap(r.json(), resource.get("data_path"))
            vuln = isinstance(data, dict) and all(f in data for f in identity)
        except Exception:
            vuln = False
        note = " (고객 데이터 확인)" if vuln else " (200이나 고객 데이터 없음)"
    elif 300 <= r.status_code < 400:
        note = " (리다이렉트 — 추적 안 함)"
    return _finding(
        "PP-01", vuln,
        f"GET {path} as {profile.actor_display(cfg['actor'])}"
        f" -> HTTP {r.status_code}{note}",
        _detail(cfg, "타인 고객 데이터가 반환되면 인가 누락. 403이면 양호."),
    )


def _check_pp02(client, base: str, profile: TargetProfile, cfg: dict) -> dict:
    # PP-02 과도한 데이터 응답: 자기 자원 조회 시 민감 필드 노출 여부
    resource = profile.resource(cfg["resource"])
    path = resource["path"]
    sensitive = set(resource.get("sensitive_fields") or [])
    display = resource.get("display_fields") or []
    r = client.get(f"{base}{path}",
                   headers=profile.auth_headers(cfg["actor"], client))
    leaked = []
    if r.status_code == 200:
        try:
            body = _unwrap(r.json(), resource.get("data_path"))
            leaked = sorted(sensitive & set(body.keys())) \
                if isinstance(body, dict) else []
        except Exception:
            leaked = []
    return _finding(
        "PP-02", bool(leaked),
        f"GET {path} -> 노출 필드: {leaked or '없음'}",
        _detail(cfg, f"화면 표시 필드 {sorted(display)} 외 민감 필드 노출 여부."),
    )


def _check_unauthenticated(client, base: str, cfg: dict, rule: str,
                           default_detail: str) -> dict:
    # PP-03/PP-10: 토큰 없이 조회. 200이어도 본문이 로그인 페이지면
    # 취약이 아니다 (정상 로그인 페이지가 200을 돌려주는 경우).
    # 3xx도 취약이 아니다.
    path = cfg["path"]
    r = client.get(f"{base}{path}")
    vuln = r.status_code == 200 and not _looks_like_login_page(r.text or "")
    note = ""
    if 300 <= r.status_code < 400:
        note = " (리다이렉트 — 추적 안 함)"
    elif r.status_code == 200 and not vuln:
        note = " (로그인 페이지)"
    return _finding(
        rule, vuln,
        f"GET {path} (토큰 없음) -> HTTP {r.status_code}{note}",
        _detail(cfg, default_detail),
    )


def _check_pp04(client, base: str, profile: TargetProfile, cfg: dict) -> dict:
    # PP-04 파일 업로드 무검증: 무해한 마커 파일을 실제로 업로드해
    # 확장자 검증 여부와 샌드박스 저장 여부를 본다.
    # 200으로 받으면 취약, 415면 양호. 요청 실패·5xx는 "판정 불가"(E4).
    upload_path = cfg["upload_path"]
    filename = cfg.get("filename", "test.html")
    detail = _detail(cfg, ".html 업로드를 그대로 받으면 취약. 415로 거부하면 양호.")
    try:
        files = {cfg.get("file_field", "file"): (
            filename,
            str(cfg.get("content",
                        "<!-- synthetic test marker, no executable code -->")).encode(),
            cfg.get("content_type", "text/html"))}
        r = client.post(f"{base}{upload_path}", files=files,
                        headers=profile.auth_headers(cfg["actor"], client))
        if r.status_code >= 500:
            return _indeterminate(
                "PP-04",
                f"POST {upload_path} {filename} -> HTTP {r.status_code} (5xx) — 판정 불가",
                detail)
        vuln = r.status_code == 200
        stored = ""
        if r.status_code == 200:
            try:
                stored = str(r.json().get(cfg.get("stored_field", "stored"), ""))
            except Exception:
                stored = ""
            # 실제 저장 확인: 업로드 목록에서 해당 파일이 디스크에 있는지 본다.
            if cfg.get("list_path"):
                try:
                    lr = client.get(
                        f"{base}{cfg['list_path']}",
                        headers=profile.auth_headers(cfg["actor"], client))
                    ups = lr.json().get(cfg.get("uploads_field", "uploads"), []) \
                        if lr.status_code == 200 else []
                    on_disk = any(
                        u.get(cfg.get("exists_field", "exists_on_disk"))
                        for u in ups
                        if u.get(cfg.get("filename_field", "filename")) == filename)
                    stored += f" (on_disk={on_disk})" if on_disk else " (on_disk=False)"
                except Exception:
                    pass
        return _finding(
            "PP-04", vuln,
            f"POST {upload_path} {filename} -> HTTP {r.status_code}{stored}",
            detail)
    except Exception as e:
        return _indeterminate(
            "PP-04", f"업로드 요청 실패: {e} — 판정 불가", detail)


def _check_pp06(client, base: str, profile: TargetProfile, cfg: dict) -> dict:
    # PP-06 SQLi 입력 검증: 주입 검색 결과를 무의미한 기준 검색어
    # (베이스라인, 0건 기대)와 비교한다 (H-05 베이스라인 비교).
    # 요청 실패·5xx는 "판정 불가"(E4).
    path = cfg["path"]
    param = cfg.get("param", "q")
    payload = cfg["payload"]
    detail = _detail(cfg, "주입 문자열 결과가 베이스라인보다 많으면 취약.")
    try:
        headers = profile.auth_headers(cfg["actor"], client)
        rb = client.get(f"{base}{path}", params={param: cfg["baseline_query"]},
                        headers=headers)
        r = client.get(f"{base}{path}", params={param: payload}, headers=headers)
    except Exception as e:
        return _indeterminate("PP-06", f"검색 요청 실패: {e} — 판정 불가", detail)
    if rb.status_code >= 500 or r.status_code >= 500:
        return _indeterminate(
            "PP-06",
            f"GET {path} -> 베이스라인 HTTP {rb.status_code}, "
            f"주입 HTTP {r.status_code} (5xx) — 판정 불가",
            detail)
    count_field = cfg.get("count_field", "count")
    count_base = _parse_count(rb, count_field, cfg.get("count_path"))
    count_inj = _parse_count(r, count_field, cfg.get("count_path"))
    qkind = ""
    if r.status_code == 200 and cfg.get("query_kind_field"):
        try:
            qkind = str(r.json().get(cfg["query_kind_field"], ""))
        except Exception:
            qkind = ""
    marker = f"{cfg['result_marker']}, " if cfg.get("result_marker") else ""
    return _finding(
        "PP-06",
        is_sqli_vulnerable(count_inj, count_base),
        f"GET {path}?{param}={payload} -> count={count_inj} "
        f"(baseline={count_base}, {marker}{qkind})",
        _detail(cfg, "주입 문자열로 베이스라인보다 많이 나오면 취약. "
                     "리터럴 매칭으로 베이스라인과 같으면 양호."),
    )


def _check_pp07(client, base: str, profile: TargetProfile, cfg: dict) -> dict:
    # PP-07 SSRF: 내부 서비스로 실제 요청을 보내 200이면 취약.
    # 400 차단이면 양호. target_url이 없으면 내부 메타데이터 URL
    # (로컬/Compose)을 쓰고, 루프백 외 대상은 프로파일 검증에서 거부된다.
    # 요청 실패·5xx는 "판정 불가"(E4).
    path = cfg["path"]
    param = cfg.get("param", "url")
    target = cfg.get("target_url") or internal_metadata_url()
    detail = _detail(cfg, "내부 주소 fetch가 200이면 취약. 400으로 차단하면 양호.")
    try:
        r = client.get(f"{base}{path}", params={param: target},
                       headers=profile.auth_headers(cfg["actor"], client))
    except Exception as e:
        return _indeterminate("PP-07", f"fetch 요청 실패: {e} — 판정 불가", detail)
    if r.status_code >= 500:
        return _indeterminate(
            "PP-07",
            f"GET {path}?{param}={target} -> HTTP {r.status_code} (5xx) — 판정 불가",
            detail)
    note = ""
    if r.status_code == 200 and cfg.get("success_marker_field"):
        try:
            if r.json().get(cfg["success_marker_field"]):
                note = cfg.get("success_note", " (내부 서비스 응답 수신)")
        except Exception:
            note = ""
    return _finding(
        "PP-07", r.status_code == 200,
        f"GET {path}?{param}={target} -> HTTP {r.status_code}{note}",
        detail)


def _check_pp05(client, base: str, profile: TargetProfile, cfg: dict) -> dict:
    # PP-05 구버전/디버그 경로 노출
    paths = cfg.get("paths") or [cfg["path"]]
    results = []
    vuln = False
    for path in paths:
        r = client.get(f"{base}{path}")
        results.append(f"GET {path} -> HTTP {r.status_code}")
        vuln = vuln or r.status_code == 200
    return _finding(
        "PP-05", vuln, "; ".join(results),
        _detail(cfg, "200이면 취약. 404면 양호."))


def _check_pp08(client, base: str, profile: TargetProfile, cfg: dict) -> dict:
    # PP-08 보안 헤더·TLS 설정
    r = client.get(f"{base}{cfg.get('path', '/')}")
    missing = [h for h in cfg["required_headers"] if h not in r.headers]
    return _finding(
        "PP-08", bool(missing),
        f"누락 헤더: {missing or '없음'}",
        _detail(cfg, "필수 보안 헤더가 누락되면 취약 판정(낮음)."))


def _check_pp09(client, base: str, profile: TargetProfile, cfg: dict) -> dict:
    # PP-09 대량 조회 허용. 요청 실패·5xx는 "판정 불가"(E4).
    # limit·임계값은 프로파일의 limit·threshold다.
    path = cfg["path"]
    limit = cfg["limit"]
    threshold = cfg["threshold"]
    detail = _detail(cfg, f"{threshold}건 초과 반환 시 취약. 패치 후 상한 {threshold}건.")
    try:
        r = client.get(f"{base}{path}",
                       params={cfg.get("limit_param", "limit"): limit},
                       headers=profile.auth_headers(cfg["actor"], client))
    except Exception as e:
        return _indeterminate(
            "PP-09", f"대량 조회 요청 실패: {e} — 판정 불가", detail)
    if r.status_code >= 500:
        return _indeterminate(
            "PP-09",
            f"GET {path}?{cfg.get('limit_param', 'limit')}={limit}"
            f" -> HTTP {r.status_code} (5xx) — 판정 불가",
            detail)
    count = _parse_count(r, cfg.get("count_field", "count"),
                         cfg.get("count_path"))
    return _finding(
        "PP-09", count > threshold,
        f"GET {path}?{cfg.get('limit_param', 'limit')}={limit} -> count={count}",
        detail)


def _check_pp11(client, base: str, profile: TargetProfile, cfg: dict) -> dict:
    # PP-11 하드코딩 비밀정보 노출: 정적 파일들을 GET으로 가져와
    # 비밀정보 패턴을 검사한다. evidence에는 패턴 이름과 파일명만 적고,
    # 비밀정보 값 자체는 절대 적지 않는다.
    max_chars = int(cfg.get("max_chars", 200_000))
    matched: dict[str, list[str]] = {}
    statuses: list[str] = []
    failed: list[str] = []
    for path in cfg["paths"]:
        try:
            r = client.get(f"{base}{path}")
        except Exception:
            statuses.append(f"{path} 요청 실패")
            failed.append(path)
            continue
        if r.status_code >= 500:
            statuses.append(f"{path} HTTP {r.status_code} (5xx)")
            failed.append(path)
            continue
        statuses.append(f"{path} HTTP {r.status_code}")
        if r.status_code == 200:
            hits = find_secret_patterns(r.text[:max_chars])
            if hits:
                matched[path] = hits
    if matched:
        evidence = "; ".join(
            f"{p} -> 패턴: {', '.join(names)}"
            for p, names in sorted(matched.items()))
        return _finding(
            "PP-11", True,
            f"{evidence} (값은 기록하지 않음)",
            _detail(cfg, "정적 파일에 API 키·토큰·개인키 등 하드코딩 비밀정보 패턴이 있으면 취약. "
                         "파일을 제거하면(404) 양호."))
    # 매치는 없는데 정적 파일 요청이 실패·5xx면 "양호"가 아니라 "판정 불가"(E4).
    if failed:
        return _indeterminate(
            "PP-11",
            f"{'; '.join(statuses)} — 요청 실패로 판정 불가",
            _detail(cfg, "정적 파일 요청이 실패하면 비밀정보 유무를 판정할 수 없다."))
    return _finding(
        "PP-11", False,
        f"{'; '.join(statuses)} — 비밀정보 패턴 없음",
        _detail(cfg, "정적 파일에 비밀정보 패턴이 없거나 파일이 없으면(404) 양호."))


_CHECK_FUNCS = {
    "PP-01": _check_pp01,
    "PP-02": _check_pp02,
    "PP-03": lambda c, b, p, cfg: _check_unauthenticated(
        c, b, cfg, "PP-03", "토큰 없이 200이면 취약. 401이면 양호."),
    "PP-04": _check_pp04,
    "PP-05": _check_pp05,
    "PP-06": _check_pp06,
    "PP-07": _check_pp07,
    "PP-08": _check_pp08,
    "PP-09": _check_pp09,
    "PP-10": lambda c, b, p, cfg: _check_unauthenticated(
        c, b, cfg, "PP-10", "토큰 없이 200이면 취약. 401이면 양호."),
    "PP-11": _check_pp11,
}


def run_checks(profile=None, timeout: float = 5.0,
               base_url: str | None = None) -> list[dict]:
    """프로파일의 checks를 순서대로 실행해 findings를 돌려준다.

    profile: TargetProfile | 프로파일 이름/경로 | dict | base_url 문자열.
    - None이면 기본 프로파일(SIDEDOOR_PROFILE, 기본 sidedoor-mock).
    - base_url 문자열이면 기본 프로파일에 주소만 교체한다
      (기존 run_checks(base_url) 호출 호환).
    - base_url 인자를 함께 주면 프로파일 주소보다 우선한다
      (같은 표면의 멀티 시스템처럼 주소만 다른 경우).
    대상 주소는 validate_base_url로 로컬 목업만 허용한다.
    """
    resolved = resolve_profile(profile, base_url=base_url)
    base = validate_base_url(resolved.base_url)
    findings: list[dict] = []
    # follow_redirects=False (H-06): 리다이렉트를 추종하지 않는다. 최초 URL만
    # 검증하는 validate_base_url 가드를 리다이렉트로 우회(SSRF)할 수 없고,
    # 로그인 페이지로 302되는 정상 동작을 취약으로 오탐하지 않는다.
    with httpx.Client(timeout=timeout, follow_redirects=False, trust_env=False) as client:
        for cfg in resolved.enabled_checks():
            findings.append(_CHECK_FUNCS[cfg["id"]](client, base, resolved, cfg))
    return findings
