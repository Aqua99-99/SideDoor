"""점검 엔진 — PP 룰셋 (기획서 6장).

구현 룰: PP-01~PP-11 전종 (11종).
교차 계정 2개(token-a / token-b)로 인가를 점검한다.
룰셋 PP-1.2 (진짜 재현):
- PP-04: 무해한 마커 파일(.html, 실행 코드 없음)을 실제로 업로드하고,
  샌드박스 저장 여부를 /recruiter/uploads로 확인한다. 200으로 받으면
  취약, 415면 양호.
- PP-06: "' OR '1'='1" 검색을 실제 SQLite DB에 진짜 SQL로 실행해
  무의미한 기준 검색어(매치 0건 기대)보다 많이 나오면 취약, 같거나
  0건이면 양호 (베이스라인 비교 — 절대 건수 임계값이 아님).
- PP-07: 내부 서비스(127.0.0.1:8002/metadata)로 실제 HTTP 요청을
  보내 200이면 취약, 400 차단이면 양호. 루프백 외 대상은 요청하지 않는다.
- 스캐너는 리다이렉트를 추종하지 않는다 (follow_redirects=False).
  3xx 응답은 "취약"이 아니라 리다이렉트 상태로 기록한다.
- 요청 실패·5xx는 "양호"가 아니라 status="판정 불가"로 분리한다 (E4).
룰셋 PP-3.2:
- PP-11: 정적 파일(/static/app.js, /config.json)을 GET으로 가져와
  비밀정보 패턴을 검사한다. Gitleaks/Betterleaks 기법의 네이티브 Python
  구현(바이너리 없음). evidence에는 패턴 이름과 파일명만 적고, 비밀정보
  값 자체는 절대 적지 않는다. 파일이 없으면(404) 양호.
"""
from __future__ import annotations

import re

import httpx

from .config import internal_metadata_url, validate_base_url
from .risk import WEIGHT  # A5: 심각도 가중치는 risk.WEIGHT가 단일 기준점이다.

TOKEN_A = "token-a"  # recruiter-a: 고객 1~50 담당
TOKEN_B = "token-b"  # recruiter-b: 고객 51~100 담당
# A5 동기화 주의: TOKEN_A/TOKEN_B와 SQLi 페이로드("' OR '1'='1"),
# PP-09의 limit=1000·20건 임계값은 agent/executor.py의
# probe_pp01/probe_sqli/probe_bulk에도 하드코드돼 있다. executor.py는
# 이 파일의 소유가 아니므로, 한쪽을 바꾸면 다른 쪽도 함께 바꿔야 한다.
# (BASELINE_QUERY와 is_sqli_vulnerable은 executor가 이 모듈에서
# 직접 import해 이미 단일화돼 있다.)
SENSITIVE_FIELDS = {"rrn", "phone", "address", "workplace", "account_no", "loan_limit"}
DISPLAY_FIELDS = {"id", "name", "loan_status"}

SEVERITY = {
    # A5: 심각도 라벨·가중치는 risk.WEIGHT와 scanner/nuclei.py의
    # SEVERITY_MAP 값과 동기화해야 한다. 가중치는 WEIGHT에서 가져와
    # 한 곳에서만 관리한다. 라벨 문자열은 cloud/correlate.py의
    # RULE_TITLES와 별개로, 룰 제목은 아래 run_checks()의 _finding()
    # 호출 지점에 있으며 RULE_TITLES와 동기화해야 한다 (cloud/*는
    # 이 작업의 소유가 아니라 주석으로만 표시한다).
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

# PP-11이 가져와 검사하는 정적 파일 경로 (로컬 목업 기준).
SECRET_CHECK_PATHS = ("/static/app.js", "/config.json")


def find_secret_patterns(text: str) -> list[str]:
    """본문에서 매치되는 비밀정보 패턴 '이름'만 반환한다. 값은 반환하지 않는다."""
    return sorted(name for name, pat in SECRET_PATTERNS.items() if pat.search(text))


def _finding(rule: str, title: str, vulnerable: bool, evidence: str, detail: str = "") -> dict:
    label, _ = SEVERITY[rule]
    return {
        "rule": rule,
        "title": title,
        "severity": label,
        "vulnerable": vulnerable,
        "status": "취약" if vulnerable else "양호",
        "evidence": evidence,
        "detail": detail,
    }


def _indeterminate(rule: str, title: str, evidence: str, detail: str = "") -> dict:
    """요청 실패·5xx 등으로 판정을 내릴 수 없을 때의 finding (E4).

    vulnerable=False이지만 status는 "양호"가 아니라 "판정 불가"다.
    보고서·대시보드는 status 문자열을 그대로 표시하므로 렌더링이 깨지지
    않으며, lifecycle은 vulnerable 플래그만 보므로 케이스가 열리지 않는다.
    """
    f = _finding(rule, title, False, evidence, detail)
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


# PP-06 베이스라인 검색어: 어떤 고객 이름과도 매치되지 않을 무의미한 문자열.
# 정상 동작이면 0건이 나와야 한다. agent/executor.py의 probe_sqli도 같은
# 값을 쓴다 (checks.py와 executor.py의 판정 로직 동기화 — A5 참고).
BASELINE_QUERY = "zz-no-such-customer-zz-9f3a7"


def is_sqli_vulnerable(inj_count: int, baseline_count: int) -> bool:
    """PP-06 순수 판정 (베이스라인 비교, H-05).

    주입 문자열 결과가 베이스라인보다 많고 0건 초과면 취약.
    (50, 0) -> 취약, (0, 0) -> 양호, (100, 100) -> 양호.
    절대 건수 임계값(count >= 100)을 쓰지 않으므로 DB 규모에 종속되지 않는다.
    """
    return inj_count > baseline_count and inj_count > 0


def _parse_count(resp) -> int:
    """검색·조회 응답의 count를 읽는다. 200이 아니거나 파싱 실패면 -1."""
    if resp.status_code != 200:
        return -1
    try:
        return int(resp.json().get("count", -1))
    except Exception:
        return -1


def run_checks(base_url: str, timeout: float = 5.0) -> list[dict]:
    base = validate_base_url(base_url)
    findings: list[dict] = []
    # follow_redirects=False (H-06): 리다이렉트를 추종하지 않는다. 최초 URL만
    # 검증하는 validate_base_url 가드를 리다이렉트로 우회(SSRF)할 수 없고,
    # 로그인 페이지로 302되는 정상 동작을 취약으로 오탐하지 않는다.
    with httpx.Client(timeout=timeout, follow_redirects=False, trust_env=False) as client:
        # PP-01 IDOR/BOLA: A가 B 담당 고객(75번)을 조회하면?
        # 200이어도 본문에 실제 고객 데이터(id·name 필드)가 있어야 취약이다.
        # 3xx는 리다이렉트 상태로 기록하고 취약이 아니다.
        r = client.get(f"{base}/recruiter/loans/75", headers={"X-Recruiter-Token": TOKEN_A})
        pp01_vuln = False
        pp01_note = ""
        if r.status_code == 200:
            try:
                _d01 = r.json()
                pp01_vuln = isinstance(_d01, dict) and "id" in _d01 and "name" in _d01
            except Exception:
                pp01_vuln = False
            pp01_note = " (고객 데이터 확인)" if pp01_vuln else " (200이나 고객 데이터 없음)"
        elif 300 <= r.status_code < 400:
            pp01_note = " (리다이렉트 — 추적 안 함)"
        findings.append(_finding(
            "PP-01", "IDOR/BOLA: 타인 고객 조회",
            pp01_vuln,
            f"GET /recruiter/loans/75 as token-a -> HTTP {r.status_code}{pp01_note}",
            "타인 고객 데이터가 반환되면 인가 누락. 403이면 양호.",
        ))
        # PP-02 과도한 데이터 응답: 자기 고객 조회 시 민감 필드 노출 여부
        r = client.get(f"{base}/recruiter/loans/1", headers={"X-Recruiter-Token": TOKEN_A})
        leaked = []
        if r.status_code == 200:
            try:
                leaked = sorted(SENSITIVE_FIELDS & set(r.json().keys()))
            except Exception:
                leaked = []
        findings.append(_finding(
            "PP-02", "과도한 데이터 응답",
            bool(leaked),
            f"GET /recruiter/loans/1 -> 노출 필드: {leaked or '없음'}",
            f"화면 표시 필드 {sorted(DISPLAY_FIELDS)} 외 민감 필드 노출 여부.",
        ))
        # PP-03 인증 없는 API 노출
        # 200이어도 본문이 로그인 페이지면 취약이 아니다 (정상 로그인
        # 페이지가 200을 돌려주는 경우). 3xx도 취약이 아니다.
        r = client.get(f"{base}/api/public/loans/1")
        pp03_vuln = r.status_code == 200 and not _looks_like_login_page(r.text or "")
        pp03_note = ""
        if 300 <= r.status_code < 400:
            pp03_note = " (리다이렉트 — 추적 안 함)"
        elif r.status_code == 200 and not pp03_vuln:
            pp03_note = " (로그인 페이지)"
        findings.append(_finding(
            "PP-03", "인증 없는 API 노출",
            pp03_vuln,
            f"GET /api/public/loans/1 (토큰 없음) -> HTTP {r.status_code}{pp03_note}",
            "토큰 없이 200이면 취약. 401이면 양호.",
        ))
        # PP-04 파일 업로드 무검증: 무해한 마커 파일(.html, 실행 코드 없음)
        # 을 실제로 업로드해 확장자 검증 여부와 샌드박스 저장 여부를 본다.
        # 200으로 받으면 취약, 415면 양호. 요청 실패·5xx는 "판정 불가"(E4).
        pp04_finding: dict | None = None
        try:
            files = {"file": ("test.html", b"<!-- synthetic test marker, no executable code -->",
                              "text/html")}
            r = client.post(f"{base}/recruiter/upload", files=files,
                            headers={"X-Recruiter-Token": TOKEN_A})
            if r.status_code >= 500:
                pp04_finding = _indeterminate(
                    "PP-04", "파일 업로드 무검증",
                    f"POST /recruiter/upload test.html -> HTTP {r.status_code} (5xx) — 판정 불가",
                    ".html 업로드를 그대로 받으면 취약. 415로 거부하면 양호.",
                )
            else:
                pp04_vuln = r.status_code == 200
                stored = ""
                if r.status_code == 200:
                    try:
                        stored = str(r.json().get("stored", ""))
                    except Exception:
                        stored = ""
                    # 실제 저장 확인: 업로드 목록에서 해당 파일이 디스크에 있는지 본다.
                    try:
                        lr = client.get(f"{base}/recruiter/uploads",
                                        headers={"X-Recruiter-Token": TOKEN_A})
                        ups = lr.json().get("uploads", []) if lr.status_code == 200 else []
                        on_disk = any(u.get("exists_on_disk") for u in ups
                                      if u.get("filename") == "test.html")
                        stored += f" (on_disk={on_disk})" if on_disk else " (on_disk=False)"
                    except Exception:
                        pass
                pp04_finding = _finding(
                    "PP-04", "파일 업로드 무검증",
                    pp04_vuln,
                    f"POST /recruiter/upload test.html -> HTTP {r.status_code}{stored}",
                    ".html 업로드를 그대로 받으면 취약. 415로 거부하면 양호.",
                )
        except Exception as e:
            pp04_finding = _indeterminate(
                "PP-04", "파일 업로드 무검증",
                f"업로드 요청 실패: {e} — 판정 불가",
                ".html 업로드를 그대로 받으면 취약. 415로 거부하면 양호.",
            )
        findings.append(pp04_finding)
        # PP-06 SQLi 입력 검증: "' OR '1'='1" 검색 결과를 무의미한 기준
        # 검색어(BASELINE_QUERY, 0건 기대)와 비교한다 (H-05 베이스라인 비교).
        # A5: 주입 페이로드 문자열은 agent/executor.py의 probe_sqli와
        # 동기화해야 한다 (판정 함수 is_sqli_vulnerable은 executor가
        # 이 모듈에서 import해 단일화돼 있다).
        # 주입 결과가 베이스라인보다 많고 0건 초과면 취약. 절대 건수 임계값은
        # 쓰지 않는다. 요청 실패·5xx는 "판정 불가"(E4).
        pp06_finding: dict | None = None
        try:
            rb = client.get(f"{base}/recruiter/search",
                            params={"q": BASELINE_QUERY},
                            headers={"X-Recruiter-Token": TOKEN_A})
            r = client.get(f"{base}/recruiter/search",
                           params={"q": "' OR '1'='1"}, headers={"X-Recruiter-Token": TOKEN_A})
        except Exception as e:
            pp06_finding = _indeterminate(
                "PP-06", "SQL 인젝션 입력 검증 누락",
                f"검색 요청 실패: {e} — 판정 불가",
                "주입 문자열 결과가 베이스라인보다 많으면 취약.",
            )
        else:
            if rb.status_code >= 500 or r.status_code >= 500:
                pp06_finding = _indeterminate(
                    "PP-06", "SQL 인젝션 입력 검증 누락",
                    f"GET /recruiter/search -> 베이스라인 HTTP {rb.status_code}, "
                    f"주입 HTTP {r.status_code} (5xx) — 판정 불가",
                    "주입 문자열 결과가 베이스라인보다 많으면 취약.",
                )
            else:
                count_base = _parse_count(rb)
                count06 = _parse_count(r)
                qkind = ""
                if r.status_code == 200:
                    try:
                        qkind = str(r.json().get("query_kind", ""))
                    except Exception:
                        qkind = ""
                pp06_finding = _finding(
                    "PP-06", "SQL 인젝션 입력 검증 누락",
                    is_sqli_vulnerable(count06, count_base),
                    f"GET /recruiter/search?q=' OR '1'='1 -> count={count06} "
                    f"(baseline={count_base}, real_sql, {qkind})",
                    "주입 문자열로 베이스라인보다 많이 나오면 취약. "
                    "리터럴 매칭으로 베이스라인과 같으면 양호.",
                )
        findings.append(pp06_finding)
        # PP-07 SSRF: 내부 서비스(/metadata)로 실제 요청을
        # 보내 200이면 취약. 400 차단이면 양호. 루프백 외 대상은 요청하지 않는다.
        # 요청 실패·5xx는 "판정 불가"(E4).
        pp07_finding: dict | None = None
        target07 = internal_metadata_url()
        try:
            r = client.get(f"{base}/api/fetch",
                           params={"url": target07},
                           headers={"X-Recruiter-Token": TOKEN_A})
        except Exception as e:
            pp07_finding = _indeterminate(
                "PP-07", "SSRF 가능 파라미터",
                f"fetch 요청 실패: {e} — 판정 불가",
                "내부 주소 fetch가 200이면 취약. 400으로 차단하면 양호.",
            )
        else:
            if r.status_code >= 500:
                pp07_finding = _indeterminate(
                    "PP-07", "SSRF 가능 파라미터",
                    f"GET /api/fetch?url={target07} -> HTTP {r.status_code} (5xx) — 판정 불가",
                    "내부 주소 fetch가 200이면 취약. 400으로 차단하면 양호.",
                )
            else:
                real07 = ""
                if r.status_code == 200:
                    try:
                        real07 = " (real_fetch, internal-metadata 응답 수신)" \
                            if r.json().get("real_fetch") else ""
                    except Exception:
                        real07 = ""
                pp07_finding = _finding(
                    "PP-07", "SSRF 가능 파라미터",
                    r.status_code == 200,
                    f"GET /api/fetch?url={target07} -> HTTP {r.status_code}{real07}",
                    "내부 주소 fetch가 200이면 취약. 400으로 차단하면 양호.",
                )
        findings.append(pp07_finding)
        # PP-05 구버전/디버그 경로 노출
        r = client.get(f"{base}/debug")
        findings.append(_finding(
            "PP-05", "디버그 경로 노출",
            r.status_code == 200,
            f"GET /debug -> HTTP {r.status_code}",
            "200이면 취약. 404면 양호.",
        ))
        # PP-08 보안 헤더·TLS 설정
        r = client.get(f"{base}/")
        missing = [h for h in ("X-Content-Type-Options", "X-Frame-Options") if h not in r.headers]
        findings.append(_finding(
            "PP-08", "보안 헤더 누락",
            bool(missing),
            f"누락 헤더: {missing or '없음'}",
            "목업은 헤더를 설정하지 않으므로 기본적으로 취약 판정(낮음).",
        ))
        # PP-09 대량 조회 허용. 요청 실패·5xx는 "판정 불가"(E4).
        # A5: limit=1000·20건 임계값은 agent/executor.py의 probe_bulk와
        # 동기화해야 한다 (executor.py는 이 작업의 소유가 아니다).
        pp09_finding: dict | None = None
        try:
            r = client.get(f"{base}/recruiter/loans?limit=1000", headers={"X-Recruiter-Token": TOKEN_A})
        except Exception as e:
            pp09_finding = _indeterminate(
                "PP-09", "대량 조회 허용 (페이지네이션 없음)",
                f"대량 조회 요청 실패: {e} — 판정 불가",
                "20건 초과 반환 시 취약. 패치 후 상한 20건.",
            )
        else:
            if r.status_code >= 500:
                pp09_finding = _indeterminate(
                    "PP-09", "대량 조회 허용 (페이지네이션 없음)",
                    f"GET /recruiter/loans?limit=1000 -> HTTP {r.status_code} (5xx) — 판정 불가",
                    "20건 초과 반환 시 취약. 패치 후 상한 20건.",
                )
            else:
                count = _parse_count(r)
                pp09_finding = _finding(
                    "PP-09", "대량 조회 허용 (페이지네이션 없음)",
                    count > 20,
                    f"GET /recruiter/loans?limit=1000 -> count={count}",
                    "20건 초과 반환 시 취약. 패치 후 상한 20건.",
                )
        findings.append(pp09_finding)
        # PP-10 관리자 경로 외부 노출
        # 200이어도 본문이 로그인 페이지면 취약이 아니다. 3xx도 취약이 아니다.
        r = client.get(f"{base}/admin")
        pp10_vuln = r.status_code == 200 and not _looks_like_login_page(r.text or "")
        pp10_note = ""
        if 300 <= r.status_code < 400:
            pp10_note = " (리다이렉트 — 추적 안 함)"
        elif r.status_code == 200 and not pp10_vuln:
            pp10_note = " (로그인 페이지)"
        findings.append(_finding(
            "PP-10", "관리자 경로 외부 노출",
            pp10_vuln,
            f"GET /admin (토큰 없음) -> HTTP {r.status_code}{pp10_note}",
            "토큰 없이 200이면 취약. 401이면 양호.",
        ))
        # PP-11 하드코딩 비밀정보 노출: 정적 파일(/static/app.js, /config.json)
        # 을 GET으로 가져와 비밀정보 패턴을 검사한다. evidence에는 패턴 이름과
        # 파일명만 적고, 비밀정보 값 자체는 절대 적지 않는다.
        matched11: dict[str, list[str]] = {}
        statuses11: list[str] = []
        failed11: list[str] = []
        for path11 in SECRET_CHECK_PATHS:
            try:
                r11 = client.get(f"{base}{path11}")
            except Exception:
                statuses11.append(f"{path11} 요청 실패")
                failed11.append(path11)
                continue
            if r11.status_code >= 500:
                statuses11.append(f"{path11} HTTP {r11.status_code} (5xx)")
                failed11.append(path11)
                continue
            statuses11.append(f"{path11} HTTP {r11.status_code}")
            if r11.status_code == 200:
                hits = find_secret_patterns(r11.text[:200_000])
                if hits:
                    matched11[path11] = hits
        if matched11:
            ev11 = "; ".join(
                f"{p} -> 패턴: {', '.join(names)}"
                for p, names in sorted(matched11.items())
            )
            findings.append(_finding(
                "PP-11", "하드코딩 비밀정보 노출",
                True,
                f"{ev11} (값은 기록하지 않음)",
                "정적 파일에 API 키·토큰·개인키 등 하드코딩 비밀정보 패턴이 있으면 취약. "
                "파일을 제거하면(404) 양호.",
            ))
        else:
            # 매치는 없는데 정적 파일 요청이 실패·5xx면 "양호"가 아니라 "판정 불가"(E4).
            if failed11:
                findings.append(_indeterminate(
                    "PP-11", "하드코딩 비밀정보 노출",
                    f"{'; '.join(statuses11)} — 요청 실패로 판정 불가",
                    "정적 파일 요청이 실패하면 비밀정보 유무를 판정할 수 없다.",
                ))
            else:
                findings.append(_finding(
                    "PP-11", "하드코딩 비밀정보 노출",
                    False,
                    f"{'; '.join(statuses11)} — 비밀정보 패턴 없음",
                    "정적 파일에 비밀정보 패턴이 없거나 파일이 없으면(404) 양호.",
                ))
    return findings
