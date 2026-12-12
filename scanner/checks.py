"""점검 엔진 — PP 룰셋 (기획서 6장).

구현 룰: PP-01~PP-11 전종 (11종).
교차 계정 2개(token-a / token-b)로 인가를 점검한다.
룰셋 PP-1.2 (진짜 재현):
- PP-04: 무해한 마커 파일(.html, 실행 코드 없음)을 실제로 업로드하고,
  샌드박스 저장 여부를 /recruiter/uploads로 확인한다. 200으로 받으면
  취약, 415면 양호.
- PP-06: "' OR '1'='1" 검색을 실제 SQLite DB에 진짜 SQL로 실행해
  전체 100건이 나오면 취약, 리터럴 매칭 0건이면 양호.
- PP-07: 내부 서비스(127.0.0.1:8002/metadata)로 실제 HTTP 요청을
  보내 200이면 취약, 400 차단이면 양호. 루프백 외 대상은 요청하지 않는다.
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

TOKEN_A = "token-a"  # recruiter-a: 고객 1~50 담당
TOKEN_B = "token-b"  # recruiter-b: 고객 51~100 담당
SENSITIVE_FIELDS = {"rrn", "phone", "address", "workplace", "account_no", "loan_limit"}
DISPLAY_FIELDS = {"id", "name", "loan_status"}

SEVERITY = {
    "PP-01": ("심각", 3.0),
    "PP-02": ("높음", 2.0),
    "PP-03": ("심각", 3.0),
    "PP-04": ("높음", 2.0),
    "PP-05": ("보통", 1.0),
    "PP-06": ("심각", 3.0),
    "PP-07": ("높음", 2.0),
    "PP-08": ("낮음", 0.5),
    "PP-09": ("높음", 2.0),
    "PP-10": ("높음", 2.0),
    "PP-11": ("높음", 2.0),
}


# PP-11 비밀정보 패턴 (Gitleaks/Betterleaks 기법의 네이티브 Python 구현 —
# 바이너리를 쓰지 않고 정규식으로 검사한다).
# - api_key/secret/token/password는 키워드 이름 패턴이다. 값은 검사하지 않고
#   evidence에도 절대 기록하지 않는다 (값 유출 방지).
# - aws_access_key/slack_token/private_key는 형식 기반 패턴이다.
#   테스트는 합성 샘플로만 한다 (AWS 문서 예시 키 등 실제 키 아님).
SECRET_PATTERNS: dict[str, re.Pattern] = {
    "api_key": re.compile(r"api[_-]?key", re.IGNORECASE),
    "secret": re.compile(r"secret", re.IGNORECASE),
    "token": re.compile(r"token", re.IGNORECASE),
    "password": re.compile(r"passw(?:or)?d", re.IGNORECASE),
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


def run_checks(base_url: str, timeout: float = 5.0) -> list[dict]:
    base = validate_base_url(base_url)
    findings: list[dict] = []
    with httpx.Client(timeout=timeout, follow_redirects=True, trust_env=False) as client:
        # PP-01 IDOR/BOLA: A가 B 담당 고객(75번)을 조회하면?
        r = client.get(f"{base}/recruiter/loans/75", headers={"X-Recruiter-Token": TOKEN_A})
        findings.append(_finding(
            "PP-01", "IDOR/BOLA: 타인 고객 조회",
            r.status_code == 200,
            f"GET /recruiter/loans/75 as token-a -> HTTP {r.status_code}",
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
        r = client.get(f"{base}/api/public/loans/1")
        findings.append(_finding(
            "PP-03", "인증 없는 API 노출",
            r.status_code == 200,
            f"GET /api/public/loans/1 (토큰 없음) -> HTTP {r.status_code}",
            "토큰 없이 200이면 취약. 401이면 양호.",
        ))
        # PP-04 파일 업로드 무검증: 무해한 마커 파일(.html, 실행 코드 없음)
        # 을 실제로 업로드해 확장자 검증 여부와 샌드박스 저장 여부를 본다.
        # 200으로 받으면 취약, 415면 양호.
        try:
            files = {"file": ("test.html", b"<!-- synthetic test marker, no executable code -->",
                              "text/html")}
            r = client.post(f"{base}/recruiter/upload", files=files,
                            headers={"X-Recruiter-Token": TOKEN_A})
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
            pp04_ev = f"POST /recruiter/upload test.html -> HTTP {r.status_code}{stored}"
        except Exception as e:
            pp04_vuln = False
            pp04_ev = f"업로드 요청 실패: {e}"
        findings.append(_finding(
            "PP-04", "파일 업로드 무검증",
            pp04_vuln, pp04_ev,
            ".html 업로드를 그대로 받으면 취약. 415로 거부하면 양호.",
        ))
        # PP-06 SQLi 입력 검증: "' OR '1'='1" 검색 시 실제 SQLite DB에서
        # 전체 100건이 나오면 취약. 파라미터 바인딩 리터럴 매칭 0건이면 양호.
        r = client.get(f"{base}/recruiter/search",
                       params={"q": "' OR '1'='1"}, headers={"X-Recruiter-Token": TOKEN_A})
        count06 = -1
        qkind = ""
        if r.status_code == 200:
            try:
                count06 = int(r.json().get("count", -1))
                qkind = str(r.json().get("query_kind", ""))
            except Exception:
                count06 = -1
        findings.append(_finding(
            "PP-06", "SQL 인젝션 입력 검증 누락",
            count06 >= 100,
            f"GET /recruiter/search?q=' OR '1'='1 -> count={count06} (real_sql, {qkind})",
            "주입 문자열로 전체 100건이 나오면 취약. 리터럴 매칭으로 0건이면 양호.",
        ))
        # PP-07 SSRF: 내부 서비스(/metadata)로 실제 요청을
        # 보내 200이면 취약. 400 차단이면 양호. 루프백 외 대상은 요청하지 않는다.
        target07 = internal_metadata_url()
        r = client.get(f"{base}/api/fetch",
                       params={"url": target07},
                       headers={"X-Recruiter-Token": TOKEN_A})
        real07 = ""
        if r.status_code == 200:
            try:
                real07 = " (real_fetch, internal-metadata 응답 수신)" \
                    if r.json().get("real_fetch") else ""
            except Exception:
                real07 = ""
        findings.append(_finding(
            "PP-07", "SSRF 가능 파라미터",
            r.status_code == 200,
            f"GET /api/fetch?url={target07} -> HTTP {r.status_code}{real07}",
            "내부 주소 fetch가 200이면 취약. 400으로 차단하면 양호.",
        ))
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
        # PP-09 대량 조회 허용
        r = client.get(f"{base}/recruiter/loans?limit=1000", headers={"X-Recruiter-Token": TOKEN_A})
        count = -1
        if r.status_code == 200:
            try:
                count = int(r.json().get("count", -1))
            except Exception:
                count = -1
        findings.append(_finding(
            "PP-09", "대량 조회 허용 (페이지네이션 없음)",
            count > 20,
            f"GET /recruiter/loans?limit=1000 -> count={count}",
            "20건 초과 반환 시 취약. 패치 후 상한 20건.",
        ))
        # PP-10 관리자 경로 외부 노출
        r = client.get(f"{base}/admin")
        findings.append(_finding(
            "PP-10", "관리자 경로 외부 노출",
            r.status_code == 200,
            f"GET /admin (토큰 없음) -> HTTP {r.status_code}",
            "토큰 없이 200이면 취약. 401이면 양호.",
        ))
        # PP-11 하드코딩 비밀정보 노출: 정적 파일(/static/app.js, /config.json)
        # 을 GET으로 가져와 비밀정보 패턴을 검사한다. evidence에는 패턴 이름과
        # 파일명만 적고, 비밀정보 값 자체는 절대 적지 않는다.
        matched11: dict[str, list[str]] = {}
        statuses11: list[str] = []
        for path11 in SECRET_CHECK_PATHS:
            try:
                r11 = client.get(f"{base}{path11}")
            except Exception:
                statuses11.append(f"{path11} 요청 실패")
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
            findings.append(_finding(
                "PP-11", "하드코딩 비밀정보 노출",
                False,
                f"{'; '.join(statuses11)} — 비밀정보 패턴 없음",
                "정적 파일에 비밀정보 패턴이 없거나 파일이 없으면(404) 양호.",
            ))
    return findings
