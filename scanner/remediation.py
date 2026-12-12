"""룰별 조치 가이드 — 점검 결과마다 "어떻게 고치는지"를 알려준다.

인기 스캐너(Trivy·Nuclei·OpenVAS)의 공통 패턴인 "발견마다 조치 권고"를
사이드도어 방식으로 옮겼다. 각 룰에 원인, 조치 단계, 코드 예시,
검증 방법, OWASP 참조를 담는다. 코드는 예시일 뿐이며, 실제 패치는
목업 앱의 patched 모드 동작과 일치한다.
"""
from __future__ import annotations

REMEDIATION: dict[str, dict] = {
    "PP-01": {
        "title": "IDOR/BOLA: 타인 고객 조회",
        "cause": "고객 ID만으로 조회하고, 요청자 토큰의 소유 고객인지 확인하지 않는다.",
        "fix": [
            "조회 전에 토큰의 소유 고객 목록과 요청 대상 ID를 대조한다.",
            "소유자가 아니면 403을 반환하고, 존재 여부를 알려주는 메시지를 다르게 하지 않는다.",
            "목록 조회도 소유 고객만 반환하도록 필터링한다.",
        ],
        "code": "if loan.owner_id != token.owner_id:\n    raise HTTPException(403, 'forbidden')",
        "verify": "A 토큰으로 B 담당 고객(75번) 조회 시 HTTP 403을 확인한다.",
        "ref": "OWASP API1:2023 Broken Object Level Authorization / CWE-639",
    },
    "PP-02": {
        "title": "과도한 데이터 응답",
        "cause": "DB 행 전체를 직렬화해 화면에 필요 없는 민감 필드까지 반환한다.",
        "fix": [
            "응답 전용 DTO를 만들고 화면 표시 필드(id, name, loan_status)만 담는다.",
            "rrn, phone, address, workplace, account_no, loan_limit은 내부 처리에서만 쓴다.",
            "신규 필드 추가 시 DTO 화이트리스트를 먼저 갱신한다.",
        ],
        "code": 'return {"id": loan.id, "name": loan.name, "loan_status": loan.loan_status}',
        "verify": "조회 응답에 rrn·phone·account_no가 없는지 확인한다.",
        "ref": "OWASP Top 10:2021 A04 Insecure Design",
    },
    "PP-03": {
        "title": "인증 없는 API 노출",
        "cause": "공개 경로에 인증 미들웨어가 없어 토큰 없이 호출된다.",
        "fix": [
            "모든 /api/* 경로에 토큰 인증을 기본으로 적용한다.",
            "정말 공개해야 하는 경로는 allowlist에 따로 등록하고 문서화한다.",
            "인증 실패는 401로 통일하고, 실패 로그를 남긴다.",
        ],
        "code": "@app.get('/api/loans/{id}', dependencies=[Depends(require_token)])",
        "verify": "토큰 없이 호출 시 HTTP 401을 확인한다.",
        "ref": "OWASP Top 10:2021 A01 Broken Access Control",
    },
    "PP-04": {
        "title": "파일 업로드 무검증",
        "cause": "확장자·콘텐츠 검증 없이 업로드 파일을 그대로 받는다.",
        "fix": [
            "허용 확장자를 .pdf/.jpg/.png로 제한하고 MIME 타입도 함께 검사한다.",
            "크기 상한 1MB를 적용하고, 실행 불가 디렉토리에 무작위 파일명으로 저장한다.",
            "점검 후에는 샌드박스 파일을 삭제한다.",
        ],
        "code": "if ext not in {'.pdf', '.jpg', '.png'} or size > 1_000_000:\n    raise HTTPException(415, 'unsupported media')",
        "verify": ".html·.exe 업로드 시 HTTP 415 거부를 확인한다.",
        "ref": "CWE-434 Unrestricted Upload of File with Dangerous Type",
    },
    "PP-05": {
        "title": "디버그 경로 노출",
        "cause": "운영 환경에 /debug 같은 디버그·진단 경로가 남아 있다.",
        "fix": [
            "운영 배포에서 디버그·진단 경로를 제거한다.",
            "debug=False를 기본으로 하고, 진단 기능은 내부망 전용으로 분리한다.",
        ],
        "code": "# 운영 설정: debug=False, /debug 라우트 삭제",
        "verify": "/debug 요청 시 HTTP 404를 확인한다.",
        "ref": "OWASP Top 10:2021 A05 Security Misconfiguration",
    },
    "PP-06": {
        "title": "SQL 인젝션 입력 검증 누락",
        "cause": "검색어를 문자열 연결로 SQL에 넣어 주입 문자열이 그대로 실행된다.",
        "fix": [
            "모든 동적 쿼리를 파라미터 바인딩으로 바꾼다.",
            "LIKE 검색도 바인딩 파라미터로 처리하고, 입력 길이 상한을 둔다.",
            "DB 계정은 최소 권한(읽기 전용)으로 분리한다.",
        ],
        "code": 'cursor.execute("SELECT * FROM customers WHERE name LIKE ?", (f"%{q}%",))',
        "verify": "' OR '1'='1 검색 시 0건을 확인한다.",
        "ref": "CWE-89 SQL Injection / OWASP Top 10:2021 A03 Injection",
    },
    "PP-07": {
        "title": "SSRF 가능 파라미터",
        "cause": "사용자 입력 URL을 검증 없이 그대로 fetch한다.",
        "fix": [
            "허용 도메인 allowlist(예: mock.local) 외 요청을 차단한다.",
            "사설·루프백 대역과 169.254.169.254(메타데이터) 요청을 명시적으로 거부한다.",
            "응답 크기·타임아웃 상한을 둔다.",
        ],
        "code": "if host not in ALLOWLIST or ip.is_private or ip.is_loopback:\n    raise HTTPException(400, 'blocked')",
        "verify": "내부 주소 fetch 요청 시 HTTP 400 차단을 확인한다.",
        "ref": "CWE-918 SSRF / OWASP Top 10:2021 A10 SSRF",
    },
    "PP-08": {
        "title": "보안 헤더 누락",
        "cause": "응답에 보안 헤더가 설정돼 있지 않다.",
        "fix": [
            "X-Content-Type-Options: nosniff를 모든 응답에 적용한다.",
            "X-Frame-Options: DENY를 적용한다.",
            "헤더 적용 여부는 배포 파이프라인에서 자동 검사한다.",
        ],
        "code": "response.headers['X-Content-Type-Options'] = 'nosniff'\nresponse.headers['X-Frame-Options'] = 'DENY'",
        "verify": "응답 헤더에 두 헤더가 있는지 확인한다.",
        "ref": "OWASP Top 10:2021 A05 Security Misconfiguration",
    },
    "PP-09": {
        "title": "대량 조회 허용 (페이지네이션 없음)",
        "cause": "limit 파라미터에 상한이 없어 한 번에 전체를 반환한다.",
        "fix": [
            "조회 상한을 20건으로 고정하고, 초과 요청은 20건으로 자른다.",
            "페이지네이션(offset/limit)을 도입한다.",
            "대량 조회는 권한이 있는 역할에만 허용한다.",
        ],
        "code": "limit = min(int(request.query_params.get('limit', 20)), 20)",
        "verify": "limit=1000 요청 시 20건만 반환되는지 확인한다.",
        "ref": "OWASP Top 10:2021 A04 Insecure Design",
    },
    "PP-10": {
        "title": "관리자 경로 외부 노출",
        "cause": "/admin 경로에 인증·역할 검사가 없어 누구나 접근한다.",
        "fix": [
            "관리자 경로는 관리자 역할 토큰을 필수로 한다.",
            "관리자 기능은 내부망 전용으로 분리하고, 접근 로그를 남긴다.",
            "역할이 없으면 401, 역할이 부족하면 403으로 구분한다.",
        ],
        "code": "@app.get('/admin', dependencies=[Depends(require_admin)])",
        "verify": "토큰 없이 /admin 요청 시 HTTP 401을 확인한다.",
        "ref": "OWASP Top 10:2021 A01 Broken Access Control",
    },
    "PP-11": {
        "title": "하드코딩 비밀정보 노출",
        "cause": "정적 JS·설정 파일에 API 키·토큰·개인키가 평문으로 박혀 있어 누구나 읽을 수 있다.",
        "fix": [
            "비밀정보는 코드·정적 파일에서 제거하고 환경변수나 비밀정보 저장소에서 주입한다.",
            "이미 노출된 키는 즉시 폐기·재발급하고, 유출 범위를 감사 로그에서 확인한다.",
            "정적 파일 배포 전 시크릿 스캔(Gitleaks 계열 규칙)을 게이트로 둔다.",
        ],
        "code": "API_KEY = os.environ['API_KEY']  # 정적 파일에 평문 키 금지",
        "verify": "/static/app.js와 /config.json에 비밀정보 패턴이 없는지 확인한다.",
        "ref": "OWASP Top 10:2021 A07 Identification and Authentication Failures",
    },
}


def get_all() -> dict:
    """룰별 조치 가이드 전체를 반환한다."""
    return REMEDIATION


def get_rule(rule: str) -> dict | None:
    """한 룰의 조치 가이드를 반환한다. 없으면 None."""
    return REMEDIATION.get(rule)
