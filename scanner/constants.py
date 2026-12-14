"""공유 상수 — 한 곳에서만 정의한다.

scanner/checks.py와 agent/executor.py가 같은 값을 각자 하드코드하던
중복을 없애기 위해 토큰·SQLi 페이로드·PP-09 임계값·룰 제목을 여기에
모았다. 값을 바꾸면 두 모듈이 함께 바뀐다.
"""
from __future__ import annotations

# 목업 교차 계정 토큰 (목업 내부용, 대시보드 로그인과 별개).
TOKEN_A = "token-a"  # recruiter-a: 고객 1~50 담당
TOKEN_B = "token-b"  # recruiter-b: 고객 51~100 담당

# PP-06 SQLi 페이로드.
SQLI_PAYLOAD = "' OR '1'='1"

# PP-06 베이스라인 검색어: 어떤 고객 이름과도 매치되지 않을 무의미한 문자열.
# 정상 동작이면 0건이 나와야 한다.
BASELINE_QUERY = "zz-no-such-customer-zz-9f3a7"

# PP-09 대량 조회 임계값: limit 요청값과 취약 판정 기준 반환 건수.
BULK_LIMIT = 1000
BULK_THRESHOLD = 20  # 이 건수 초과 반환 시 취약

# PP 룰 제목 (PP-01~PP-11). scanner/checks.py의 finding 제목,
# cloud/correlate.py·scanner/sarif.py의 RULE_TITLES가 같은 dict를 참조한다.
RULE_TITLES = {
    "PP-01": "IDOR/BOLA: 타인 고객 조회",
    "PP-02": "과도한 데이터 응답",
    "PP-03": "인증 없는 API 노출",
    "PP-04": "파일 업로드 무검증",
    "PP-05": "디버그 경로 노출",
    "PP-06": "SQL 인젝션 입력 검증 누락",
    "PP-07": "SSRF 가능 파라미터",
    "PP-08": "보안 헤더 누락",
    "PP-09": "대량 조회 허용 (페이지네이션 없음)",
    "PP-10": "관리자 경로 외부 노출",
    "PP-11": "하드코딩 비밀정보 노출",
}
