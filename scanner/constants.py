"""공유 상수 — 한 곳에서만 정의한다.

점검 대상별 값(토큰·경로·페이로드·임계값)은 타겟 프로파일
(profiles/*.yaml, scanner/profile.py)으로 옮겼다. 여기에는 대상과
무관한 룰 제목만 남는다. scanner/checks.py의 finding 제목,
cloud/correlate.py·scanner/sarif.py의 RULE_TITLES가 같은 dict를 참조한다.
"""
from __future__ import annotations

# PP 룰 제목 (PP-01~PP-11).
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
