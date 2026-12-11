"""합성 데이터 100명 — 실제 개인정보 절대 아님.

모든 값은 규칙적으로 생성된 가짜 값이다. 주민등록번호 같은 실제 식별번호
형식은 일절 사용하지 않는다. 민감 필드 값도 전부 "SYNTHETIC-..." 형태의
자리표시자(placeholder)이며, 실존 인물과 무관하다.
- 이름: 가상고객001 ~ 가상고객100
- 전화: 010-9000-0001 형태의 가짜 번호, 계좌: SYNTHETIC-ACC-001 형태
- 고객 1~50번은 모집인 A, 51~100번은 모집인 B 담당이다.
"""
from __future__ import annotations

CUSTOMERS: list[dict] = []
for i in range(1, 101):
    CUSTOMERS.append(
        {
            "id": i,
            "name": f"가상고객{i:03d}",
            "rrn": f"SYNTHETIC-RRN-{i:03d}",
            "phone": f"010-9000-{i:04d}",
            "address": f"가상시 테스트구 가상로 {i}",
            "workplace": f"가상회사{i:03d}",
            "account_no": f"SYNTHETIC-ACC-{i:03d}",
            "loan_limit": 10_000_000 + i * 100_000,
            "loan_status": "심사중" if i % 3 else "승인",
            "recruiter": "recruiter-a" if i <= 50 else "recruiter-b",
            "synthetic": True,
        }
    )

# 화면 표시용 최소 필드 (패치 후 API가 반환해야 하는 범위)
DISPLAY_FIELDS = {"id", "name", "loan_status"}

# 과도하게 노출되면 안 되는 민감 필드 (PP-02 판정 기준)
SENSITIVE_FIELDS = {"rrn", "phone", "address", "workplace", "account_no", "loan_limit"}

TOKENS = {"token-a": "recruiter-a", "token-b": "recruiter-b"}


def owner_of(customer_id: int) -> str | None:
    for c in CUSTOMERS:
        if c["id"] == customer_id:
            return c["recruiter"]
    return None


def get_customer(customer_id: int) -> dict | None:
    for c in CUSTOMERS:
        if c["id"] == customer_id:
            return c
    return None
