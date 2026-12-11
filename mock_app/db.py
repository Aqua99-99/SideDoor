"""실제 SQLite DB — PP-06 SQL 인젝션 진짜 재현용.

합성 고객 100명을 실제 SQLite 테이블에 넣고, 검색 쿼리를 진짜 SQL로
실행한다. 데이터는 data.py의 합성 데이터와 동일하며, 실제 개인정보는
일절 없다.

- vulnerable 모드: 문자열 연결 쿼리
  `... WHERE name LIKE '%{q}%'` — 주입 문자열 `' OR '1'='1`이 들어오면
  `LIKE '%'`가 전체 행과 일치해 실제로 100건이 반환된다.
- patched 모드: 파라미터 바인딩 쿼리
  `... WHERE name LIKE ?` (파라미터 `%{q}%`) — 주입 문자열은 리터럴로만
  취급돼 0건이 반환된다.

DB 파일은 MOCK_DB_PATH 환경변수로 바꿀 수 있다(멀티 시스템에서
프로세스마다 별도 파일을 쓰기 위해). 기본값은 이 모듈 옆
`customers.db`이며, .gitignore로 제외된다. 스레드 안전을 위해
쿼리마다 새 연결을 열고 닫는다.
"""
from __future__ import annotations

import os
import sqlite3
from pathlib import Path

from .data import CUSTOMERS

COLUMNS = ["id", "name", "rrn", "phone", "address", "workplace",
           "account_no", "loan_limit", "loan_status", "recruiter"]


def db_path() -> Path:
    override = os.environ.get("MOCK_DB_PATH")
    if override:
        return Path(override)
    return Path(__file__).resolve().parent / "customers.db"


def init_db(path: Path | None = None) -> Path:
    path = path or db_path()
    conn = sqlite3.connect(path)
    try:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS customers ("
            "id INTEGER PRIMARY KEY, name TEXT, rrn TEXT, phone TEXT, "
            "address TEXT, workplace TEXT, account_no TEXT, "
            "loan_limit INTEGER, loan_status TEXT, recruiter TEXT)"
        )
        n = conn.execute("SELECT COUNT(*) FROM customers").fetchone()[0]
        if n == 0:
            conn.executemany(
                "INSERT INTO customers "
                "(id, name, rrn, phone, address, workplace, account_no, "
                " loan_limit, loan_status, recruiter) VALUES (?,?,?,?,?,?,?,?,?,?)",
                [tuple(c[k] for k in COLUMNS) for c in CUSTOMERS],
            )
            conn.commit()
    finally:
        conn.close()
    return path


def _rows_to_customers(rows: list[tuple]) -> list[dict]:
    out = []
    for r in rows:
        c = dict(zip(COLUMNS, r))
        c["synthetic"] = True
        out.append(c)
    return out


def search(q: str, patched: bool, path: Path | None = None) -> tuple[list[dict], str]:
    """실제 SQL로 검색한다. (rows, query_kind)를 반환한다.

    query_kind: "string-concat"(취약) 또는 "parameterized"(패치).
    """
    path = init_db(path)
    conn = sqlite3.connect(path)
    try:
        if patched:
            cur = conn.execute(
                "SELECT id, name, rrn, phone, address, workplace, account_no, "
                "loan_limit, loan_status, recruiter FROM customers "
                "WHERE name LIKE ?",
                (f"%{q}%",),
            )
            return _rows_to_customers(cur.fetchall()), "parameterized"
        # 취약 모드: 사용자 입력 q를 쿼리 문자열에 그대로 연결한다.
        # `' OR '1'='1` → WHERE name LIKE '%' OR '1'='1%' → LIKE '%'가
        # 전체 행과 일치하므로 실제로 100건이 반환된다.
        cur = conn.execute(
            "SELECT id, name, rrn, phone, address, workplace, account_no, "
            "loan_limit, loan_status, recruiter FROM customers "
            f"WHERE name LIKE '%{q}%'"
        )
        return _rows_to_customers(cur.fetchall()), "string-concat"
    finally:
        conn.close()


def count_all(path: Path | None = None) -> int:
    path = init_db(path)
    conn = sqlite3.connect(path)
    try:
        return int(conn.execute("SELECT COUNT(*) FROM customers").fetchone()[0])
    finally:
        conn.close()
