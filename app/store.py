"""PerimeterProof 영속 저장소 — SQLite 파일 DB.

저장하는 것: 사용자/세션, 점검 대상, 스캔 이력(스캔+자산+발견),
감사 로그. DB 파일 기본 경로: data/perimeterproof.db (.gitignore 제외).

scanner/history.py의 JSON 스냅샷과의 관계:
- history.py는 가벼운 추세 요약(신규/해결/지속 건수) 전용으로 남긴다.
  대시보드 "점검 이력" 섹션은 그대로 history.py를 쓴다.
- 이 모듈이 정식(canonical) 저장소다. 스캔 1회 = scans 행 1개 +
  scan_assets/scan_findings 행들로 남겨 B단계(대상 관리·예약 스캔·
  보고서 내보내기)가 DB를 기준으로 동작한다. JSON 스냅샷은 DB의
  요약본이지 별도 원본이 아니다.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

# H-14: Compose 모드에서는 시드 대상 URL에 서비스 이름을 쓴다.
# scanner/config.py는 app/settings만 import하므로 순환 참조가 없다
# (app/settings는 표준 라이브러리만 import한다).
from scanner.config import COMPOSE_MODE

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin', 'operator', 'viewer')),
    must_change_password INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    token_hash TEXT UNIQUE NOT NULL,
    username TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS targets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT UNIQUE NOT NULL,
    base_url TEXT NOT NULL,
    system TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scope TEXT NOT NULL,
    base_url TEXT NOT NULL,
    system TEXT NOT NULL DEFAULT '',
    vuln_count INTEGER NOT NULL DEFAULT 0,
    assets_count INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'done',
    created_by TEXT NOT NULL DEFAULT '',
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scan_assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id),
    asset TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT '',
    status INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS scan_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id),
    rule TEXT NOT NULL,
    title TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL DEFAULT '',
    score INTEGER NOT NULL DEFAULT 0,
    vulnerable INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT '',
    evidence TEXT NOT NULL DEFAULT '',
    system TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    prev_hash TEXT NOT NULL DEFAULT '',
    entry_hash TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
-- B단계: 설정 키/값 (웹훅 URL, 이메일 설정 항목만 — 발송 미구현)
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
);
-- B단계: 예약 스캔 (frequency: hourly/daily/weekly)
CREATE TABLE IF NOT EXISTS schedules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_name TEXT NOT NULL,
    frequency TEXT NOT NULL CHECK (frequency IN ('hourly', 'daily', 'weekly')),
    enabled INTEGER NOT NULL DEFAULT 1,
    last_run_at TEXT NOT NULL DEFAULT '',
    next_run_at TEXT NOT NULL,
    created_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
-- B단계: 웹훅 발송 기록
CREATE TABLE IF NOT EXISTS webhook_deliveries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event TEXT NOT NULL,
    url TEXT NOT NULL,
    status_code INTEGER NOT NULL DEFAULT 0,
    success INTEGER NOT NULL DEFAULT 0,
    attempts INTEGER NOT NULL DEFAULT 0,
    detail TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
-- B단계: 발견 lifecycle 케이스 (스캔별 행이 아니라 룰+시스템별 현재 상태)
CREATE TABLE IF NOT EXISTS finding_cases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule TEXT NOT NULL,
    system TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT '신규',
    assignee TEXT NOT NULL DEFAULT '',
    sla_due TEXT NOT NULL DEFAULT '',
    first_seen_at TEXT NOT NULL,
    resolved_at TEXT NOT NULL DEFAULT '',
    last_scan_id INTEGER NOT NULL DEFAULT 0,
    mttr_hours REAL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(rule, system)
);
CREATE INDEX IF NOT EXISTS idx_cases_status ON finding_cases(status);
CREATE INDEX IF NOT EXISTS idx_cases_rule_system ON finding_cases(rule, system);
CREATE INDEX IF NOT EXISTS idx_scans_started ON scans(started_at DESC);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON scan_findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_assets_scan ON scan_assets(scan_id);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_log(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_sessions_token ON sessions(token_hash);
"""

DEFAULT_TARGETS = [
    ("recruiter", "http://127.0.0.1:8001", "recruiter"),
    ("ods", "http://127.0.0.1:8003", "ods"),
    ("partner", "http://127.0.0.1:8004", "partner"),
]

# H-14: Compose 모드 시드 대상 URL (서비스 이름). 로컬 모드는 127.0.0.1 유지.
COMPOSE_TARGETS = [
    ("recruiter", "http://recruiter:8001", "recruiter"),
    ("ods", "http://ods:8003", "ods"),
    ("partner", "http://partner:8004", "partner"),
]

# H-09: 감사 체인 체크포인트 settings 키. 값은 JSON {"count": N, "last_hash": ...}.
AUDIT_CHECKPOINT_KEY = "audit_checkpoint"

# A-06: 스키마 버전 (PRAGMA user_version). 신규 DB는 1로 만든다.
SCHEMA_VERSION = 1


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def normalize_next_run_at(value: str) -> str:
    """next_run_at을 UTC '+00:00' ISO 8601 형식으로 정규화한다.

    B-01 계약 함수: 'Z' 접미사, '+09:00' 같은 오프셋, 타임존 없는 naive
    표기(UTC로 간주)를 모두 받아들인다. 파싱에 실패하면 ValueError를 낸다.
    app/main.py의 예약 생성·수정 핸들러에서 저장 전에 호출한다.
    """
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"next_run_at 형식이 아닙니다: {value!r}")
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        raise ValueError(f"next_run_at 형식이 아닙니다: {value!r}") from None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()


# B단계: SLA 기본 기한 (TRENDS.md 1.2(2) 인용 가이드 — 한국 금융권 권고값은 미확인)
SLA_DAYS = {"심각": 2, "높음": 7, "보통": 30, "낮음": 90}
GENESIS_HASH = "0" * 64


def _audit_entry_hash(prev_hash: str, username: str, action: str,
                      detail: str, created_at: str) -> str:
    """감사 로그 해시 체인: 이전 항목 해시 + 현재 내용 해시."""
    return hashlib.sha256(
        f"{prev_hash}|{username}|{action}|{detail}|{created_at}".encode()
    ).hexdigest()


def _table_columns(conn: sqlite3.Connection, table: str) -> set[str]:
    return {r[1] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()}


# 피벗 #1: 자산 중요도 분류 허용값 (개정안 제14조 "자산 식별·분류" 형식).
# '상/중/하'와 '핵심/일반' 표기를 모두 받는다. 빈 값은 '미분류' 취급이다.
CRITICALITY_VALUES = {"상", "중", "하", "핵심", "일반"}


def _validate_criticality(value: str | None) -> str | None:
    if value is None or value == "":
        return value
    if value not in CRITICALITY_VALUES:
        raise ValueError(
            f"criticality는 상/중/하/핵심/일반 중 하나여야 합니다: {value}")
    return value


class Store:
    def __init__(self, db_path: str | Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        # H-08: 감사 기록 직렬화 락. record_audit() 전체를 한 스레드씩 수행한다.
        self._audit_lock = threading.Lock()
        self._init()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def _init(self) -> None:
        with self._connect() as conn:
            conn.executescript(SCHEMA)
            # H-14: 시드는 이미 있었다(INSERT OR IGNORE). Compose 모드에서는
            # 서비스 이름 URL을, 로컬 모드에서는 127.0.0.1 URL을 심는다.
            seed_targets = COMPOSE_TARGETS if COMPOSE_MODE else DEFAULT_TARGETS
            for name, url, system in seed_targets:
                conn.execute(
                    "INSERT OR IGNORE INTO targets (name, base_url, system, created_at, updated_at)"
                    " VALUES (?, ?, ?, ?, ?)",
                    (name, url, system, _now(), _now()),
                )
            self._migrate(conn)

    def _migrate(self, conn: sqlite3.Connection) -> None:
        """A-06: PRAGMA user_version 기반 버전별 마이그레이션.

        _init()의 `with conn:` 블록 안에서 실행되므로 마이그레이션 전체가
        하나의 트랜잭션으로 커밋/롤백된다. 버전이 스키마 버전보다 높은
        DB(미래 버전)는 건드리지 않는다.
        """
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        if version < 1:
            self._migrate_to_v1(conn)
        if version < SCHEMA_VERSION:
            conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")

    def _migrate_to_v1(self, conn: sqlite3.Connection) -> None:
        """v1 마이그레이션: 기존 DB에 B단계 컬럼이 없으면 추가하고,
        해시 없는 감사 행을 체인으로 채운다."""
        cols = _table_columns(conn, "targets")
        for col, ddl in (
            ("owner", "ALTER TABLE targets ADD COLUMN owner TEXT NOT NULL DEFAULT ''"),
            ("type", "ALTER TABLE targets ADD COLUMN type TEXT NOT NULL DEFAULT ''"),
            ("description", "ALTER TABLE targets ADD COLUMN description TEXT NOT NULL DEFAULT ''"),
            ("enabled", "ALTER TABLE targets ADD COLUMN enabled INTEGER NOT NULL DEFAULT 1"),
            # 피벗 #1 (개정안 제14조 형식): 자산 중요도 분류 + 목록 최신화일
            ("criticality", "ALTER TABLE targets ADD COLUMN criticality TEXT NOT NULL DEFAULT ''"),
            ("last_verified_at", "ALTER TABLE targets ADD COLUMN last_verified_at TEXT NOT NULL DEFAULT ''"),
        ):
            if col not in cols:
                conn.execute(ddl)
        cols = _table_columns(conn, "audit_log")
        for col, ddl in (
            ("prev_hash", "ALTER TABLE audit_log ADD COLUMN prev_hash TEXT NOT NULL DEFAULT ''"),
            ("entry_hash", "ALTER TABLE audit_log ADD COLUMN entry_hash TEXT NOT NULL DEFAULT ''"),
        ):
            if col not in cols:
                conn.execute(ddl)
        # 해시 체인 백필: 해시가 없는 감사 행을 id 순서로 체인에 연결한다.
        rows = conn.execute(
            "SELECT id, username, action, detail, created_at FROM audit_log"
            " WHERE entry_hash = '' OR entry_hash IS NULL ORDER BY id").fetchall()
        if rows:
            last = conn.execute(
                "SELECT entry_hash FROM audit_log WHERE entry_hash != ''"
                " ORDER BY id DESC LIMIT 1").fetchone()
            prev = last[0] if last else GENESIS_HASH
            for r in rows:
                h = _audit_entry_hash(prev, r["username"], r["action"],
                                      r["detail"], r["created_at"])
                conn.execute("UPDATE audit_log SET prev_hash = ?, entry_hash = ?"
                             " WHERE id = ?", (prev, h, r["id"]))
                prev = h

    # --- 사용자 ---
    def create_user(self, username: str, password_hash: str, role: str,
                    must_change_password: bool = True) -> dict | None:
        now = _now()
        try:
            with self._connect() as conn:
                conn.execute(
                    "INSERT INTO users (username, password_hash, role,"
                    " must_change_password, created_at, updated_at)"
                    " VALUES (?, ?, ?, ?, ?, ?)",
                    (username, password_hash, role, int(must_change_password), now, now),
                )
                # 같은 연결로 조회해야 한다. 새 연결로 조회하면 커밋 전
                # 행이 보이지 않아 None을 반환하고 409를 내는 버그가 생긴다.
                row = conn.execute("SELECT * FROM users WHERE username = ?",
                                   (username,)).fetchone()
                return dict(row) if row else None
        except sqlite3.IntegrityError:
            return None

    def get_user(self, username: str) -> dict | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE username = ?",
                               (username,)).fetchone()
            return dict(row) if row else None

    def list_users(self) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, username, role, must_change_password, created_at"
                " FROM users ORDER BY username").fetchall()
            return [dict(r) for r in rows]

    def update_user(self, username: str, password_hash: str | None = None,
                    role: str | None = None,
                    must_change_password: bool | None = None) -> bool:
        sets, params = [], []
        if password_hash is not None:
            sets.append("password_hash = ?")
            params.append(password_hash)
        if role is not None:
            sets.append("role = ?")
            params.append(role)
        if must_change_password is not None:
            sets.append("must_change_password = ?")
            params.append(int(must_change_password))
        if not sets:
            return False
        sets.append("updated_at = ?")
        params.append(_now())
        params.append(username)
        with self._connect() as conn:
            cur = conn.execute(f"UPDATE users SET {', '.join(sets)} WHERE username = ?",
                               params)
            return cur.rowcount > 0

    def delete_user(self, username: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM users WHERE username = ?", (username,))
            return cur.rowcount > 0

    def user_count(self) -> int:
        with self._connect() as conn:
            return conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]

    # --- 세션 ---
    def create_session(self, username: str, ttl_hours: int = 12) -> str:
        token = secrets.token_urlsafe(32)
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        expires = (datetime.now(timezone.utc)
                   + timedelta(hours=ttl_hours)).isoformat()
        with self._connect() as conn:
            conn.execute("INSERT INTO sessions (token_hash, username, expires_at, created_at)"
                         " VALUES (?, ?, ?, ?)",
                         (token_hash, username, expires, _now()))
        return token

    def get_session_user(self, token: str) -> str | None:
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT username, expires_at FROM sessions WHERE token_hash = ?",
                (token_hash,)).fetchone()
            if not row:
                return None
            if datetime.fromisoformat(row["expires_at"]) < datetime.now(timezone.utc):
                conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
                return None
            return row["username"]

    def delete_session(self, token: str) -> None:
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        with self._connect() as conn:
            conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))

    def delete_user_sessions(self, username: str) -> None:
        with self._connect() as conn:
            conn.execute("DELETE FROM sessions WHERE username = ?", (username,))

    # --- 대상 ---
    def list_targets(self, enabled_only: bool = False) -> list[dict]:
        with self._connect() as conn:
            q = "SELECT * FROM targets"
            if enabled_only:
                q += " WHERE enabled = 1"
            rows = conn.execute(q + " ORDER BY name").fetchall()
            return [dict(r) for r in rows]

    def get_target(self, name: str) -> dict | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM targets WHERE name = ?", (name,)).fetchone()
            return dict(row) if row else None

    def get_target_by_url(self, base_url: str) -> dict | None:
        """스캔 허용목록 확인용: URL이 등록된 대상인지 찾는다."""
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM targets WHERE base_url = ?",
                               (base_url.rstrip("/"),)).fetchone()
            return dict(row) if row else None

    def create_target(self, name: str, base_url: str, system: str = "",
                      owner: str = "", type_: str = "", description: str = "",
                      criticality: str = "", last_verified_at: str = "") -> dict | None:
        _validate_criticality(criticality)
        now = _now()
        try:
            with self._connect() as conn:
                conn.execute(
                    "INSERT INTO targets (name, base_url, system, owner, type, description,"
                    " criticality, last_verified_at,"
                    " enabled, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)",
                    (name, base_url, system or name, owner, type_, description,
                     criticality, last_verified_at, now, now),
                )
                row = conn.execute("SELECT * FROM targets WHERE name = ?", (name,)).fetchone()
                return dict(row) if row else None
        except sqlite3.IntegrityError:
            return None

    def update_target(self, name: str, base_url: str | None = None,
                      system: str | None = None, owner: str | None = None,
                      type_: str | None = None, description: str | None = None,
                      criticality: str | None = None,
                      last_verified_at: str | None = None,
                      enabled: bool | None = None) -> dict | None:
        _validate_criticality(criticality)
        sets, params = [], []
        for col, val in (("base_url", base_url), ("system", system), ("owner", owner),
                         ("type", type_), ("description", description),
                         ("criticality", criticality),
                         ("last_verified_at", last_verified_at)):
            if val is not None:
                sets.append(f"{col} = ?")
                params.append(val)
        if enabled is not None:
            sets.append("enabled = ?")
            params.append(1 if enabled else 0)
        if not sets:
            return self.get_target(name)
        sets.append("updated_at = ?")
        params.append(_now())
        params.append(name)
        with self._connect() as conn:
            cur = conn.execute(f"UPDATE targets SET {', '.join(sets)} WHERE name = ?",
                               params)
            if cur.rowcount == 0:
                return None
            row = conn.execute("SELECT * FROM targets WHERE name = ?", (name,)).fetchone()
            return dict(row) if row else None

    def upsert_target(self, name: str, base_url: str, system: str = "") -> dict:
        """A단계 호환용 upsert. 신규 등록은 create_target을 쓴다."""
        existing = self.get_target(name)
        if existing:
            return self.update_target(name, base_url=base_url, system=system) or existing
        return self.create_target(name, base_url, system) or self.get_target(name)

    def mark_target_verified(self, name: str) -> dict | None:
        """자산 목록 최신화 확인: 최종 확인일(last_verified_at)을 지금으로 찍는다.

        개정안 제14조 "목록 최신화" 형식. 스캔이 끝난 대상은 이력에 남되,
        사람이 목록을 직접 확인한 날짜는 별도로 찍는다.
        """
        return self.update_target(name, last_verified_at=_now())

    def delete_target(self, name: str) -> bool:
        # A-04: 대상 삭제 시 해당 대상의 예약도 함께 삭제한다.
        # 두지 않으면 고아 예약이 남아 스케줄러가 매 tick "건너뜀" 감사를 쌓는다.
        with self._connect() as conn:
            conn.execute("DELETE FROM schedules WHERE target_name = ?", (name,))
            cur = conn.execute("DELETE FROM targets WHERE name = ?", (name,))
            return cur.rowcount > 0

    # --- 스캔 이력 ---
    def record_scan(self, scope: str, base_url: str, assets: list[dict],
                    findings: list[dict], created_by: str = "",
                    system: str = "") -> int:
        started = _now()
        vuln = sum(1 for f in findings if f.get("vulnerable"))
        with self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO scans (scope, base_url, system, vuln_count, assets_count,"
                " status, created_by, started_at, finished_at)"
                " VALUES (?, ?, ?, ?, ?, 'done', ?, ?, ?)",
                (scope, base_url, system, vuln, len(assets), created_by, started, _now()),
            )
            scan_id = cur.lastrowid
            for a in assets:
                conn.execute(
                    "INSERT INTO scan_assets (scan_id, asset, kind, status)"
                    " VALUES (?, ?, ?, ?)",
                    (scan_id, a.get("asset", ""), a.get("kind", ""),
                     int(a.get("status") or 0)),
                )
            for f in findings:
                conn.execute(
                    "INSERT INTO scan_findings (scan_id, rule, title, severity, score,"
                    " vulnerable, status, evidence, system) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (scan_id, f.get("rule", ""), f.get("title", ""),
                     f.get("severity", ""), int(f.get("score") or 0),
                     int(bool(f.get("vulnerable"))), f.get("status", ""),
                     str(f.get("evidence", ""))[:2000],
                     f.get("system", system)),
                )
            return scan_id

    def list_scans(self, limit: int = 20) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
            return [dict(r) for r in rows]

    def get_scan(self, scan_id: int) -> dict | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
            if not row:
                return None
            scan = dict(row)
            scan["assets"] = [dict(r) for r in conn.execute(
                "SELECT asset, kind, status FROM scan_assets WHERE scan_id = ?",
                (scan_id,)).fetchall()]
            scan["findings"] = [dict(r) for r in conn.execute(
                "SELECT rule, title, severity, score, vulnerable, status, evidence, system"
                " FROM scan_findings WHERE scan_id = ?", (scan_id,)).fetchall()]
            return scan

    # --- 감사 로그 (B단계: 해시 체인) ---
    def record_audit(self, username: str, action: str, detail: str = "") -> None:
        now = _now()
        detail = detail[:1000]
        # H-08: 락 + BEGIN IMMEDIATE. 마지막 해시 SELECT → INSERT →
        # 체크포인트 갱신을 하나의 쓰기 트랜잭션으로 묶어 동시 쓰기 시
        # 체인 분기를 막는다.
        with self._audit_lock:
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                last = conn.execute("SELECT entry_hash FROM audit_log"
                                    " WHERE entry_hash != '' ORDER BY id DESC LIMIT 1").fetchone()
                prev = last[0] if last else GENESIS_HASH
                h = _audit_entry_hash(prev, username or "", action, detail, now)
                conn.execute("INSERT INTO audit_log (username, action, detail, prev_hash,"
                             " entry_hash, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                             (username or "", action, detail, prev, h, now))
                # H-09: 같은 트랜잭션 안에서 체크포인트(행 수·마지막 해시) 갱신.
                count = conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
                conn.execute(
                    "INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)"
                    " ON CONFLICT(key) DO UPDATE SET value=excluded.value,"
                    " updated_at=excluded.updated_at",
                    (AUDIT_CHECKPOINT_KEY,
                     json.dumps({"count": count, "last_hash": h}, ensure_ascii=False),
                     now),
                )

    def list_audit(self, limit: int = 50) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
            return [dict(r) for r in rows]

    def verify_audit_chain(self) -> dict:
        """감사 로그 해시 체인을 처음부터 다시 계산해 위변조를 검증한다.

        H-09: 체인 재계산에 더해 settings 체크포인트(행 수·마지막 해시)와
        대조해 꼬리 삭제도 검출한다. 행 수가 체크포인트보다 줄었거나
        마지막 해시가 다르면 ok=False + reason을 반환한다.
        체크포인트가 없는 구버전 DB에서는 체인만 검증하고
        checkpoint=None을 반환한다(다음 record_audit부터 체크포인트가 생긴다).
        """
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, username, action, detail, prev_hash, entry_hash, created_at"
                " FROM audit_log ORDER BY id").fetchall()
            cp_row = conn.execute("SELECT value FROM settings WHERE key = ?",
                                  (AUDIT_CHECKPOINT_KEY,)).fetchone()
        checkpoint = None
        if cp_row:
            try:
                checkpoint = json.loads(cp_row[0])
            except (ValueError, TypeError):
                checkpoint = None
        prev = GENESIS_HASH
        checked = 0
        for r in rows:
            expected = _audit_entry_hash(prev, r["username"], r["action"],
                                         r["detail"], r["created_at"])
            if r["prev_hash"] != prev or r["entry_hash"] != expected:
                return {"ok": False, "checked": checked, "total": len(rows),
                        "broken_id": r["id"],
                        "reason": f"감사 체인 불일치 (id={r['id']})",
                        "checkpoint": checkpoint}
            prev = r["entry_hash"]
            checked += 1
        if checkpoint is not None:
            cp_count = checkpoint.get("count", 0)
            if len(rows) < cp_count:
                return {"ok": False, "checked": checked, "total": len(rows),
                        "broken_id": None,
                        "reason": f"감사 행 수 감소: 체크포인트 {cp_count}건 → 현재 {len(rows)}건"
                                  " (꼬리 삭제 의심)",
                        "checkpoint": checkpoint}
            last_hash = rows[-1]["entry_hash"] if rows else GENESIS_HASH
            if last_hash != checkpoint.get("last_hash"):
                return {"ok": False, "checked": checked, "total": len(rows),
                        "broken_id": None,
                        "reason": "마지막 감사 해시가 체크포인트와 다름 (꼬리 삭제·변조 의심)",
                        "checkpoint": checkpoint}
        return {"ok": True, "checked": checked, "total": len(rows),
                "broken_id": None, "reason": None, "checkpoint": checkpoint}

    # --- 설정 (B단계: 웹훅 URL + 이메일 설정 항목만) ---
    SETTING_KEYS = ("webhook_url", "email_enabled", "smtp_host", "smtp_port",
                    "smtp_user", "email_from")

    def get_setting(self, key: str, default: str = "") -> str:
        with self._connect() as conn:
            row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
            return row[0] if row else default

    def set_setting(self, key: str, value: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)"
                " ON CONFLICT(key) DO UPDATE SET value=excluded.value,"
                " updated_at=excluded.updated_at",
                (key, value, _now()),
            )

    def list_settings(self) -> dict:
        with self._connect() as conn:
            rows = conn.execute("SELECT key, value FROM settings").fetchall()
            out = {r[0]: r[1] for r in rows}
            for k in self.SETTING_KEYS:
                out.setdefault(k, "")
            return out

    # --- 예약 스캔 (B단계) ---
    SCHEDULE_INTERVALS = {"hourly": timedelta(hours=1), "daily": timedelta(days=1),
                          "weekly": timedelta(weeks=1)}

    @staticmethod
    def next_run_after(frequency: str, from_time: datetime | None = None) -> str:
        base = from_time or datetime.now(timezone.utc)
        return (base + Store.SCHEDULE_INTERVALS[frequency]).isoformat()

    def create_schedule(self, target_name: str, frequency: str, created_by: str = "",
                        next_run_at: str | None = None) -> dict:
        now = _now()
        nxt = next_run_at or self.next_run_after(frequency)
        with self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO schedules (target_name, frequency, enabled, last_run_at,"
                " next_run_at, created_by, created_at, updated_at)"
                " VALUES (?, ?, 1, '', ?, ?, ?, ?)",
                (target_name, frequency, nxt, created_by, now, now),
            )
            row = conn.execute("SELECT * FROM schedules WHERE id = ?",
                               (cur.lastrowid,)).fetchone()
            return dict(row)

    def list_schedules(self) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM schedules ORDER BY id").fetchall()
            return [dict(r) for r in rows]

    def get_schedule(self, schedule_id: int) -> dict | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM schedules WHERE id = ?",
                               (schedule_id,)).fetchone()
            return dict(row) if row else None

    def update_schedule(self, schedule_id: int, frequency: str | None = None,
                        enabled: bool | None = None,
                        next_run_at: str | None = None) -> dict | None:
        sets, params = [], []
        if frequency is not None:
            sets.append("frequency = ?")
            params.append(frequency)
        if enabled is not None:
            sets.append("enabled = ?")
            params.append(1 if enabled else 0)
        if next_run_at is not None:
            sets.append("next_run_at = ?")
            params.append(next_run_at)
        if not sets:
            return self.get_schedule(schedule_id)
        sets.append("updated_at = ?")
        params.append(_now())
        params.append(schedule_id)
        with self._connect() as conn:
            cur = conn.execute(f"UPDATE schedules SET {', '.join(sets)} WHERE id = ?",
                               params)
            if cur.rowcount == 0:
                return None
            row = conn.execute("SELECT * FROM schedules WHERE id = ?",
                               (schedule_id,)).fetchone()
            return dict(row) if row else None

    def delete_schedule(self, schedule_id: int) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM schedules WHERE id = ?", (schedule_id,))
            return cur.rowcount > 0

    def mark_schedule_run(self, schedule_id: int) -> dict | None:
        """예약 실행 완료 시 last_run_at을 찍고 다음 실행 시각을 계산한다."""
        sched = self.get_schedule(schedule_id)
        if not sched:
            return None
        now = datetime.now(timezone.utc)
        nxt = self.next_run_after(sched["frequency"], now)
        with self._connect() as conn:
            conn.execute("UPDATE schedules SET last_run_at = ?, next_run_at = ?,"
                         " updated_at = ? WHERE id = ?",
                         (now.isoformat(), nxt, _now(), schedule_id))
        return self.get_schedule(schedule_id)

    def due_schedules(self) -> list[dict]:
        """실행 시각이 지난 활성화 예약 목록 (스케줄러가 주기적으로 본다).

        B-01: next_run_at은 'Z'·오프셋·naive 등 여러 표기로 저장될 수 있어
        문자열 비교가 아니라 normalize_next_run_at()으로 파싱한 UTC 시각으로
        비교한다. 파싱이 안 되는 행은 due에서 제외한다.
        """
        now = datetime.now(timezone.utc)
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM schedules WHERE enabled = 1").fetchall()
        parsed: list[tuple[datetime, dict]] = []
        for r in rows:
            try:
                run_dt = datetime.fromisoformat(normalize_next_run_at(r["next_run_at"]))
            except ValueError:
                continue
            if run_dt <= now:
                parsed.append((run_dt, dict(r)))
        parsed.sort(key=lambda p: p[0])
        return [d for _, d in parsed]

    # --- 웹훅 발송 기록 (B단계) ---
    def record_webhook(self, event: str, url: str, status_code: int, success: bool,
                       attempts: int, detail: str = "") -> int:
        with self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO webhook_deliveries (event, url, status_code, success,"
                " attempts, detail, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (event, url, status_code, int(success), attempts, detail[:500], _now()),
            )
            return cur.lastrowid

    def list_webhook_deliveries(self, limit: int = 20) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM webhook_deliveries ORDER BY id DESC LIMIT ?",
                (limit,)).fetchall()
            return [dict(r) for r in rows]

    # --- 발견 lifecycle 케이스 (B단계) ---
    def list_finding_cases(self, status: str | None = None,
                           severity: str | None = None,
                           assignee: str | None = None,
                           system: str | None = None) -> list[dict]:
        q = "SELECT * FROM finding_cases WHERE 1=1"
        params: list = []
        for col, val in (("status", status), ("severity", severity),
                         ("assignee", assignee), ("system", system)):
            if val:
                q += f" AND {col} = ?"
                params.append(val)
        q += " ORDER BY first_seen_at DESC"
        with self._connect() as conn:
            rows = conn.execute(q, params).fetchall()
            return [dict(r) for r in rows]

    def get_finding_case(self, case_id: int) -> dict | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM finding_cases WHERE id = ?",
                               (case_id,)).fetchone()
            return dict(row) if row else None

    def get_finding_case_by_rule(self, rule: str, system: str) -> dict | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM finding_cases WHERE rule = ? AND system = ?",
                (rule, system)).fetchone()
            return dict(row) if row else None

    def upsert_finding_case(self, rule: str, system: str, title: str, severity: str,
                            status: str, scan_id: int = 0) -> dict:
        """스캔 동기화용: 케이스가 없으면 신규로 만들고, 있으면 상태를 갱신한다."""
        now = _now()
        sla_due = (datetime.now(timezone.utc)
                   + timedelta(days=SLA_DAYS.get(severity, 30))).isoformat()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM finding_cases WHERE rule = ? AND system = ?",
                (rule, system)).fetchone()
            if row is None:
                cur = conn.execute(
                    "INSERT INTO finding_cases (rule, system, title, severity, status,"
                    " sla_due, first_seen_at, last_scan_id, created_at, updated_at)"
                    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (rule, system, title, severity, status, sla_due, now, scan_id, now, now),
                )
                row = conn.execute("SELECT * FROM finding_cases WHERE id = ?",
                                   (cur.lastrowid,)).fetchone()
                return dict(row)
            # A-11: 재오픈(종료/재스캔 검증 → 신규) 시 sla_due를 현재 심각도
            # 기준으로 다시 계산하고 resolved_at·mttr_hours를 비운다.
            # 심각도가 바뀌어도 sla_due를 다시 계산한다.
            # resolved_at은 NOT NULL 컬럼이라 ''(미종료 표기)로 비운다.
            old_status = row["status"]
            old_severity = row["severity"]
            reopened = old_status in ("종료", "재스캔 검증") and status == "신규"
            severity_changed = severity != old_severity
            sets = ["status = ?", "title = ?", "severity = ?",
                    "last_scan_id = ?", "updated_at = ?"]
            params: list = [status, title, severity, scan_id, now]
            if reopened or severity_changed:
                sets.append("sla_due = ?")
                params.append(sla_due)
            if reopened:
                sets.append("resolved_at = ''")
                sets.append("mttr_hours = NULL")
            conn.execute(
                f"UPDATE finding_cases SET {', '.join(sets)} WHERE id = ?",
                (*params, row["id"]),
            )
            row = conn.execute("SELECT * FROM finding_cases WHERE id = ?",
                               (row["id"],)).fetchone()
            return dict(row)

    def update_finding_case(self, case_id: int, status: str | None = None,
                            assignee: str | None = None,
                            sla_due: str | None = None) -> dict | None:
        sets, params = [], []
        if status is not None:
            sets.append("status = ?")
            params.append(status)
        if assignee is not None:
            sets.append("assignee = ?")
            params.append(assignee)
        if sla_due is not None:
            sets.append("sla_due = ?")
            params.append(sla_due)
        if not sets:
            return self.get_finding_case(case_id)
        case = self.get_finding_case(case_id)
        if not case:
            return None
        # 종료 시 MTTR(최초 발견 → 종료)를 기록한다.
        if status == "종료" and case["status"] != "종료":
            sets.append("resolved_at = ?")
            params.append(_now())
            try:
                first = datetime.fromisoformat(case["first_seen_at"])
                mttr = (datetime.now(timezone.utc) - first).total_seconds() / 3600
            except ValueError:
                mttr = None
            sets.append("mttr_hours = ?")
            params.append(mttr)
        sets.append("updated_at = ?")
        params.append(_now())
        params.append(case_id)
        with self._connect() as conn:
            cur = conn.execute(
                f"UPDATE finding_cases SET {', '.join(sets)} WHERE id = ?", params)
            if cur.rowcount == 0:
                return None
            row = conn.execute("SELECT * FROM finding_cases WHERE id = ?",
                               (case_id,)).fetchone()
            return dict(row) if row else None

    def finding_metrics(self) -> dict:
        """MTTR·SLA·상태별 지표 (C단계 운영 콘솔용)."""
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            by_status = {r[0]: r[1] for r in conn.execute(
                "SELECT status, COUNT(*) FROM finding_cases GROUP BY status").fetchall()}
            by_severity = {r[0]: r[1] for r in conn.execute(
                "SELECT severity, COUNT(*) FROM finding_cases"
                " WHERE status != '종료' GROUP BY severity").fetchall()}
            overdue = conn.execute(
                "SELECT COUNT(*) FROM finding_cases WHERE status != '종료'"
                " AND sla_due != '' AND sla_due < ?", (now,)).fetchone()[0]
            avg = conn.execute(
                "SELECT AVG(mttr_hours) FROM finding_cases"
                " WHERE mttr_hours IS NOT NULL").fetchone()[0]
            total = conn.execute("SELECT COUNT(*) FROM finding_cases").fetchone()[0]
        return {
            "total": total,
            "open": sum(v for k, v in by_status.items() if k != "종료"),
            "by_status": by_status,
            "open_by_severity": by_severity,
            "sla_overdue": overdue,
            "mttr_hours_avg": round(avg, 2) if avg is not None else None,
        }
