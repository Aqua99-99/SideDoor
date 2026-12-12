"""SideDoor 영속 저장소 — SQLite 파일 DB.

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
import os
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
-- A-03: 스캔 삭제 시 자산·발견 행도 함께 지워진다 (ON DELETE CASCADE).
-- 신규 DB 기준이다. 이미 만들어진 DB는 SQLite가 CREATE TABLE 정의를
-- 바꿀 수 없어 CASCADE가 붙지 않는다 (테이블 재작성이 필요하므로
-- 마이그레이션에서 바꾸지 않는다). 스캔 삭제 API는 아직 없다.
CREATE TABLE IF NOT EXISTS scan_assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    asset TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT '',
    status INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS scan_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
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
-- B-02 claimed_at/claimed_by: 원자적 클레임용. 클레임을 잡은 워커만 실행한다.
-- B-06 failed_streak: 연속 실패 횟수. 임계값(3회) 초과 시 대시보드 노출용.
CREATE TABLE IF NOT EXISTS schedules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_name TEXT NOT NULL,
    frequency TEXT NOT NULL CHECK (frequency IN ('hourly', 'daily', 'weekly')),
    enabled INTEGER NOT NULL DEFAULT 1,
    last_run_at TEXT NOT NULL DEFAULT '',
    next_run_at TEXT NOT NULL,
    claimed_at TEXT NOT NULL DEFAULT '',
    claimed_by TEXT NOT NULL DEFAULT '',
    failed_streak INTEGER NOT NULL DEFAULT 0,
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
    -- A-05: last_scan_id는 표시용이다. scans와 외래키로 연결되지 않아
    -- 무결성이 보장되지 않는다 (스캔 삭제 시에도 남을 수 있다).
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
-- A-01: 자주 조회되는 컬럼에 인덱스.
CREATE INDEX IF NOT EXISTS idx_schedules_due ON schedules(enabled, next_run_at);
CREATE INDEX IF NOT EXISTS idx_targets_url ON targets(base_url);
CREATE INDEX IF NOT EXISTS idx_cases_sla ON finding_cases(sla_due);
-- A-02: idx_sessions_token은 token_hash UNIQUE와 중복이라 만들지 않는다.
-- idx_audit_created(created_at DESC)도 list_audit()이 ORDER BY id DESC라
-- 쓰이지 않아 만들지 않는다 (id는 PRIMARY KEY라 이미 인덱스다).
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

# H-09(외부 기준): DB 밖에 두는 감사 체크포인트 파일. DB 파일과 같은
# 디렉터리에 두며, 파일명 data/audit_checkpoint.json (기본 DB 기준).
# 내용은 {"count": N, "last_hash": ..., "db_id": ...}이다. db_id는 DB마다
# settings에 저장되는 식별자로, 같은 디렉터리의 다른 DB(테스트용 임시 DB 등)
# 가 쓴 파일을 이 DB의 기준으로 착각하지 않게 한다.
# 이 파일은 GitHub 푸시 대상이 아니다 (.gitignore에 data/audit_checkpoint.json
# 추가 필요 — 코디네이터 참고).
AUDIT_CHECKPOINT_FILE = "audit_checkpoint.json"

# A-07: 감사 백필 기록 settings 키. 값은 JSON
# {"backfilled_rows": N, "at": ...}. 구버전 DB 최초 승격 시 1회만 남는다.
AUDIT_BACKFILL_KEY = "audit_backfill"

# B-06: 연속 실패 임계값. failed_streak이 이 값을 넘으면 대시보드 노출 대상이다.
FAILED_STREAK_THRESHOLD = 3

# B-02: 클레임 유효 시간(분). 클레임을 잡은 워커가 죽으면 이 시간이 지난
# 뒤 다른 워커가 클레임을 회수할 수 있다.
CLAIM_STALE_MINUTES = 10

# A-06: 스키마 버전 (PRAGMA user_version). 신규 DB는 2로 만든다.
# v2: schedules에 claimed_at/claimed_by/failed_streak 추가, 중복·미사용
# 인덱스(idx_sessions_token, idx_audit_created) 제거.
SCHEMA_VERSION = 2


def _truncate_with_ellipsis(text: str, limit: int) -> str:
    """A-10: 절단 시 '…'를 붙여 잘렸음을 표시한다."""
    if len(text) > limit:
        return text[:limit - 1] + "…"
    return text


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
            # H-09(외부 기준): DB 식별자. 체크포인트 파일이 이 DB의 것인지
            # 가리는 용도다. DB를 새로 만들 때만 생성되고, 이후에는 유지된다.
            row = conn.execute("SELECT value FROM settings WHERE key = 'db_id'").fetchone()
            if row and row[0]:
                self._db_id = row[0]
            else:
                self._db_id = secrets.token_hex(16)
                conn.execute(
                    "INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)"
                    " ON CONFLICT(key) DO UPDATE SET value=excluded.value,"
                    " updated_at=excluded.updated_at",
                    ("db_id", self._db_id, _now()),
                )

    @property
    def checkpoint_file_path(self) -> Path:
        """DB 밖 감사 체크포인트 파일 경로 (DB 파일과 같은 디렉터리)."""
        return self.db_path.parent / AUDIT_CHECKPOINT_FILE

    def _write_checkpoint_file(self, count: int, last_hash: str) -> None:
        """체크포인트 파일을 원자적으로 쓴다 (임시 파일 + 교체).

        실패해도 DB 체크포인트는 이미 커밋돼 있어 검증은 settings로
        폴백한다. 조용히 실패하지 않고 경고를 출력한다.
        """
        path = self.checkpoint_file_path
        payload = {"count": count, "last_hash": last_hash, "db_id": self._db_id}
        try:
            # 임시 파일명은 프로세스·스레드마다 다르게 해 멀티 프로세스에서
            # 같은 tmp 파일을 두고 쓰는 충돌을 막는다.
            tmp = path.with_name(
                f".{path.stem}.{os.getpid()}.{threading.get_ident()}.tmp")
            tmp.write_text(json.dumps(payload, ensure_ascii=False),
                           encoding="utf-8")
            tmp.replace(path)
        except OSError as e:
            print(f"[perimeterproof] 경고: 감사 체크포인트 파일 쓰기 실패"
                  f" ({path}): {e}", flush=True)

    def _read_checkpoint_file(self) -> dict | None:
        """체크포인트 파일을 읽는다. 없거나, 깨졌거나, 다른 DB의 것이면 None."""
        path = self.checkpoint_file_path
        if not path.exists():
            return None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            print(f"[perimeterproof] 경고: 감사 체크포인트 파일 읽기 실패"
                  f" ({path}) — settings 체크포인트로 폴백합니다.", flush=True)
            return None
        if not isinstance(data, dict) or data.get("db_id") != self._db_id:
            return None  # 다른 DB의 파일이다. 이 DB의 기준이 아니다.
        if not isinstance(data.get("count"), int) or not data.get("last_hash"):
            return None
        return {"count": data["count"], "last_hash": data["last_hash"]}

    def _migrate(self, conn: sqlite3.Connection) -> None:
        """A-06: PRAGMA user_version 기반 버전별 마이그레이션.

        _init()의 `with conn:` 블록 안에서 실행되므로 마이그레이션 전체가
        하나의 트랜잭션으로 커밋/롤백된다. 버전이 스키마 버전보다 높은
        DB(미래 버전)는 건드리지 않는다.
        """
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        if version < 1:
            self._migrate_to_v1(conn)
        if version < 2:
            self._migrate_to_v2(conn)
        if version < SCHEMA_VERSION:
            conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")

    def _migrate_to_v2(self, conn: sqlite3.Connection) -> None:
        """v2 마이그레이션: B-02 클레임 컬럼 + B-06 실패 카운터 추가,
        A-02 중복·미사용 인덱스 제거."""
        cols = _table_columns(conn, "schedules")
        for col, ddl in (
            ("claimed_at", "ALTER TABLE schedules ADD COLUMN claimed_at TEXT NOT NULL DEFAULT ''"),
            ("claimed_by", "ALTER TABLE schedules ADD COLUMN claimed_by TEXT NOT NULL DEFAULT ''"),
            ("failed_streak", "ALTER TABLE schedules ADD COLUMN failed_streak INTEGER NOT NULL DEFAULT 0"),
        ):
            if col not in cols:
                conn.execute(ddl)
        # A-02: 기존 DB에 남은 중복·미사용 인덱스를 제거한다.
        conn.execute("DROP INDEX IF EXISTS idx_sessions_token")
        conn.execute("DROP INDEX IF EXISTS idx_audit_created")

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
        # A-07: 백필은 구버전 DB 최초 승격 시 1회만 허용한다 (이 함수는
        # user_version < 1일 때만 실행되고, 승격 후 버전이 올라가 다시
        # 실행되지 않는다). 백필 전에 detail이 변조된 행이 있었다면 백필
        # 이후 그 행이 "유효한" 체인 일원이 되므로, 백필 사실을 settings
        # 마커(audit_backfill)에 남기고 경고를 출력한다.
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
            now = _now()
            conn.execute(
                "INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)"
                " ON CONFLICT(key) DO UPDATE SET value=excluded.value,"
                " updated_at=excluded.updated_at",
                (AUDIT_BACKFILL_KEY,
                 json.dumps({"backfilled_rows": len(rows), "at": now,
                             "note": "구버전 DB 최초 승격 시 감사 해시 백필."
                                     " 백필 전 detail 변조는 검출되지 않는다."},
                            ensure_ascii=False),
                 now),
            )
            print(f"[perimeterproof] 경고: 감사 로그 백필 {len(rows)}건 —"
                  " 구버전 DB 최초 승격 시 해시 체인을 채웠습니다."
                  " 백필 전 detail 변조는 검출되지 않습니다.", flush=True)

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
                     # A-10: 증거 절단 시 '…'를 붙여 잘렸음을 표시한다.
                     _truncate_with_ellipsis(str(f.get("evidence", "")), 2000),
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
        # A-10: detail 절단 시 '…'를 붙여 잘렸음을 표시한다.
        detail = _truncate_with_ellipsis(detail, 1000)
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
            # H-09(외부 기준): DB 커밋이 끝난 뒤 체크포인트 파일을 갱신한다.
            # 커밋 전에 쓰면 파일이 DB보다 앞서 꼬리 삭제로 오탐할 수 있다.
            # 파일 쓰기가 실패해도 settings 체크포인트로 폴백한다.
            self._write_checkpoint_file(count, h)

    def list_audit(self, limit: int = 50) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
            return [dict(r) for r in rows]

    def verify_audit_chain(self) -> dict:
        """감사 로그 해시 체인을 처음부터 다시 계산해 위변조를 검증한다.

        H-09: 체인 재계산에 더해 체크포인트(행 수·마지막 해시)와 대조해
        꼬리 삭제도 검출한다. 기준은 DB 밖 체크포인트 파일이 우선이고,
        파일이 없으면 settings 체크포인트로 폴백한다. 파일과 settings가
        다르면 행 수가 더 큰 쪽(더 최신)을 기준으로 삼는다.
        체크포인트가 없는 구버전 DB에서는 체인만 검증하고
        checkpoint=None을 반환한다(다음 record_audit부터 체크포인트가 생긴다).
        """
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, username, action, detail, prev_hash, entry_hash, created_at"
                " FROM audit_log ORDER BY id").fetchall()
            cp_row = conn.execute("SELECT value FROM settings WHERE key = ?",
                                  (AUDIT_CHECKPOINT_KEY,)).fetchone()
        settings_cp = None
        if cp_row:
            try:
                settings_cp = json.loads(cp_row[0])
            except (ValueError, TypeError):
                settings_cp = None
        # H-09(외부 기준): 파일 체크포인트가 있으면 대조에 쓴다. 파일이
        # 없거나 다른 DB의 것이면 settings 체크포인트로 폴백한다.
        file_cp = self._read_checkpoint_file()
        checkpoint, checkpoint_source = None, None
        for cp, source in ((file_cp, "file"), (settings_cp, "settings")):
            if cp is None:
                continue
            if checkpoint is None or cp.get("count", 0) > checkpoint.get("count", 0):
                checkpoint, checkpoint_source = cp, source
        prev = GENESIS_HASH
        checked = 0
        for r in rows:
            expected = _audit_entry_hash(prev, r["username"], r["action"],
                                         r["detail"], r["created_at"])
            if r["prev_hash"] != prev or r["entry_hash"] != expected:
                return {"ok": False, "checked": checked, "total": len(rows),
                        "broken_id": r["id"],
                        "reason": f"감사 체인 불일치 (id={r['id']})",
                        "checkpoint": checkpoint,
                        "checkpoint_source": checkpoint_source}
            prev = r["entry_hash"]
            checked += 1
        if checkpoint is not None:
            cp_count = checkpoint.get("count", 0)
            if len(rows) < cp_count:
                return {"ok": False, "checked": checked, "total": len(rows),
                        "broken_id": None,
                        "reason": f"감사 행 수 감소: 체크포인트 {cp_count}건 → 현재 {len(rows)}건"
                                  " (꼬리 삭제 의심)",
                        "checkpoint": checkpoint,
                        "checkpoint_source": checkpoint_source}
            last_hash = rows[-1]["entry_hash"] if rows else GENESIS_HASH
            if last_hash != checkpoint.get("last_hash"):
                return {"ok": False, "checked": checked, "total": len(rows),
                        "broken_id": None,
                        "reason": "마지막 감사 해시가 체크포인트와 다름 (꼬리 삭제·변조 의심)",
                        "checkpoint": checkpoint,
                        "checkpoint_source": checkpoint_source}
        return {"ok": True, "checked": checked, "total": len(rows),
                "broken_id": None, "reason": None, "checkpoint": checkpoint,
                "checkpoint_source": checkpoint_source}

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

    def mark_schedule_run(self, schedule_id: int,
                          success: bool | None = True) -> dict | None:
        """예약 실행 완료 시 last_run_at을 찍고 다음 실행 시각을 계산한다.

        클레임(claimed_at/claimed_by)도 함께 해제한다. success에 따라
        B-06 연속 실패 횟수(failed_streak)를 갱신한다: True면 0으로 초기화,
        False면 1 증가, None이면(건너뜀 등 스캔을 하지 않은 경우) 유지한다.
        """
        sched = self.get_schedule(schedule_id)
        if not sched:
            return None
        now = datetime.now(timezone.utc)
        nxt = self.next_run_after(sched["frequency"], now)
        with self._connect() as conn:
            if success is True:
                streak_sql, streak_params = "failed_streak = 0,", ()
            elif success is False:
                streak_sql, streak_params = "failed_streak = failed_streak + 1,", ()
            else:
                streak_sql, streak_params = "", ()
            conn.execute(
                "UPDATE schedules SET last_run_at = ?, next_run_at = ?,"
                f" {streak_sql} claimed_at = '', claimed_by = '',"
                " updated_at = ? WHERE id = ?",
                (now.isoformat(), nxt, *streak_params, _now(), schedule_id))
        return self.get_schedule(schedule_id)

    def claim_schedule(self, schedule_id: int, claimed_by: str,
                       require_due: bool = True) -> dict | None:
        """B-02: 예약 실행권을 원자적으로 클레임한다.

        조건부 UPDATE 한 문장으로 수행하므로 멀티 프로세스·멀티 워커에서도
        한 워커만 성공한다 (성공 시 예약 dict, 실패 시 None). 클레임을 잡은
        워커가 죽으면 CLAIM_STALE_MINUTES가 지난 뒤 다른 워커가 회수한다.
        require_due=True면 실행 시각이 지난 예약만 클레임하고,
        False면(수동 실행) 시각과 무관하게 클레임한다.
        """
        now = datetime.now(timezone.utc)
        stale_before = (now - timedelta(minutes=CLAIM_STALE_MINUTES)).isoformat()
        with self._connect() as conn:
            q = ("UPDATE schedules SET claimed_at = ?, claimed_by = ?, updated_at = ?"
                 " WHERE id = ? AND enabled = 1"
                 " AND (claimed_at IS NULL OR claimed_at = '' OR claimed_at < ?)")
            params: list = [now.isoformat(), claimed_by, _now(),
                            schedule_id, stale_before]
            if require_due:
                q += " AND next_run_at <= ?"
                params.append(now.isoformat())
            cur = conn.execute(q, params)
            if cur.rowcount == 0:
                return None
            row = conn.execute("SELECT * FROM schedules WHERE id = ?",
                               (schedule_id,)).fetchone()
            return dict(row) if row else None

    def release_schedule_claim(self, schedule_id: int, claimed_by: str) -> bool:
        """이 워커가 잡은 클레임을 해제한다. 남의 클레임은 건드리지 않는다."""
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE schedules SET claimed_at = '', claimed_by = '',"
                " updated_at = ? WHERE id = ? AND claimed_by = ?",
                (_now(), schedule_id, claimed_by))
            return cur.rowcount > 0

    def failing_schedules(self, threshold: int = FAILED_STREAK_THRESHOLD) -> list[dict]:
        """B-06: 연속 실패가 임계값을 넘은 예약 목록 (대시보드 노출용).

        웹훅 발송은 하지 않는다. 카운터 기록 + 이 목록 노출까지가 범위다.
        list_schedules()/get_schedule() 응답에도 failed_streak가 그대로
        포함되므로 대시보드는 개별 예약의 실패 횟수도 볼 수 있다.
        """
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM schedules WHERE failed_streak >= ? ORDER BY id",
                (threshold,)).fetchall()
            return [dict(r) for r in rows]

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

    # A-12: "열린 케이스" 기준. scanner/lifecycle.py의 OPEN_STATUSES와
    # 같은 값이다 (순환 참조를 피하려고 store.py에 따로 둔다).
    OPEN_STATUSES = ("신규", "담당자 지정", "조치 중", "해결")

    def finding_metrics(self) -> dict:
        """MTTR·SLA·상태별 지표 (C단계 운영 콘솔용).

        A-12: open은 OPEN_STATUSES(신규·담당자 지정·조치 중·해결)만 세고,
        '재스캔 검증'은 사람이 종료만 누르면 되는 대기 상태라 별도 버킷
        pending_verification으로 분리한다.
        """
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
            "open": sum(v for k, v in by_status.items() if k in self.OPEN_STATUSES),
            "pending_verification": by_status.get("재스캔 검증", 0),
            "by_status": by_status,
            "open_by_severity": by_severity,
            "sla_overdue": overdue,
            "mttr_hours_avg": round(avg, 2) if avg is not None else None,
        }
