"""SideDoor 설정 로딩 — 한 곳에서만 환경변수를 읽는다.

우선순위: 실제 환경변수 > 프로젝트 루트의 `.env` 파일 > 기본값.
`.env`는 git에 들어가지 않는다(.gitignore). 비밀(관리자 비밀번호,
LLM 키)은 코드에 절대 넣지 않고 이 경로로만 받는다.

모든 PERIMETERPROOF_* 변수의 설명은 `.env.example`을 본다.
"""
from __future__ import annotations

import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _load_dotenv(path: Path) -> None:
    """`.env` 파일을 읽어 아직 설정되지 않은 변수만 채운다."""
    if not path.exists():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


_load_dotenv(ROOT / ".env")


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default)


def _env_bool(name: str, default: bool = False) -> bool:
    return os.environ.get(name, "1" if default else "0") == "1"


def _env_int(name: str, default: int) -> int:
    """B-07: 숫자형 환경변수를 안전하게 읽는다. 값이 없거나 숫자가 아니면
    경고를 출력하고 기본값으로 떨어진다 (파싱 실패로 앱 기동이 죽지 않게)."""
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw)
    except ValueError:
        print(f"[perimeterproof] 경고: {name}={raw!r}은(는) 숫자가 아니라"
              f" 기본값 {default}을(를) 사용합니다.", flush=True)
        return default


# --- 제품 버전 (단일 기준점) ---
# 제품 버전(v3.x)과 점검 룰셋 버전(PP-x.y)은 별개다.
# 버전 표기는 이 상수와 CHANGELOG.md가 기준이다.
APP_VERSION = "3.3.0"

# --- 대시보드 / 스캐너 기본 설정 ---
BASE_URL = _env("PERIMETERPROOF_BASE_URL", "http://127.0.0.1:8001")
COMPOSE_MODE = _env_bool("PERIMETERPROOF_COMPOSE", False)
RULESET_VERSION = "PP-3.2"  # PP-3.1 + PP-11 하드코딩 비밀정보 점검 룰

# 목업 앱의 로컬 관리자 토큰 (목업 내부용, 대시보드 로그인과 별개).
ADMIN_TOKEN = _env("PERIMETERPROOF_ADMIN_TOKEN", "perimeterproof-local")

# --- 초기 관리자 계정 (최초 1회만 생성, 이후 DB가 기준) ---
ADMIN_USER = _env("PERIMETERPROOF_ADMIN_USER", "")
ADMIN_PASSWORD = _env("PERIMETERPROOF_ADMIN_PASSWORD", "")

# --- 영속 저장소 ---
DB_PATH = Path(_env("PERIMETERPROOF_DB_PATH", str(ROOT / "data" / "perimeterproof.db")))

# --- 세션 ---
SESSION_COOKIE = "pp_session"
SESSION_TTL_HOURS = _env_int("PERIMETERPROOF_SESSION_HOURS", 12)

# --- B단계: 알림 웹훅 (심각 finding 발생 시 POST JSON, 재시도 1회) ---
# URL은 DB settings 테이블이 기준이고, 환경변수는 초기 시드값이다.
# 웹훅 대상도 로컬(127.0.0.1/localhost)만 허용한다 — 외부 유출 방지.
WEBHOOK_URL = _env("PERIMETERPROOF_WEBHOOK_URL", "")

# --- B단계: 예약 스캔 스케줄러 tick 간격(초) ---
SCHEDULER_TICK_SECONDS = _env_int("PERIMETERPROOF_SCHEDULER_TICK_SECONDS", 60)

# --- B단계: 이메일 (P2에서 발송 구현됨 — EMAIL_ENABLED=1 + SMTP 설정 시 발송) ---
EMAIL_ENABLED = _env_bool("PERIMETERPROOF_EMAIL_ENABLED", False)
SMTP_HOST = _env("PERIMETERPROOF_SMTP_HOST", "")
SMTP_PORT = _env("PERIMETERPROOF_SMTP_PORT", "")
EMAIL_FROM = _env("PERIMETERPROOF_EMAIL_FROM", "")
LLM_BASE_URL = _env("PERIMETERPROOF_LLM_BASE_URL", "")
LLM_API_KEY = _env("PERIMETERPROOF_LLM_API_KEY", "")
LLM_MODEL = _env("PERIMETERPROOF_LLM_MODEL", "")

SETTINGS_SUMMARY = {
    "version": APP_VERSION,
    "base_url": BASE_URL,
    "compose_mode": COMPOSE_MODE,
    "ruleset": RULESET_VERSION,
    "db_path": str(DB_PATH),
    "admin_configured": bool(ADMIN_USER and ADMIN_PASSWORD),
    "llm_configured": bool(LLM_BASE_URL and LLM_API_KEY),
}
