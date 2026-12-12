"""안전 가드레일 — 스캐너는 로컬 목업만 대상으로 한다.

- 허용 대상: 127.0.0.1 / localhost 포트만. 그 외 호스트는 즉시 거부한다.
- 실금융망, 제3자 시스템 스캔/공격 금지. 이 검사는 코드로 강제된다.
- Compose 모드(PERIMETERPROOF_COMPOSE=1)에서만 docker-compose.yml에
  정의된 서비스 이름(recruiter/ods/partner/internal)을 추가로 허용한다.
  Compose 네트워크도 격리된 로컬 네트워크이며, 호스트에는 127.0.0.1로만
  포트를 게시한다. 로컬 모드에서는 서비스 이름도 거부된다.
"""
from __future__ import annotations

import os
from urllib.parse import urlparse

# 설정은 app/settings.py가 한 곳에서 읽는다(.env + 환경변수).
from app.settings import ADMIN_TOKEN, COMPOSE_MODE, RULESET_VERSION  # noqa: E402

COMPOSE_SERVICES = {"recruiter", "ods", "partner", "internal"}
ALLOWED_HOSTS = {"127.0.0.1", "localhost", "::1"}
if COMPOSE_MODE:
    ALLOWED_HOSTS = ALLOWED_HOSTS | COMPOSE_SERVICES

# 거부 포트 목록 (M-2). 허용 목록 방식이 아니다 — 아래 포트만 막고
# 나머지는 허용한다. 테스트용 타깃 포트(예: 127.0.0.1:8999)는 허용돼야
# 하므로 허용 목록을 쓰지 않는다.
# - 8000: 대시보드 자기 스캔 방지 (대시보드 본인을 점검 대상으로 등록 금지).
# - 22: SSH, 6379: Redis, 5432: PostgreSQL, 3306: MySQL, 27017: MongoDB
#   — HTTP 스캐너가 인프라 서비스 포트를 정찰·자극하는 것을 방지한다.
# 포트를 적지 않은 URL(기본 포트)은 이 검사를 타지 않는다.
BLOCKED_PORTS = {8000, 22, 6379, 5432, 3306, 27017}
# 참고: 모든 httpx.Client는 trust_env=False로 생성한다. 셸에 프록시 환경변수
# (HTTP_PROXY 등)가 있어도 스캐너 트래픽이 프록시를 타지 않게 하기 위해서다.


def internal_metadata_url() -> str:
    """PP-07 피벗 대상인 내부 서비스 URL. Compose 모드에서는 서비스 이름."""
    host = "internal" if COMPOSE_MODE else "127.0.0.1"
    return f"http://{host}:8002/metadata"


def validate_base_url(base_url: str) -> str:
    parsed = urlparse(base_url)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError(f"허용되지 않은 스킴: {parsed.scheme}")
    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_HOSTS:
        raise ValueError(
            f"허용되지 않은 대상: {host} — 로컬 목업(127.0.0.1/localhost)만 점검할 수 있습니다."
        )
    try:
        port = parsed.port
    except ValueError:
        raise ValueError(f"허용되지 않은 포트 표기: {base_url}")
    if port is not None and port in BLOCKED_PORTS:
        raise ValueError(
            f"허용되지 않은 포트: {port} — 대시보드 자기 스캔(8000) 또는 "
            "인프라 서비스 포트(22/6379/5432/3306/27017)는 대상으로 등록할 수 없습니다."
        )
    return base_url.rstrip("/")
