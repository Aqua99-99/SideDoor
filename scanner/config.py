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

COMPOSE_MODE = os.environ.get("PERIMETERPROOF_COMPOSE") == "1"
COMPOSE_SERVICES = {"recruiter", "ods", "partner", "internal"}
ALLOWED_HOSTS = {"127.0.0.1", "localhost", "::1"}
if COMPOSE_MODE:
    ALLOWED_HOSTS = ALLOWED_HOSTS | COMPOSE_SERVICES
ADMIN_TOKEN = "perimeterproof-local"  # 로컬 실습 전용
RULESET_VERSION = "PP-2.0"  # PP-01~PP-10 전종 (10종) + 진짜 재현 + AI 에이전트 + 멀티 시스템/클라우드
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
    return base_url.rstrip("/")
