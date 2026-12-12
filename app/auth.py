"""PerimeterProof 인증 — bcrypt 해시 + DB 세션 + 역할 3종.

역할:
- viewer: 읽기만 (GET /api/report, /api/history, /api/state, /api/scans 등)
- operator: viewer + 스캔·발견·검증·승인·에이전트 실행
- admin: 전부 + 계정 관리·대상 관리·감사 로그

초기 비밀번호 변경 강제: must_change_password=1인 계정은
/api/auth/change-password, /api/auth/me, /api/auth/logout 외의
보호 API를 호출하면 403 must_change_password를 받는다.
세션은 서명된 쿠키가 아니라 서버 DB에 저장된 무작위 토큰이다
(탈취 시 서버에서 즉시 폐기 가능). 쿠키는 HttpOnly + SameSite=Lax.
"""
from __future__ import annotations

import bcrypt
from fastapi import Cookie, Depends, HTTPException, Request

from app import settings
from app.store import Store

ROLES = ("admin", "operator", "viewer")
# 역할별 허용 범위: 상위 역할은 하위 권한을 포함한다.
ROLE_LEVEL = {"viewer": 1, "operator": 2, "admin": 3}

_store: Store | None = None


def get_store() -> Store:
    global _store
    if _store is None:
        _store = Store(settings.DB_PATH)
    return _store


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode(), password_hash.encode())
    except (ValueError, TypeError):
        return False


def ensure_admin_account() -> str | None:
    """환경변수로 지정된 초기 관리자를 최초 1회만 만든다.

    반환: 생성된 사용자명, 이미 존재하거나 환경변수가 없으면 None.
    환경변수가 없으면 None을 반환하고 호출자가 안내를 출력한다.
    """
    store = get_store()
    if store.user_count() > 0:
        return None
    if not (settings.ADMIN_USER and settings.ADMIN_PASSWORD):
        return None
    user = store.create_user(settings.ADMIN_USER, hash_password(settings.ADMIN_PASSWORD),
                             "admin", must_change_password=True)
    if user:
        store.record_audit(settings.ADMIN_USER, "admin_created",
                           "환경변수로 초기 관리자 계정 생성 (초기 비밀번호 변경 필요)")
        return settings.ADMIN_USER
    return None


def get_current_user(request: Request,
                     session: str | None = Cookie(default=None, alias=settings.SESSION_COOKIE)) -> dict:
    """세션 쿠키로 현재 사용자를 확인한다. 없거나 만료되면 401."""
    if not session:
        raise HTTPException(status_code=401, detail="로그인이 필요합니다.")
    store = get_store()
    username = store.get_session_user(session)
    if not username:
        raise HTTPException(status_code=401, detail="세션이 만료됐습니다. 다시 로그인하세요.")
    user = store.get_user(username)
    if not user:
        raise HTTPException(status_code=401, detail="계정을 찾을 수 없습니다.")
    if user["must_change_password"]:
        allowed = {"/api/auth/change-password", "/api/auth/me", "/api/auth/logout"}
        if request.url.path not in allowed:
            raise HTTPException(status_code=403,
                                detail="초기 비밀번호를 먼저 변경해야 합니다.",
                                headers={"X-Auth-Required": "change-password"})
    return {"username": user["username"], "role": user["role"],
            "must_change_password": bool(user["must_change_password"])}


def require_role(*roles: str):
    """지정한 역할 중 하나 이상이어야 한다 (admin은 항상 포함)."""
    def _dep(user: dict = Depends(get_current_user)) -> dict:
        if user["role"] == "admin" or user["role"] in roles:
            return user
        raise HTTPException(status_code=403, detail=f"이 작업에는 {', '.join(roles)} 역할이 필요합니다.")
    return _dep


def require_level(level: int):
    """역할 수준(1=viewer, 2=operator, 3=admin) 이상이어야 한다."""
    def _dep(user: dict = Depends(get_current_user)) -> dict:
        if ROLE_LEVEL.get(user["role"], 0) >= level:
            return user
        raise HTTPException(status_code=403, detail="권한이 부족합니다.")
    return _dep


# 자주 쓰는 의존성
require_viewer = require_level(1)      # 로그인한 모든 사용자
require_operator = require_level(2)    # operator + admin
require_admin = require_level(3)       # admin만
