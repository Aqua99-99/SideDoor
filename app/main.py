"""사이드도어(SideDoor) 대시보드 백엔드 (FastAPI, 127.0.0.1:8000).

- 발견 / 점검 / 검증 / 보고서 API를 제공한다.
- 검증·모드 전환은 사람 승인(approved=true)이 있어야 실행된다.
- 대상은 로컬 목업(127.0.0.1/localhost)으로만 제한된다.
- v3.0 A단계: SQLite 영속 저장소(app/store.py) + 로그인·역할 인증
  (app/auth.py). 스캔 이력은 DB에 남고, 감사 로그를 기록한다.
  읽기 API는 로그인한 모든 역할(viewer 이상), 스캔·검증·승인은
  operator 이상, 계정 관리는 admin만 쓸 수 있다.
"""
from __future__ import annotations

import io
import json
import sys
import os
import time
import zipfile
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, PlainTextResponse
from pydantic import BaseModel

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app import settings  # noqa: E402
from app.auth import (  # noqa: E402
    ensure_admin_account, get_current_user, get_store, hash_password,
    require_admin, require_operator, require_viewer, verify_password,
)
from app.notify import notify_critical_findings  # noqa: E402
from app.scheduler import Scheduler  # noqa: E402
from scanner.checks import run_checks  # noqa: E402
from scanner.profile import ProfileError, default_profile, resolve_profile  # noqa: E402
from scanner.config import RULESET_VERSION, validate_base_url  # noqa: E402
from scanner.custom_rules import (  # noqa: E402
    delete_rule, load_rules, run_custom_rules, save_rule,
)
from scanner.discovery import discover  # noqa: E402
from scanner.eval_export import build_eval_csv, build_eval_export  # noqa: E402
from scanner.unregistered import classify_assets  # noqa: E402
from scanner.lifecycle import (  # noqa: E402
    can_transition, sync_from_scan, sync_from_verify,
)
from scanner.multisystem import discover_all, scan_all, verify_all  # noqa: E402
from scanner.pdf_report import build_pdf_report  # noqa: E402
from scanner.report import build_report  # noqa: E402
from scanner.risk import score_all  # noqa: E402
from scanner.verify import _set_mode, verify  # noqa: E402
from scanner.verifier import summarize_verification, verify_findings  # noqa: E402
from agent.executor import run_plan  # noqa: E402
from agent.planner import build_plan  # noqa: E402
from cloud.correlate import correlate as correlate_cloud  # noqa: E402
from cloud.synth import write_logs as write_cloud_logs  # noqa: E402
from scanner.history import history_overview, save_snapshot  # noqa: E402
from scanner.remediation import get_all as get_remediation_all  # noqa: E402
from app.routers_engines import router as engines_router  # noqa: E402
from app.routers_core import router as core_router  # noqa: E402


def _run_scheduled_scan(target_name: str, base_url: str) -> int:
    """예약 스캔 콜백: 단일 대상 발견+점검 → DB 이력 + lifecycle + 웹훅 알림."""
    store = get_store()
    assets = discover(base_url)
    findings = score_all(run_checks(default_profile(base_url)))
    for f in findings:
        f["system"] = target_name
    scan_id = store.record_scan("scheduled", base_url, assets, findings,
                                created_by="scheduler", system=target_name)
    sync_from_scan(store, scan_id, findings)
    notify_critical_findings(store, scan_id, base_url, findings)
    save_snapshot("scheduled", assets, findings)
    return scan_id


SCHEDULER = Scheduler(get_store(), tick_seconds=settings.SCHEDULER_TICK_SECONDS,
                      scan_fn=_run_scheduled_scan)


@asynccontextmanager
async def lifespan(app: FastAPI):
    store = get_store()
    created = ensure_admin_account()
    if created:
        print(f"[perimeterproof] 초기 관리자 계정 '{created}' 생성됨 — 첫 로그인 시 비밀번호 변경이 강제됩니다.")
    elif store.user_count() == 0:
        print("[perimeterproof] 관리자 계정이 없습니다. SIDEDOOR_ADMIN_USER / "
              "SIDEDOOR_ADMIN_PASSWORD 환경변수를 지정하고 다시 시작하세요 "
              "(또는 .env 파일을 만드세요. .env.example 참고).")
    # H-14: 데모 대상 시드는 app/store.py의 Store._init()이 신규 DB에
    # INSERT OR IGNORE로 자동 수행한다(COMPOSE_MODE 대응). main.py는
    # 시드 로직을 두지 않는다.
    # L-2: SECRET_KEY 데드 설정은 settings.py에서 제거됐다. 세션은 DB 저장
    # 무작위 토큰이라 키가 없어도 재시작 시 세션이 무효화되지 않는다.
    # B단계: 웹훅 URL 환경변수가 있으면 DB 설정의 초기값으로 쓴다 (DB가 기준).
    if settings.WEBHOOK_URL and not store.get_setting("webhook_url"):
        store.set_setting("webhook_url", settings.WEBHOOK_URL)
    # B단계: 예약 스케줄러 기동 — 예약은 DB에 있어 서버 기동 시 그대로 복원된다.
    SCHEDULER.start()
    print(f"[perimeterproof] 예약 스케줄러 기동 (tick {settings.SCHEDULER_TICK_SECONDS}초),"
          f" 예약 {len(store.list_schedules())}건 복원됨.")
    yield
    SCHEDULER.stop()


app = FastAPI(title="SideDoor", version=settings.APP_VERSION, lifespan=lifespan)
# 외부 엔진(Nuclei 호환 러너) 라우터 연결
app.include_router(engines_router)
# P2 핵심 기능(사고 재현·인가 지도·패치 증명서) 라우터 연결
app.include_router(core_router)
BASE_URL = settings.BASE_URL
STATE: dict = {"assets": [], "findings": [], "verify": None, "report_path": None,
               "agent_plan": None, "agent_run": None,
               "multi_assets": None, "multi_findings": None, "multi_verify": None,
               "cloud": None, "history": None,
               "unregistered": None, "multi_unregistered": None,
               "evidence_package": None,
               # 목업 모드: POST /api/mode가 쓴다. "patched"|"vulnerable"|None(미확인).
               # 프론트는 /api/state의 mode(문자열) 또는 patched(불리언)를 본다.
               "mode": None, "patched": None}


class BaseUrlIn(BaseModel):
    base_url: str = BASE_URL
    # 타겟 프로파일 이름(profiles/<name>.yaml). 없으면 기본 프로파일
    # (SIDEDOOR_PROFILE, 기본 sidedoor-mock)에 base_url만 교체한다.
    profile: str | None = None


class ApproveIn(BaseModel):
    approved: bool = False


class ModeIn(BaseModel):
    patched: bool
    approved: bool = False


class LoginIn(BaseModel):
    username: str
    password: str


class ChangePasswordIn(BaseModel):
    current_password: str
    new_password: str


class CreateUserIn(BaseModel):
    username: str
    password: str
    role: str = "viewer"


class UpdateUserIn(BaseModel):
    role: str | None = None
    password: str | None = None
    must_change_password: bool | None = None


class TargetIn(BaseModel):
    name: str
    base_url: str
    system: str = ""
    owner: str = ""
    type: str = ""
    description: str = ""
    # 피벗 #1: 자산 중요도 분류(상/중/하/핵심/일반) + 최종 확인일(목록 최신화일)
    criticality: str = ""
    last_verified_at: str = ""


class TargetPatchIn(BaseModel):
    base_url: str | None = None
    system: str | None = None
    owner: str | None = None
    type: str | None = None
    description: str | None = None
    criticality: str | None = None
    last_verified_at: str | None = None
    enabled: bool | None = None


class ScheduleIn(BaseModel):
    target_name: str
    frequency: str
    next_run_at: str | None = None


class SchedulePatchIn(BaseModel):
    frequency: str | None = None
    enabled: bool | None = None
    next_run_at: str | None = None


class SettingsPatchIn(BaseModel):
    webhook_url: str | None = None
    email_enabled: bool | None = None
    smtp_host: str | None = None
    smtp_port: str | None = None
    smtp_user: str | None = None
    email_from: str | None = None
    email_to: str | None = None  # P2: 심각 finding 알림 메일 수신자


class FindingPatchIn(BaseModel):
    status: str | None = None
    assignee: str | None = None
    sla_due: str | None = None


class CustomRuleIn(BaseModel):
    id: str
    yaml: str


def _audit(user: dict, action: str, detail: str = "") -> None:
    get_store().record_audit(user.get("username", ""), action, detail)


def _validate_limit(limit: int) -> None:
    """P2 T-07: limit 경계값 검증 — 1 미만이면 400.

    SQLite LIMIT -1은 전체 반환, LIMIT 0은 빈 반환이라, 경계값을
    검증하지 않으면 호출자가 의도와 다른 결과를 조용히 받는다.
    대시보드는 limit=20/50만 쓰므로 기존 호출에는 영향이 없다.
    """
    if limit < 1:
        raise HTTPException(status_code=400, detail="limit은 1 이상이어야 합니다.")


def _resolve_request_profile(profile_name: str | None, base_url: str):
    """요청의 profile 이름을 타겟 프로파일로 해석한다.

    이름만 받는다(경로 구분자 거부 — scanner/profile.load_profile).
    잘못된 이름·스키마 오류는 400이다.
    """
    try:
        return resolve_profile(profile_name, base_url=base_url)
    except ProfileError as e:
        raise HTTPException(status_code=400, detail=str(e))


def _enabled_target_names() -> list[str]:
    """활성화된 대상 이름 목록 (멀티 스캔 필터용)."""
    return [t["name"] for t in get_store().list_targets(enabled_only=True)]


def _require_allowed_target(base_url: str) -> dict:
    """B단계 스캔 허용목록: 로컬 호스트 검증 + DB 등록 + 활성화 확인.

    등록되지 않은 URL은 403, 비활성화된 대상도 403, 로컬이 아닌 호스트는 400이다.
    """
    try:
        base = validate_base_url(base_url)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    target = get_store().get_target_by_url(base)
    if not target:
        raise HTTPException(
            status_code=403,
            detail="승인되지 않은 대상입니다. /api/targets에 먼저 등록하세요.")
    if not target.get("enabled"):
        raise HTTPException(status_code=403,
                            detail=f"대상 '{target['name']}'이(가) 비활성화됐습니다.")
    return target


class TheaterIn(BaseModel):
    approved: bool = False
    target: str = "recruiter"


# ---------------------------------------------------------------- L-1 세션 쿠키 Secure 플래그
# SIDEDOOR_COOKIE_SECURE=1일 때만 Secure를 켠다. 기본 off:
# 로컬 HTTP 환경에서는 Secure를 켜면 쿠키가 동작하지 않는다.
# settings.py를 거치지 않고 main.py 안에서 os.environ으로 직접 읽는다.
# 새 이름 우선, 없으면 옛 이름(PERIMETERPROOF_COOKIE_SECURE) 호환 폴백.
_COOKIE_SECURE = (
    os.environ.get("SIDEDOOR_COOKIE_SECURE")
    or os.environ.get("PERIMETERPROOF_COOKIE_SECURE", "0")
) == "1"


# ---------------------------------------------------------------- H-02 로그인 속도 제한
# 프로세스 내 메모리로 (사용자명, 클라이언트 IP)별 연속 실패 횟수를 추적한다.
# 한계: 단일 워커 전제. dict가 프로세스 안에 있어 멀티 워커/멀티 프로세스
# 환경에서는 워커마다 카운터가 따로 돌아 잠금이 공유되지 않는다.
# uvicorn 단일 워커(run.sh·docker-compose 기본 구성)에서는 동작한다.
_LOGIN_MAX_FAILURES = 5  # 연속 실패 임계값 (E2E는 틀린 비밀번호 로그인을 1회만 한다)
try:
    # 새 이름 우선, 없으면 옛 이름(PERIMETERPROOF_LOGIN_LOCKOUT_SECONDS) 호환 폴백.
    _LOGIN_LOCKOUT_SECONDS = max(
        1, int(os.environ.get("SIDEDOOR_LOGIN_LOCKOUT_SECONDS")
               or os.environ.get("PERIMETERPROOF_LOGIN_LOCKOUT_SECONDS", "900")
               or 900))
except ValueError:
    _LOGIN_LOCKOUT_SECONDS = 900
_LOGIN_FAILURES: dict[tuple[str, str], dict] = {}


def _login_failure_key(username: str, request: Request) -> tuple[str, str]:
    ip = request.client.host if request.client else "unknown"
    return (username, ip)


def _check_login_lockout(key: tuple[str, str]) -> int:
    """잠금 중이면 남은 잠금 시간(초)을, 아니면 0을 반환한다."""
    entry = _LOGIN_FAILURES.get(key)
    if not entry or not entry.get("locked_until"):
        return 0
    remaining = entry["locked_until"] - time.monotonic()
    if remaining <= 0:
        _LOGIN_FAILURES.pop(key, None)
        return 0
    return int(remaining) + 1


def _record_login_failure(key: tuple[str, str]) -> int:
    """연속 실패 횟수를 1 올리고 현재 횟수를 반환한다. 임계값 도달 시 잠금을 건다."""
    entry = _LOGIN_FAILURES.setdefault(key, {"failures": 0, "locked_until": 0.0})
    entry["failures"] += 1
    if entry["failures"] >= _LOGIN_MAX_FAILURES:
        entry["locked_until"] = time.monotonic() + _LOGIN_LOCKOUT_SECONDS
    return entry["failures"]


# ---------------------------------------------------------------- M-4 비밀번호 정책
def _validate_new_password(new_password: str,
                           current_password: str | None = None) -> None:
    """새 비밀번호 정책 검증. 위반 시 400을 낸다.

    규칙: 최소 12자, 최대 72바이트(bcrypt가 72바이트를 초과하면 조용히
    자르므로 초과분은 무시돼 서로 다른 비밀번호가 같아진다),
    대문자·소문자·숫자·특수문자 중 3종 이상 포함.
    특수문자는 영숫자 외의 문자(하이픈 등 포함)다.
    변경 시 현재 비밀번호와 동일하면 거부한다(current_password를 줄 때만 검사).
    """
    if len(new_password) < 12:
        raise HTTPException(status_code=400,
                            detail="새 비밀번호는 12자 이상이어야 합니다.")
    if len(new_password.encode("utf-8")) > 72:
        raise HTTPException(
            status_code=400,
            detail="새 비밀번호는 72바이트를 초과할 수 없습니다 (bcrypt 제한).")
    has_upper = any("A" <= c <= "Z" for c in new_password)
    has_lower = any("a" <= c <= "z" for c in new_password)
    has_digit = any("0" <= c <= "9" for c in new_password)
    has_special = any(not c.isalnum() for c in new_password)
    if sum((has_upper, has_lower, has_digit, has_special)) < 3:
        raise HTTPException(
            status_code=400,
            detail="새 비밀번호는 대문자·소문자·숫자·특수문자 중 3종 이상을 "
                   "포함해야 합니다.")
    if current_password is not None and new_password == current_password:
        raise HTTPException(status_code=400,
                            detail="새 비밀번호는 현재 비밀번호와 달라야 합니다.")


# ---------------------------------------------------------------- B-01 예약 시각 정규화
def _normalize_next_run_at(value: str) -> str:
    """next_run_at을 UTC '+00:00' ISO 형식으로 정규화한다 (B-01).

    app/store.py의 normalize_next_run_at(value: str) -> str를 호출한다
    (다른 작업자가 store.py에 추가하는 계약 함수). 파싱 실패 시
    ValueError를 낸다. 함수 수준 import라 store.py에 함수가 아직 없어도
    앱 기동에는 영향이 없고, 예약 생성·수정 호출 시에만 실패한다.
    """
    from app.store import normalize_next_run_at
    return normalize_next_run_at(value)


# ---------------------------------------------------------------- 인증
@app.post("/api/auth/login")
def api_login(body: LoginIn, request: Request, response: Response):
    store = get_store()
    key = _login_failure_key(body.username, request)
    remaining = _check_login_lockout(key)
    if remaining:
        store.record_audit(body.username, "login_blocked",
                           f"로그인 잠금 중 (남은 {remaining}초)")
        raise HTTPException(status_code=429, detail="로그인 시도가 너무 많습니다. "
                            f"{remaining}초 후에 다시 시도하세요.",
                            headers={"Retry-After": str(remaining)})
    user = store.get_user(body.username)
    if not user or not verify_password(body.password, user["password_hash"]):
        failures = _record_login_failure(key)
        detail = f"로그인 실패 (자격 증명 불일치, {failures}회 연속 실패)"
        if failures >= _LOGIN_MAX_FAILURES:
            detail += f" — {_LOGIN_LOCKOUT_SECONDS}초간 잠금"
        store.record_audit(body.username, "login_failed", detail)
        raise HTTPException(status_code=401, detail="사용자명 또는 비밀번호가 올바르지 않습니다.")
    _LOGIN_FAILURES.pop(key, None)
    # M-5: 단일 세션 정책 — 로그인 성공 시 같은 사용자의 기존 세션을
    # 모두 무효화한다. 탈취된 이전 토큰이 TTL까지 살아 있는 것을 막는다.
    # (비밀번호 변경·재설정 시에는 이미 무효화하고 있다.)
    store.delete_user_sessions(user["username"])
    token = store.create_session(user["username"], settings.SESSION_TTL_HOURS)
    response.set_cookie(settings.SESSION_COOKIE, token, httponly=True,
                        samesite="lax", path="/", secure=_COOKIE_SECURE,
                        max_age=settings.SESSION_TTL_HOURS * 3600)
    store.record_audit(user["username"], "login", "로그인 (기존 세션 무효화)")
    return {"username": user["username"], "role": user["role"],
            "must_change_password": bool(user["must_change_password"])}


@app.post("/api/auth/logout")
def api_logout(response: Response, request: Request,
               user: dict = Depends(get_current_user)):
    token = request.cookies.get(settings.SESSION_COOKIE)
    if token:
        get_store().delete_session(token)
    response.delete_cookie(settings.SESSION_COOKIE, path="/")
    get_store().record_audit(user["username"], "logout", "로그아웃")
    return {"ok": True}


@app.get("/api/auth/me")
def api_me(user: dict = Depends(get_current_user)):
    return user


@app.post("/api/auth/change-password")
def api_change_password(body: ChangePasswordIn, user: dict = Depends(get_current_user)):
    store = get_store()
    db_user = store.get_user(user["username"])
    if not db_user or not verify_password(body.current_password, db_user["password_hash"]):
        raise HTTPException(status_code=401, detail="현재 비밀번호가 올바르지 않습니다.")
    _validate_new_password(body.new_password, current_password=body.current_password)
    store.update_user(user["username"], password_hash=hash_password(body.new_password),
                      must_change_password=False)
    store.delete_user_sessions(user["username"])
    store.record_audit(user["username"], "change_password", "비밀번호 변경 (세션 초기화)")
    return {"ok": True, "detail": "비밀번호를 변경했습니다. 다시 로그인하세요."}


@app.get("/api/auth/users")
def api_list_users(user: dict = Depends(require_admin)):
    return {"users": get_store().list_users()}


@app.post("/api/auth/users")
def api_create_user(body: CreateUserIn, user: dict = Depends(require_admin)):
    if body.role not in ("admin", "operator", "viewer"):
        raise HTTPException(status_code=400, detail="role은 admin/operator/viewer 중 하나여야 합니다.")
    _validate_new_password(body.password)
    created = get_store().create_user(body.username, hash_password(body.password),
                                      body.role, must_change_password=True)
    if not created:
        raise HTTPException(status_code=409, detail="이미 존재하는 사용자명입니다.")
    _audit(user, "user_created", f"{body.username} ({body.role})")
    return {"ok": True, "username": body.username, "role": body.role,
            "must_change_password": True}


@app.patch("/api/auth/users/{username}")
def api_update_user(username: str, body: UpdateUserIn, user: dict = Depends(require_admin)):
    store = get_store()
    if not store.get_user(username):
        raise HTTPException(status_code=404, detail="계정을 찾을 수 없습니다.")
    if body.role is not None and body.role not in ("admin", "operator", "viewer"):
        raise HTTPException(status_code=400, detail="role은 admin/operator/viewer 중 하나여야 합니다.")
    # L-4: 마지막 admin의 자기 강등 방지. 자기 역할을 admin이 아닌 것으로
    # 바꿀 때 admin이 1명도 남지 않으면 400으로 거부한다. 다른 admin이
    # 있으면 강등을 허용한다. (자기 삭제는 api_delete_user에서 이미 차단.)
    if (body.role is not None and body.role != "admin"
            and username == user["username"]):
        current = store.get_user(username)
        if current and current["role"] == "admin":
            admin_count = sum(1 for u in store.list_users()
                              if u["role"] == "admin")
            if admin_count <= 1:
                raise HTTPException(
                    status_code=400,
                    detail="마지막 관리자 계정은 역할을 강등할 수 없습니다. "
                           "다른 관리자를 먼저 지정하세요.")
    if body.password is not None:
        _validate_new_password(body.password)
    store.update_user(username,
                      password_hash=hash_password(body.password) if body.password else None,
                      role=body.role, must_change_password=body.must_change_password)
    if body.password:
        store.delete_user_sessions(username)
    _audit(user, "user_updated", f"{username} role={body.role}")
    return {"ok": True, "username": username}


@app.delete("/api/auth/users/{username}")
def api_delete_user(username: str, user: dict = Depends(require_admin)):
    if username == user["username"]:
        raise HTTPException(status_code=400, detail="자기 계정은 삭제할 수 없습니다.")
    if not get_store().delete_user(username):
        raise HTTPException(status_code=404, detail="계정을 찾을 수 없습니다.")
    _audit(user, "user_deleted", username)
    return {"ok": True}


# ---------------------------------------------------------------- 대상·이력·감사
@app.get("/api/targets")
def api_list_targets(user: dict = Depends(require_viewer)):
    return {"targets": get_store().list_targets()}


@app.post("/api/targets")
def api_add_target(body: TargetIn, user: dict = Depends(require_operator)):
    if not body.name.strip():
        raise HTTPException(status_code=400, detail="대상 이름이 필요합니다.")
    try:
        validate_base_url(body.base_url)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if body.last_verified_at:
        try:
            datetime.fromisoformat(body.last_verified_at)
        except ValueError:
            raise HTTPException(status_code=400, detail="last_verified_at은 ISO 8601 형식이어야 합니다.")
    store = get_store()
    if store.get_target(body.name):
        raise HTTPException(status_code=409, detail="이미 존재하는 대상 이름입니다.")
    if store.get_target_by_url(body.base_url.rstrip("/")):
        raise HTTPException(status_code=409, detail="이미 등록된 URL입니다.")
    try:
        target = store.create_target(body.name, body.base_url.rstrip("/"),
                                     body.system or body.name, body.owner,
                                     body.type, body.description,
                                     criticality=body.criticality,
                                     last_verified_at=body.last_verified_at)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    _audit(user, "target_created",
           f"{body.name} {body.base_url} owner={body.owner} type={body.type} "
           f"criticality={body.criticality}")
    return {"target": target}


@app.patch("/api/targets/{name}")
def api_update_target(name: str, body: TargetPatchIn, user: dict = Depends(require_operator)):
    store = get_store()
    if not store.get_target(name):
        raise HTTPException(status_code=404, detail="대상을 찾을 수 없습니다.")
    if body.base_url is not None:
        try:
            validate_base_url(body.base_url)
        except ValueError as e:
            raise HTTPException(status_code=400, detail=str(e))
    if body.last_verified_at is not None and body.last_verified_at:
        try:
            datetime.fromisoformat(body.last_verified_at)
        except ValueError:
            raise HTTPException(status_code=400, detail="last_verified_at은 ISO 8601 형식이어야 합니다.")
    try:
        target = store.update_target(
            name, base_url=body.base_url.rstrip("/") if body.base_url else None,
            system=body.system, owner=body.owner, type_=body.type,
            description=body.description, criticality=body.criticality,
            last_verified_at=body.last_verified_at, enabled=body.enabled)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    _audit(user, "target_updated",
           f"{name} enabled={body.enabled} owner={body.owner} type={body.type} "
           f"criticality={body.criticality}")
    return {"target": target}


@app.post("/api/targets/{name}/verify")
def api_verify_target(name: str, user: dict = Depends(require_operator)):
    """자산 목록 최신화 확인 (피벗 #1): 최종 확인일을 지금으로 찍는다.

    스캔이 끝났다고 자동으로 찍지 않는다. 사람이 등록 대상 목록을 직접
    확인했다는 표시다 (개정안 제14조 '목록 최신화' 형식).
    """
    store = get_store()
    if not store.get_target(name):
        raise HTTPException(status_code=404, detail="대상을 찾을 수 없습니다.")
    target = store.mark_target_verified(name)
    _audit(user, "target_verified",
           f"{name} 목록 최신화 확인 last_verified_at={target['last_verified_at']}")
    return {"target": target}


@app.get("/api/unregistered-assets")
def api_unregistered_assets(user: dict = Depends(require_viewer)):
    """현재 발견 자산 중 미등재 자산 목록 (피벗 #1).

    스캔을 아직 실행하지 않았으면 빈 목록을 반환한다.
    """
    assets = STATE.get("assets", [])
    result = classify_assets(assets, get_store().list_targets())
    return result


@app.delete("/api/targets/{name}")
def api_delete_target(name: str, user: dict = Depends(require_admin)):
    if not get_store().delete_target(name):
        raise HTTPException(status_code=404, detail="대상을 찾을 수 없습니다.")
    _audit(user, "target_deleted", name)
    return {"ok": True}


# ---------------------------------------------------------------- 예약 스캔·설정·웹훅 (B단계)
@app.get("/api/schedules")
def api_list_schedules(user: dict = Depends(require_viewer)):
    return {"schedules": get_store().list_schedules()}


@app.post("/api/schedules")
def api_create_schedule(body: ScheduleIn, user: dict = Depends(require_operator)):
    if body.frequency not in ("hourly", "daily", "weekly"):
        raise HTTPException(status_code=400,
                            detail="frequency는 hourly/daily/weekly 중 하나여야 합니다.")
    store = get_store()
    target = store.get_target(body.target_name)
    if not target:
        raise HTTPException(status_code=404, detail="대상을 찾을 수 없습니다.")
    if body.next_run_at is not None:
        try:
            body.next_run_at = _normalize_next_run_at(body.next_run_at)
        except ValueError:
            raise HTTPException(status_code=400, detail="next_run_at은 ISO 8601 형식이어야 합니다.")
    sched = store.create_schedule(body.target_name, body.frequency,
                                  created_by=user["username"],
                                  next_run_at=body.next_run_at)
    _audit(user, "schedule_created",
           f"예약 {sched['id']} {body.target_name} {body.frequency}")
    return {"schedule": sched}


@app.patch("/api/schedules/{schedule_id}")
def api_update_schedule(schedule_id: int, body: SchedulePatchIn,
                        user: dict = Depends(require_operator)):
    if body.frequency is not None and body.frequency not in ("hourly", "daily", "weekly"):
        raise HTTPException(status_code=400,
                            detail="frequency는 hourly/daily/weekly 중 하나여야 합니다.")
    if body.next_run_at is not None:
        try:
            body.next_run_at = _normalize_next_run_at(body.next_run_at)
        except ValueError:
            raise HTTPException(status_code=400, detail="next_run_at은 ISO 8601 형식이어야 합니다.")
    sched = get_store().update_schedule(schedule_id, frequency=body.frequency,
                                        enabled=body.enabled,
                                        next_run_at=body.next_run_at)
    if not sched:
        raise HTTPException(status_code=404, detail="예약을 찾을 수 없습니다.")
    _audit(user, "schedule_updated", f"예약 {schedule_id} {body}")
    return {"schedule": sched}


@app.delete("/api/schedules/{schedule_id}")
def api_delete_schedule(schedule_id: int, user: dict = Depends(require_admin)):
    if not get_store().delete_schedule(schedule_id):
        raise HTTPException(status_code=404, detail="예약을 찾을 수 없습니다.")
    _audit(user, "schedule_deleted", f"예약 {schedule_id}")
    return {"ok": True}


@app.post("/api/schedules/{schedule_id}/run")
def api_run_schedule(schedule_id: int, user: dict = Depends(require_operator)):
    store = get_store()
    sched = store.get_schedule(schedule_id)
    if not sched:
        raise HTTPException(status_code=404, detail="예약을 찾을 수 없습니다.")
    result = SCHEDULER.run_now(sched)
    if result.get("status") == "blocked":
        # B-04: 비활성화된 예약의 수동 실행은 403으로 반환한다.
        # run_now 반환값의 http_status(403) 힌트를 그대로 쓴다.
        raise HTTPException(
            status_code=result.get("http_status", 403),
            detail=result.get("reason", "예약 실행이 차단됐습니다."))
    if result.get("status") == "failed":
        raise HTTPException(status_code=500, detail=result.get("reason", "예약 실행 실패"))
    _audit(user, "schedule_manual_run", f"예약 {schedule_id} 수동 실행: {result}")
    return result


@app.get("/api/settings")
def api_get_settings(user: dict = Depends(require_admin)):
    return {"settings": get_store().list_settings(),
            "note": "email_* 항목은 심각 finding 발생 시 메일 알림 설정이다. "
                    "EMAIL_ENABLED=1이고 SMTP_HOST·EMAIL_FROM·EMAIL_TO가 "
                    "모두 설정돼 있을 때만 발송한다."}


@app.patch("/api/settings")
def api_update_settings(body: SettingsPatchIn, user: dict = Depends(require_admin)):
    store = get_store()
    if body.webhook_url is not None:
        if body.webhook_url:
            try:
                validate_base_url(body.webhook_url)
            except ValueError as e:
                raise HTTPException(status_code=400, detail=str(e))
        store.set_setting("webhook_url", body.webhook_url)
    if body.email_enabled is not None:
        store.set_setting("email_enabled", "1" if body.email_enabled else "0")
    for key in ("smtp_host", "smtp_port", "smtp_user", "email_from", "email_to"):
        val = getattr(body, key)
        if val is not None:
            store.set_setting(key, val)
    _audit(user, "settings_updated", "웹훅/이메일 설정 변경")
    return {"settings": store.list_settings()}


@app.get("/api/webhooks/deliveries")
def api_webhook_deliveries(limit: int = 20, user: dict = Depends(require_admin)):
    _validate_limit(limit)
    return {"deliveries": get_store().list_webhook_deliveries(limit)}


# ---------------------------------------------------------------- 발견 lifecycle (B단계)
@app.get("/api/findings")
def api_list_findings(status: str | None = None, severity: str | None = None,
                      assignee: str | None = None, system: str | None = None,
                      user: dict = Depends(require_viewer)):
    return {"findings": get_store().list_finding_cases(
        status=status, severity=severity, assignee=assignee, system=system)}


@app.get("/api/findings/metrics")
def api_finding_metrics(user: dict = Depends(require_viewer)):
    return get_store().finding_metrics()


@app.patch("/api/findings/{case_id}")
def api_update_finding(case_id: int, body: FindingPatchIn,
                       user: dict = Depends(require_operator)):
    store = get_store()
    case = store.get_finding_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="발견 케이스를 찾을 수 없습니다.")
    if body.status is not None and body.status != case["status"]:
        if not can_transition(case["status"], body.status):
            raise HTTPException(
                status_code=400,
                detail=f"상태 전이 불가: {case['status']} → {body.status}")
    if body.sla_due is not None:
        try:
            datetime.fromisoformat(body.sla_due)
        except ValueError:
            raise HTTPException(status_code=400, detail="sla_due는 ISO 8601 형식이어야 합니다.")
    updated = store.update_finding_case(case_id, status=body.status,
                                        assignee=body.assignee,
                                        sla_due=body.sla_due)
    _audit(user, "finding_updated",
           f"케이스 {case_id} {case['rule']}/{case['system']} "
           f"{case['status']} → {body.status} 담당자={body.assignee}")
    return {"finding": updated}


# ---------------------------------------------------------------- 커스텀 룰 (B단계, YAML)
@app.get("/api/custom-rules")
def api_list_custom_rules(user: dict = Depends(require_viewer)):
    return {"rules": load_rules(), "count": len(load_rules())}


@app.post("/api/custom-rules")
def api_create_custom_rule(body: CustomRuleIn, user: dict = Depends(require_operator)):
    try:
        rule = save_rule(body.id, body.yaml)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    _audit(user, "custom_rule_created", f"{body.id} {rule['title']}")
    return {"rule": rule}


@app.delete("/api/custom-rules/{rule_id}")
def api_delete_custom_rule(rule_id: str, user: dict = Depends(require_admin)):
    try:
        deleted = delete_rule(rule_id)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if not deleted:
        raise HTTPException(status_code=404, detail="커스텀 룰을 찾을 수 없습니다.")
    _audit(user, "custom_rule_deleted", rule_id)
    return {"ok": True}


@app.post("/api/custom-rules/run")
def api_run_custom_rules(body: BaseUrlIn, user: dict = Depends(require_operator)):
    target = _require_allowed_target(body.base_url)
    findings = score_all(run_custom_rules(body.base_url))
    _audit(user, "custom_rule_run",
           f"{target['name']} 커스텀 룰 {len(findings)}종 실행, "
           f"취약 {sum(1 for f in findings if f['vulnerable'])}건 (탐지만, 재현 없음)")
    return {"findings": findings,
            "vuln_count": sum(1 for f in findings if f["vulnerable"])}


@app.get("/api/scans")
def api_list_scans(limit: int = 20, user: dict = Depends(require_viewer)):
    _validate_limit(limit)
    return {"scans": get_store().list_scans(limit)}


@app.get("/api/scans/{scan_id}")
def api_get_scan(scan_id: int, user: dict = Depends(require_viewer)):
    scan = get_store().get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="스캔 기록을 찾을 수 없습니다.")
    return scan


@app.get("/api/audit")
def api_audit(limit: int = 50, user: dict = Depends(require_admin)):
    _validate_limit(limit)
    return {"entries": get_store().list_audit(limit)}


@app.get("/api/audit/verify")
def api_audit_verify(user: dict = Depends(require_admin)):
    """감사 로그 해시 체인 위변조 검증 (B단계)."""
    return get_store().verify_audit_chain()


# ---------------------------------------------------------------- 대시보드
@app.get("/")
def index():
    return FileResponse(ROOT / "app" / "static" / "index.html")


@app.get("/api/health")
def health():
    # L-6: 인증 없이 노출되는 상세 정보를 축소한다. 기본 대상 URL(base_url)은
    # 빼고, 상태·버전·룰셋·자산/점검 건수만 남긴다. /api/health를 쓰는 곳은
    # 기동 확인(wait)·docker-compose healthcheck뿐이라 필드 의존성이 없다.
    return {"status": "ok", "version": settings.APP_VERSION,
            "ruleset": RULESET_VERSION,
            "assets": len(STATE["assets"]),
            "findings": len(STATE["findings"])}


@app.post("/api/discover")
def api_discover(body: BaseUrlIn, user: dict = Depends(require_operator)):
    _require_allowed_target(body.base_url)
    try:
        assets = discover(body.base_url)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    STATE["assets"] = assets
    # 피벗 #1: 발견 자산 중 미등재 자산을 구분해 함께 반환한다.
    STATE["unregistered"] = classify_assets(assets, get_store().list_targets())
    STATE["assets"] = (STATE["unregistered"]["registered"]
                       + STATE["unregistered"]["unregistered"])
    return {"assets": assets, "count": len(assets),
            "unregistered": STATE["unregistered"]}


@app.post("/api/scan")
def api_scan(body: BaseUrlIn, user: dict = Depends(require_operator)):
    target = _require_allowed_target(body.base_url)
    profile = _resolve_request_profile(body.profile, body.base_url)
    try:
        findings = score_all(run_checks(profile))
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    for f in findings:
        f["system"] = target["name"]
    # 독립 검증자: 보고 전에 같은 룰을 한 번 더 재실행해 오탐을 걸러낸다.
    # 재점검 실패가 스캔을 망가뜨리지 않게 예외는 verifier 안에서
    # undetermined로 기록된다. 재점검도 같은 프로파일로 실행한다.
    findings = verify_findings(body.base_url, findings, profile=profile)
    for f in findings:
        f["system"] = target["name"]
    verification_summary = summarize_verification(findings)
    STATE["findings"] = findings
    scan_id = get_store().record_scan("single", body.base_url, STATE.get("assets", []),
                                      findings, created_by=user["username"],
                                      system=target["name"])
    sync_from_scan(get_store(), scan_id, findings)
    notify_critical_findings(get_store(), scan_id, body.base_url, findings)
    _audit(user, "scan", f"single {body.base_url} 취약 "
           f"{sum(1 for f in findings if f['vulnerable'])}건 (scan_id={scan_id})")
    # 점검 이력: 이번 점검을 스냅샷으로 남긴다 (이전 실행과 추세 비교용).
    save_snapshot("single", STATE.get("assets", []), findings)
    STATE["history"] = history_overview()
    return {"findings": findings,
            "vuln_count": sum(1 for f in findings if f["vulnerable"]),
            "verification": verification_summary,
            "scan_id": scan_id}


@app.post("/api/verify")
def api_verify(body: ApproveIn, user: dict = Depends(require_operator)):
    if not body.approved:
        raise HTTPException(status_code=400, detail="검증은 사람 승인이 필요합니다. approved=true로 보내세요.")
    result = verify(BASE_URL)
    # verify()는 패치 모드 점검 뒤 항상 취약 모드로 복원하므로 STATE 모드도
    # 취약 모드로 맞춘다 (안 그러면 /api/mode로 바꾼 패치 모드 표시가 남는다).
    STATE["mode"] = "vulnerable"
    STATE["patched"] = False
    # 검증 전후 점검을 스캔 이력에 기록한다 — 증적 패키지 "패치 전/후 스캔 #"
    # 이 실제 스캔 ID를 가리키게 하기 위해서다. verify 흐름이 스캔을 기록하지
    # 않으면 증적 패키지는 스캔 ID를 None으로만 보여줄 수밖에 없었다.
    _store = get_store()
    _assets = STATE.get("assets", [])
    before_scan_id = _store.record_scan("verify-before", BASE_URL, _assets,
                                        result["before"], created_by=user["username"],
                                        system="recruiter")
    after_scan_id = _store.record_scan("verify-after", BASE_URL, _assets,
                                       result["after"], created_by=user["username"],
                                       system="recruiter")
    STATE["verify"] = {k: v for k, v in result.items() if k in
                       ("before_vuln", "after_vuln", "before_pp01_status",
                        "patched_pp01_status", "conclusion")}
    STATE["verify"]["before_scan_id"] = before_scan_id
    STATE["verify"]["after_scan_id"] = after_scan_id
    # 대시보드는 현재(패치 후) 상태를, 보고서는 점검 당시(패치 전) 발견을 보여준다.
    STATE["scan_findings"] = result["before"]
    STATE["findings"] = result["after"]
    # B단계: 검증 결과를 lifecycle과 연결한다 (해결 → 재스캔 검증 / 조치 중).
    sync_from_verify(get_store(), result["before"], result["after"])
    _audit(user, "verify", f"패치 전후 검증 {result['before_vuln']} -> {result['after_vuln']}건")
    return STATE["verify"]


@app.post("/api/mode")
def api_mode(body: ModeIn, user: dict = Depends(require_operator)):
    if not body.approved:
        raise HTTPException(status_code=400, detail="모드 전환은 사람 승인이 필요합니다.")
    import httpx
    from scanner.config import ADMIN_TOKEN
    with httpx.Client(timeout=5, trust_env=False) as client:
        r = client.post(f"{BASE_URL}/admin/mode", json={"patched": body.patched},
                        headers={"X-Admin-Token": ADMIN_TOKEN})
        r.raise_for_status()
    # 모드를 STATE에도 기록한다 — 그래야 /api/state가 현재 모드를 돌려주고
    # 대시보드 필·사고 카드 판결 스트립·스캔 뷰 모드 카드가 "알 수 없음"에서
    # 벗어난다. 목업 동작 자체는 위 /admin/mode 호출이 그대로 담당한다.
    STATE["mode"] = "patched" if body.patched else "vulnerable"
    STATE["patched"] = body.patched
    _audit(user, "mode_change", f"patched={body.patched}")
    return {"patched": body.patched, "mode": STATE["mode"]}


@app.get("/api/report", response_class=PlainTextResponse)
def api_report(user: dict = Depends(require_viewer)):
    # 보고서 본문은 점검 당시 발견(패치 전)을 기준으로 하고, 검증 섹션에 전후 비교를 싣는다.
    # 멀티 시스템 결과가 있으면 3개 시스템 합산 기준, 없으면 단일 시스템 기준이다.
    multi = STATE.get("multi_findings")
    if multi:
        findings = [f for s in multi["systems"].values() for f in s["findings"]]
    else:
        findings = STATE.get("scan_findings") or STATE["findings"]
    verify = STATE.get("verify")
    mv = STATE.get("multi_verify")
    if mv:
        verify = {
            "before_vuln": mv["total_before"],
            "after_vuln": mv["total_after"],
            "patched_pp01_status": 403,
            "conclusion": "3개 시스템 전체 패치 후 취약 0건이면 검증 성공.",
        }
    md = build_report(BASE_URL, STATE["assets"], findings, verify,
                      cloud=STATE.get("cloud"),
                      targets=get_store().list_targets(),
                      unregistered=classify_assets(
                          STATE["assets"], get_store().list_targets()),
                      audit=get_store().verify_audit_chain())
    outdir = ROOT / "outputs" / "reports"
    outdir.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    path = outdir / f"report-{ts}.md"
    path.write_text(md, encoding="utf-8")
    (outdir / "latest.md").write_text(md, encoding="utf-8")
    STATE["report_path"] = str(path)
    return md


@app.post("/api/discover-all")
def api_discover_all(user: dict = Depends(require_operator)):
    """활성화된 대상 시스템 전체 발견 (비활성화 대상은 제외)."""
    names = _enabled_target_names()
    result = discover_all(names)
    STATE["multi_assets"] = result
    STATE["assets"] = [a for s in result["systems"].values() for a in s["assets"]]
    # 피벗 #1: 시스템별 + 전체 미등재 자산 분류.
    targets = get_store().list_targets()
    per_system = {n: classify_assets(s["assets"], targets)
                  for n, s in result["systems"].items()}
    total_unreg = classify_assets(STATE["assets"], targets)
    STATE["multi_unregistered"] = per_system
    STATE["unregistered"] = total_unreg
    # STATE 자산에는 등재 여부 플래그를 달아 대시보드·보고서가 그대로 쓴다.
    STATE["assets"] = total_unreg["registered"] + total_unreg["unregistered"]
    result["unregistered"] = per_system
    result["unregistered_total"] = total_unreg
    return result


@app.post("/api/scan-all")
def api_scan_all(user: dict = Depends(require_operator)):
    """활성화된 대상 시스템 전체 점검. 시스템 태그가 붙은 findings를 반환한다."""
    names = _enabled_target_names()
    result = scan_all(names)
    STATE["multi_findings"] = result
    STATE["findings"] = [f for s in result["systems"].values() for f in s["findings"]]
    scan_id = get_store().record_scan(
        "multi", BASE_URL, STATE.get("assets", []), STATE["findings"],
        created_by=user["username"])
    result["scan_id"] = scan_id
    sync_from_scan(get_store(), scan_id, STATE["findings"])
    notify_critical_findings(get_store(), scan_id, BASE_URL, STATE["findings"])
    _audit(user, "scan", f"multi {len(names)}개 시스템 취약 {result.get('total_vuln')}건 (scan_id={scan_id})")
    # 점검 이력: 시스템별 룰을 키로 해 멀티 스냅샷을 남긴다.
    # (systems는 {이름: 결과} 형태라 이름은 키에서 가져온다.)
    flat = [dict(f, rule=f"{name}:{f['rule']}")
            for name, s in result["systems"].items() for f in s["findings"]]
    save_snapshot("multi", STATE.get("assets", []), flat)
    STATE["history"] = history_overview()
    return result


@app.get("/api/history")
def api_history(user: dict = Depends(require_viewer)):
    """점검 이력 요약: 스냅샷 목록 + 최신 신규/해결/지속 추세."""
    STATE["history"] = history_overview()
    return STATE["history"]


@app.get("/api/remediation")
def api_remediation(user: dict = Depends(require_viewer)):
    """룰별 조치 가이드: 원인, 조치 단계, 코드 예시, 검증 방법, OWASP 참조."""
    return {"rules": get_remediation_all(), "count": len(get_remediation_all())}


@app.get("/api/export")
def api_export(format: str = "json", user: dict = Depends(require_viewer)):
    """점검 결과를 JSON·CSV·Markdown·PDF·평가기준 형식으로 내보낸다 (B단계: md/pdf 추가).

    PDF는 내장 한글 폰트로 오프라인 생성한다. Markdown은 /api/report와
    같은 본문을 파일 형태로 내린다.
    format=eval / eval-csv: 금융보안원 평가기준 형식(항목·기준·결과·증적).
    869개 항목 전체 매핑이 아니라 PP 룰 10종의 참고 매핑이다.
    """
    from scanner.config import RULESET_VERSION
    # JSON/CSV는 기존 동작 유지: 현재 단일 스캔 상태 기준 (기존 테스트와 호환).
    findings = STATE.get("scan_findings") or STATE.get("findings") or []
    # md/PDF 보고서는 /api/report와 같은 기준: 멀티 결과가 있으면 3개 시스템 합산.
    multi = STATE.get("multi_findings")
    report_findings = findings
    if multi:
        report_findings = [f for s in multi["systems"].values() for f in s["findings"]]
    verify = STATE.get("verify")
    mv = STATE.get("multi_verify")
    if mv:
        verify = {
            "before_vuln": mv["total_before"],
            "after_vuln": mv["total_after"],
            "patched_pp01_status": 403,
            "conclusion": "3개 시스템 전체 패치 후 취약 0건이면 검증 성공.",
        }
    targets = get_store().list_targets()
    unregistered = classify_assets(STATE.get("assets", []), targets)
    audit = get_store().verify_audit_chain()
    if format == "eval":
        # 피벗 #1: 평가기준 형식 JSON 내보내기.
        return build_eval_export(report_findings, verify=verify)
    if format == "eval-csv":
        # 피벗 #1: 평가기준 형식 CSV 내보내기.
        return PlainTextResponse(build_eval_csv(report_findings),
                                 media_type="text/csv",
                                 headers={"Content-Disposition":
                                          "attachment; filename=sidedoor-eval.csv"})
    if format == "sarif":
        # P2: SARIF 2.1.0 증거 내보내기.
        from scanner.sarif import build_sarif_json
        return PlainTextResponse(
            build_sarif_json(report_findings, {"base_url": BASE_URL}),
            media_type="application/json",
            headers={"Content-Disposition":
                     "attachment; filename=sidedoor-findings.sarif"})
    if format == "md":
        md = build_report(BASE_URL, STATE["assets"], report_findings, verify,
                          cloud=STATE.get("cloud"), targets=targets,
                          unregistered=unregistered, audit=audit)
        return PlainTextResponse(md, media_type="text/markdown",
                                 headers={"Content-Disposition":
                                          "attachment; filename=sidedoor-report.md"})
    if format == "pdf":
        try:
            pdf_bytes = build_pdf_report(
                BASE_URL, STATE["assets"], report_findings, verify,
                cloud=STATE.get("cloud"),
                lifecycle=get_store().finding_metrics(),
                targets=targets, unregistered=unregistered, audit=audit)
        except RuntimeError as e:
            raise HTTPException(status_code=500, detail=str(e))
        from fastapi.responses import Response as FastAPIResponse
        return FastAPIResponse(content=pdf_bytes, media_type="application/pdf",
                               headers={"Content-Disposition":
                                        "attachment; filename=sidedoor-report.pdf"})
    payload = {
        "tool": "SideDoor",
        "ruleset": RULESET_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "base_url": BASE_URL,
        "assets": STATE.get("assets", []),
        "assets_count": len(STATE.get("assets", [])),
        "findings": findings,
        "vuln_count": sum(1 for f in findings if f.get("vulnerable")),
        "verify": verify,
        "cloud": STATE.get("cloud"),
        "lifecycle": get_store().finding_metrics(),
        "targets": targets,
        "unregistered_assets": unregistered,
        "note": "합성 데이터 기준 로컬 목업 점검 결과. 실금융망 데이터가 아니다.",
    }
    if format == "csv":
        import csv
        import io
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["rule", "title", "severity", "score", "vulnerable", "status", "evidence"])
        for f in findings:
            w.writerow([f.get("rule", ""), f.get("title", ""), f.get("severity", ""),
                        f.get("score", ""), f.get("vulnerable", ""), f.get("status", ""),
                        f.get("evidence", "")])
        return PlainTextResponse(buf.getvalue(), media_type="text/csv",
                                 headers={"Content-Disposition": "attachment; filename=sidedoor-findings.csv"})
    return payload


@app.post("/api/verify-all")
def api_verify_all(body: ApproveIn, user: dict = Depends(require_operator)):
    """활성화된 대상 시스템 전체 패치 전후 검증. 사람 승인이 필요하다."""
    if not body.approved:
        raise HTTPException(status_code=400, detail="검증은 사람 승인이 필요합니다. approved=true로 보내세요.")
    result = verify_all(_enabled_target_names())
    STATE["multi_verify"] = result
    # verify_all()은 시스템별로 패치 모드 점검 뒤 항상 취약 모드로 복원하므로
    # STATE 모드도 취약 모드로 맞춘다.
    STATE["mode"] = "vulnerable"
    STATE["patched"] = False
    # 전체 검증만 해도 개요 KPI·증적·보고서가 "미검증"/"스캔 없음"이 되지 않게
    # 단일 검증과 같은 모양으로 STATE["verify"]도 채운다. PP-01 상태는
    # recruiter 시스템 값을 대표값으로 쓴다 (3개 목업이 같은 동작이라 값은
    # 같다). 단일 스캔 ID가 없어 before/after scan_id는 None이다.
    _rep = result["systems"].get("recruiter") or next(iter(result["systems"].values()), {})
    STATE["verify"] = {
        "before_vuln": result.get("total_before"),
        "after_vuln": result.get("total_after"),
        "before_pp01_status": _rep.get("before_pp01_status"),
        "patched_pp01_status": _rep.get("patched_pp01_status"),
        "conclusion": "3개 시스템 전체 패치 후 취약 0건이면 검증 성공.",
        "before_scan_id": None,
        "after_scan_id": None,
    }
    # B단계: 검증 결과를 lifecycle과 연결한다 (해결 → 재스캔 검증 / 조치 중).
    before = [dict(f, system=name) for name, s in result["systems"].items()
              for f in s.get("before", [])]
    after = [dict(f, system=name) for name, s in result["systems"].items()
             for f in s.get("after", [])]
    sync_from_verify(get_store(), before, after)
    _audit(user, "verify", f"멀티 전체 검증 {result.get('total_before')} -> {result.get('total_after')}건")
    return result


@app.post("/api/cloud")
def api_cloud(user: dict = Depends(require_operator)):
    """합성 CloudTrail/GuardDuty 로그를 생성하고 점검 결과와 연관짓는다.

    실제 AWS 계정·실제 로그가 아니라 합성 로그 기준이다.
    """
    import json
    info = write_cloud_logs()
    events = json.loads((ROOT / "cloud" / "logs" / "cloudtrail-synth.json").read_text(encoding="utf-8"))
    gd = json.loads((ROOT / "cloud" / "logs" / "guardduty-synth.json").read_text(encoding="utf-8"))
    findings = STATE.get("multi_findings")
    if findings:
        flat = [f for s in findings["systems"].values() for f in s["findings"]]
    else:
        flat = [f for s in scan_all(_enabled_target_names())["systems"].values()
                for f in s["findings"]]
    result = correlate_cloud(flat, events, gd)
    result["logs"] = info
    STATE["cloud"] = result
    return result


@app.get("/api/state")
def api_state(user: dict = Depends(require_viewer)):
    return STATE


@app.post("/api/agent/plan")
def api_agent_plan(body: BaseUrlIn, user: dict = Depends(require_operator)):
    """발견+점검 결과를 보고 AI 공격 체인 계획을 만든다.

    LLM이 설정돼 있으면 LLM이 추론을 쓰고, 없으면 결정적 휴리스틱
    플래너(폴백 표시)로 동작한다.
    """
    try:
        base = validate_base_url(body.base_url)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    _require_allowed_target(body.base_url)
    profile = _resolve_request_profile(body.profile, base)
    assets = discover(base)
    findings = score_all(run_checks(profile))
    # 스캔 엔드포인트와 같은 분류를 적용한다. 생 발견 결과를 그대로 넣으면
    # STATE["assets"]에서 "registered" 플래그가 사라져 대시보드의 등재 열이
    # "-"가 된다 (디자인 적용 중 발견 — 프론트 classifyAssetsClient()가
    # 같은 규칙으로 보완하고 있으나, 근본 수정은 여기서 한다).
    STATE["unregistered"] = classify_assets(assets, get_store().list_targets())
    STATE["assets"] = (STATE["unregistered"]["registered"]
                       + STATE["unregistered"]["unregistered"])
    STATE["findings"] = findings
    plan = build_plan(assets, findings)
    STATE["agent_plan"] = plan
    return plan


@app.post("/api/agent/run")
def api_agent_run(body: ApproveIn, user: dict = Depends(require_operator)):
    """저장된 공격 체인 계획을 가드레일 안에서 실행한다.

    악용 단계는 approved=true일 때만 실행되고, 승인 없으면 blocked로
    기록한다. 대상은 127.0.0.1/localhost로 강제된다.
    """
    plan = STATE.get("agent_plan")
    profile = default_profile(BASE_URL)
    if not plan:
        assets = discover(BASE_URL)
        findings = score_all(run_checks(profile))
        plan = build_plan(assets, findings)
        STATE["agent_plan"] = plan
    result = run_plan(plan, BASE_URL, f"http://127.0.0.1:8000",
                      approved=body.approved, profile=profile)
    STATE["agent_run"] = result
    _audit(user, "agent_run", f"에이전트 실행 executed={result.get('executed')} blocked={result.get('blocked')}")
    return result


# ---------------------------------------------------------------- P2 신규 기능: 타임라인·증적 패키지·라이브 극장
# (대시보드 파트와 테스트 파트가 이 계약대로 프론트·검사를 만든다.)

@app.get("/api/history/timeline")
def api_history_timeline(limit: int = 50, user: dict = Depends(require_viewer)):
    """공격면 타임랩스: 스캔 이력의 시계열 포인트 (started_at 오름차순).

    patch_rate = 해당 스캔의 양호/(양호+취약) 비율을 백분율(0~100)로 반환한다.
    프론트(loadTimeline)는 범례·Y축·"패치 적용" 주석선(>= 100)을 모두 0~100%
    기준으로 그리므로, 0~1 소수로 보내면 주석선이 뜨지 않고 범례가
    "현재 1%"처럼 나온다. 계약: patch_rate는 백분율이다.
    mode 필드는 생략한다: scans 테이블에 mode 컬럼이 없어 스캔 행에서
    모드를 도출할 수 없다 (필요 시 store.py에 scans.mode 컬럼 +
    record_scan(mode) 파라미터 추가가 필요하다 — 코디네이터 참고).
    """
    store = get_store()
    points = []
    for s in reversed(store.list_scans(limit)):
        detail = store.get_scan(s["id"])
        findings = detail["findings"] if detail else []
        total = len(findings)
        vuln = sum(1 for f in findings if f.get("vulnerable"))
        patch_rate = round((total - vuln) / total * 100, 1) if total else 0.0
        points.append({"scan_id": s["id"], "started_at": s["started_at"],
                       "assets": s["assets_count"], "vuln": vuln,
                       "patch_rate": patch_rate})
    # list_scans는 id DESC라 뒤집으면 보통 started_at 오름차순이 되지만,
    # 스케줄러 tick(백그라운드 스레드)과 테스트·API 스캔이 동시에
    # record_scan을 호출하면 started_at 계산 시점과 INSERT 순서가
    # 어긋나 id 순서와 started_at 순서가 뒤집힐 수 있다(간헐적 실패).
    # 계약이 "started_at 오름차순"이므로 여기서 명시적으로 정렬한다.
    # 동시간 스캔은 scan_id 순으로 안정화한다.
    points.sort(key=lambda p: (p["started_at"], p["scan_id"]))
    return {"points": points}


def _evidence_before_after(store) -> tuple[dict, dict]:
    """증적 패키지용 패치 전후 비교.

    1순위: /api/verify 흐름의 최근 before/after (STATE["verify"]).
    verify 흐름은 전후 점검을 스캔 이력에 기록하므로(verify-before/
    verify-after 스캔) 그 스캔 ID·자산 수를 쓴다. 기록이 없는 구버전
    verify 결과면 scan_id는 None이다.
    1순위 분기는 스캔 ID가 있을 때만 탄다: verify-all 합성 verify는
    scan_id가 없어서, 타면 스캔 이력 휴리스틱이 찾아낼 실제 스캔 ID를
    가려버리기 때문이다.
    2순위: verify 기록이 없으면 스캔 이력 휴리스틱 — 최근 취약 스캔
    (vuln_count > 0)을 before, 최근 양호 스캔(vuln_count == 0)을 after로
    쓴다 (assets_count·scan_id는 스캔 행 값 그대로). scans 테이블에
    mode 컬럼이 없어 스캔 행만으로는 취약 모드 스캔과 패치 모드 스캔을
    구분할 수 없기 때문에 휴리스틱에 의존한다.
    3순위: 그래도 빈 쪽이 있으면 multi_verify 합계로 채운다 — 전체 검증
    (verify-all)만 한 경우 이력에 패치 후 스캔이 없어도 전후 취약 건수를
    보여준다. 단일 스캔 ID는 없어 scan_id는 None 그대로 둔다.
    근거가 없으면 None으로 채운다 — 없는 패치 후 스캔을 "0건"으로
    꾸미지 않는다. 프론트는 None을 "스캔 없음"으로 표시한다.
    """
    verify = STATE.get("verify")
    if verify and (verify.get("before_scan_id") is not None
                   or verify.get("after_scan_id") is not None):
        def _from_verify(vuln_key, scan_key):
            sid = verify.get(scan_key)
            assets_n = len(STATE.get("assets", []))
            if sid is not None:
                row = store.get_scan(sid)
                if row:
                    assets_n = int(row.get("assets_count", assets_n))
            return {"vuln": int(verify.get(vuln_key, 0)), "assets": assets_n,
                    "scan_id": (int(sid) if sid is not None else None)}
        return (_from_verify("before_vuln", "before_scan_id"),
                _from_verify("after_vuln", "after_scan_id"))
    before = {"vuln": None, "assets": None, "scan_id": None}
    after = {"vuln": None, "assets": None, "scan_id": None}
    for s in store.list_scans(50):  # id DESC (최신순)
        if s["vuln_count"] > 0 and before["scan_id"] is None:
            before = {"vuln": s["vuln_count"], "assets": s["assets_count"],
                      "scan_id": s["id"]}
        if s["vuln_count"] == 0 and after["scan_id"] is None:
            after = {"vuln": 0, "assets": s["assets_count"], "scan_id": s["id"]}
        if before["scan_id"] is not None and after["scan_id"] is not None:
            break
    mv = STATE.get("multi_verify")
    if mv:
        assets_n = len(STATE.get("assets", []))
        if before["vuln"] is None:
            before = {"vuln": int(mv["total_before"]), "assets": assets_n,
                      "scan_id": None}
        if after["vuln"] is None:
            after = {"vuln": int(mv["total_after"]), "assets": assets_n,
                     "scan_id": None}
    return before, after


def _build_evidence_manifest(store) -> dict:
    """증적 패키지 manifest를 만든다 (POST·download 공용)."""
    now = datetime.now(timezone.utc)
    audit = store.verify_audit_chain()
    before, after = _evidence_before_after(store)
    files = ["evidence.json", "sidedoor-report.pdf"]
    sarif_note = None
    try:
        from scanner.sarif import build_sarif  # noqa: F401
        files.append("findings.sarif")
    except Exception as e:  # noqa: BLE001 — SARIF 모듈 미존재 시 제외
        sarif_note = (f"SARIF 모듈을 가져올 수 없어 findings.sarif를 제외한다: "
                      f"{type(e).__name__}: {e}")
    manifest = {
        "package_id": "ev-" + now.strftime("%Y%m%d-%H%M%S"),
        "created_at": now.isoformat(),
        "audit": {"ok": bool(audit.get("ok")),
                  "total": int(audit.get("total", 0)),
                  "broken_id": audit.get("broken_id")},
        "before": before,
        "after": after,
        "files": files,
        "download_url": "/api/evidence/package/download",
    }
    if sarif_note:
        manifest["sarif_note"] = sarif_note
    return manifest


@app.post("/api/evidence/package")
def api_evidence_package(body: ApproveIn, user: dict = Depends(require_operator)):
    """원클릭 증적 패키지 manifest 생성. 사람 승인(approved=true)이 필요하다."""
    if not body.approved:
        raise HTTPException(status_code=400, detail="증적 패키지 생성은 사람 승인이 필요합니다. approved=true로 보내세요.")
    store = get_store()
    manifest = _build_evidence_manifest(store)
    STATE["evidence_package"] = manifest
    _audit(user, "evidence_package",
           f"증적 패키지 {manifest['package_id']} 생성 "
           f"audit_ok={manifest['audit']['ok']}")
    return manifest


@app.get("/api/evidence/package/download")
def api_evidence_package_download(user: dict = Depends(require_operator)):
    """증적 패키지를 그 자리에서 zip으로 만들어 돌려준다 (디스크 저장 없음).

    zip 안: evidence.json(방금 만든 manifest + 새 audit verify),
    sidedoor-report.pdf(/api/export?format=pdf와 같은 생성 함수),
    findings.sarif(scanner.sarif.build_sarif — 모듈이 없으면 제외하고
    evidence.json에 이유를 적는다. 예외를 내지 않는다).
    """
    store = get_store()
    manifest = STATE.get("evidence_package") or _build_evidence_manifest(store)
    fresh_audit = store.verify_audit_chain()
    evidence = dict(manifest)
    evidence["audit"] = {"ok": bool(fresh_audit.get("ok")),
                         "total": int(fresh_audit.get("total", 0)),
                         "broken_id": fresh_audit.get("broken_id")}
    evidence["downloaded_at"] = datetime.now(timezone.utc).isoformat()
    findings = STATE.get("scan_findings") or STATE.get("findings") or []
    targets = store.list_targets()
    assets = STATE.get("assets", [])
    sarif_obj = None
    try:
        from scanner.sarif import build_sarif
        sarif_obj = build_sarif(
            findings,
            {"tool": "SideDoor", "package_id": manifest["package_id"]})
    except Exception as e:  # noqa: BLE001 — SARIF 없이 zip을 만든다
        evidence["sarif_note"] = (f"SARIF 생성 불가로 findings.sarif를 제외한다: "
                                  f"{type(e).__name__}: {e}")
        evidence["files"] = [f for f in evidence.get("files", [])
                             if f != "findings.sarif"]
    try:
        pdf_bytes = build_pdf_report(
            BASE_URL, assets, findings, verify=STATE.get("verify"),
            cloud=STATE.get("cloud"), lifecycle=store.finding_metrics(),
            targets=targets,
            unregistered=classify_assets(assets, targets),
            audit=fresh_audit)
    except RuntimeError as e:
        raise HTTPException(status_code=500, detail=str(e))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("evidence.json",
                   json.dumps(evidence, ensure_ascii=False, indent=2))
        z.writestr("sidedoor-report.pdf", pdf_bytes)
        if sarif_obj is not None:
            z.writestr("findings.sarif",
                       json.dumps(sarif_obj, ensure_ascii=False, indent=2))
    ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    from fastapi.responses import Response as FastAPIResponse
    return FastAPIResponse(
        content=buf.getvalue(), media_type="application/zip",
        headers={"Content-Disposition":
                 f"attachment; filename=sidedoor-evidence-{ts}.zip"})


def _mock_mode(base_url: str) -> bool:
    """목업의 현재 모드를 읽는다 (GET {base}/health의 patched 플래그)."""
    import httpx
    with httpx.Client(timeout=5, trust_env=False) as client:
        r = client.get(f"{base_url}/health")
        r.raise_for_status()
        return bool(r.json().get("patched", False))


def _run_theater_side(base_url: str, mode_label: str) -> dict:
    """한쪽 모드에서 스캔 → 조건부 플랜 → 에이전트 실행(승인됨) 후 요약."""
    profile = default_profile(base_url)
    assets = discover(base_url)
    findings = score_all(run_checks(profile))
    plan = build_plan(assets, findings)
    result = run_plan(plan, base_url, "http://127.0.0.1:8000",
                      approved=True, profile=profile)
    steps = [{"id": s["id"], "name": s["name"], "status": s["status"],
              "evidence": s["evidence"], "reasoning": s["reasoning"],
              "attack": s["attack"]} for s in result["results"]]
    exfil_step = next((s for s in result["results"]
                       if s["id"] == "exfil-check"), None)
    exfil = ("success" if exfil_step
             and "유출 가능 경로 존재" in exfil_step["evidence"]
             else "blocked")
    return {"mode": mode_label, "steps": steps,
            "vuln_count": sum(1 for f in findings if f["vulnerable"]),
            "exfil": exfil}


@app.post("/api/theater/compare")
def api_theater_compare(body: TheaterIn, user: dict = Depends(require_operator)):
    """라이브 공격 극장: 같은 대상을 취약 모드와 패치 모드에서 각각
    6단계 AI 공격 체인으로 실행해 단계별 흔적을 비교한다.

    순서: 원래 모드 저장 → 취약 모드 → 스캔·플랜·실행 →
    패치 모드 → 스캔·플랜·실행 → 원래 모드로 복원 (try/finally 필수).
    모드 전환은 scanner/verify._set_mode를 재사용한다.
    """
    if not body.approved:
        raise HTTPException(status_code=400, detail="극장 비교는 사람 승인이 필요합니다. approved=true로 보내세요.")
    store = get_store()
    target = store.get_target(body.target)
    if not target:
        raise HTTPException(status_code=404, detail="대상을 찾을 수 없습니다.")
    base_url = _require_allowed_target(target["base_url"])["base_url"]
    original_patched = _mock_mode(base_url)
    try:
        _set_mode(base_url, False)  # 취약 모드
        vulnerable = _run_theater_side(base_url, "vulnerable")
        _set_mode(base_url, True)  # 패치 모드
        patched = _run_theater_side(base_url, "patched")
    finally:
        # 원래 모드로 복원 (성공·실패 여부와 무관하게 반드시 실행).
        _set_mode(base_url, original_patched)
    if base_url == BASE_URL:
        # 극장은 원래 모드로 복원하므로 STATE 모드도 원래 값으로 맞춘다
        # (STATE가 아직 None이면 이번에 처음 알게 된 참값이다).
        STATE["mode"] = "patched" if original_patched else "vulnerable"
        STATE["patched"] = original_patched
    _audit(user, "theater_compare",
           f"극장 비교 {body.target} 취약 {vulnerable['vuln_count']}건/"
           f"패치 {patched['vuln_count']}건 exfil "
           f"{vulnerable['exfil']}/{patched['exfil']}")
    return {"target": body.target, "vulnerable": vulnerable,
            "patched": patched}
