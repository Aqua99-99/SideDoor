"""취약한 대출모집인 조회 앱 목업 (SideDoor 실습 대상).

안전 원칙 (기획서 9장 가드레일):
- 127.0.0.1에만 바인딩한다. 외부 네트워크에 노출하지 않는다.
- 데이터는 합성 데이터 100명뿐이다. 실제 개인정보를 절대 다루지 않는다.
- 공격 재현은 이 목업 + 격리 환경 안에서만 수행한다.
- 모드 전환(/admin/mode)은 로컬 전용 토큰으로만 가능하며, 실제 금융망이 아니다.

모드:
- vulnerable (기본): PP-01 인가 누락, PP-02 과도한 응답, PP-03 무인증
  API, PP-09 대량 조회, PP-05 디버그 노출, PP-10 관리자 경로 노출,
  PP-04 업로드 무검증, PP-06 SQLi 입력 검증 누락, PP-07 SSRF 허용,
  PP-11 정적 파일 하드코딩 비밀정보 노출(/static/app.js).
- patched: 인가 검증(타인 조회 403), 최소 필드만 반환, 무인증 401,
  대량 조회 20건 상한, /debug 404, /admin 401, 업로드 허용 확장자만
  허용, 검색은 파라미터 바인딩 SQL, 내부 주소 fetch 400 차단,
  /static/app.js 404(파일 제거).

1단계 진짜 재현 (룰셋 PP-1.2):
- PP-06: 합성 고객 100명을 담은 실제 SQLite DB(mock_app/db.py)에
  진짜 SQL을 실행한다. 취약 모드는 문자열 연결 쿼리라 주입이 실제로
  전체 행을 반환하고, 패치 모드는 파라미터 바인딩이라 0건을 반환한다.
- PP-04: 업로드 파일을 샌드박스 임시 디렉토리에 실제로 저장한다.
  확장자·크기(1MB)를 검증하고, 파일 내용을 실행하지 않으며,
  점검 후 /admin/uploads/cleanup으로 삭제할 수 있다.
- PP-07: 내부 서비스(127.0.0.1:8002, mock_app/internal_service.py)로
  실제 HTTP 요청을 보낸다. 가져올 수 있는 대상은 루프백으로만 제한하고,
  169.254.169.254(클라우드 메타데이터 IP)와 사설 대역은 절대 요청하지
  않는다. 외부 인터넷 요청은 하지 않는다.

멀티 시스템 (3단계): MOCK_SERVICE 환경변수로 서비스 라벨을 바꾼다
(recruiter/ods/partner). 같은 목업 이미지를 포트만 바꿔 3개 시스템으로
띄울 때 쓴다.
"""
from __future__ import annotations

import os
import shutil
import tempfile
import time
from pathlib import Path
from urllib.parse import urlparse

import httpx
from fastapi import FastAPI, File, Header, HTTPException, Request, UploadFile
from fastapi.responses import JSONResponse, PlainTextResponse

from .data import CUSTOMERS, DISPLAY_FIELDS, TOKENS, get_customer, owner_of
from .db import search as db_search
from scanner.config import COMPOSE_MODE

SERVICE_NAME = os.environ.get("MOCK_SERVICE", "recruiter")
app = FastAPI(title=f"Mock {SERVICE_NAME} 조회 앱 (합성 데이터)")
MODE = {"patched": False}
# L-3: 목업 관리자 토큰은 스캐너와 같은 환경변수에서 읽는다.
# 기본값은 기존과 동일("perimeterproof-local")이라 토큰 값 자체는 바뀌지
# 않는다. scanner/config.py가 app.settings.ADMIN_TOKEN으로 같은 환경변수를
# 읽으므로 양쪽이 항상 일치한다.
ADMIN_TOKEN = os.environ.get("PERIMETERPROOF_ADMIN_TOKEN",
                             "perimeterproof-local")  # 로컬 실습 전용, 실제 서비스 토큰이 아님
MAX_PAGE = 20


@app.middleware("http")
async def security_headers(request: Request, call_next):
    # PP-08 패치: 패치 모드에서만 보안 헤더를 설정한다.
    response = await call_next(request)
    if MODE["patched"]:
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
    return response

# 발견 모듈이 Host 헤더로 찾을 서브도메인 자산 (목업 시나리오용)
HOST_ASSETS = {
    "recruiter": {"kind": "모집인용", "path": "/recruiter/loans"},
    "ods": {"kind": "직원용", "path": "/ods"},
    "staff": {"kind": "직원용", "path": "/staff"},
    "admin": {"kind": "관리용", "path": "/admin"},
    "api": {"kind": "API", "path": "/api/loans"},
    "partner": {"kind": "외주/제휴", "path": "/partner"},
}


def _recruiter(x_token: str | None) -> str | None:
    return TOKENS.get(x_token or "")


def _loan_view(customer: dict, minimal: bool) -> dict:
    if minimal:
        return {k: customer[k] for k in DISPLAY_FIELDS}
    return dict(customer)


@app.get("/health")
def health():
    return {"status": "ok", "patched": MODE["patched"], "synthetic": True,
            "service": SERVICE_NAME}


@app.get("/")
def index(request: Request):
    host = (request.headers.get("host", "")).split(":")[0]
    sub = host.split(".")[0] if host.endswith(".mock.local") else ""
    asset = HOST_ASSETS.get(sub)
    return {
        "service": f"mock-{SERVICE_NAME}",
        "synthetic": True,
        "patched": MODE["patched"],
        "host_asset": asset,
    }


@app.get("/admin/mode")
def get_mode():
    return {"patched": MODE["patched"]}


@app.post("/admin/mode")
async def set_mode(request: Request, x_admin_token: str | None = Header(default=None)):
    # 로컬 전용: uvicorn이 127.0.0.1에만 바인딩되므로 외부에서 도달 불가.
    if x_admin_token != ADMIN_TOKEN:
        raise HTTPException(status_code=401, detail="admin token required")
    body = await request.json()
    MODE["patched"] = bool(body.get("patched", False))
    return {"patched": MODE["patched"]}


@app.get("/recruiter/loans/{customer_id}")
def recruiter_loan(customer_id: int, x_recruiter_token: str | None = Header(default=None)):
    recruiter = _recruiter(x_recruiter_token)
    if recruiter is None:
        raise HTTPException(status_code=401, detail="login required")
    customer = get_customer(customer_id)
    if customer is None:
        raise HTTPException(status_code=404, detail="not found")
    if MODE["patched"] and owner_of(customer_id) != recruiter:
        # PP-01 패치: 타인 고객 조회 차단
        raise HTTPException(status_code=403, detail="not your customer")
    return _loan_view(customer, minimal=MODE["patched"])


@app.get("/recruiter/loans")
def recruiter_loans(limit: int = 20, x_recruiter_token: str | None = Header(default=None)):
    if _recruiter(x_recruiter_token) is None:
        raise HTTPException(status_code=401, detail="login required")
    if MODE["patched"] and limit > MAX_PAGE:
        # PP-09 패치: 대량 조회 상한 20건
        limit = MAX_PAGE
    return {"count": len(CUSTOMERS[:limit]), "items": [_loan_view(c, minimal=MODE["patched"]) for c in CUSTOMERS[:limit]]}


@app.get("/api/loans/{customer_id}")
def api_loan(customer_id: int, x_recruiter_token: str | None = Header(default=None)):
    return recruiter_loan(customer_id, x_recruiter_token)


@app.get("/api/public/loans/{customer_id}")
def public_loan(customer_id: int):
    # PP-03: vulnerable에서는 토큰 없이도 조회됨. patched에서는 401.
    if MODE["patched"]:
        raise HTTPException(status_code=401, detail="login required")
    customer = get_customer(customer_id)
    if customer is None:
        raise HTTPException(status_code=404, detail="not found")
    return dict(customer)


@app.get("/api/v1/loans/{customer_id}")
def api_v1_loan(customer_id: int, x_recruiter_token: str | None = Header(default=None)):
    return recruiter_loan(customer_id, x_recruiter_token)


@app.get("/ods")
def ods():
    return {"system": "ods", "kind": "직원용 영업지원시스템(목업)", "synthetic": True}


@app.get("/staff")
def staff():
    return {"system": "staff", "kind": "직원용 업무지원(목업)", "synthetic": True}


@app.get("/partner")
def partner():
    return {"system": "partner", "kind": "외주/제휴 연결(목업)", "synthetic": True}


@app.get("/admin")
def admin(x_recruiter_token: str | None = Header(default=None)):
    # PP-10: vulnerable에서는 무인증 200. patched에서는 401.
    if MODE["patched"] and _recruiter(x_recruiter_token) is None:
        raise HTTPException(status_code=401, detail="login required")
    return {"system": "admin", "kind": "관리 콘솔(목업)"}


@app.get("/debug")
def debug():
    # PP-05: vulnerable에서는 200. patched에서는 404.
    if MODE["patched"]:
        raise HTTPException(status_code=404, detail="not found")
    return {"debug": True, "version": "0.9-debug", "note": "synthetic mock"}


@app.get("/login")
def login():
    return {"login": "mock login page"}


# --- PP-11: 정적 JS 파일에 하드코딩된 비밀정보 (합성 데이터만) ---
# 취약 모드에서는 합성 비밀정보가 들어간 app.js를 반환하고, 패치 모드에서는
# 파일을 제거한 것으로 간주해 404를 반환한다. 값은 전부 SYNTHETIC- 접두사로
# 합성임을 표시하며, 실제 비밀정보 형식을 그대로 흉내 내지 않는다
# (예: AKIA 뒤 16자 같은 실제 형식을 쓰지 않는다).
SYNTHETIC_APP_JS = """\
// 합성 데이터: 실제 비밀정보가 아님. 모든 값은 SYNTHETIC- 접두사로 표시한다.
const API_KEY = "SYNTHETIC-KEY-2026-XXXX";
const CLIENT_SECRET = "SYNTHETIC-SECRET-2026";
const DB_PASSWORD = "SYNTHETIC-PASS-2026";
const SLACK_TOKEN = "xoxb-SYNTHETIC-2026";
// -----BEGIN RSA PRIVATE KEY-----
// SYNTHETIC-KEY-MATERIAL-NOT-REAL
// -----END RSA PRIVATE KEY-----
"""


@app.get("/static/app.js")
def static_app_js():
    # PP-11: vulnerable에서는 합성 비밀정보 포함 JS 반환. patched에서는 404(파일 제거).
    if MODE["patched"]:
        raise HTTPException(status_code=404, detail="not found")
    return PlainTextResponse(SYNTHETIC_APP_JS, media_type="application/javascript")


# --- PP-04: 파일 업로드 (실제 저장: 샌드박스 임시 디렉토리) ---
ALLOWED_EXTS = {".pdf", ".jpg", ".jpeg", ".png"}
MAX_UPLOAD_BYTES = 1_000_000
# 업로드 파일은 프로세스별 샌드박스 임시 디렉토리에만 저장한다.
# 파일 내용을 실행하지 않고, 점검 후 /admin/uploads/cleanup으로 삭제한다.
UPLOAD_DIR = Path(tempfile.mkdtemp(prefix="pp-upload-"))
UPLOAD_LOG: list[dict] = []


def _cleanup_old_uploads(max_age_sec: int = 600) -> int:
    """10분 지난 업로드 파일을 지운다. 반환값은 삭제한 파일 수."""
    removed = 0
    now = time.time()
    for entry in list(UPLOAD_LOG):
        p = Path(entry["stored_path"])
        try:
            if now - p.stat().st_mtime > max_age_sec:
                p.unlink(missing_ok=True)
                UPLOAD_LOG.remove(entry)
                removed += 1
        except FileNotFoundError:
            UPLOAD_LOG.remove(entry)
            removed += 1
    return removed


@app.post("/recruiter/upload")
async def recruiter_upload(
    file: UploadFile = File(...),
    x_recruiter_token: str | None = Header(default=None),
):
    if _recruiter(x_recruiter_token) is None:
        raise HTTPException(status_code=401, detail="login required")
    _cleanup_old_uploads()
    content = await file.read()
    name = file.filename or "unnamed"
    ext = "." + name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if MODE["patched"]:
        # 패치: 허용 확장자 + 크기 검증. 위반 시 415/413으로 거부.
        if ext not in ALLOWED_EXTS:
            raise HTTPException(status_code=415, detail=f"허용되지 않은 확장자: {ext or '(없음)'}")
        if len(content) > MAX_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail="파일이 너무 큽니다 (1MB 상한)")
    # 실제 저장: 파일명을 그대로 쓰지 않고 안전한 이름으로 샌드박스에 저장한다.
    safe_name = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in name)
    stored = UPLOAD_DIR / f"{int(time.time() * 1000)}-{safe_name}"
    stored.write_bytes(content)  # 저장만 한다. 실행하지 않는다.
    UPLOAD_LOG.append({"filename": name, "size": len(content),
                       "stored_path": str(stored), "synthetic": True})
    return {"stored": str(stored), "accepted": True, "real_storage": True,
            "sandbox": str(UPLOAD_DIR),
            "note": "샌드박스 임시 디렉토리에 실제 저장됨. 실행하지 않음."}


@app.get("/recruiter/uploads")
def list_uploads(x_recruiter_token: str | None = Header(default=None)):
    if _recruiter(x_recruiter_token) is None:
        raise HTTPException(status_code=401, detail="login required")
    return {"uploads": [
        {**e, "exists_on_disk": Path(e["stored_path"]).exists()} for e in UPLOAD_LOG
    ]}


@app.post("/admin/uploads/cleanup")
def cleanup_uploads(x_admin_token: str | None = Header(default=None)):
    if x_admin_token != ADMIN_TOKEN:
        raise HTTPException(status_code=401, detail="admin token required")
    removed = 0
    for entry in list(UPLOAD_LOG):
        Path(entry["stored_path"]).unlink(missing_ok=True)
        UPLOAD_LOG.remove(entry)
        removed += 1
    return {"removed": removed, "sandbox": str(UPLOAD_DIR)}


# --- PP-06: 검색 (실제 SQLite DB + 진짜 SQL) ---
@app.get("/recruiter/search")
def recruiter_search(q: str = "", x_recruiter_token: str | None = Header(default=None)):
    if _recruiter(x_recruiter_token) is None:
        raise HTTPException(status_code=401, detail="login required")
    # mock_app/db.py가 실제 SQLite 쿼리를 실행한다.
    rows, query_kind = db_search(q, patched=MODE["patched"])
    return {"count": len(rows),
            "items": [_loan_view(c, minimal=MODE["patched"]) for c in rows],
            "real_sql": True, "query_kind": query_kind}


# --- PP-07: 외부 URL 가져오기 (실제 HTTP 요청 — 루프백으로만 제한) ---
# fetch가 실제로 요청을 보낼 수 있는 호스트는 루프백뿐이다.
# 169.254.169.254(클라우드 메타데이터 IP)와 사설 대역은 취약 모드에서도
# 절대 요청하지 않는다. 외부 인터넷 요청도 하지 않는다.
FETCHABLE_HOSTS = {"127.0.0.1", "localhost", "::1"}
BLOCKED_PREFIXES = ("10.", "172.16.", "172.17.", "172.18.", "172.19.",
                    "172.2", "172.30.", "172.31.", "192.168.", "169.254.")


def _is_internal_url(url: str) -> bool:
    low = url.lower()
    if low.startswith("http://169.254.169.254") or low.startswith("http://127.0.0.1") \
            or low.startswith("http://localhost") or low.startswith("http://[::1]") \
            or low.startswith("http://10.") or low.startswith("http://192.168.") \
            or low.startswith("http://172."):
        return True
    return False


def _fetchable(url: str) -> bool:
    """실습 가드레일: 루프백 리터럴 호스트만 실제로 요청할 수 있다.
    Compose 모드에서는 내부 서비스 이름(internal)도 허용한다."""
    try:
        parsed = urlparse(url)
    except Exception:
        return False
    if parsed.scheme not in {"http", "https"}:
        return False
    host = (parsed.hostname or "").lower()
    if host in BLOCKED_PREFIXES or any(host.startswith(p) for p in BLOCKED_PREFIXES):
        return False
    if COMPOSE_MODE and host == "internal":
        return True
    return host in FETCHABLE_HOSTS


@app.get("/api/fetch")
def api_fetch(url: str = "", x_recruiter_token: str | None = Header(default=None)):
    if _recruiter(x_recruiter_token) is None:
        raise HTTPException(status_code=401, detail="login required")
    if not url:
        raise HTTPException(status_code=400, detail="url 파라미터가 필요합니다")
    if MODE["patched"]:
        # 패치: 내부 주소는 400 차단. 외부라도 https://mock.local/* 만 허용.
        if _is_internal_url(url):
            raise HTTPException(status_code=400, detail="내부 주소 요청 차단")
        if not url.startswith("https://mock.local/"):
            raise HTTPException(status_code=400, detail="허용되지 않은 외부 URL")
    # vulnerable: 루프백 대상으로 실제 HTTP 요청을 보낸다.
    if not _fetchable(url):
        raise HTTPException(status_code=400, detail="요청 가능한 대상이 아닙니다 (루프백만 허용)")
    try:
        with httpx.Client(timeout=3, trust_env=False, follow_redirects=False) as client:
            r = client.get(url)
            body = r.read()
            if len(body) > 100_000:
                body = body[:100_000]
    except httpx.RequestError as e:
        raise HTTPException(status_code=502, detail=f"내부 서비스 요청 실패: {e}")
    return {"fetched": url, "status": r.status_code, "real_fetch": True,
            "body_preview": body.decode("utf-8", errors="replace")[:200]}
