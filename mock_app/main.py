"""취약한 대출모집인 조회 앱 목업 (PerimeterProof 실습 대상).

안전 원칙 (기획서 9장 가드레일):
- 127.0.0.1에만 바인딩한다. 외부 네트워크에 노출하지 않는다.
- 데이터는 합성 데이터 100명뿐이다. 실제 개인정보를 절대 다루지 않는다.
- 공격 재현은 이 목업 + 격리 환경 안에서만 수행한다.
- 모드 전환(/admin/mode)은 로컬 전용 토큰으로만 가능하며, 실제 금융망이 아니다.

모드:
- vulnerable (기본): PP-01 인가 누락, PP-02 과도한 응답, PP-03 무인증
  API, PP-09 대량 조회, PP-05 디버그 노출, PP-10 관리자 경로 노출,
  PP-04 업로드 무검증, PP-06 SQLi 입력 검증 누락, PP-07 SSRF 허용.
- patched: 인가 검증(타인 조회 403), 최소 필드만 반환, 무인증 401,
  대량 조회 20건 상한, /debug 404, /admin 401, 업로드 허용 확장자만
  허용, 검색은 이름 리터럴 매칭만, 내부 주소 fetch 400 차단.

PP-04/06/07 안전 설계:
- PP-04 업로드는 디스크에 저장하지 않고 메모리 기록만 남긴다. 파일
  내용을 실행하지 않는다. 판정은 확장자·크기 검증 여부만 본다.
- PP-06 검색은 실제 SQL이 없다. 메모리 목록에서 이름 부분일치만
  한다. vulnerable 모드는 "' OR" 패턴이 들어오면 전체 100건을
  반환하는 시뮬레이션이다(주입이 통하면 전체가 나온다는 것을 재현).
- PP-07 fetch는 실제로 외부/내부 요청을 보내지 않는다. URL 호스트를
  보고 "가져올지 말지" 결정만 시뮬레이션한다.
"""
from __future__ import annotations

from fastapi import FastAPI, File, Header, HTTPException, Request, UploadFile
from fastapi.responses import JSONResponse

from .data import CUSTOMERS, DISPLAY_FIELDS, TOKENS, get_customer, owner_of

app = FastAPI(title="Mock 대출모집인 조회 앱 (합성 데이터)")
MODE = {"patched": False}
ADMIN_TOKEN = "perimeterproof-local"  # 로컬 실습 전용, 실제 서비스 토큰이 아님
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
    return {"status": "ok", "patched": MODE["patched"], "synthetic": True}


@app.get("/")
def index(request: Request):
    host = (request.headers.get("host", "")).split(":")[0]
    sub = host.split(".")[0] if host.endswith(".mock.local") else ""
    asset = HOST_ASSETS.get(sub)
    return {
        "service": "mock-loan-recruiter",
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


# --- PP-04: 파일 업로드 (디스크 저장 없음, 메모리 기록만) ---
ALLOWED_EXTS = {".pdf", ".jpg", ".jpeg", ".png"}
MAX_UPLOAD_BYTES = 1_000_000
# 업로드 기록은 메모리에만 남긴다. 파일 내용을 실행하지 않는다.
UPLOAD_LOG: list[dict] = []


@app.post("/recruiter/upload")
async def recruiter_upload(
    file: UploadFile = File(...),
    x_recruiter_token: str | None = Header(default=None),
):
    if _recruiter(x_recruiter_token) is None:
        raise HTTPException(status_code=401, detail="login required")
    content = await file.read()
    name = file.filename or "unnamed"
    ext = "." + name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if MODE["patched"]:
        # 패치: 허용 확장자 + 크기 검증. 위반 시 415/413으로 거부.
        if ext not in ALLOWED_EXTS:
            raise HTTPException(status_code=415, detail=f"허용되지 않은 확장자: {ext or '(없음)'}")
        if len(content) > MAX_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail="파일이 너무 큽니다 (1MB 상한)")
    UPLOAD_LOG.append({"filename": name, "size": len(content), "synthetic": True})
    return {"stored": f"uploads/{name}", "accepted": True, "simulated": True,
            "note": "실제 디스크 저장 없음 — 메모리 기록만 남김"}


# --- PP-06: 검색 (실제 SQL 없음, 메모리 목록 이름 부분일치만) ---
@app.get("/recruiter/search")
def recruiter_search(q: str = "", x_recruiter_token: str | None = Header(default=None)):
    if _recruiter(x_recruiter_token) is None:
        raise HTTPException(status_code=401, detail="login required")
    if not MODE["patched"] and "' or" in q.lower():
        # vulnerable 시뮬레이션: 주입 문자열이 들어오면 전체 100건을 반환한다.
        return {"count": len(CUSTOMERS), "items": [_loan_view(c, minimal=False) for c in CUSTOMERS]}
    # patched: q를 리터럴 문자열로만 취급해 이름 부분일치로 검색한다.
    matched = [c for c in CUSTOMERS if q and q in c["name"]]
    return {"count": len(matched),
            "items": [_loan_view(c, minimal=MODE["patched"]) for c in matched]}


# --- PP-07: 외부 URL 가져오기 (실제 요청을 보내지 않음, 결정만 시뮬레이션) ---
INTERNAL_HOSTS = ("127.0.0.1", "localhost", "169.254.169.254", "10.", "192.168.", "::1")


def _is_internal_url(url: str) -> bool:
    low = url.lower()
    if low.startswith("http://169.254.169.254") or low.startswith("http://127.0.0.1") \
            or low.startswith("http://localhost") or low.startswith("http://[::1]") \
            or low.startswith("http://10.") or low.startswith("http://192.168.") \
            or low.startswith("http://172."):
        return True
    return False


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
    # vulnerable: 내부 주소도 200으로 "가져온 것처럼" 응답한다.
    # 실제로는 어떤 요청도 보내지 않는다 — 결정 시뮬레이션이다.
    return {"fetched": url, "simulated": True,
            "note": "실제 외부 요청 없음 — 가져올지 말지의 결정만 시뮬레이션"}
