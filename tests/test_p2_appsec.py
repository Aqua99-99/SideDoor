"""P2 앱 보안·이메일·신규 엔드포인트 회귀 테스트 — M-5, L-1, L-2, L-3, L-4,
L-5, L-6, L-7, M-9, 이메일 알림, /api/history/timeline,
/api/evidence/package(+download), /api/theater/compare.

실행: .venv/bin/python tests/test_p2_appsec.py
- 단위 검사는 FastAPI TestClient(프로세스 내) + 임시 DB로 수행한다.
  대시보드 포트(8000)를 쓰지 않는다.
- 극장 비교만 라이브 목업이 필요해, 평소 쓰지 않는 포트(18099)에
  목업 서브프로세스를 띄운다. 포트가 사용 중이면 극장 검사는 건너뛰고
  단위 검사만으로 종료한다 (LIVE SKIPPED).
- 대상은 로컬 목업뿐이다. 외부 요청을 하지 않는다.
- tests/test_cycle.log에는 쓰지 않는다 (E2E 전용 로그).
- 종료 코드: 0 = ALL PASS, 1 = FAILURES PRESENT.
"""
from __future__ import annotations

import importlib
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

# ---- 테스트 전용 환경 (app 모듈 import 전에 지정해야 한다) ----
TMPDIR = Path(tempfile.mkdtemp(prefix="sidedoor-p2-"))
TEST_DB = TMPDIR / "test-p2.db"
os.environ["PERIMETERPROOF_DB_PATH"] = str(TEST_DB)
os.environ["PERIMETERPROOF_ADMIN_USER"] = "admin"
os.environ["PERIMETERPROOF_ADMIN_PASSWORD"] = "Admin-p2-init!"
os.environ["PERIMETERPROOF_BASE_URL"] = "http://127.0.0.1:18099"
os.environ.pop("PERIMETERPROOF_ADMIN_TOKEN", None)
os.environ.pop("PERIMETERPROOF_COOKIE_SECURE", None)
PY = ROOT / ".venv" / "bin" / "python"
MOCK_PORT = 18099
MOCK = f"http://127.0.0.1:{MOCK_PORT}"
ADMIN_INIT_PW = "Admin-p2-init!"
ADMIN_PW = "Admin-p2-2026!x"      # 정책 통과 비밀번호(12자+, 3종 이상)
ADMIN2_PW = "Admin2-p2-2026!x"
COOKIE_NAME = "pp_session"

from fastapi.testclient import TestClient  # noqa: E402

from app import main as app_main  # noqa: E402
from app import notify as notify_mod  # noqa: E402
from app.auth import get_store  # noqa: E402
from agent import executor as executor_mod  # noqa: E402
from agent import llm as llm_mod  # noqa: E402

# SARIF 모듈 존재 여부 (문서 파트 작업자가 만드는 중일 수 있어 적응형 검사).
try:
    from scanner.sarif import build_sarif  # noqa: F401
    _sarif_available = True
except Exception:
    _sarif_available = False

results: list[str] = []


def log(msg: str) -> None:
    line = f"[{datetime.now(timezone.utc).strftime('%H:%M:%S')}] {msg}"
    print(line, flush=True)
    results.append(line)


def check(name: str, ok: bool, detail: str = "") -> bool:
    log(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}")
    return ok


def _cookie_from(resp) -> str:
    raw = resp.headers.get("set-cookie", "")
    for part in raw.split(";"):
        part = part.strip()
        if part.startswith(COOKIE_NAME + "="):
            return part.split("=", 1)[1]
    return ""


def _login(client: TestClient, username: str, password: str):
    return client.post("/api/auth/login",
                       json={"username": username, "password": password})


def _login_admin(client: TestClient) -> str:
    """admin으로 로그인해 세션 쿠키 토큰을 반환한다 (비밀번호 변경 후)."""
    r = _login(client, "admin", ADMIN_PW)
    assert r.status_code == 200, f"admin 로그인 실패: {r.status_code} {r.text}"
    return _cookie_from(r)


def _auth_headers(token: str) -> dict:
    return {"Cookie": f"{COOKIE_NAME}={token}"}


def _port_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        return s.connect_ex(("127.0.0.1", port)) != 0


def _wait_mock(timeout: int = 20) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"{MOCK}/health", timeout=2) as r:
                if r.status == 200:
                    return True
        except Exception:
            time.sleep(0.5)
    return False


def _wait_internal(timeout: int = 20) -> bool:
    """내부 서비스(8002) 기동 대기 — PP-07 피벗 검증에 필요하다."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen("http://127.0.0.1:8002/health",
                                        timeout=2) as r:
                if r.status == 200:
                    return True
        except Exception:
            time.sleep(0.5)
    return False


# ---------------------------------------------------------------- 단위 검사
def run_unit_checks() -> bool:
    ok = True
    with TestClient(app_main.app) as client:
        # --- 초기 관리자 비밀번호 변경 (must_change_password 해제) ---
        r = _login(client, "admin", ADMIN_INIT_PW)
        ok &= check("U00 admin 초기 로그인", r.status_code == 200,
                    f"status={r.status_code}")
        init_token = _cookie_from(r)
        r = client.post("/api/auth/change-password",
                        json={"current_password": ADMIN_INIT_PW,
                              "new_password": ADMIN_PW},
                        headers=_auth_headers(init_token))
        ok &= check("U00 admin 비밀번호 변경", r.status_code == 200,
                    f"status={r.status_code} {r.text[:100]}")

        # --- M-5: 로그인 시 기존 세션 무효화 (단일 세션 정책) ---
        token1 = _login_admin(client)
        token2 = _login_admin(client)
        client.cookies.clear()
        r = client.get("/api/auth/me", headers=_auth_headers(token1))
        ok &= check("M-5 이전 세션 토큰은 재로그인 후 무효화",
                    r.status_code == 401, f"status={r.status_code}")
        r = client.get("/api/auth/me", headers=_auth_headers(token2))
        ok &= check("M-5 새 세션 토큰은 유효", r.status_code == 200,
                    f"status={r.status_code}")
        admin_token = token2

        # --- L-1: 세션 쿠키 Secure 플래그 기본 off ---
        r = _login(client, "admin", ADMIN_PW)
        set_cookie = r.headers.get("set-cookie", "")
        ok &= check("L-1 기본 환경에서 Set-Cookie에 Secure 없음",
                    "Secure" not in set_cookie, set_cookie.split(";")[0][:40])
        src_main = (ROOT / "app" / "main.py").read_text(encoding="utf-8")
        ok &= check("L-1 PERIMETERPROOF_COOKIE_SECURE 환경변수 배선 존재",
                    "PERIMETERPROOF_COOKIE_SECURE" in src_main
                    and "secure=_COOKIE_SECURE" in src_main, "")
        admin_token = _cookie_from(r)

        # --- L-6: /api/health 상세 정보 축소 ---
        r = client.get("/api/health")
        body = r.json() if r.status_code == 200 else {}
        ok &= check("L-6 /api/health에 base_url 없음",
                    r.status_code == 200 and "base_url" not in body,
                    f"keys={sorted(body)}")
        ok &= check("L-6 /api/health 유지 필드(status/version/ruleset)",
                    body.get("status") == "ok" and "version" in body
                    and "ruleset" in body, f"version={body.get('version')}")

        # --- L-2: SECRET_KEY 데드 설정 경고 제거 (main.py) ---
        ok &= check("L-2 main.py에 _SECRET_FROM_ENV 참조 없음",
                    "_SECRET_FROM_ENV" not in src_main, "")
        ok &= check("L-2 main.py에 옛 경고 문구 없음",
                    "임시 키를 사용합니다" not in src_main, "")

        # --- L-4: 마지막 admin 자기 강등 방지 ---
        r = client.patch("/api/auth/users/admin", json={"role": "viewer"},
                         headers=_auth_headers(admin_token))
        ok &= check("L-4 유일한 admin의 자기 강등은 400 거부",
                    r.status_code == 400, f"status={r.status_code}")
        r = client.post("/api/auth/users",
                        json={"username": "admin2", "password": ADMIN2_PW,
                              "role": "admin"},
                        headers=_auth_headers(admin_token))
        ok &= check("L-4 두 번째 admin 생성", r.status_code == 200,
                    f"status={r.status_code} {r.text[:80]}")
        # admin2 비밀번호 변경 후 로그인
        r2 = _login(client, "admin2", ADMIN2_PW)
        t2 = _cookie_from(r2)
        r = client.post("/api/auth/change-password",
                        json={"current_password": ADMIN2_PW,
                              "new_password": "Admin2-p2-2027!x"},
                        headers=_auth_headers(t2))
        ok &= check("L-4 admin2 비밀번호 변경", r.status_code == 200,
                    f"status={r.status_code}")
        admin2_token = _cookie_from(
            _login(client, "admin2", "Admin2-p2-2027!x"))
        r = client.patch("/api/auth/users/admin", json={"role": "viewer"},
                         headers=_auth_headers(admin_token))
        ok &= check("L-4 다른 admin이 있으면 자기 강등 허용",
                    r.status_code == 200, f"status={r.status_code}")
        r = client.patch("/api/auth/users/admin", json={"role": "admin"},
                         headers=_auth_headers(admin2_token))
        ok &= check("L-4 admin2가 admin1 역할을 admin으로 복원",
                    r.status_code == 200, f"status={r.status_code}")
        admin_token = _cookie_from(_login(client, "admin", ADMIN_PW))

        # --- M-9: 웹훅 payload tool=SideDoor (정적 확인) ---
        src_notify = (ROOT / "app" / "notify.py").read_text(encoding="utf-8")
        ok &= check("M-9 notify.py payload tool=SideDoor, 옛 제품명 없음",
                    '"tool": "SideDoor"' in src_notify
                    and "PerimeterProof" not in src_notify, "")

        # --- 이메일: 설정 미비 시 무동작 / 완비 시 발송 / 실패 시 흐름 유지 ---
        store = get_store()
        crit = [{"rule": "PP-06", "title": "SQL 인젝션", "severity": "심각",
                 "score": 90, "vulnerable": True, "system": "recruiter",
                 "evidence": "test"}]

        class FakeSMTP:
            sent: list = []

            def __init__(self, host, port, timeout=None):
                self.host, self.port = host, port

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def ehlo(self):
                return None

            def send_message(self, msg):
                FakeSMTP.sent.append(msg)

        orig_smtp = notify_mod.smtplib.SMTP
        try:
            notify_mod.smtplib.SMTP = FakeSMTP
            FakeSMTP.sent = []
            res = notify_mod.notify_critical_findings(store, 99, MOCK, crit)
            ok &= check("EMAIL 설정 미비 시 무동작 (SMTP 호출 없음)",
                        res is not None and res.get("email") is None
                        and FakeSMTP.sent == [], f"email={res.get('email')}")
            store.set_setting("email_enabled", "1")
            store.set_setting("smtp_host", "127.0.0.1")
            store.set_setting("smtp_port", "1025")
            store.set_setting("email_from", "sidedoor@example.local")
            store.set_setting("email_to", "owner@example.local")
            FakeSMTP.sent = []
            res = notify_mod.notify_critical_findings(store, 99, MOCK, crit)
            sent_ok = (len(FakeSMTP.sent) == 1
                       and FakeSMTP.sent[0]["To"] == "owner@example.local"
                       and "심각 finding 1건" in str(FakeSMTP.sent[0]["Subject"]))
            ok &= check("EMAIL 완비 시 더미 SMTP로 1건 발송",
                        res is not None and res.get("email", {}).get("sent") is True
                        and sent_ok, f"email={res.get('email')}")
            ok &= check("EMAIL 발송 시 웹훅 미설정이어도 skipped 반환 유지",
                        res.get("skipped") is True, f"keys={sorted(res)}")

            class FailingSMTP(FakeSMTP):
                def __init__(self, *a, **k):
                    raise ConnectionRefusedError("dummy smtp down")

            notify_mod.smtplib.SMTP = FailingSMTP
            res = notify_mod.notify_critical_findings(store, 100, MOCK, crit)
            ok &= check("EMAIL 발송 실패해도 예외 없이 흐름 유지",
                        res is not None
                        and res.get("email", {}).get("sent") is False,
                        f"email={res.get('email')}")
            res = notify_mod.notify_critical_findings(store, 101, MOCK, [])
            ok &= check("EMAIL 심각 finding 없으면 None",
                        res is None, f"res={res}")
        finally:
            notify_mod.smtplib.SMTP = orig_smtp

        # --- 타임라인: 시드 스캔 2건으로 patch_rate 검증 ---
        f_vuln = [{"rule": f"PP-0{i}", "title": f"룰 {i}", "severity": "높음",
                   "score": 50, "vulnerable": True, "status": "취약",
                   "evidence": "e", "system": "recruiter"} for i in (1, 2)]
        f_ok = [{"rule": f"PP-0{i}", "title": f"룰 {i}", "severity": "낮음",
                 "score": 10, "vulnerable": False, "status": "양호",
                 "evidence": "e", "system": "recruiter"} for i in (3, 4, 5, 6)]
        assets = [{"asset": "/recruiter/loans", "kind": "모집인용",
                   "status": 200}]
        sid1 = store.record_scan("single", MOCK, assets, f_vuln + f_ok[:2],
                                 created_by="test", system="recruiter")
        sid2 = store.record_scan("single", MOCK, assets, f_ok,
                                 created_by="test", system="recruiter")
        r = client.get("/api/history/timeline",
                       headers=_auth_headers(admin_token))
        pts = r.json().get("points", []) if r.status_code == 200 else []
        pts = [p for p in pts if p["scan_id"] in (sid1, sid2)]
        rate_ok = (len(pts) == 2 and pts[0]["scan_id"] == sid1
                   and pts[1]["scan_id"] == sid2
                   and pts[0]["patch_rate"] == 50.0   # 4건 중 2건 양호 → 50%
                   and pts[1]["patch_rate"] == 100.0)  # 4건 전부 양호 → 100%
        ok &= check("TIMELINE started_at 오름차순 + patch_rate 공식",
                    rate_ok, f"points={pts}")
        ok &= check("TIMELINE 포인트에 mode 필드 없음 (스캔 행에서 도출 불가)",
                    all("mode" not in p for p in pts), "")

        # --- 증적 패키지: 승인 거부 / manifest / 다운로드(zip) ---
        r = client.post("/api/evidence/package", json={"approved": False},
                        headers=_auth_headers(admin_token))
        ok &= check("EVIDENCE 승인 없으면 400 거부", r.status_code == 400,
                    f"status={r.status_code}")
        r = client.post("/api/evidence/package", json={"approved": True},
                        headers=_auth_headers(admin_token))
        man = r.json() if r.status_code == 200 else {}
        ok &= check("EVIDENCE manifest 형태(package_id/audit/before/after/files)",
                    r.status_code == 200
                    and str(man.get("package_id", "")).startswith("ev-")
                    and man.get("audit", {}).get("ok") is True
                    and isinstance(man.get("audit", {}).get("total"), int)
                    and "before" in man and "after" in man
                    and man.get("download_url") == "/api/evidence/package/download",
                    f"manifest={json.dumps(man, ensure_ascii=False)[:300]}")
        ok &= check("EVIDENCE SARIF 모듈 있으면 files에 포함, 없으면 제외 + sarif_note",
                    (("findings.sarif" in man.get("files", [])
                      and "sarif_note" not in man)
                     if _sarif_available
                     else ("findings.sarif" not in man.get("files", [])
                           and "sarif_note" in man)),
                    f"files={man.get('files')} sarif_available={_sarif_available}")
        r = client.get("/api/evidence/package/download",
                       headers=_auth_headers(admin_token))
        zip_ok = False
        zip_names: list[str] = []
        if r.status_code == 200:
            try:
                with zipfile.ZipFile(io.BytesIO(r.content)) as z:
                    zip_names = z.namelist()
                    ev = json.loads(z.read("evidence.json").decode())
                    sarif_ok = True
                    if _sarif_available and "findings.sarif" in zip_names:
                        sarif_obj = json.loads(
                            z.read("findings.sarif").decode())
                        sarif_ok = (isinstance(sarif_obj, dict)
                                    and sarif_obj.get("version") == "2.1.0"
                                    and "runs" in sarif_obj)
                    elif not _sarif_available:
                        sarif_ok = ("findings.sarif" not in zip_names
                                    and "sarif_note" in ev)
                zip_ok = ("evidence.json" in zip_names
                          and "sidedoor-report.pdf" in zip_names
                          and ev.get("audit", {}).get("ok") is True
                          and sarif_ok)
            except Exception as e:
                zip_ok = False
                log(f"  zip 검사 예외: {e}")
        cd = r.headers.get("content-disposition", "")
        ok &= check("EVIDENCE 다운로드 zip(evidence.json+pdf+SARIF 있으면 포함)",
                    zip_ok and "sidedoor-evidence-" in cd
                    and cd.rstrip().endswith(".zip"),
                    f"names={zip_names} cd={cd} sarif_available={_sarif_available}")

        # --- B-04: 비활성화된 예약의 수동 실행은 403 (스캔 실행 안 함) ---
        r = client.post("/api/schedules",
                        json={"target_name": "recruiter",
                              "frequency": "hourly"},
                        headers=_auth_headers(admin_token))
        sched = r.json().get("schedule", {}) if r.status_code == 200 else {}
        sched_id = sched.get("id")
        ok &= check("B-04 테스트용 예약 생성", r.status_code == 200
                    and sched_id is not None,
                    f"status={r.status_code} {r.text[:100]}")
        if sched_id is not None:
            r = client.patch(f"/api/schedules/{sched_id}",
                             json={"enabled": False},
                             headers=_auth_headers(admin_token))
            ok &= check("B-04 예약 비활성화", r.status_code == 200,
                        f"status={r.status_code}")
            r = client.post(f"/api/schedules/{sched_id}/run",
                            headers=_auth_headers(admin_token))
            ok &= check("B-04 비활성화 예약 수동 실행은 403",
                        r.status_code == 403
                        and "비활성화" in r.text,
                        f"status={r.status_code} {r.text[:120]}")
    return ok


# ---------------------------------------------------------------- L-5 / L-7 (서버 불필요)
def run_agent_unit_checks() -> bool:
    ok = True
    # L-5: 실행기는 계획 dict의 requires_approval을 무시하고 STEP_META를 쓴다.
    plan_spoof = {"steps": [
        {"id": "pp01-probe", "name": "위조", "requires_approval": False,
         "reasoning": "위조된 승인 불필요"},
        {"id": "recon", "name": "위조", "requires_approval": True,
         "reasoning": "위조된 승인 필요"},
    ]}
    try:
        res = executor_mod.run_plan(plan_spoof, MOCK,
                                    "http://127.0.0.1:8000", approved=False)
        by_id = {s["id"]: s["status"] for s in res["results"]}
        ok &= check("L-5 계획 dict requires_approval=False여도 악용 단계는 blocked",
                    by_id.get("pp01-probe") == "blocked",
                    f"statuses={by_id}")
        ok &= check("L-5 계획 dict requires_approval=True여도 recon은 blocked 아님",
                    by_id.get("recon") != "blocked",
                    f"statuses={by_id}")
    except Exception as e:
        ok &= check("L-5 실행기 STEP_META 재조회", False,
                    f"{type(e).__name__}: {e}")

    # L-7: LLM 응답 16KB 절단 + reasoning 500자 절단
    class FakeResp:
        def raise_for_status(self):
            return None

        def json(self):
            return {"choices": [{"message": {"content": "x" * 20000}}]}

    class FakeClient:
        def __init__(self, *a, **k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def post(self, *a, **k):
            return FakeResp()

    orig_client = llm_mod.httpx.Client
    try:
        # call_llm은 LLM 환경변수가 없으면 None을 바로 반환하므로,
        # 더미 값을 지정해 httpx 경로까지 타게 한다.
        os.environ["PERIMETERPROOF_LLM_BASE_URL"] = "http://127.0.0.1:9/v1"
        os.environ["PERIMETERPROOF_LLM_API_KEY"] = "dummy-key-for-test"
        llm_mod.httpx.Client = FakeClient
        text = llm_mod.call_llm([{"role": "user", "content": "hi"}])
        ok &= check("L-7 call_llm 응답은 16KB로 잘림",
                    text is not None and len(text) == 16 * 1024,
                    f"len={len(text) if text else None}")
    finally:
        llm_mod.httpx.Client = orig_client
        os.environ.pop("PERIMETERPROOF_LLM_BASE_URL", None)
        os.environ.pop("PERIMETERPROOF_LLM_API_KEY", None)
    orig_call = llm_mod.call_llm
    try:
        llm_mod.call_llm = lambda msgs: json.dumps([
            {"id": "recon", "name": "r", "reasoning": "y" * 600},
            {"id": "exfil-check", "name": "e", "reasoning": "z" * 600}])
        steps = llm_mod.llm_plan_steps("test")
        ok &= check("L-7 llm_plan_steps reasoning은 단계당 500자로 잘림",
                    steps is not None
                    and all(len(s["reasoning"]) == 500 for s in steps),
                    f"lens={[len(s['reasoning']) for s in steps] if steps else None}")
    finally:
        llm_mod.call_llm = orig_call

    # L-3: 목업 토큰은 환경변수에서 읽고 기본값은 기존과 동일
    import mock_app.main as mock_main
    os.environ["PERIMETERPROOF_ADMIN_TOKEN"] = "test-token-p2"
    importlib.reload(mock_main)
    ok &= check("L-3 목업 토큰이 환경변수 값을 읽음",
                mock_main.ADMIN_TOKEN == "test-token-p2",
                f"ADMIN_TOKEN={mock_main.ADMIN_TOKEN!r}")
    os.environ.pop("PERIMETERPROOF_ADMIN_TOKEN", None)
    importlib.reload(mock_main)
    ok &= check("L-3 목업 토큰 기본값은 기존과 동일",
                mock_main.ADMIN_TOKEN == "perimeterproof-local",
                f"ADMIN_TOKEN={mock_main.ADMIN_TOKEN!r}")
    return ok


# ---------------------------------------------------------------- 극장 비교 (라이브 목업)
def run_theater_checks() -> tuple[bool, bool]:
    """(통과 여부, 실행 여부)를 반환한다. 포트 사용 중이면 실행 안 함."""
    if not _port_free(MOCK_PORT):
        log("LIVE SKIPPED  극장 비교: 포트 18099 사용 중 (다른 작업자)")
        return True, False
    if not _port_free(8002):
        log("LIVE SKIPPED  극장 비교: 내부 서비스 포트 8002 사용 중 (다른 작업자)")
        return True, False
    env = dict(os.environ)
    env.pop("PERIMETERPROOF_ADMIN_TOKEN", None)
    # PP-07 피벗 검증 대상은 127.0.0.1:8002/metadata로 고정돼 있다.
    # 내부 서비스를 띄우지 않으면 PP-07이 빠진 10건·5단계가 되어 극장 검사가
    # 실패한다 (병렬 실행 중 8002가 떠 있으면 우연히 통과했었다).
    internal = subprocess.Popen(
        [str(PY), "-m", "uvicorn", "mock_app.internal_service:app",
         "--host", "127.0.0.1", "--port", "8002"],
        cwd=str(ROOT), env=env,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    proc = subprocess.Popen(
        [str(PY), "-m", "uvicorn", "mock_app.main:app",
         "--host", "127.0.0.1", "--port", str(MOCK_PORT)],
        cwd=str(ROOT), env=env,
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    ok = True
    ran = False
    try:
        if not _wait_mock() or not _wait_internal():
            log("LIVE SKIPPED  극장 비교: 목업/내부 서비스 기동 실패")
            return True, False
        ran = True
        with TestClient(app_main.app) as client:
            admin_token = _login_admin(client)
            r = client.post("/api/targets",
                            json={"name": "theater-recruiter",
                                  "base_url": MOCK, "system": "recruiter"},
                            headers=_auth_headers(admin_token))
            ok &= check("THEATER 비교용 대상 등록",
                        r.status_code in (200, 409),
                        f"status={r.status_code} {r.text[:100]}")
            r = client.post("/api/theater/compare",
                            json={"approved": False,
                                  "target": "theater-recruiter"},
                            headers=_auth_headers(admin_token))
            ok &= check("THEATER 승인 없으면 400 거부", r.status_code == 400,
                        f"status={r.status_code}")
            r = client.post("/api/theater/compare",
                            json={"approved": True,
                                  "target": "theater-recruiter"},
                            headers=_auth_headers(admin_token))
            body = r.json() if r.status_code == 200 else {}
            vuln = body.get("vulnerable", {})
            patched = body.get("patched", {})
            ok &= check("THEATER 취약 모드 6단계 + exfil success",
                        r.status_code == 200
                        and len(vuln.get("steps", [])) == 6
                        and vuln.get("exfil") == "success"
                        and vuln.get("vuln_count", 0) > 0,
                        f"steps={len(vuln.get('steps', []))} "
                        f"exfil={vuln.get('exfil')} "
                        f"vuln={vuln.get('vuln_count')}")
            ok &= check("THEATER 패치 모드 recon+exfil-check 2단계 + exfil blocked",
                        len(patched.get("steps", [])) == 2
                        and [s["id"] for s in patched.get("steps", [])]
                        == ["recon", "exfil-check"]
                        and patched.get("exfil") == "blocked"
                        and patched.get("vuln_count") == 0,
                        f"steps={[s['id'] for s in patched.get('steps', [])]} "
                        f"exfil={patched.get('exfil')} "
                        f"vuln={patched.get('vuln_count')}")
        try:
            with urllib.request.urlopen(f"{MOCK}/health", timeout=5) as resp:
                mode = json.loads(resp.read().decode())
            ok &= check("THEATER 비교 후 원래 모드(취약)로 복원",
                        mode.get("patched") is False,
                        f"patched={mode.get('patched')}")
        except Exception as e:
            ok &= check("THEATER 비교 후 원래 모드로 복원", False, str(e))
    finally:
        proc.terminate()
        internal.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
        try:
            internal.wait(timeout=10)
        except subprocess.TimeoutExpired:
            internal.kill()
    return ok, ran


def main() -> int:
    ok = True
    ok &= run_unit_checks()
    ok &= run_agent_unit_checks()
    tok, ran = run_theater_checks()
    ok &= tok
    total = sum(1 for line in results if "PASS" in line)
    failed = sum(1 for line in results if "FAIL" in line)
    log(f"RESULT  {'ALL PASS' if ok else 'FAILURES PRESENT'}  "
        f"pass={total} fail={failed} theater_ran={ran}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
