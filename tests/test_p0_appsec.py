"""P0 앱 보안 회귀 테스트 — H-02 로그인 속도 제한, M-4 비밀번호 정책,
B-01 예약 시각 정규화, M-9 웹훅 제품명, H-14 시드(_init 자동 시드) 정적 확인.

실행: .venv/bin/python tests/test_p0_appsec.py
- 목업(8001)과 대시보드 앱(8000)을 서브프로세스로 띄우고, 끝나면 종료한다.
- 대상은 로컬 목업뿐이다. 외부 요청을 하지 않는다.
- 매시간 점검 크론(약 매시간 :56분)과 다른 구현 에이전트가 같은 포트
  (8000~8004)를 쓸 수 있어, 시작 전 포트가 비어 있는지 확인하고
  사용 중이면 최대 3분까지 기다렸다가 재시도한다. 그래도 비어 있지
  않으면 라이브 테스트는 건너뛰고 정적·단위 검사만 실행한 뒤
  종료 코드 2(SKIPPED)로 보고한다.
- tests/test_cycle.log에는 쓰지 않는다 (E2E 전용 로그).
- 종료 코드: 0 = ALL PASS, 1 = FAILURES PRESENT, 2 = SKIPPED(포트 충돌).
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
PY = ROOT / ".venv" / "bin" / "python"
MOCK = "http://127.0.0.1:8001"
APP = "http://127.0.0.1:8000"
# 테스트 전용 계정·격리 DB (실사용 DB를 건드리지 않는다)
TEST_ADMIN = "admin"
TEST_ADMIN_INIT_PW = "admin-p0-1234"  # 초기 관리자(환경변수 경로, 정책 검증 대상 아님)
TEST_ADMIN_PW = "Admin-p0-2026!"      # 정책 통과 비밀번호(변경 후 사용)
TEST_DB = ROOT / "data" / "test-p0-appsec.db"
NOTIFY_DB = ROOT / "data" / "test-p0-appsec-notify.db"
COOKIE = ""  # 로그인 후 세션 쿠키 (get/post/patch가 자동 첨부)

results: list[str] = []


def log(msg: str) -> None:
    line = f"[{datetime.now(timezone.utc).strftime('%H:%M:%S')}] {msg}"
    print(line, flush=True)
    results.append(line)


def check(name: str, ok: bool, detail: str = "") -> bool:
    log(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}")
    return ok


def _headers() -> dict:
    h = {"Content-Type": "application/json"}
    if COOKIE:
        h["Cookie"] = COOKIE
    return h


def _read(e: urllib.error.HTTPError):
    try:
        return json.loads(e.read().decode() or "{}")
    except Exception:
        return {}


def get(url: str):
    req = urllib.request.Request(url, headers=_headers())
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode(), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(), dict(e.headers)
    except Exception as e:
        return 0, str(e), {}


def post(url: str, payload: dict):
    req = urllib.request.Request(url, data=json.dumps(payload).encode(),
                                 headers=_headers(), method="POST")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, r.read().decode(), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(), dict(e.headers)
    except Exception as e:
        return 0, str(e), {}


def patch(url: str, payload: dict):
    req = urllib.request.Request(url, data=json.dumps(payload).encode(),
                                 headers=_headers(), method="PATCH")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, r.read().decode(), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(), dict(e.headers)
    except Exception as e:
        return 0, str(e), {}


def login_req(username: str, password: str):
    """로그인하고 성공 시 세션 쿠키를 전역 COOKIE에 저장한다.
    (status, data, headers) 반환."""
    global COOKIE
    req = urllib.request.Request(f"{APP}/api/auth/login",
                                 data=json.dumps({"username": username,
                                                  "password": password}).encode(),
                                 headers={"Content-Type": "application/json"},
                                 method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            COOKIE = (r.headers.get("Set-Cookie") or "").split(";")[0]
            return r.status, json.loads(r.read().decode()), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, _read(e), dict(e.headers)
    except Exception as e:
        return 0, {"detail": str(e)}, {}


def wait(url: str, timeout: int = 20) -> bool:
    for _ in range(timeout * 2):
        s, _, _ = get(url)
        if s == 200:
            return True
        time.sleep(0.5)
    return False


def _port_busy(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(1)
        return s.connect_ex(("127.0.0.1", port)) == 0


def wait_for_free_ports() -> bool:
    """8000~8004가 빌 때까지 최대 3분 대기 (60초 간격 재시도)."""
    for attempt in range(1, 4):
        busy = [p for p in (8000, 8001, 8002, 8003, 8004) if _port_busy(p)]
        if not busy:
            return True
        log(f"포트 사용 중 {busy} — 다른 작업(매시간 점검 크론 등)이 실행 중일 수 있음. "
            f"{attempt}/3회 시도, 60초 대기 후 재시도")
        time.sleep(60)
    return False


def _parse_json(body: str) -> dict:
    try:
        return json.loads(body) if body else {}
    except Exception:
        return {}


def _past_z(seconds_ago: int) -> str:
    """과거 시각을 'Z' 접미사 ISO 형식으로 만든다."""
    return (datetime.now(timezone.utc) - timedelta(seconds=seconds_ago)).strftime(
        "%Y-%m-%dT%H:%M:%SZ")


def static_and_unit_checks() -> bool:
    """서버 없이 실행 가능한 검사: (d) 웹훅 payload 단위 테스트,
    (e) H-14 시드(_init 자동 시드·죽은 환경변수 배선 제거) 정적 확인."""
    ok = True
    # (d) 웹훅 payload의 tool 값 — notify 모듈을 직접 호출해 단위 테스트
    try:
        import httpx
        from app.notify import notify_critical_findings
        from app.store import Store
        if NOTIFY_DB.exists():
            NOTIFY_DB.unlink()
        store = Store(NOTIFY_DB)
        store.set_setting("webhook_url", "http://127.0.0.1:8899/hook")
        captured: dict = {}

        class FakeResp:
            status_code = 200

        class FakeClient:
            def __init__(self, *a, **k):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def post(self, url, json=None, **k):
                captured["url"] = url
                captured["payload"] = json
                return FakeResp()

        orig_client = httpx.Client
        httpx.Client = FakeClient
        try:
            res = notify_critical_findings(
                store, 1, "http://127.0.0.1:8001",
                [{"rule": "PP-06", "title": "SQL 인젝션", "severity": "심각",
                  "score": 90, "vulnerable": True, "system": "recruiter",
                  "evidence": "test"}])
        finally:
            httpx.Client = orig_client
        payload = captured.get("payload") or {}
        ok &= check("(d) 웹훅 payload tool=SideDoor",
                    payload.get("tool") == "SideDoor"
                    and payload.get("event") == "critical_findings"
                    and res.get("sent") is True,
                    f"tool={payload.get('tool')!r}, sent={res.get('sent')}")
        ok &= check("(d) 웹훅 payload에 옛날 제품명 없음",
                    "PerimeterProof" not in json.dumps(payload, ensure_ascii=False),
                    "payload에 PerimeterProof 문자열 없음")
    except Exception as e:
        ok &= check("(d) 웹훅 payload 단위 테스트", False, f"{type(e).__name__}: {e}")
    finally:
        if NOTIFY_DB.exists():
            NOTIFY_DB.unlink()

    # (e) H-14 시드 — 통합 결정: Store._init() 자동 시드가 정식 구현이다.
    # 환경변수 게이트 배선은 제거됐다. main.py에 죽은 환경변수 참조가
    # 없어야 하고, 신규 DB에는 데모 대상 3종이 자동 시드돼 있어야 한다.
    try:
        src = (ROOT / "app" / "main.py").read_text(encoding="utf-8")
        no_dead_gate = ("PERIMETERPROOF_SEED_DEMO_TARGETS" not in src
                        and "ensure_demo_targets" not in src)
        ok &= check("(e) H-14 죽은 시드 환경변수 배선 제거 (main.py)",
                    no_dead_gate, "SEED_DEMO_TARGETS/ensure_demo_targets 참조 없음")
        from app.store import Store as _Store
        _db = ROOT / "data" / "test-p0-appsec-h14.db"
        if _db.exists():
            _db.unlink()
        try:
            _store = _Store(_db)
            _names = {t["name"] for t in _store.list_targets()}
            ok &= check("(e) H-14 신규 DB 데모 대상 3종 자동 시드",
                        _names >= {"recruiter", "ods", "partner"},
                        f"targets={sorted(_names)}")
        finally:
            if _db.exists():
                _db.unlink()
    except Exception as e:
        ok &= check("(e) H-14 배선 정적 확인", False, f"{type(e).__name__}: {e}")
    return ok


def main() -> int:
    ok = True
    global COOKIE
    live = wait_for_free_ports()
    if not live:
        log("포트 확보 실패 — 8000~8004가 3분 대기 후에도 사용 중. "
            "라이브 테스트를 건너뛰고 정적·단위 검사만 실행한다.")
        ok &= static_and_unit_checks()
        log("=" * 60)
        log("RESULT: SKIPPED (포트 충돌 — 라이브 테스트 미실행)")
        return 2 if ok else 1

    env = dict(os.environ)
    env.update({"PYTHONPATH": str(ROOT), "PYTHONUNBUFFERED": "1",
                "PERIMETERPROOF_SECRET_KEY": "test-secret-key-for-p0-only",
                "PERIMETERPROOF_ADMIN_USER": TEST_ADMIN,
                "PERIMETERPROOF_ADMIN_PASSWORD": TEST_ADMIN_INIT_PW,
                "PERIMETERPROOF_DB_PATH": str(TEST_DB),
                # 속도 제한 잠금 만료 테스트용으로 짧게 (기본 900초)
                "PERIMETERPROOF_LOGIN_LOCKOUT_SECONDS": "3",
                # 예약 due 동작 테스트용으로 tick을 짧게
                "PERIMETERPROOF_SCHEDULER_TICK_SECONDS": "5"})
    if TEST_DB.exists():
        TEST_DB.unlink()

    mock = subprocess.Popen([str(PY), "-m", "uvicorn", "mock_app.main:app",
                             "--host", "127.0.0.1", "--port", "8001"],
                            cwd=ROOT, env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    app = subprocess.Popen([str(PY), "-m", "uvicorn", "app.main:app",
                            "--host", "127.0.0.1", "--port", "8000"],
                           cwd=ROOT, env=env,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        ok &= check("mock /health", wait(f"{MOCK}/health"), "8001 기동")
        ok &= check("app /health", wait(f"{APP}/api/health"), "8000 기동")

        # 0) 초기 관리자 로그인 + 정책 통과 비밀번호로 변경
        s, data, _ = login_req(TEST_ADMIN, TEST_ADMIN_INIT_PW)
        ok &= check("초기 관리자 로그인 + 비밀번호 변경 필요",
                    s == 200 and data.get("must_change_password") is True,
                    f"HTTP {s}")
        s, _, _ = post(f"{APP}/api/auth/change-password",
                       {"current_password": TEST_ADMIN_INIT_PW,
                        "new_password": TEST_ADMIN_PW})
        ok &= check("초기 비밀번호를 정책 통과 비밀번호로 변경",
                    s == 200, f"HTTP {s}")
        s, data, _ = login_req(TEST_ADMIN, TEST_ADMIN_PW)
        ok &= check("변경한 비밀번호로 재로그인",
                    s == 200 and data.get("must_change_password") is False,
                    f"HTTP {s}")
        admin_pw = TEST_ADMIN_PW

        # (a) H-02 로그인 속도 제한 (잠금 3초로 테스트)
        wrong = "Wrong-Pass-0000"
        statuses = []
        for _ in range(5):
            s, _, _ = login_req(TEST_ADMIN, wrong)
            statuses.append(s)
        ok &= check("(a) 틀린 비밀번호 5회 연속 모두 401",
                    statuses == [401] * 5, f"statuses={statuses}")
        s, _, headers = login_req(TEST_ADMIN, wrong)
        retry_after = {k.lower(): v for k, v in headers.items()}.get("retry-after")
        ok &= check("(a) 6번째 틀린 로그인 429 + Retry-After 헤더",
                    s == 429 and retry_after is not None,
                    f"HTTP {s}, Retry-After={retry_after}")
        s, _, _ = login_req(TEST_ADMIN, admin_pw)
        ok &= check("(a) 잠금 중 올바른 비밀번호도 429",
                    s == 429, f"HTTP {s}")
        time.sleep(4)  # 잠금 3초 만료 대기
        s, data, _ = login_req(TEST_ADMIN, admin_pw)
        ok &= check("(a) 잠금 만료 후 올바른 비밀번호 로그인 가능",
                    s == 200 and data.get("username") == TEST_ADMIN,
                    f"HTTP {s}")
        statuses = []
        for _ in range(4):
            s, _, _ = login_req(TEST_ADMIN, wrong)
            statuses.append(s)
        ok &= check("(a) 성공 후 실패 카운터 초기화 (틀린 비밀번호 4회 모두 401)",
                    statuses == [401] * 4, f"statuses={statuses}")
        statuses = []
        for _ in range(5):
            s, _, _ = login_req("ghost-user", wrong)
            statuses.append(s)
        s6, _, _ = login_req("ghost-user", wrong)
        ok &= check("(a) 다른 계정은 별도 카운터 (ghost-user 5회 401 후 6번째 429)",
                    statuses == [401] * 5 and s6 == 429,
                    f"statuses={statuses}, 6th={s6}")
        s, data, _ = login_req(TEST_ADMIN, admin_pw)
        ok &= check("(a) 관리자 세션 복원 (카운터 초기화)",
                    s == 200, f"HTTP {s}")

        # (b) M-4 비밀번호 정책
        s, _, _ = post(f"{APP}/api/auth/change-password",
                       {"current_password": admin_pw, "new_password": "Short1!ab"})
        ok &= check("(b) 12자 미만 비밀번호 변경 400", s == 400, f"HTTP {s}")
        s, _, _ = post(f"{APP}/api/auth/change-password",
                       {"current_password": admin_pw,
                        "new_password": "alllowercase123"})
        ok &= check("(b) 문자 종류 2종 이하 비밀번호 변경 400",
                    s == 400, f"HTTP {s}")
        s, _, _ = post(f"{APP}/api/auth/change-password",
                       {"current_password": admin_pw, "new_password": "A" * 73})
        ok &= check("(b) 72바이트 초과 비밀번호 변경 400", s == 400, f"HTTP {s}")
        s, _, _ = post(f"{APP}/api/auth/change-password",
                       {"current_password": admin_pw, "new_password": admin_pw})
        ok &= check("(b) 현재 비밀번호와 동일한 비밀번호 변경 400",
                    s == 400, f"HTTP {s}")
        new_pw = "New-Valid-Pass-2"
        s, _, _ = post(f"{APP}/api/auth/change-password",
                       {"current_password": admin_pw, "new_password": new_pw})
        ok &= check("(b) 유효한 비밀번호 변경 200", s == 200, f"HTTP {s}")
        s, data, _ = login_req(TEST_ADMIN, new_pw)
        ok &= check("(b) 변경한 비밀번호로 재로그인", s == 200, f"HTTP {s}")
        admin_pw = new_pw
        # 생성·관리자 수정 경로 + E2E 기존 비밀번호 충돌 확인
        s, _, _ = post(f"{APP}/api/auth/users",
                       {"username": "viewer-e2e", "password": "viewer-1234",
                        "role": "viewer"})
        ok &= check("(b) E2E 기존 비밀번호 viewer-1234(11자) 생성 400 — 정책 충돌 확인",
                    s == 400, f"HTTP {s}")
        s, _, _ = post(f"{APP}/api/auth/users",
                       {"username": "viewer1", "password": "Viewer-p0-1234",
                        "role": "viewer"})
        ok &= check("(b) 정책 통과 비밀번호로 viewer 생성 200", s == 200, f"HTTP {s}")
        s, _, _ = patch(f"{APP}/api/auth/users/viewer1",
                        {"password": "short"})
        ok &= check("(b) 관리자 수정: 짧은 비밀번호 400", s == 400, f"HTTP {s}")
        s, _, _ = patch(f"{APP}/api/auth/users/viewer1",
                        {"password": "Viewer-p0-5678"})
        ok &= check("(b) 관리자 수정: 유효한 비밀번호 200", s == 200, f"HTTP {s}")
        s, data, _ = login_req("viewer1", "Viewer-p0-5678")
        ok &= check("(b) 수정한 viewer 비밀번호로 로그인", s == 200, f"HTTP {s}")
        s, data, _ = login_req(TEST_ADMIN, admin_pw)
        ok &= check("(b) 관리자 세션 복원", s == 200, f"HTTP {s}")

        # (c) B-01 예약 next_run_at 정규화 + due 동작
        # 신규 DB에는 데모 대상 3종이 이미 시드돼 있다(Store._init, H-14).
        # recruiter가 있으면 그대로 쓰고, 없으면 직접 등록한다.
        s, body, _ = get(f"{APP}/api/targets")
        names = {t.get("name") for t in _parse_json(body).get("targets", [])}
        if "recruiter" in names:
            ok &= check("(c) 대상 recruiter 확인 (신규 DB 시드됨)",
                        True, f"targets={sorted(names)}")
        else:
            s, body, _ = post(f"{APP}/api/targets",
                              {"name": "recruiter", "base_url": MOCK})
            ok &= check("(c) 대상 recruiter 등록", s == 200, f"HTTP {s}")
        past_z = _past_z(120)
        s, body, _ = post(f"{APP}/api/schedules",
                          {"target_name": "recruiter", "frequency": "hourly",
                           "next_run_at": past_z})
        sched = _parse_json(body).get("schedule") or {}
        stored = sched.get("next_run_at", "")
        ok &= check("(c) Z 접미사 next_run_at이 +00:00으로 정규화돼 저장됨",
                    s == 200 and stored.endswith("+00:00"),
                    f"HTTP {s}, 입력={past_z}, 저장={stored!r}")
        s, _, _ = post(f"{APP}/api/schedules",
                       {"target_name": "recruiter", "frequency": "hourly",
                        "next_run_at": "not-a-date"})
        ok &= check("(c) 파싱 실패 next_run_at 400", s == 400, f"HTTP {s}")
        sched_id = sched.get("id")
        past_z2 = _past_z(60)
        s, body, _ = patch(f"{APP}/api/schedules/{sched_id}",
                           {"next_run_at": past_z2})
        stored2 = _parse_json(body).get("schedule", {}).get("next_run_at", "")
        ok &= check("(c) 수정 시에도 Z 접미사가 +00:00으로 정규화됨",
                    s == 200 and stored2.endswith("+00:00"),
                    f"HTTP {s}, 입력={past_z2}, 저장={stored2!r}")
        ran = False
        for _ in range(45):  # 최대 90초 대기 (tick 5초 + 스캔 시간)
            time.sleep(2)
            s, body, _ = get(f"{APP}/api/schedules")
            for row in _parse_json(body).get("schedules", []):
                if row.get("id") == sched_id and row.get("last_run_at"):
                    ran = True
                    break
            if ran:
                break
        ok &= check("(c) 과거 예약 due 동작 (스케줄러가 실행해 last_run_at 기록)",
                    ran, f"schedule_id={sched_id}")

        # (d)+(e) 정적·단위 검사 (서버와 무관하게 실행 가능)
        ok &= static_and_unit_checks()
    finally:
        mock.terminate()
        app.terminate()
        try:
            mock.wait(timeout=10)
            app.wait(timeout=10)
        except subprocess.TimeoutExpired:
            mock.kill()
            app.kill()
        if TEST_DB.exists():
            TEST_DB.unlink()
        if NOTIFY_DB.exists():
            NOTIFY_DB.unlink()
        busy = [p for p in (8000, 8001, 8002, 8003, 8004) if _port_busy(p)]
        log(f"종료 후 포트 확인: {'모두 비어 있음' if not busy else f'사용 중 {busy}'}")
        if busy:
            ok = False
    log("=" * 60)
    log(f"RESULT: {'ALL PASS' if ok else 'FAILURES PRESENT'}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
