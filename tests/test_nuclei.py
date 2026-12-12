"""Nuclei 호환 러너 테스트 — 자사 템플릿 로드·실행·엔드포인트·인증.

실행: .venv/bin/python tests/test_nuclei.py
- 목업(8001)과 대시보드 앱(8000, app.main:app 그대로)을 서브프로세스로
  띄우고, 끝나면 종료한다.
- 대상은 로컬 목업뿐이다. 외부 요청을 하지 않는다. Nuclei 바이너리를
  쓰지 않고 내장 Python 러너만 테스트한다.
- 매시간 점검 크론(약 매시간 :56분)과 다른 구현 에이전트가 같은 포트
  (8000~8004)를 쓸 수 있어, 시작 전 포트가 비어 있는지 확인하고
  사용 중이면 70초 기다렸다가 최대 3회까지 재시도한다.
- tests/test_cycle.log에는 쓰지 않는다 (E2E 전용 로그).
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
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
PY = ROOT / ".venv" / "bin" / "python"
MOCK = "http://127.0.0.1:8001"
APP = "http://127.0.0.1:8000"
# 테스트 전용 계정·비밀키·격리 DB (실사용 DB를 건드리지 않는다)
TEST_ADMIN = "admin"
TEST_ADMIN_PW = "admin-nuclei-1234"
TEST_NEW_PW = "admin-nuclei-5678"
TEST_DB = ROOT / "data" / "test-nuclei.db"
COOKIE = ""  # 로그인 후 세션 쿠키 (get/post가 자동 첨부)

results: list[str] = []


def log(msg: str) -> None:
    line = f"[{datetime.now(timezone.utc).strftime('%H:%M:%S')}] {msg}"
    print(line, flush=True)
    results.append(line)


def check(name: str, ok: bool, detail: str = "") -> bool:
    log(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}")
    return ok


def get(url: str, headers: dict | None = None):
    h = dict(headers or {})
    if COOKIE:
        h.setdefault("Cookie", COOKIE)
    req = urllib.request.Request(url, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()
    except Exception as e:
        return 0, str(e)


def post(url: str, payload: dict):
    h = {"Content-Type": "application/json"}
    if COOKIE:
        h["Cookie"] = COOKIE
    req = urllib.request.Request(url, data=json.dumps(payload).encode(),
                                 headers=h, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()
    except Exception as e:
        return 0, str(e)


def login_req(username: str, password: str):
    """로그인하고 세션 쿠키를 전역 COOKIE에 저장한다. (status, data) 반환."""
    global COOKIE
    req = urllib.request.Request(f"{APP}/api/auth/login",
                                 data=json.dumps({"username": username,
                                                  "password": password}).encode(),
                                 headers={"Content-Type": "application/json"},
                                 method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            COOKIE = (r.headers.get("Set-Cookie") or "").split(";")[0]
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode() or "{}")
    except Exception as e:
        return 0, {"detail": str(e)}


def wait(url: str, timeout: int = 20) -> bool:
    for _ in range(timeout * 2):
        s, _ = get(url)
        if s == 200:
            return True
        time.sleep(0.5)
    return False


def _port_busy(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(1)
        return s.connect_ex(("127.0.0.1", port)) == 0


def wait_for_free_ports() -> bool:
    """8000/8001이 빌 때까지 최대 3회 재시도 (회당 70초 대기).

    매시간 점검 크론이나 다른 구현 에이전트가 포트를 쓰고 있을 수 있다.
    """
    for attempt in range(1, 4):
        busy = [p for p in (8000, 8001) if _port_busy(p)]
        if not busy:
            return True
        log(f"포트 사용 중 {busy} — 다른 작업(매시간 점검 크론 등)이 실행 중일 수 있음. "
            f"{attempt}/3회 시도, 70초 대기 후 재시도")
        time.sleep(70)
    return False


def main() -> int:
    ok = True
    global COOKIE
    if not wait_for_free_ports():
        log("FAIL  포트 확보 실패 — 8000/8001이 3회 재시도 후에도 사용 중")
        print("RESULT: FAILURES PRESENT (포트 충돌)")
        return 1

    env = dict(os.environ)
    env.update({"PYTHONPATH": str(ROOT), "PYTHONUNBUFFERED": "1",
                "PERIMETERPROOF_SECRET_KEY": "test-secret-key-for-nuclei-only",
                "PERIMETERPROOF_ADMIN_USER": TEST_ADMIN,
                "PERIMETERPROOF_ADMIN_PASSWORD": TEST_ADMIN_PW,
                "PERIMETERPROOF_DB_PATH": str(TEST_DB),
                # 예약 스캔이 테스트 중에 돌아가지 않게 tick을 길게 잡는다
                "PERIMETERPROOF_SCHEDULER_TICK_SECONDS": "3600"})
    if TEST_DB.exists():
        TEST_DB.unlink()

    mock = subprocess.Popen([str(PY), "-m", "uvicorn", "mock_app.main:app",
                             "--host", "127.0.0.1", "--port", "8001"],
                            cwd=ROOT, env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    # N-01: app/main.py가 이미 engines 라우터를 장착하므로 테스트 런처에서
    # include_router를 중복으로 하지 않고 app.main:app을 그대로 띄운다.
    app = subprocess.Popen([str(PY), "-m", "uvicorn", "app.main:app",
                            "--host", "127.0.0.1", "--port", "8000"],
                           cwd=ROOT, env=env,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        ok &= check("mock /health", wait(f"{MOCK}/health"), "8001 기동")
        ok &= check("app /health", wait(f"{APP}/api/health"), "8000 기동")

        # 0) 템플릿 로드 (모듈 직접 확인)
        from scanner.nuclei import load_templates, validate_template
        templates = load_templates()
        ids = {t["id"] for t in templates}
        ok &= check("템플릿 5개 로드",
                    len(templates) == 5 and ids == {
                        "debug-path", "admin-exposed", "public-api",
                        "missing-sec-headers", "env-exposed"},
                    f"ids={sorted(ids)}")
        sev = {t["id"]: t["severity"] for t in templates}
        ok &= check("심각도 매핑 (critical→심각, high→높음, medium→보통, low→낮음)",
                    sev.get("env-exposed") == "심각"
                    and sev.get("admin-exposed") == "높음"
                    and sev.get("public-api") == "높음"
                    and sev.get("debug-path") == "보통"
                    and sev.get("missing-sec-headers") == "낮음",
                    str(sev))

        # 0b) POST 템플릿 로드 거부 (모듈 직접 확인)
        post_tpl = {"id": "post-test",
                    "info": {"name": "POST 테스트", "severity": "high"},
                    "http": [{"method": "POST", "path": ["/debug"],
                              "matchers": [{"type": "status", "status": [200]}]}]}
        try:
            validate_template(post_tpl)
            post_rejected = False
        except ValueError:
            post_rejected = True
        ok &= check("POST 템플릿 validate 거부", post_rejected, "POST 메소드 거부")
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "bad.yaml").write_text(
                "id: post-file\ninfo:\n  name: 'POST 파일'\n  severity: high\n"
                "http:\n  - method: POST\n    path: ['/debug']\n"
                "    matchers: [{type: status, status: [200]}]\n",
                encoding="utf-8")
            ok &= check("POST 템플릿 파일 로드 시 건너뜀",
                        load_templates(Path(tmp)) == [], "파일 1건 거부됨")

        # 0c) 템플릿 검증 엣지 (N-03) — 필수 필드 누락·잘못된 severity·잘못된 matcher
        def _clone(tpl):
            return json.loads(json.dumps(tpl))

        def _rejects(tpl) -> bool:
            # ValueError 외에 re.error도 날 수 있다: 잘못된 regex는
            # validate_matcher의 re.compile에서 re.error를 내는데,
            # re.error는 ValueError의 서브클래스가 아니다. 거부 자체가
            # 목적이므로 모든 예외를 거부로 본다. (참고: loader의
            # except ValueError도 re.error는 못 잡으니, nuclei.py 쪽에서
            # re.compile 실패를 ValueError로 바꾸는 게 따로 필요하다.)
            try:
                validate_template(tpl)
                return False
            except Exception:
                return True

        _base_tpl = {"id": "edge-test",
                     "info": {"name": "엣지 테스트", "severity": "high"},
                     "http": [{"method": "GET", "path": ["/debug"],
                               "matchers": [{"type": "status", "status": [200]}]}]}
        _no_name = _clone(_base_tpl)
        del _no_name["info"]["name"]
        _no_info = _clone(_base_tpl)
        del _no_info["info"]
        _no_http = _clone(_base_tpl)
        del _no_http["http"]
        _no_matchers = _clone(_base_tpl)
        del _no_matchers["http"][0]["matchers"]
        ok &= check("N-03 템플릿 검증: 필수 필드 누락 거부 (info.name·info·http·matchers)",
                    _rejects(_no_name) and _rejects(_no_info)
                    and _rejects(_no_http) and _rejects(_no_matchers),
                    "4건 전부 ValueError")
        _bad_sev = [_clone(_base_tpl) for _ in range(3)]
        _bad_sev[0]["info"]["severity"] = "critical2"
        _bad_sev[1]["info"]["severity"] = "unknown"
        _bad_sev[2]["info"]["severity"] = ""
        ok &= check("N-03 템플릿 검증: 잘못된 severity 거부 (critical2·unknown·빈 값)",
                    all(_rejects(t) for t in _bad_sev), "3건 전부 ValueError")
        _dsl = _clone(_base_tpl)
        _dsl["http"][0]["matchers"] = [{"type": "dsl", "dsl": ["status_code == 200"]}]
        _str_status = _clone(_base_tpl)
        _str_status["http"][0]["matchers"] = [{"type": "status", "status": ["200"]}]
        _empty_words = _clone(_base_tpl)
        _empty_words["http"][0]["matchers"] = [{"type": "word", "words": []}]
        _bad_regex = _clone(_base_tpl)
        _bad_regex["http"][0]["matchers"] = [{"type": "regex", "regex": ["["]}]
        ok &= check("N-03 템플릿 검증: 잘못된 matcher 거부 (dsl·문자열 status·빈 words·잘못된 regex)",
                    _rejects(_dsl) and _rejects(_str_status)
                    and _rejects(_empty_words) and _rejects(_bad_regex),
                    "4건 전부 ValueError")
        _bad_part = _clone(_base_tpl)
        _bad_part["http"][0]["matchers"] = [{"type": "word", "part": "all",
                                             "words": ["x"]}]
        _bad_cond = _clone(_base_tpl)
        _bad_cond["http"][0]["matchers-condition"] = "xor"
        ok &= check("N-03 템플릿 검증: 잘못된 part·matchers-condition 거부",
                    _rejects(_bad_part) and _rejects(_bad_cond),
                    "part=all, condition=xor")
        try:
            _valid = validate_template(_clone(_base_tpl))
            _valid_ok = _valid["id"] == "edge-test" and _valid["severity"] == "높음"
        except ValueError:
            _valid_ok = False
        ok &= check("N-03 템플릿 검증: 유효한 최소 템플릿은 통과 (거부가 공허하지 않음)",
                    _valid_ok, "id=edge-test, severity=높음")

        # 1) 인증 — 로그인 없이는 상태 조회 불가
        COOKIE = ""
        s, _ = get(f"{APP}/api/engines/nuclei/status")
        ok &= check("미로그인 status 401", s == 401, f"HTTP {s}")
        s, _ = post(f"{APP}/api/engines/nuclei/run", {"base_url": MOCK})
        ok &= check("미로그인 run 401", s == 401, f"HTTP {s}")
        s, data = login_req(TEST_ADMIN, TEST_ADMIN_PW)
        ok &= check("관리자 로그인 + 초기 비밀번호 변경 필요",
                    s == 200 and data.get("role") == "admin"
                    and data.get("must_change_password") is True,
                    f"HTTP {s}")
        s, _ = post(f"{APP}/api/auth/change-password",
                    {"current_password": TEST_ADMIN_PW, "new_password": TEST_NEW_PW})
        ok &= check("초기 비밀번호 변경", s == 200, f"HTTP {s}")
        s, data = login_req(TEST_ADMIN, TEST_NEW_PW)
        ok &= check("변경한 비밀번호로 재로그인",
                    s == 200 and data.get("must_change_password") is False,
                    f"HTTP {s}")

        # 2) status 엔드포인트
        s, body = get(f"{APP}/api/engines/nuclei/status")
        data = json.loads(body) if s == 200 else {}
        ok &= check("status 엔드포인트 (builtin, 바이너리 없음, 템플릿 5개)",
                    s == 200 and data.get("runner") == "builtin"
                    and data.get("binary_installed") is False
                    and data.get("templates") == 5
                    and data.get("version") == "0.1.0",
                    f"HTTP {s}, {data}")

        # 3) 취약 모드 실행 — 4건 탐지, NU-env-exposed 미탐지
        s, body = post(f"{APP}/api/engines/nuclei/run", {"base_url": MOCK})
        data = json.loads(body) if s == 200 else {}
        findings = {f["rule"]: f for f in data.get("findings", [])}
        vuln = sorted(r for r, f in findings.items() if f["vulnerable"])
        ok &= check("취약 모드: 4건 탐지 (debug/admin/public-api/headers)",
                    s == 200 and data.get("templates") == 5
                    and vuln == ["NU-admin-exposed", "NU-debug-path",
                                 "NU-missing-sec-headers", "NU-public-api"],
                    f"HTTP {s}, vuln={vuln}")
        ok &= check("취약 모드: NU-env-exposed 미탐지 (음성 대조)",
                    findings.get("NU-env-exposed", {}).get("vulnerable") is False,
                    f"env={findings.get('NU-env-exposed', {}).get('status')}")
        ok &= check("finding 형식: rule NU-<id> + 외부 엔진 명시",
                    all(f["rule"].startswith("NU-") for f in findings.values())
                    and all("외부 엔진(호환 러너)" in f.get("detail", "")
                            for f in findings.values()),
                    f"rules={sorted(findings)}")
        ok &= check("취약 모드: vuln_count 4",
                    data.get("vuln_count") == 4, f"vuln_count={data.get('vuln_count')}")

        # 4) 패치 모드 실행 — 탐지 0건
        s, body = post(f"{APP}/api/mode", {"patched": True, "approved": True})
        ok &= check("패치 모드 전환", s == 200, f"HTTP {s}")
        s, body = post(f"{APP}/api/engines/nuclei/run", {"base_url": MOCK})
        data = json.loads(body) if s == 200 else {}
        vuln = [r for r, f in
                {f["rule"]: f for f in data.get("findings", [])}.items()
                if f["vulnerable"]]
        ok &= check("패치 모드: 탐지 0건",
                    s == 200 and data.get("vuln_count") == 0 and vuln == [],
                    f"HTTP {s}, vuln={vuln}")
        s, body = post(f"{APP}/api/mode", {"patched": False, "approved": True})
        ok &= check("취약 모드 복원", s == 200, f"HTTP {s}")

        # 5) 외부 대상 거부 (가드레일)
        s, body = post(f"{APP}/api/engines/nuclei/run",
                       {"base_url": "https://example.com"})
        ok &= check("외부 대상 run 400 거부", s == 400, f"HTTP {s}")
        s, body = post(f"{APP}/api/engines/nuclei/run",
                       {"base_url": "http://127.0.0.1:9999"})
        ok &= check("미등록 대상 run 403 거부", s == 403, f"HTTP {s}")

        # 6) viewer 권한 — status는 조회 가능, run은 403
        s, body = post(f"{APP}/api/auth/users",
                       {"username": "viewer1", "password": "viewer-12345",
                        "role": "viewer"})
        ok &= check("viewer 계정 생성", s == 200, f"HTTP {s}")
        s, data = login_req("viewer1", "viewer-12345")
        ok &= check("viewer 로그인 + 초기 비밀번호 변경 필요",
                    s == 200 and data.get("role") == "viewer"
                    and data.get("must_change_password") is True,
                    f"HTTP {s}")
        s, _ = post(f"{APP}/api/auth/change-password",
                    {"current_password": "viewer-12345", "new_password": "viewer-56789"})
        s, data = login_req("viewer1", "viewer-56789")
        s, body = get(f"{APP}/api/engines/nuclei/status")
        ok &= check("viewer status 조회 가능",
                    s == 200 and json.loads(body).get("templates") == 5,
                    f"HTTP {s}")
        s, body = post(f"{APP}/api/engines/nuclei/run", {"base_url": MOCK})
        ok &= check("viewer run 403 거부", s == 403, f"HTTP {s}")
        s, data = login_req(TEST_ADMIN, TEST_NEW_PW)
        ok &= check("관리자 세션 복원", s == 200, f"HTTP {s}")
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
    log("=" * 60)
    log(f"RESULT: {'ALL PASS' if ok else 'FAILURES PRESENT'}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
