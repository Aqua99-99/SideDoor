"""E2E 테스트 — 목업 발견 → 점검 → 패치 전 뚫림 → 패치 후 차단 → 보고서 생성.

실행: .venv/bin/python tests/test_e2e.py
- 두 FastAPI 서버를 서브프로세스로 띄우고(127.0.0.1만), 끝나면 종료한다.
- 대상은 로컬 목업뿐이다. 외부 요청을 하지 않는다.
- 결과를 tests/test_cycle.log에 남긴다.
"""
from __future__ import annotations

import subprocess
import sys
import os
import time
import urllib.request
import json
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOG = ROOT / "tests" / "test_cycle.log"
PY = ROOT / ".venv" / "bin" / "python"
MOCK = "http://127.0.0.1:8001"
APP = "http://127.0.0.1:8000"
# v3.0 A단계 테스트용 계정·비밀키 (테스트 전용, 격리 DB 사용)
TEST_ADMIN = "admin"
TEST_ADMIN_PW = "admin-e2e-1234"
TEST_NEW_PW = "admin-e2e-5678"
TEST_DB = ROOT / "data" / "test-e2e.db"

# 프로파일별 E2E 기대값 (외부 피드백 방향 A). 취약 건수 단언은 숫자를
# 직접 쓰지 않고 여기서 가져온다 — 프로파일이 바뀌면 기대값도 프로파일
# 단위로 명시해 바꾼다. sidedoor-mock: 룰 11종 x 시스템 3개 = 33건.
PROFILE_EXPECTATIONS = {
    "sidedoor-mock": {
        "rules": 11,            # PP-01~PP-11
        "vuln_per_system": 11,  # 취약 모드에서 전종 취약
        "systems": 3,           # recruiter/ods/partner
        "total_vuln": 33,       # 11 x 3
    },
}
EXPECTED = PROFILE_EXPECTATIONS["sidedoor-mock"]
COOKIE = ""  # 로그인 후 세션 쿠키 (get/post가 자동 첨부)

results: list[str] = []


def log(msg: str) -> None:
    line = f"[{datetime.now(timezone.utc).strftime('%H:%M:%S')}] {msg}"
    print(line, flush=True)
    results.append(line)


def check(name: str, ok: bool, detail: str = "") -> bool:
    ok = bool(ok)  # and-체인 마지막 피연산자가 문자열 등 비bool일 수 있어 bool로 강제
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


def post_raw(url: str, raw: bytes, content_type: str = "application/json"):
    """원시 바이트 POST (P2 T-07: 잘못된 JSON 422 확인용)."""
    h = {"Content-Type": content_type}
    if COOKIE:
        h["Cookie"] = COOKIE
    req = urllib.request.Request(url, data=raw, headers=h, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()
    except Exception as e:
        return 0, str(e)


def get_bytes(url: str):
    """바이너리 응답용 GET (PDF 등). (status, bytes, content_type) 반환."""
    h = {}
    if COOKIE:
        h["Cookie"] = COOKIE
    req = urllib.request.Request(url, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read(), r.headers.get("Content-Type", "")
    except urllib.error.HTTPError as e:
        return e.code, e.read(), ""
    except Exception as e:
        return 0, b"", str(e)


def patch(url: str, payload: dict):
    h = {"Content-Type": "application/json"}
    if COOKIE:
        h["Cookie"] = COOKIE
    req = urllib.request.Request(url, data=json.dumps(payload).encode(),
                                 headers=h, method="PATCH")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()
    except Exception as e:
        return 0, str(e)


def delete(url: str):
    h = {}
    if COOKIE:
        h["Cookie"] = COOKIE
    req = urllib.request.Request(url, headers=h, method="DELETE")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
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


def main() -> int:
    ok = True
    # 이전 실행에서 남은 서버가 포트를 잡고 있으면 새 서버가 뜨지 않고
    # 오래된 서버·DB에 테스트가 붙는 일이 생긴다. 시작 전에 정리한다.
    subprocess.run([str(ROOT / "stop.sh")], cwd=ROOT,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1)
    # 실사용 환경과 동일하게 프록시 환경변수를 그대로 물려준다.
    # (trust_env=False가 없으면 여기서 실패해야 한다 — 회귀 방지)
    env = dict(os.environ)
    env.update({"PYTHONPATH": str(ROOT), "PYTHONUNBUFFERED": "1",
                # v3.0 A단계: 테스트 전용 비밀키·관리자 계정·격리 DB
                "SIDEDOOR_SECRET_KEY": "test-secret-key-for-e2e-only",
                "SIDEDOOR_ADMIN_USER": TEST_ADMIN,
                "SIDEDOOR_ADMIN_PASSWORD": TEST_ADMIN_PW,
                "SIDEDOOR_DB_PATH": str(TEST_DB),
                # B단계: 스케줄러 tick을 5초로 줄여 예약 자동 실행을 테스트에서 확인한다
                "SIDEDOOR_SCHEDULER_TICK_SECONDS": "5"})
    if TEST_DB.exists():
        TEST_DB.unlink()
    mock = subprocess.Popen([str(PY), "-m", "uvicorn", "mock_app.main:app",
                             "--host", "127.0.0.1", "--port", "8001"],
                            cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    internal = subprocess.Popen([str(PY), "-m", "uvicorn", "mock_app.internal_service:app",
                                "--host", "127.0.0.1", "--port", "8002"],
                               cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    env_ods = dict(env)
    env_ods.update({"MOCK_SERVICE": "ods",
                    "MOCK_DB_PATH": str(ROOT / "mock_app" / "customers-ods.db")})
    ods = subprocess.Popen([str(PY), "-m", "uvicorn", "mock_app.main:app",
                            "--host", "127.0.0.1", "--port", "8003"],
                           cwd=ROOT, env=env_ods, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    env_partner = dict(env)
    env_partner.update({"MOCK_SERVICE": "partner",
                        "MOCK_DB_PATH": str(ROOT / "mock_app" / "customers-partner.db")})
    partner = subprocess.Popen([str(PY), "-m", "uvicorn", "mock_app.main:app",
                                "--host", "127.0.0.1", "--port", "8004"],
                               cwd=ROOT, env=env_partner, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    app = subprocess.Popen([str(PY), "-m", "uvicorn", "app.main:app",
                            "--host", "127.0.0.1", "--port", "8000"],
                           cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        ok &= check("mock /health", wait(f"{MOCK}/health"), "8001 기동")
        ok &= check("internal /health", wait("http://127.0.0.1:8002/health"), "8002 기동")
        ok &= check("ods /health", wait("http://127.0.0.1:8003/health"), "8003 기동")
        ok &= check("partner /health", wait("http://127.0.0.1:8004/health"), "8004 기동")
        ok &= check("app /health", wait(f"{APP}/api/health"), "8000 기동")

        # 0) 인증 (v3.0 A단계) — 로그인 없이는 점검 API 사용 불가
        s, body = post(f"{APP}/api/scan", {"base_url": MOCK})
        ok &= check("인증: 로그인 없는 스캔 401 거부", s == 401, f"HTTP {s}")
        s, data = login_req(TEST_ADMIN, "wrong-password")
        ok &= check("인증: 틀린 비밀번호 401 거부", s == 401, f"HTTP {s}")
        s, data = login_req(TEST_ADMIN, TEST_ADMIN_PW)
        ok &= check("인증: 관리자 로그인 성공 + 초기 비밀번호 변경 필요",
                    s == 200 and data.get("role") == "admin"
                    and data.get("must_change_password") is True,
                    f"HTTP {s}, role={data.get('role')}")
        s, body = post(f"{APP}/api/auth/change-password",
                       {"current_password": TEST_ADMIN_PW, "new_password": TEST_NEW_PW})
        ok &= check("인증: 초기 비밀번호 변경 강제 후 변경 성공",
                    s == 200, f"HTTP {s}")
        s, data = login_req(TEST_ADMIN, TEST_NEW_PW)
        ok &= check("인증: 변경한 비밀번호로 재로그인 성공",
                    s == 200 and data.get("must_change_password") is False,
                    f"HTTP {s}")
        # 조회자(viewer)는 읽기만 가능, 스캔은 403
        s, body = post(f"{APP}/api/auth/users",
                       {"username": "viewer1", "password": "viewer-12345", "role": "viewer"})
        ok &= check("인증: 관리자 계정 생성 (viewer)",
                    s == 200, f"HTTP {s}")
        s, data = login_req("viewer1", "viewer-12345")
        ok &= check("인증: 조회자 로그인 + 비밀번호 변경 필요",
                    s == 200 and data.get("role") == "viewer"
                    and data.get("must_change_password") is True,
                    f"HTTP {s}")
        s, body = post(f"{APP}/api/scan", {"base_url": MOCK})
        ok &= check("인증: 초기 비밀번호 미변경 조회자는 스캔 403",
                    s == 403, f"HTTP {s}")
        s, body = post(f"{APP}/api/auth/change-password",
                       {"current_password": "viewer-12345", "new_password": "viewer-56789"})
        s, data = login_req("viewer1", "viewer-56789")
        s, body = post(f"{APP}/api/scan", {"base_url": MOCK})
        ok &= check("인증: 조회자 스캔 403 거부 (읽기 전용)",
                    s == 403, f"HTTP {s}")
        s, body = get(f"{APP}/api/targets")
        ok &= check("인증: 조회자 대상 목록 읽기 가능",
                    s == 200 and len(json.loads(body).get("targets", [])) == 3,
                    f"HTTP {s}")
        # 이후 검사는 관리자 세션으로 진행
        s, data = login_req(TEST_ADMIN, TEST_NEW_PW)
        ok &= check("인증: 관리자 세션 복원", s == 200, f"HTTP {s}")

        # 1) 발견
        s, body = post(f"{APP}/api/discover", {"base_url": MOCK})
        data = json.loads(body) if s == 200 else {}
        assets = [a["asset"] for a in data.get("assets", [])]
        ok &= check("발견: 자산 5개 이상", len(assets) >= 5, f"발견 {len(assets)}개: {assets}")
        ok &= check("발견: 모집인/직원/관리 자산 포함",
                    any("recruiter" in a for a in assets) and any("ods" in a for a in assets)
                    and any("admin" in a for a in assets), str(assets))

        # 2) 점검 (취약 모드) — PP-01~PP-11 전종 11건
        s, body = post(f"{APP}/api/scan", {"base_url": MOCK})
        data = json.loads(body) if s == 200 else {}
        findings = {f["rule"]: f for f in data.get("findings", [])}
        vuln = [r for r, f in findings.items() if f["vulnerable"]]
        ok &= check("점검: PP-01/02/03/09 취약 검출",
                    all(findings.get(r, {}).get("vulnerable") for r in ("PP-01", "PP-02", "PP-03", "PP-09")),
                    f"취약 {len(vuln)}건: {sorted(vuln)}")
        ok &= check("점검: PP-04/06/07 신규 취약 검출",
                    all(findings.get(r, {}).get("vulnerable") for r in ("PP-04", "PP-06", "PP-07")),
                    f"신규: {[r for r in ('PP-04', 'PP-06', 'PP-07') if findings.get(r, {}).get('vulnerable')]}")
        ok &= check("점검: 총 취약 11건 (PP-01~PP-11 전종)",
                    len(vuln) == 11 and len(findings) == 11, f"{len(vuln)}건 / 룰 {len(findings)}종")
        # v3.0 A단계: 스캔 이력이 SQLite DB에 남는다
        scan_id = data.get("scan_id")
        s, body = get(f"{APP}/api/scans/{scan_id}") if scan_id else (0, "{}")
        saved = json.loads(body) if s == 200 else {}
        ok &= check("영속 저장소: 스캔 이력 DB 저장·조회",
                    s == 200 and saved.get("vuln_count") == 11
                    and len(saved.get("findings", [])) == 11,
                    f"scan_id={scan_id}, vuln={saved.get('vuln_count')}")
        # 독립 검증자: 보고 전 재점검 — 취약 모드라 재점검도 일치해 전부 verified
        _ver = data.get("verification", {}) if isinstance(data, dict) else {}
        ok &= check("독립 검증자: 스캔 응답에 verification 요약 (verified 11건)",
                    _ver.get("verified") == 11 and _ver.get("total") == 11
                    and _ver.get("refuted") == 0,
                    f"verification={_ver}")
        ok &= check("독립 검증자: 발견마다 verification.status=verified 기록",
                    len(data.get("findings", [])) == 11
                    and all(isinstance(f.get("verification"), dict)
                            and f["verification"].get("status") == "verified"
                            and f["verification"].get("basis")
                            for f in data.get("findings", [])),
                    f"sample={data.get('findings', [{}])[0].get('verification')}")
        s, body = get(f"{APP}/api/export?format=sarif")
        ok &= check("독립 검증자: SARIF 증적에 verification_status 포함",
                    s == 200 and "verification_status" in body
                    and body.count("verification_status") >= 11,
                    f"HTTP {s}, occurrences={body.count('verification_status') if s == 200 else 0}")


        # 2b) 타겟 프로파일 (외부 피드백 방향 A) — run_checks(profile)
        # 목업 하드코드가 profiles/sidedoor-mock.yaml로 분리됐고, 같은
        # 프로파일로 실행하면 기존과 같은 findings가 나와야 한다.
        sys.path.insert(0, str(ROOT))
        import copy as _copy
        import yaml as _yaml
        from scanner.checks import run_checks as _run_checks
        from scanner.profile import (
            ProfileError as _ProfileError,
            build_auth_headers as _build_auth_headers,
            extract_token_path as _extract_token_path,
            load_profile as _load_profile,
            render_login_body as _render_login_body,
            validate_profile as _validate_profile,
        )
        _profile = _load_profile("sidedoor-mock")
        ok &= check("프로파일: sidedoor-mock 로드 (checks 11종·actors 2·resources 2)",
                    _profile.name == "sidedoor-mock"
                    and len(_profile.enabled_checks()) == EXPECTED["rules"]
                    and set(_profile.actors) == {"recruiter-a", "recruiter-b"}
                    and _profile.resource("customer-75")["owner_of"] == "recruiter-b",
                    f"name={_profile.name}, checks={len(_profile.enabled_checks())}")
        _pf = {f["rule"]: f for f in _run_checks(_profile)}
        ok &= check("프로파일: run_checks(profile) 동등성 (취약 11건·PP-01 evidence 동일)",
                    len(_pf) == EXPECTED["rules"]
                    and sum(1 for f in _pf.values() if f["vulnerable"]) == EXPECTED["vuln_per_system"]
                    and _pf["PP-01"]["evidence"] ==
                    "GET /recruiter/loans/75 as token-a -> HTTP 200 (고객 데이터 확인)",
                    f"vuln={sum(1 for f in _pf.values() if f['vulnerable'])}, "
                    f"pp01={_pf.get('PP-01', {}).get('evidence')}")
        _raw_profile = _yaml.safe_load(
            (ROOT / "profiles" / "sidedoor-mock.yaml").read_text(encoding="utf-8"))
        _subset = _copy.deepcopy(_raw_profile)
        _subset["checks"] = [c for c in _subset["checks"]
                             if c["id"] in ("PP-05", "PP-08")]
        _subset_findings = _run_checks(_validate_profile(_subset))
        ok &= check("프로파일: checks 부분집합만 실행 (PP-05·PP-08 2건)",
                    [f["rule"] for f in _subset_findings] == ["PP-05", "PP-08"],
                    f"rules={[f['rule'] for f in _subset_findings]}")
        ok &= check("프로파일: auth 3종 헤더 구성 (header/bearer/cookie)",
                    _build_auth_headers({"type": "header", "header": "X-Recruiter-Token"}, "token-a")
                    == {"X-Recruiter-Token": "token-a"}
                    and _build_auth_headers({"type": "bearer"}, "abc")
                    == {"Authorization": "Bearer abc"}
                    and _build_auth_headers({"type": "cookie", "cookie_name": "sid"}, "abc")
                    == {"Cookie": "sid=abc"},
                    "header/bearer/cookie")
        ok &= check("프로파일: 로그인 바디 템플릿 + token_path 추출",
                    _render_login_body({"username": "{username}", "password": "{password}"},
                                       {"username": "u1", "password": "p1"})
                    == {"username": "u1", "password": "p1"}
                    and _extract_token_path({"data": {"token": "t-1"}}, "data.token") == "t-1"
                    and _extract_token_path({"data": {}}, "data.token") is None,
                    "login body/token_path")
        _bad_rule = _copy.deepcopy(_raw_profile)
        _bad_rule["checks"] = [{"id": "PP-99", "path": "/x"}]
        _bad_owner = _copy.deepcopy(_raw_profile)
        for _c in _bad_owner["checks"]:
            if _c["id"] == "PP-01":
                _c["actor"] = "recruiter-b"  # 자원 소유자와 동일 — 점검 불성립
        _rejected = 0
        for _bad in (_bad_rule, _bad_owner):
            try:
                _validate_profile(_bad)
            except _ProfileError:
                _rejected += 1
        ok &= check("프로파일: 잘못된 프로파일 거부 (모르는 룰·PP-01 소유자 동일)",
                    _rejected == 2, f"rejected={_rejected}/2")
        s, body = post(f"{APP}/api/scan",
                       {"base_url": MOCK, "profile": "sidedoor-mock"})
        _scan_profile = json.loads(body) if s == 200 else {}
        ok &= check("프로파일: API profile 지정 스캔 (취약 11건)",
                    s == 200
                    and _scan_profile.get("vuln_count") == EXPECTED["vuln_per_system"],
                    f"HTTP {s}, vuln={_scan_profile.get('vuln_count')}")
        s, body = post(f"{APP}/api/scan",
                       {"base_url": MOCK, "profile": "no-such-profile"})
        ok &= check("프로파일: API 알 수 없는 프로파일 400 거부",
                    s == 400, f"HTTP {s}")

        # 2c) 외부 앱 프로파일 (외부 피드백 방향 B) — Juice Shop 표면.
        # 실물 실행이 아니라 API 형태 픽스처 검증이며, 실행 자체는
        # tests/test_external_profile.py가 맡는다. 여기서는 프로파일이
        # 로드되고 활성/비활성 룰 구분이 명시됐는지만 확인한다.
        _juice = _load_profile("juice-shop")
        ok &= check("외부 프로파일: juice-shop 로드 (활성 7종·비활성 4종)",
                    [c["id"] for c in _juice.enabled_checks()]
                    == ["PP-01", "PP-02", "PP-03", "PP-05",
                        "PP-06", "PP-08", "PP-09"]
                    and [c["id"] for c in _juice.checks
                         if not c.get("enabled", True)]
                    == ["PP-04", "PP-07", "PP-10", "PP-11"],
                    f"enabled={len(_juice.enabled_checks())}")
        ok &= check("외부 프로파일: bearer 로그인 + data_path/count_path",
                    _juice.auth.get("type") == "bearer"
                    and _juice.auth["login"]["token_path"]
                    == "authentication.token"
                    and _juice.resource("basket-1")["data_path"] == "data"
                    and _juice.check("PP-06")["count_path"] == "data",
                    "juice-shop auth/unwrap")
        _bad_path = _copy.deepcopy(_yaml.safe_load(
            (ROOT / "profiles" / "juice-shop.yaml").read_text(encoding="utf-8")))
        _bad_path["resources"][0]["data_path"] = "../etc"
        try:
            _validate_profile(_bad_path)
            _bad_path_rejected = False
        except _ProfileError:
            _bad_path_rejected = True
        ok &= check("외부 프로파일: 잘못된 data_path 거부",
                    _bad_path_rejected, "data_path=../etc")

        # 3) 패치 전 뚫림 직접 확인 (PP-01)
        s, _ = get(f"{MOCK}/recruiter/loans/75", {"X-Recruiter-Token": "token-a"})
        ok &= check("패치 전 PP-01: 타인 조회 200", s == 200, f"HTTP {s}")

        # 3b) 패치 전 신규 룰 직접 확인 (PP-04/06/07)
        import urllib.parse
        q = urllib.parse.quote("' OR '1'='1")
        s, body = get(f"{MOCK}/recruiter/search?q={q}", {"X-Recruiter-Token": "token-a"})
        cnt = json.loads(body).get("count", -1) if s == 200 else -1
        ok &= check("패치 전 PP-06: 주입 검색 전체 100건", cnt == 100, f"count={cnt}")
        u = urllib.parse.quote("http://127.0.0.1:8002/metadata", safe="")
        s, _ = get(f"{MOCK}/api/fetch?url={u}", {"X-Recruiter-Token": "token-a"})
        ok &= check("패치 전 PP-07: 내부 fetch 200 허용", s == 200, f"HTTP {s}")
        # PP-04는 E2E에서 직접 multipart를 구성하지 않고 스캐너 판정으로 확인한다
        # (스캐너가 무해한 마커 파일을 업로드해 200 수락 여부를 본다).

        # 3c) 1단계 진짜 재현 확인 — 시뮬레이션이 아니라 실제 동작인지 검증
        # PP-06: 검색 응답이 실제 SQL 실행 결과인지 (real_sql + string-concat)
        s, body = get(f"{MOCK}/recruiter/search?q={q}", {"X-Recruiter-Token": "token-a"})
        d = json.loads(body) if s == 200 else {}
        ok &= check("진짜 재현 PP-06: 실제 SQL 실행",
                    d.get("real_sql") is True and d.get("query_kind") == "string-concat",
                    f"real_sql={d.get('real_sql')}, query_kind={d.get('query_kind')}")
        # PP-06: DB 파일을 직접 열어 같은 주입 SQL을 실행해 100건이 나오는지 확인
        import sqlite3
        db_file = ROOT / "mock_app" / "customers.db"
        try:
            conn = sqlite3.connect(db_file)
            n = conn.execute(
                "SELECT COUNT(*) FROM customers WHERE name LIKE '%' OR '1'='1%'"
            ).fetchone()[0]
            conn.close()
        except Exception as e:
            n = -1
            log(f"직접 DB 쿼리 실패: {e}")
        ok &= check("진짜 재현 PP-06: SQLite 직접 주입 100건",
                    n == 100, f"direct sql count={n}")
        # PP-07: 내부 서비스에서 실제 응답 본문이 돌아오는지 확인
        s, body = get(f"{MOCK}/api/fetch?url={u}", {"X-Recruiter-Token": "token-a"})
        d = json.loads(body) if s == 200 else {}
        ok &= check("진짜 재현 PP-07: 내부 서비스 실제 응답",
                    d.get("real_fetch") is True and "internal-metadata" in d.get("body_preview", ""),
                    f"real_fetch={d.get('real_fetch')}, status={d.get('status')}")
        # PP-04: 스캐너가 업로드한 test.html이 샌드박스 디스크에 실제로 있는지 확인 후 삭제
        s, body = get(f"{MOCK}/recruiter/uploads", {"X-Recruiter-Token": "token-a"})
        ups = json.loads(body).get("uploads", []) if s == 200 else []
        on_disk = any(x.get("filename") == "test.html" and x.get("exists_on_disk") for x in ups)
        ok &= check("진짜 재현 PP-04: 업로드 실제 디스크 저장",
                    on_disk, f"uploads={len(ups)}건, test.html on_disk={on_disk}")
        req = urllib.request.Request(
            f"{MOCK}/admin/uploads/cleanup", data=b"{}",
            headers={"Content-Type": "application/json", "X-Admin-Token": "perimeterproof-local"},
            method="POST")
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                removed = json.loads(r.read().decode()).get("removed", -1)
        except urllib.error.HTTPError as e:
            removed = -1
        ok &= check("진짜 재현 PP-04: 점검 후 업로드 파일 삭제",
                    removed >= 1, f"removed={removed}")
        s, body = get(f"{MOCK}/recruiter/uploads", {"X-Recruiter-Token": "token-a"})
        ups = json.loads(body).get("uploads", []) if s == 200 else ["?"]
        ok &= check("진짜 재현 PP-04: 삭제 후 목록 비어 있음", ups == [], f"uploads={ups}")

        # 4) 검증 (패치 전후 비교) — 사람 승인 플래그 포함
        s, body = post(f"{APP}/api/verify", {"approved": True})
        data = json.loads(body) if s == 200 else {}
        ok &= check("검증: 패치 후 PP-01 403", data.get("patched_pp01_status") == 403,
                    f"HTTP {data.get('patched_pp01_status')}")
        ok &= check("검증: 취약 건수 감소",
                    data.get("after_vuln", 99) < data.get("before_vuln", 0),
                    f"{data.get('before_vuln')} -> {data.get('after_vuln')}")
        ok &= check("검증: 패치 후 취약 0건 (PP-08 헤더 패치 포함)",
                    data.get("after_vuln", 99) == 0, f"after={data.get('after_vuln')}")

        # 5) 보고서 생성 — 패치 전 발견 + 전후 비교가 들어있는지 확인
        s, body = get(f"{APP}/api/report")
        latest = ROOT / "outputs" / "reports" / "latest.md"
        ok &= check("보고서: latest.md 생성", s == 200 and latest.exists() and "위험도" in body,
                    f"HTTP {s}, {latest.stat().st_size if latest.exists() else 0} bytes")
        ok &= check("보고서: 패치 전후 비교 포함",
                    "패치 전 취약: 11건" in body and "패치 후 취약: 0건" in body, "전후 비교 섹션 확인")
        ok &= check("보고서: PP-01 항목 포함", "PP-01" in body and "IDOR" in body, "")
        ok &= check("보고서: PP-04/06/07 항목 포함",
                    "PP-04" in body and "PP-06" in body and "PP-07" in body, "")

        # 5b) 대시보드 HTML 로드
        s, body = get(f"{APP}/")
        ok &= check("대시보드: HTML 로드", s == 200 and "사이드도어" in body, f"HTTP {s}")
        ok &= check("대시보드: 제품명 사이드도어 표시", "사이드도어" in body and "SideDoor" in body, "")

        # 6) 안전 가드레일: 외부 호스트 거부
        s, body = post(f"{APP}/api/discover", {"base_url": "https://example.com"})
        ok &= check("가드레일: 외부 호스트 거부", s == 400, f"HTTP {s}")

        # 7) AI 공격 에이전트 (6단계 조건부 체인) — 계획·실행·가드레일
        s, body = post(f"{APP}/api/agent/plan", {"base_url": MOCK})
        plan = json.loads(body) if s == 200 else {}
        steps = plan.get("steps", [])
        ok &= check("에이전트: 취약 모드 계획 6단계 생성",
                    s == 200 and len(steps) == 6
                    and [x["id"] for x in steps] == ["recon", "pp01-probe", "sqli-probe",
                                                      "ssrf-pivot", "bulk-probe", "exfil-check"],
                    f"HTTP {s}, backend={plan.get('backend')}")
        # 계획 생성 뒤에도 자산 등재 플래그가 유지돼야 한다 (P2 백엔드 분류).
        # 이전에는 /api/agent/plan이 생 발견 결과를 그대로 STATE에 넣어
        # "registered" 플래그가 사라지고 대시보드 등재 열이 "-"가 됐다.
        s, body = get(f"{APP}/api/state")
        _st = json.loads(body) if s == 200 else {}
        _st_assets = _st.get("assets", [])
        _st_unreg = _st.get("unregistered", {}) if isinstance(_st.get("unregistered"), dict) else {}
        ok &= check("에이전트 계획 후 자산 등재 플래그 유지 (미등재 3건)",
                    s == 200 and len(_st_assets) == 24
                    and all(isinstance(a.get("registered"), bool) for a in _st_assets)
                    and _st_unreg.get("unregistered_count") == 3,
                    f"HTTP {s}, assets={len(_st_assets)}, "
                    f"unregistered={_st_unreg.get('unregistered_count')}")
        ok &= check("에이전트: 각 단계에 ATT&CK 기법·사례 표기",
                    all(x.get("attack") and x.get("case") for x in steps),
                    str([x.get("attack") for x in steps]))
        ok &= check("에이전트: LLM 미설정 시 휴리스틱 폴백 명시",
                    plan.get("backend") == "heuristic-fallback",
                    f"backend={plan.get('backend')}")
        ok &= check("에이전트: 악용 단계는 승인 필요 표시",
                    all(x.get("requires_approval") for x in steps[1:]) and not steps[0].get("requires_approval"),
                    str([x.get("requires_approval") for x in steps]))
        # 승인 없이 실행하면 악용 단계는 blocked, 정찰만 executed
        s, body = post(f"{APP}/api/agent/run", {"approved": False})
        run = json.loads(body) if s == 200 else {}
        by_id = {x["id"]: x for x in run.get("results", [])}
        ok &= check("에이전트 가드레일: 승인 없는 실행 거부",
                    run.get("executed") == 1 and run.get("blocked") == 5
                    and by_id.get("recon", {}).get("status") == "executed"
                    and all(by_id.get(x, {}).get("status") == "blocked"
                            for x in ("pp01-probe", "sqli-probe", "ssrf-pivot",
                                      "bulk-probe", "exfil-check")),
                    f"executed={run.get('executed')}, blocked={run.get('blocked')}")
        # 승인 후 실행하면 6단계 전부 executed, 데이터 반출 없음
        s, body = post(f"{APP}/api/agent/run", {"approved": True})
        run = json.loads(body) if s == 200 else {}
        by_id = {x["id"]: x for x in run.get("results", [])}
        ok &= check("에이전트: 승인 후 6단계 전부 실행",
                    run.get("executed") == 6 and run.get("blocked") == 0,
                    f"executed={run.get('executed')}, blocked={run.get('blocked')}")
        ok &= check("에이전트: recon 실제 자산 24개 확인",
                    "발견 자산 24개" in by_id.get("recon", {}).get("evidence", ""),
                    by_id.get("recon", {}).get("evidence", ""))
        ok &= check("에이전트: PP-01·SSRF 피벗 증거 확인",
                    "200" in by_id.get("pp01-probe", {}).get("evidence", "")
                    and "200" in by_id.get("ssrf-pivot", {}).get("evidence", ""),
                    f"pp01={by_id.get('pp01-probe', {}).get('evidence')}")
        ok &= check("에이전트: SQLi 단계 증거 count=100",
                    "count=100" in by_id.get("sqli-probe", {}).get("evidence", ""),
                    by_id.get("sqli-probe", {}).get("evidence", ""))
        _bulk_ev = by_id.get("bulk-probe", {}).get("evidence", "")
        _bulk_n = -1
        if "count=" in _bulk_ev:
            try:
                _bulk_n = int(_bulk_ev.split("count=")[1].split(" ")[0])
            except Exception:
                _bulk_n = -1
        ok &= check("에이전트: 대량 조회 단계 증거 count>20",
                    _bulk_n > 20, f"bulk_count={_bulk_n}")
        ok &= check("에이전트: 실행 결과에 ATT&CK·사례 포함",
                    all(x.get("attack") and x.get("case") for x in run.get("results", [])),
                    "")
        ok &= check("에이전트: 유출 확인은 데이터 반출 없음",
                    "데이터 반출 없음" in by_id.get("exfil-check", {}).get("evidence", ""),
                    by_id.get("exfil-check", {}).get("evidence", ""))
        # 외부 대상 계획 요청은 거부
        s, body = post(f"{APP}/api/agent/plan", {"base_url": "https://example.com"})
        ok &= check("에이전트 가드레일: 외부 대상 계획 거부", s == 400, f"HTTP {s}")
        # 신뢰 경계: 허용 목록 밖 단계 ID가 든 계획은 refused로 거부된다
        sys.path.insert(0, str(ROOT))
        from agent.executor import run_plan as _run_plan
        _bad = _run_plan(
            {"backend": "test", "steps": [
                {"id": "delete-db", "name": "허용 밖 단계", "reasoning": "",
                 "requires_approval": False}]},
            MOCK, APP, approved=True)
        ok &= check("에이전트 신뢰 경계: 허용 밖 단계 refused",
                    _bad.get("refused") == 1 and _bad.get("executed") == 0
                    and _bad.get("results", [{}])[0].get("status") == "refused",
                    f"refused={_bad.get('refused')}, executed={_bad.get('executed')}")
        # 대시보드에 에이전트 뷰 존재
        s, body = get(f"{APP}/")
        ok &= check("대시보드: 에이전트 계획 뷰 포함",
                    s == 200 and "AI 공격 에이전트" in body, f"HTTP {s}")
        ok &= check("대시보드: attack-graph 컨테이너 + ATT&CK 컬럼",
                    'id="attack-graph"' in body and "ATT&CK" in body,
                    "attack-graph / ATT&CK 확인")

        # 8) 멀티 시스템 + 클라우드 (3단계)
        # docker-compose.yml 문법 검증 (이 VM에는 Docker가 없음)
        import yaml
        compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
        services = compose.get("services", {})
        networks = compose.get("networks", {})
        dash_nets = services.get("dashboard", {}).get("networks", [])
        ports_ok = all(
            str(p).startswith("127.0.0.1:") for svc in services.values()
            for p in (svc.get("ports") or []))
        ok &= check("compose: 5개 서비스 + edge/internal 네트워크",
                    set(services) == {"dashboard", "recruiter", "ods", "partner", "internal"}
                    and set(networks) == {"edge", "internal"}
                    and "internal" not in dash_nets,
                    f"services={sorted(services)}, dashboard networks={dash_nets}")
        ok &= check("compose: 호스트 게시 포트 127.0.0.1 전용", ports_ok, "전부 127.0.0.1")
        # 3개 시스템 전체 발견: 24개 x 3 = 72개
        s, body = post(f"{APP}/api/discover-all", {})
        data = json.loads(body) if s == 200 else {}
        per = {n: v.get("count") for n, v in data.get("systems", {}).items()}
        ok &= check("멀티: 전체 발견 72개 (시스템당 24개)",
                    s == 200 and data.get("total") == 72 and all(c == 24 for c in per.values()),
                    f"total={data.get('total')}, per={per}")
        # 3개 시스템 전체 점검: 11건 x 3 = 33건 취약
        s, body = post(f"{APP}/api/scan-all", {})
        data = json.loads(body) if s == 200 else {}
        per_v = {n: v.get("vuln_count") for n, v in data.get("systems", {}).items()}
        ok &= check("멀티: 전체 점검 취약 33건 (시스템당 11건)",
                    s == 200 and data.get("total_vuln") == EXPECTED["total_vuln"]
                    and all(c == 11 for c in per_v.values()),
                    f"total_vuln={data.get('total_vuln')}, per={per_v}")
        # 독립 검증자: 멀티 스캔에도 시스템별·전체 검증 요약 연결
        per_ver = {n: v.get("verification", {}) for n, v in data.get("systems", {}).items()}
        ok &= check("멀티 검증자: 시스템별 verification 요약 (확인 11건)",
                    s == 200 and all(v.get("verified") == 11 and v.get("total") == 11
                                    for v in per_ver.values()),
                    f"per={per_ver}")
        _mver = data.get("verification", {})
        ok &= check("멀티 검증자: 전체 verification 요약 (확인 33건)",
                    _mver.get("verified") == EXPECTED["total_vuln"] and _mver.get("total") == EXPECTED["total_vuln"]
                    and _mver.get("refuted") == 0 and _mver.get("undetermined") == 0,
                    f"verification={_mver}")
        _all_f = [f for v in data.get("systems", {}).values() for f in v.get("findings", [])]
        ok &= check("멀티 검증자: 발견 33건마다 verification.status=verified + 근거",
                    len(_all_f) == EXPECTED["total_vuln"] and all(
                        isinstance(f.get("verification"), dict)
                        and f["verification"].get("status") == "verified"
                        and f["verification"].get("basis")
                        for f in _all_f),
                    f"count={len(_all_f)}, sample={_all_f[0].get('verification') if _all_f else None}")
        # 3개 시스템 전체 검증: 33건 -> 0건 (승인 필요)
        s, body = post(f"{APP}/api/verify-all", {"approved": False})
        ok &= check("멀티 가드레일: 승인 없는 전체 검증 거부", s == 400, f"HTTP {s}")
        s, body = post(f"{APP}/api/verify-all", {"approved": True})
        data = json.loads(body) if s == 200 else {}
        ok &= check("멀티: 전체 검증 33건 -> 0건",
                    data.get("total_before") == EXPECTED["total_vuln"] and data.get("total_after") == 0,
                    f"{data.get('total_before')} -> {data.get('total_after')}")
        # 클라우드 상관: 합성 로그 생성 + 연관
        s, body = post(f"{APP}/api/cloud", {})
        data = json.loads(body) if s == 200 else {}
        rules = [c["rule"] for c in data.get("correlations", [])]
        ok &= check("클라우드: 합성 로그 + 상관 생성",
                    s == 200 and data.get("events") == 12
                    and data.get("guardduty_findings") == 3
                    and data.get("count", 0) >= 3,
                    f"events={data.get('events')}, gd={data.get('guardduty_findings')}, corr={data.get('count')}")
        ok &= check("클라우드: PP-01/03/04/07 상관 포함",
                    all(r in rules for r in ("PP-01", "PP-03", "PP-04", "PP-07")),
                    f"rules={sorted(set(rules))}")
        ok &= check("클라우드: 합성 로그 명시",
                    data.get("synthetic") is True, "synthetic=True")
        # 보고서에 클라우드 상관 섹션 포함
        s, body = get(f"{APP}/api/report")
        ok &= check("보고서: 클라우드 상관 섹션 포함",
                    s == 200 and "클라우드 상관" in body, f"HTTP {s}")
        # 보고서·대시보드: 발견별 독립 검증 상세 표시
        ok &= check("보고서: 발견 표에 독립 검증 열 + 확인 표시",
                    s == 200 and "독립 검증" in body and "확인" in body, f"HTTP {s}")
        # 대시보드에 멀티 시스템 뷰 포함
        s, body = get(f"{APP}/")
        ok &= check("대시보드: 멀티 시스템 뷰 포함",
                    s == 200 and "멀티 시스템" in body, f"HTTP {s}")
        ok &= check("대시보드: 발견 표에 독립 검증 열 + 상태 칩",
                    s == 200 and "독립 검증" in body and "chip-verified" in body
                    and "chip-refuted" in body and "chip-undetermined" in body
                    and "검증 확인" in body and "반박됨" in body, f"HTTP {s}")

        # 9) 이력·조치 가이드·내보내기 + 다크 모드 (PP-2.1)
        # 조치 가이드: 룰 11종 전종, PP-06은 파라미터 바인딩 코드
        s, body = get(f"{APP}/api/remediation")
        data = json.loads(body) if s == 200 else {}
        rules = data.get("rules", {})
        pp06 = rules.get("PP-06", {})
        ok &= check("조치 가이드: 룰 11종 전종",
                    s == 200 and data.get("count") == 11 and len(rules) == 11,
                    f"HTTP {s}, count={data.get('count')}")
        ok &= check("조치 가이드: PP-06 파라미터 바인딩",
                    "?" in pp06.get("code", "") and "CWE-89" in pp06.get("ref", ""),
                    f"code={pp06.get('code', '')[:40]}")
        # 이력: 점검을 실행하면 스냅샷이 남는다 (취약 11건)
        s, body = post(f"{APP}/api/scan", {"base_url": MOCK})
        s, body = get(f"{APP}/api/history")
        data = json.loads(body) if s == 200 else {}
        snaps = data.get("snapshots", [])
        delta = data.get("delta_single") or {}
        ok &= check("이력: 점검 스냅샷 저장",
                    s == 200 and len(snaps) >= 2 and snaps[0].get("vuln_count") == 11,
                    f"snapshots={len(snaps)}, latest_vuln={snaps[0].get('vuln_count') if snaps else None}")
        ok &= check("이력: 추세 비교 (이전도 11건이면 지속 11건)",
                    delta.get("persisted_count") == 11 and delta.get("fixed_count") == 0,
                    f"fixed={delta.get('fixed_count')}, persisted={delta.get('persisted_count')}")
        # 패치 모드로 바꾸고 다시 점검하면 해결 11건으로 추세가 바뀐다
        s, body = post(f"{APP}/api/mode", {"patched": True, "approved": True})
        mode_ok = s == 200
        s, body = post(f"{APP}/api/scan", {"base_url": MOCK})
        data = json.loads(body) if s == 200 else {}
        ok &= check("이력: 패치 모드 점검 0건",
                    mode_ok and data.get("vuln_count") == 0,
                    f"mode_ok={mode_ok}, vuln={data.get('vuln_count')}")
        # 패치 모드에서는 취약하지 않은 단계가 계획에서 빠진다
        s, body = post(f"{APP}/api/agent/plan", {"base_url": MOCK})
        plan = json.loads(body) if s == 200 else {}
        _pids = [x["id"] for x in plan.get("steps", [])]
        ok &= check("에이전트: 패치 모드 계획은 recon+exfil-check만",
                    s == 200 and _pids == ["recon", "exfil-check"],
                    f"HTTP {s}, steps={_pids}")
        s, body = get(f"{APP}/api/history")
        data = json.loads(body) if s == 200 else {}
        delta = data.get("delta_single") or {}
        ok &= check("이력: 추세 비교 (해결 11건)",
                    delta.get("fixed_count") == 11 and delta.get("new_count") == 0
                    and delta.get("before_vuln") == 11 and delta.get("after_vuln") == 0,
                    f"fixed={delta.get('fixed_count')}, {delta.get('before_vuln')} -> {delta.get('after_vuln')}")
        # 취약 모드로 복원하고 다시 점검해 상태를 되돌린다
        s, body = post(f"{APP}/api/mode", {"patched": False, "approved": True})
        s, body = post(f"{APP}/api/scan", {"base_url": MOCK})
        data = json.loads(body) if s == 200 else {}
        ok &= check("이력: 취약 모드 복원 후 점검 11건",
                    data.get("vuln_count") == 11, f"vuln={data.get('vuln_count')}")
        # 내보내기: JSON은 findings 11건, CSV는 헤더 + PP-01 행
        s, body = get(f"{APP}/api/export?format=json")
        data = json.loads(body) if s == 200 else {}
        ok &= check("내보내기: JSON findings 11건",
                    s == 200 and len(data.get("findings", [])) == 11
                    and data.get("vuln_count") == 11 and data.get("ruleset") == "PP-3.2",
                    f"HTTP {s}, findings={len(data.get('findings', []))}, ruleset={data.get('ruleset')}")
        s, body = get(f"{APP}/api/export?format=csv")
        ok &= check("내보내기: CSV 헤더 + PP-01 행",
                    s == 200 and body.startswith("rule,title,severity,score,vulnerable,status,evidence")
                    and "\nPP-01," in body,
                    f"HTTP {s}, header={body.splitlines()[0] if body else ''}")
        s, body = get(f"{APP}/api/export?format=sarif")
        _sarif = json.loads(body) if s == 200 else {}
        _sarif_runs = _sarif.get("runs", []) if isinstance(_sarif.get("runs"), list) else []
        _sarif_run = _sarif_runs[0] if _sarif_runs else {}
        _sarif_rules = _sarif_run.get("tool", {}).get("driver", {}).get("rules", [])
        _sarif_results = _sarif_run.get("results", [])
        # SARIF는 report_findings(멀티 스캔이 있으면 3개 시스템 합산)를
        # 쓰므로 결과가 33건이다. JSON/CSV는 단일 시스템 STATE["findings"]
        # 11건을 쓴다. 보고서 형식(md/pdf/sarif/eval)이 멀티를 합산하는 것은
        # 기존 설계다 (제출용 증적은 전체 시스템을 담는다).
        ok &= check("내보내기: SARIF 2.1.0 (규칙 11종·결과 33건)",
                    s == 200 and _sarif.get("version") == "2.1.0"
                    and len(_sarif_rules) == EXPECTED["rules"] and len(_sarif_results) == EXPECTED["total_vuln"],
                    f"HTTP {s}, version={_sarif.get('version')}, "
                    f"rules={len(_sarif_rules)}, results={len(_sarif_results)}")
        # 대시보드: 다크 모드 토글·위험도 분포·이력 섹션·내보내기 버튼
        s, body = get(f"{APP}/")
        ok &= check("대시보드: 다크 모드 토글 + 분포 스트립 + 이력 섹션",
                    s == 200 and "theme-toggle" in body and "sev-dist" in body
                    and "점검 이력" in body and "내보내기" in body
                    and "data-theme" in body,
                    f"HTTP {s}")

        # 10) v3.0 B단계 — 대상 관리·예약 스캔·웹훅·내보내기·해시 체인·lifecycle·커스텀 룰
        # 10a) 대상 관리: 등록/중복/유효성/PATCH/비활성화 시 스캔 차단/삭제
        s, body = post(f"{APP}/api/targets",
                       {"name": "test-target", "base_url": "http://127.0.0.1:8999",
                        "system": "test", "owner": "junhyun", "type": "test",
                        "description": "테스트용 대상"})
        data = json.loads(body) if s == 200 else {}
        ok &= check("B 대상: 신규 대상 등록 (소유자·유형·설명)",
                    s == 200 and data.get("target", {}).get("owner") == "junhyun"
                    and data.get("target", {}).get("type") == "test",
                    f"HTTP {s}")
        s, body = post(f"{APP}/api/targets",
                       {"name": "test-target", "base_url": "http://127.0.0.1:8999"})
        ok &= check("B 대상: 중복 이름 409", s == 409, f"HTTP {s}")
        s, body = post(f"{APP}/api/targets",
                       {"name": "bad", "base_url": "https://example.com"})
        ok &= check("B 대상: 외부 URL 등록 400", s == 400, f"HTTP {s}")
        s, body = post(f"{APP}/api/scan", {"base_url": "http://127.0.0.1:9999"})
        ok &= check("B 대상: 미등록 URL 스캔 403 (허용목록)", s == 403, f"HTTP {s}")
        s, body = patch(f"{APP}/api/targets/test-target",
                        {"owner": "ops-team", "description": "수정됨"})
        data = json.loads(body) if s == 200 else {}
        ok &= check("B 대상: PATCH 소유자·설명 수정",
                    s == 200 and data.get("target", {}).get("owner") == "ops-team",
                    f"HTTP {s}")
        s, body = patch(f"{APP}/api/targets/recruiter", {"enabled": False})
        ok &= check("B 대상: 비활성화", s == 200
                    and json.loads(body).get("target", {}).get("enabled") == 0,
                    f"HTTP {s}")
        s, body = post(f"{APP}/api/scan", {"base_url": MOCK})
        ok &= check("B 대상: 비활성화 대상 스캔 403", s == 403, f"HTTP {s}")
        s, body = patch(f"{APP}/api/targets/recruiter", {"enabled": True})
        ok &= check("B 대상: 재활성화", s == 200
                    and json.loads(body).get("target", {}).get("enabled") == 1,
                    f"HTTP {s}")
        s, body = post(f"{APP}/api/scan", {"base_url": MOCK})
        ok &= check("B 대상: 재활성화 후 스캔 가능", s == 200
                    and json.loads(body).get("vuln_count") == 11, f"HTTP {s}")
        s, body = delete(f"{APP}/api/targets/test-target")
        ok &= check("B 대상: 삭제", s == 200, f"HTTP {s}")
        s, body = delete(f"{APP}/api/targets/test-target")
        ok &= check("B 대상: 없는 대상 삭제 404", s == 404, f"HTTP {s}")
        # 조회자는 대상 등록 불가
        s, data = login_req("viewer1", "viewer-56789")
        s, body = post(f"{APP}/api/targets",
                       {"name": "viewer-target", "base_url": "http://127.0.0.1:8998"})
        ok &= check("B 대상: 조회자 등록 403", s == 403, f"HTTP {s}")
        s, data = login_req(TEST_ADMIN, TEST_NEW_PW)
        ok &= check("B 대상: 관리자 세션 복원", s == 200, f"HTTP {s}")

        # 10b) 예약 스캔: 생성/유효성/자동 실행/수동 실행/수정/삭제
        s, body = post(f"{APP}/api/schedules",
                       {"target_name": "recruiter", "frequency": "monthly"})
        ok &= check("B 예약: 잘못된 주기 400", s == 400, f"HTTP {s}")
        s, body = post(f"{APP}/api/schedules",
                       {"target_name": "no-such", "frequency": "hourly"})
        ok &= check("B 예약: 없는 대상 404", s == 404, f"HTTP {s}")
        from datetime import timedelta as _td
        nxt = (datetime.now(timezone.utc) + _td(seconds=5)).isoformat()
        s, body = post(f"{APP}/api/schedules",
                       {"target_name": "recruiter", "frequency": "hourly",
                        "next_run_at": nxt})
        data = json.loads(body) if s == 200 else {}
        sched_id = data.get("schedule", {}).get("id")
        ok &= check("B 예약: 매시간 예약 생성",
                    s == 200 and sched_id is not None, f"HTTP {s}, id={sched_id}")
        # 스케줄러 tick(5초)이 지나면 예약 스캔이 DB 이력에 남는다
        auto_ok = False
        for _ in range(12):
            time.sleep(5)
            s, body = get(f"{APP}/api/scans?limit=10")
            scans = json.loads(body).get("scans", []) if s == 200 else []
            if any(x.get("scope") == "scheduled" and x.get("created_by") == "scheduler"
                   for x in scans):
                auto_ok = True
                break
        ok &= check("B 예약: 스케줄러 자동 실행 → 이력에 scheduled 스캔",
                    auto_ok, "60초 내 자동 실행 확인")
        # 자동 실행 워커가 아직 잠금을 쥐고 있으면 수동 실행이 skipped로
        # 돌아온다(설계된 동작). 잠금이 풀릴 때까지 최대 30초 재시도한다.
        s, data = 0, {}
        for _ in range(16):
            s, body = post(f"{APP}/api/schedules/{sched_id}/run", {})
            data = json.loads(body) if s == 200 else {}
            if data.get("status") != "skipped":
                break
            time.sleep(2)
        ok &= check("B 예약: 수동 실행", s == 200 and data.get("status") == "done"
                    and data.get("scan_id") is not None, f"HTTP {s}, {data}")
        s, body = patch(f"{APP}/api/schedules/{sched_id}", {"frequency": "daily"})
        ok &= check("B 예약: 주기 매일로 수정",
                    s == 200 and json.loads(body).get("schedule", {}).get("frequency") == "daily",
                    f"HTTP {s}")
        s, body = delete(f"{APP}/api/schedules/{sched_id}")
        ok &= check("B 예약: 삭제", s == 200, f"HTTP {s}")
        s, body = get(f"{APP}/api/schedules")
        ok &= check("B 예약: 삭제 후 목록 비어 있음",
                    s == 200 and json.loads(body).get("schedules") == [],
                    f"HTTP {s}")

        # 10c) 웹훅 알림: 로컬 수신기로 심각 finding POST 확인 + 발송 기록
        import threading as _th
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        webhook_hits: list[dict] = []

        class _Hook(BaseHTTPRequestHandler):
            def do_POST(self):
                n = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(n)
                try:
                    webhook_hits.append(json.loads(raw.decode()))
                except Exception:
                    webhook_hits.append({"raw": raw.decode(errors="replace")})
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *a):
                pass

        hook_srv = ThreadingHTTPServer(("127.0.0.1", 8899), _Hook)
        _th.Thread(target=hook_srv.serve_forever, daemon=True).start()
        s, body = patch(f"{APP}/api/settings",
                        {"webhook_url": "https://example.com/hook"})
        ok &= check("B 웹훅: 외부 URL 설정 400", s == 400, f"HTTP {s}")
        s, body = patch(f"{APP}/api/settings",
                        {"webhook_url": "http://127.0.0.1:8899/hook"})
        ok &= check("B 웹훅: URL 설정",
                    s == 200 and json.loads(body).get("settings", {}).get("webhook_url")
                    == "http://127.0.0.1:8899/hook", f"HTTP {s}")
        s, body = post(f"{APP}/api/scan", {"base_url": MOCK})
        ok &= check("B 웹훅: 스캔 실행 (취약 11건·심각 3건)", s == 200
                    and json.loads(body).get("vuln_count") == 11, f"HTTP {s}")
        hook_ok = False
        for _ in range(10):
            if webhook_hits and webhook_hits[0].get("critical_count") == 3:
                hook_ok = True
                break
            time.sleep(0.5)
        ok &= check("B 웹훅: 심각 finding POST 수신 (critical 3건)",
                    hook_ok, f"hits={len(webhook_hits)}")
        s, body = get(f"{APP}/api/webhooks/deliveries")
        dl = json.loads(body).get("deliveries", []) if s == 200 else []
        ok &= check("B 웹훅: 발송 기록 저장 (성공)",
                    s == 200 and len(dl) >= 1 and dl[0].get("success") == 1,
                    f"HTTP {s}, deliveries={len(dl)}")
        # 이메일은 설정 항목만 (발송 없음) — 저장되는지만 확인
        s, body = patch(f"{APP}/api/settings",
                        {"smtp_host": "smtp.example.local", "smtp_port": "587",
                         "email_from": "pp@example.local", "email_enabled": False})
        data = json.loads(body) if s == 200 else {}
        ok &= check("B 이메일: 설정 항목만 저장 (발송 미구현)",
                    s == 200 and data.get("settings", {}).get("smtp_host")
                    == "smtp.example.local", f"HTTP {s}")
        s, body = patch(f"{APP}/api/settings", {"webhook_url": ""})
        ok &= check("B 웹훅: URL 초기화", s == 200, f"HTTP {s}")
        hook_srv.shutdown()

        # 10d) 보고서 내보내기: PDF(한글)·Markdown
        s, pdf_bytes, ctype = get_bytes(f"{APP}/api/export?format=pdf")
        ok &= check("B 내보내기: PDF 생성 (한글 폰트 내장)",
                    s == 200 and pdf_bytes.startswith(b"%PDF")
                    and len(pdf_bytes) > 5000 and b"NotoSansKR" in pdf_bytes
                    and "application/pdf" in ctype,
                    f"HTTP {s}, {len(pdf_bytes)} bytes, {ctype}")
        s, body = get(f"{APP}/api/export?format=md")
        ok &= check("B 내보내기: Markdown 보고서",
                    s == 200 and "# 보조 시스템 인가 검증·패치 재검증 점검 보고서" in body
                    and "PP-01" in body, f"HTTP {s}")
        s, body = get(f"{APP}/api/export?format=json")
        data = json.loads(body) if s == 200 else {}
        ok &= check("B 내보내기: JSON에 lifecycle 요약 포함",
                    s == 200 and "lifecycle" in data
                    and data["lifecycle"].get("total", 0) >= 30,
                    f"HTTP {s}, lifecycle_total={data.get('lifecycle', {}).get('total')}")

        # 10e) 감사 로그 해시 체인: 검증 통과 → 위변조 시 검증 실패
        s, body = get(f"{APP}/api/audit/verify")
        data = json.loads(body) if s == 200 else {}
        ok &= check("B 감사: 해시 체인 검증 통과",
                    s == 200 and data.get("ok") is True and data.get("checked", 0) > 0,
                    f"HTTP {s}, checked={data.get('checked')}")
        # P2 T-03: 감사 체인 꼬리 삭제 — 마지막 행 삭제 후 verify 실패 (H-09)
        # settings 체크포인트(행 수·마지막 해시)와 대조해 꼬리 삭제를 검출한다.
        # 이후 10e 위변조 검사는 첫 행(MIN id)을 건드리므로 이 삭제와 무관하다.
        import sqlite3 as _sql3
        _v_total_before = data.get("total", 0)
        _conn = _sql3.connect(str(TEST_DB))
        _conn.execute("DELETE FROM audit_log WHERE id = (SELECT MAX(id) FROM audit_log)")
        _conn.commit()
        _conn.close()
        s, body = get(f"{APP}/api/audit/verify")
        data = json.loads(body) if s == 200 else {}
        ok &= check("P2 T-03 감사: 꼬리 삭제 후 verify 실패 (체크포인트 대조)",
                    s == 200 and data.get("ok") is False
                    and data.get("total") == _v_total_before - 1
                    and data.get("reason") is not None and "감소" in str(data.get("reason")),
                    f"HTTP {s}, total={data.get('total')} (삭제 전 {_v_total_before}), "
                    f"reason={data.get('reason')}")
        import sqlite3 as _sql
        _conn = _sql.connect(str(TEST_DB))
        _row = _conn.execute("SELECT MIN(id) FROM audit_log").fetchone()
        _conn.execute("UPDATE audit_log SET detail = 'tampered' WHERE id = ?",
                      (_row[0],))
        _conn.commit()
        _conn.close()
        s, body = get(f"{APP}/api/audit/verify")
        data = json.loads(body) if s == 200 else {}
        ok &= check("B 감사: 위변조 시 검증 실패 (broken_id 식별)",
                    s == 200 and data.get("ok") is False
                    and data.get("broken_id") == _row[0],
                    f"HTTP {s}, broken_id={data.get('broken_id')}")

        # 10f) 발견 lifecycle: 케이스 생성 → 담당자 지정 → 조치 중 → 해결 →
        #     패치 모드 재스캔 → 재스캔 검증 → 종료(MTTR) → 취약 모드 복원 시 재오픈
        s, body = get(f"{APP}/api/findings?" + urllib.parse.urlencode({"system": "recruiter", "status": "신규"}))
        cases = json.loads(body).get("findings", []) if s == 200 else []
        pp01 = next((c for c in cases if c.get("rule") == "PP-01"), None)
        ok &= check("B lifecycle: recruiter 신규 케이스 11건 (PP-01 포함)",
                    s == 200 and len(cases) == 11 and pp01 is not None,
                    f"HTTP {s}, cases={len(cases)}")
        ok &= check("B lifecycle: SLA 기한 설정 (심각 2일)",
                    pp01 is not None and pp01.get("sla_due") != "",
                    f"sla_due={pp01.get('sla_due') if pp01 else None}")
        case_id = pp01["id"] if pp01 else 0
        s, body = patch(f"{APP}/api/findings/{case_id}",
                        {"status": "담당자 지정", "assignee": "junhyun"})
        data = json.loads(body) if s == 200 else {}
        ok &= check("B lifecycle: 담당자 지정",
                    s == 200 and data.get("finding", {}).get("assignee") == "junhyun",
                    f"HTTP {s}")
        s, body = patch(f"{APP}/api/findings/{case_id}", {"status": "재스캔 검증"})
        ok &= check("B lifecycle: 잘못된 전이 400 (담당자 지정 → 재스캔 검증)",
                    s == 400, f"HTTP {s}")
        s, body = patch(f"{APP}/api/findings/{case_id}", {"status": "조치 중"})
        ok &= check("B lifecycle: 조치 중", s == 200, f"HTTP {s}")
        s, body = patch(f"{APP}/api/findings/{case_id}", {"status": "해결"})
        ok &= check("B lifecycle: 해결", s == 200, f"HTTP {s}")
        s, body = post(f"{APP}/api/mode", {"patched": True, "approved": True})
        s, body = post(f"{APP}/api/scan", {"base_url": MOCK})
        data = json.loads(body) if s == 200 else {}
        ok &= check("B lifecycle: 패치 모드 재스캔 0건",
                    data.get("vuln_count") == 0, f"vuln={data.get('vuln_count')}")
        s, body = get(f"{APP}/api/findings?" + urllib.parse.urlencode({"system": "recruiter", "status": "재스캔 검증"}))
        cases = json.loads(body).get("findings", []) if s == 200 else []
        ok &= check("B lifecycle: 재스캔 검증으로 이동 (해결→검증)",
                    s == 200 and any(c.get("id") == case_id for c in cases),
                    f"HTTP {s}, verified={len(cases)}건")
        s, body = patch(f"{APP}/api/findings/{case_id}", {"status": "종료"})
        data = json.loads(body) if s == 200 else {}
        ok &= check("B lifecycle: 종료 + MTTR 기록",
                    s == 200 and data.get("finding", {}).get("mttr_hours") is not None,
                    f"HTTP {s}, mttr={data.get('finding', {}).get('mttr_hours')}")
        s, body = get(f"{APP}/api/findings/metrics")
        data = json.loads(body) if s == 200 else {}
        ok &= check("B lifecycle: MTTR 지표",
                    s == 200 and data.get("total", 0) >= 30
                    and data.get("mttr_hours_avg") is not None,
                    f"HTTP {s}, total={data.get('total')}, mttr_avg={data.get('mttr_hours_avg')}")
        s, body = post(f"{APP}/api/mode", {"patched": False, "approved": True})
        s, body = post(f"{APP}/api/scan", {"base_url": MOCK})
        s, body = get(f"{APP}/api/findings?" + urllib.parse.urlencode({"system": "recruiter", "status": "신규"}))
        cases = json.loads(body).get("findings", []) if s == 200 else []
        ok &= check("B lifecycle: 취약 모드 복원 시 종료 케이스 재오픈",
                    s == 200 and any(c.get("id") == case_id for c in cases),
                    f"HTTP {s}, reopened={len(cases)}건 신규")

        # 10g) YAML 커스텀 룰: 목록/실행/추가/유효성/삭제
        s, body = get(f"{APP}/api/custom-rules")
        data = json.loads(body) if s == 200 else {}
        rules = data.get("rules", [])
        ok &= check("B 커스텀 룰: 샘플 CU-01 목록",
                    s == 200 and any(r.get("id") == "CU-01" for r in rules),
                    f"HTTP {s}, count={data.get('count')}")
        s, body = post(f"{APP}/api/custom-rules/run", {"base_url": MOCK})
        data = json.loads(body) if s == 200 else {}
        cu01 = next((f for f in data.get("findings", []) if f.get("rule") == "CU-01"),
                    None)
        ok &= check("B 커스텀 룰: CU-01 탐지 (취약 모드 /debug 200)",
                    s == 200 and cu01 is not None and cu01.get("vulnerable") is True,
                    f"HTTP {s}, cu01={cu01}")
        s, body = post(f"{APP}/api/custom-rules",
                       {"id": "CU-02", "yaml": (
                           "id: CU-02\ntitle: '민감 필드 노출 (커스텀)'\n"
                           "severity: 높음\ndescription: '응답에 rrn이 있으면 취약'\n"
                           "request:\n  method: GET\n  path: /api/public/loans/1\n"
                           "match:\n  body_contains: 'rrn'\n")})
        ok &= check("B 커스텀 룰: CU-02 추가", s == 200, f"HTTP {s}")
        s, body = post(f"{APP}/api/custom-rules/run", {"base_url": MOCK})
        data = json.loads(body) if s == 200 else {}
        cu02 = next((f for f in data.get("findings", []) if f.get("rule") == "CU-02"),
                    None)
        ok &= check("B 커스텀 룰: CU-02 탐지 (본문 rrn 포함)",
                    s == 200 and cu02 is not None and cu02.get("vulnerable") is True,
                    f"HTTP {s}, cu02={cu02}")
        s, body = post(f"{APP}/api/custom-rules",
                       {"id": "CU-03", "yaml": "id: CU-03\ntitle: [깨진 yaml"})
        ok &= check("B 커스텀 룰: 깨진 YAML 400", s == 400, f"HTTP {s}")
        s, body = post(f"{APP}/api/custom-rules",
                       {"id": "CU-04", "yaml": (
                           "id: CU-04\ntitle: 'POST 금지'\nseverity: 낮음\n"
                           "request:\n  method: POST\n  path: /debug\n"
                           "match:\n  status: 200\n")})
        ok &= check("B 커스텀 룰: GET 외 메소드 400", s == 400, f"HTTP {s}")
        s, body = post(f"{APP}/api/custom-rules/run",
                       {"base_url": "http://127.0.0.1:9999"})
        ok &= check("B 커스텀 룰: 미등록 대상 실행 403", s == 403, f"HTTP {s}")
        s, body = delete(f"{APP}/api/custom-rules/CU-02")
        ok &= check("B 커스텀 룰: CU-02 삭제", s == 200, f"HTTP {s}")
        s, body = delete(f"{APP}/api/custom-rules/CU-02")
        ok &= check("B 커스텀 룰: 없는 룰 삭제 404", s == 404, f"HTTP {s}")
        # 기본 스캔은 여전히 PP-01~PP-11 전종 11건 (커스텀 룰 영향 없음)
        s, body = post(f"{APP}/api/scan", {"base_url": MOCK})
        data = json.loads(body) if s == 200 else {}
        ok &= check("B 커스텀 룰: 기본 스캔은 PP 11종 유지",
                    s == 200 and data.get("vuln_count") == 11
                    and len(data.get("findings", [])) == 11,
                    f"HTTP {s}, vuln={data.get('vuln_count')}")
        # 대시보드: B단계 섹션 표기 확인 (대상 관리·예약·lifecycle 문구)
        s, body = get(f"{APP}/")
        ok &= check("대시보드: 룰셋 PP-3.2 표기",
                    s == 200 and "PP-3.2" in body, f"HTTP {s}")
        # C단계 운영 콘솔: 뷰·온보딩·역할별 뷰 마커 확인
        ok &= check("C 운영 콘솔: 9개 뷰 존재",
                    all(v in body for v in
                        ["view-overview", "view-targets", "view-scans", "view-findings",
                         "view-approval", "view-rules", "view-reports", "view-audit",
                         "view-settings"]), "뷰 id 누락")
        ok &= check("C 운영 콘솔: 온보딩 3단계 + 승인 센터 + lifecycle 보드",
                    "onboarding" in body and "승인 센터" in body
                    and "발견 lifecycle" in body and "빠른 시작" in body,
                    "온보딩/승인/lifecycle 문구 누락")
        ok &= check("C 운영 콘솔: 역할별 뷰(data-need) + 상태 스트립 + 4밴드",
                    "data-need" in body and "strip-approval" in body
                    and "다음 할 일" in body and "신뢰 상태" in body,
                    "역할/스트립/밴드 마커 누락")
        ok &= check("C 운영 콘솔: 외부 CDN 없음, 기존 element id 유지",
                    "cdn" not in body.lower()
                    and all(e in body for e in
                            ["kpi-assets", "step1-status", "approve-state", "agent-status",
                             "multi-status", "history-delta", "sev-dist"]),
                    "CDN 참조 또는 기존 id 누락")

        # 11) 피벗 #1 — 자산 책임자·분류·최종 확인일, 미등재 자산, 평가기준 형식, 제출용 증적
        # 11a) 대상 등록 시 중요도 분류 저장, 최종 확인일은 비어 있음
        s, body = post(f"{APP}/api/targets",
                       {"name": "pivot-target", "base_url": "http://127.0.0.1:8999",
                        "system": "pivot", "owner": "외주팀", "type": "외주 운영",
                        "criticality": "상", "description": "피벗 테스트 대상"})
        data = json.loads(body) if s == 200 else {}
        ok &= check("피벗 대상: 중요도 분류 저장 (상)",
                    s == 200 and data.get("target", {}).get("criticality") == "상"
                    and data.get("target", {}).get("last_verified_at") == ""
                    and data.get("target", {}).get("owner") == "외주팀",
                    f"HTTP {s}")
        s, body = patch(f"{APP}/api/targets/pivot-target", {"criticality": "최고"})
        ok &= check("피벗 대상: 잘못된 중요도 400", s == 400, f"HTTP {s}")
        s, body = patch(f"{APP}/api/targets/pivot-target",
                        {"criticality": "핵심", "owner": "외주팀-수정"})
        data = json.loads(body) if s == 200 else {}
        ok &= check("피벗 대상: PATCH 중요도·책임자 수정",
                    s == 200 and data.get("target", {}).get("criticality") == "핵심"
                    and data.get("target", {}).get("owner") == "외주팀-수정",
                    f"HTTP {s}")
        s, body = post(f"{APP}/api/targets/pivot-target/verify", {})
        data = json.loads(body) if s == 200 else {}
        ok &= check("피벗 대상: 목록 최신화 확인 시 최종 확인일 기록",
                    s == 200 and data.get("target", {}).get("last_verified_at") != "",
                    f"HTTP {s}, last_verified_at={data.get('target', {}).get('last_verified_at')}")
        s, body = post(f"{APP}/api/targets/no-such-target/verify", {})
        ok &= check("피벗 대상: 없는 대상 확인 404", s == 404, f"HTTP {s}")

        # 11b) 미등재 자산: 단일 발견에서 staff/admin/api 3건
        # (목업 HOST_ASSETS에 external 항목이 없어 발견되지 않는다 — 발견 기준은 목업 응답이다)
        s, body = post(f"{APP}/api/discover", {"base_url": MOCK})
        data = json.loads(body) if s == 200 else {}
        unreg = data.get("unregistered", {})
        unreg_names = [a["asset"] for a in unreg.get("unregistered", [])]
        ok &= check("피벗 미등재: 단일 발견 미등재 3건 (staff/admin/api)",
                    s == 200 and unreg.get("unregistered_count") == 3
                    and set(unreg_names) == {"staff.mock.local", "admin.mock.local",
                                             "api.mock.local"},
                    f"HTTP {s}, unregistered={unreg_names}")
        ok &= check("피벗 미등재: 안내 문구에 롯데카드 297만 명",
                    "297만" in unreg.get("note", ""), unreg.get("note", "")[:40])
        s, body = get(f"{APP}/api/unregistered-assets")
        data = json.loads(body) if s == 200 else {}
        ok &= check("피벗 미등재: 전용 엔드포인트 조회",
                    s == 200 and data.get("unregistered_count") == 3, f"HTTP {s}")

        # 11c) 멀티 발견: 시스템당 미등재 3건, 전체 9건
        s, body = post(f"{APP}/api/discover-all", {})
        data = json.loads(body) if s == 200 else {}
        per_unreg = {n: v.get("unregistered_count") for n, v in data.get("unregistered", {}).items()}
        ok &= check("피벗 미등재: 멀티 발견 전체 미등재 9건",
                    s == 200 and data.get("unregistered_total", {}).get("unregistered_count") == 9
                    and all(c == 3 for c in per_unreg.values()),
                    f"total={data.get('unregistered_total', {}).get('unregistered_count')}, per={per_unreg}")

        # 11d) 평가기준 형식 내보내기 (JSON/CSV) — 멀티 점검 33건 기준
        s, body = post(f"{APP}/api/scan-all", {})
        s, body = get(f"{APP}/api/export?format=eval")
        data = json.loads(body) if s == 200 else {}
        items = data.get("항목", [])
        pp01 = next((i for i in items if i.get("항목") == "PP-01"), None)
        ok &= check("피벗 평가기준: JSON 항목·기준·결과·증적 형식",
                    s == 200 and len(items) == EXPECTED["total_vuln"] and pp01 is not None
                    and pp01.get("평가_분야") == "접근통제" and pp01.get("결과") == "취약"
                    and pp01.get("증적") != "",
                    f"HTTP {s}, items={len(items)}")
        ok &= check("피벗 평가기준: 항목마다 검증_상태 + 독립_검증 요약 (확인 33건)",
                    all(i.get("검증_상태") == "확인" and i.get("검증_근거")
                        for i in items)
                    and data.get("독립_검증", {}).get("확인") == EXPECTED["total_vuln"],
                    f"sample={items[0].get('검증_상태') if items else None}, "
                    f"summary={data.get('독립_검증')}")
        ok &= check("피벗 평가기준: 869개 항목 전체 매핑 아님 명시",
                    "869개 항목 전체" in data.get("주의", "") and "아니다" in data.get("주의", ""),
                    data.get("주의", "")[:60])
        s, body = get(f"{APP}/api/export?format=eval-csv")
        ok &= check("피벗 평가기준: CSV 헤더 + PP-01 행",
                    s == 200 and body.startswith("항목,항목명,평가 분야,기준,결과")
                    and "\nPP-01," in body and "869개 항목 전체" in body,
                    f"HTTP {s}, header={body.splitlines()[0] if body else ''}")

        # 11e) 보고서: 미등재 자산·제출용 증적·평가 매핑·책임자 노출·정정 문구
        s, body = get(f"{APP}/api/report")
        ok &= check("피벗 보고서: 미등재 자산 섹션 + 롯데카드 297만 명",
                    s == 200 and "미등재 자산" in body and "297만" in body, f"HTTP {s}")
        ok &= check("피벗 보고서: 은행 제출용 증적 + 보존 1년 이상",
                    "은행 제출용 증적" in body and "1년 이상" in body
                    and "제15조 제3항" in body, "증적 섹션 확인")
        ok &= check("피벗 보고서: 평가기준 형식 매핑 + 책임자·중요도·최종 확인일",
                    "평가기준 형식 매핑" in body and "책임자" in body
                    and "중요도" in body and "최종 확인일" in body, "매핑·대상 목록 확인")
        ok &= check("피벗 보고서: 과장 정정 문구 (ARTEX 대표 유형·KB 2,210명)",
                    "ARTEX가 자동으로 찾도록 설계된 대표 취약 유형" in body
                    and "2,210명" in body, "정정 문구 확인")
        ok &= check("피벗 보고서: 새 제목 (보조 시스템 인가 검증)",
                    "# 보조 시스템 인가 검증·패치 재검증 점검 보고서" in body, "")
        # 11f) 포지셔닝 문구: 대시보드·README·SALES
        s, body = get(f"{APP}/")
        ok &= check("피벗 대시보드: 새 포지셔닝 + 미등재 자산 + Atlas 보완",
                    s == 200 and "보조 시스템 인가 검증 + 패치 재검증 + 증적" in body
                    and "미등재 자산" in body and "보완 관계" in body,
                    f"HTTP {s}")
        ok &= check("피벗 대시보드: 대상 관리에 중요도·최종 확인일 + 확인 버튼",
                    "중요도" in body and "최종 확인일" in body
                    and "tgt-criticality" in body and "verifyTarget" in body,
                    "대상 관리 필드 확인")
        sales = (ROOT / "docs" / "SALES.md").read_text(encoding="utf-8")
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        ok &= check("피벗 문서: SALES 1차 고객 외주·중소 금융·핀테크 + 가격 미검증",
                    "외주 개발·운영사" in sales and "중소 금융" in sales
                    and "핀테크" in sales and "미검증 가설" in sales
                    and "₩" not in sales, "SALES.md 확인")
        ok &= check("피벗 문서: README 새 포지셔닝 + Atlas 보완 + 정정 문구",
                    "보조 시스템 인가 검증" in readme and "보완 관계" in readme
                    and "2,210명" in readme and "47.3만 건" in readme,
                    "README.md 확인")
        # 11g) 정리: 피벗 테스트 대상 삭제
        s, body = delete(f"{APP}/api/targets/pivot-target")
        ok &= check("피벗 대상: 테스트 대상 삭제", s == 200, f"HTTP {s}")

        # 12) GitHub 트렌드 사이클 (2026-12-12) — Nuclei 호환 러너·PP-11·발견 강화
        # 12a) Nuclei 상태: 내장 러너, 바이너리 미설치, 자사 템플릿 5종
        s, body = get(f"{APP}/api/engines/nuclei/status")
        data = json.loads(body) if s == 200 else {}
        ok &= check("Nuclei: 상태 조회 (내장 러너·템플릿 5종)",
                    s == 200 and data.get("runner") == "builtin"
                    and data.get("binary_installed") is False
                    and data.get("templates") == 5,
                    f"HTTP {s}, {data}")
        # 미로그인 401 (쿠키를 잠시 비우고 복원)
        _saved_cookie = COOKIE
        globals()["COOKIE"] = ""
        s, _ = get(f"{APP}/api/engines/nuclei/status")
        globals()["COOKIE"] = _saved_cookie
        ok &= check("Nuclei: 미로그인 status 401", s == 401, f"HTTP {s}")
        # 12b) 취약 모드 Nuclei 실행: 4건 탐지 (NU-env-exposed는 음성 대조로 미탐지)
        s, body = post(f"{APP}/api/engines/nuclei/run", {"base_url": MOCK})
        data = json.loads(body) if s == 200 else {}
        _nu = [f["rule"] for f in data.get("findings", []) if f.get("vulnerable")]
        ok &= check("Nuclei: 취약 모드 4건 탐지",
                    s == 200 and data.get("vuln_count") == 4
                    and set(_nu) == {"NU-debug-path", "NU-admin-exposed",
                                     "NU-public-api", "NU-missing-sec-headers"},
                    f"vuln={data.get('vuln_count')}, rules={sorted(_nu)}")
        # 12c) PP-11: 스캔 결과에 포함되고 evidence에 비밀값이 없음
        s, body = post(f"{APP}/api/scan", {"base_url": MOCK})
        data = json.loads(body) if s == 200 else {}
        _pp11 = next((f for f in data.get("findings", [])
                      if f.get("rule") == "PP-11"), None)
        ok &= check("PP-11: 스캔 결과 포함 (하드코딩 비밀정보)",
                    _pp11 is not None and _pp11.get("vulnerable") is True
                    and "api_key" in (_pp11.get("evidence") or ""),
                    f"pp11={bool(_pp11)}")
        ok &= check("PP-11: evidence에 비밀값 미포함",
                    _pp11 is not None and "SYNTHETIC" not in (_pp11.get("evidence") or ""),
                    f"evidence={(_pp11 or {}).get('evidence', '')[:80]}")
        # 12d) 패치 모드 Nuclei 실행: 0건, 이후 취약 모드 복원
        s, body = post(f"{APP}/api/mode", {"patched": True, "approved": True})
        _mode_ok = s == 200
        s, body = post(f"{APP}/api/engines/nuclei/run", {"base_url": MOCK})
        data = json.loads(body) if s == 200 else {}
        ok &= check("Nuclei: 패치 모드 0건",
                    _mode_ok and s == 200 and data.get("vuln_count") == 0,
                    f"mode_ok={_mode_ok}, vuln={data.get('vuln_count')}")
        s, body = post(f"{APP}/api/mode", {"patched": False, "approved": True})
        # 12e) 발견 강화: 외부 워드리스트 52개 + 기존 16경로 포함
        # (파일은 `#` 주석·빈 줄 포함 — 경로만 센다)
        _wl = [w.strip() for w in
               (ROOT / "wordlists" / "paths.txt").read_text(encoding="utf-8").splitlines()
               if w.strip() and not w.strip().startswith("#")]
        ok &= check("발견: 워드리스트 52개 + 기존 16경로 포함",
                    len(_wl) == 52 and len(set(_wl)) == 52
                    and "/recruiter/search" in _wl and "/admin" in _wl
                    and "/admin/mode" in _wl and "/recruiter/uploads" in _wl
                    and "/static/app.js" in _wl,
                    f"paths={len(_wl)}")
        # 12f) 대시보드: AI 에이전트 6단계 체인 문구 (ARTEX P0+P1 이후 실제 구조)
        s, body = get(f"{APP}/")
        ok &= check("대시보드: AI 에이전트 6단계 체인 문구",
                    s == 200 and "6단계 공격 체인" in body
                    and "PP-06 SQLi 검색" in body and "PP-09 대량 조회" in body,
                    f"HTTP {s}")

        # 13) P2 테스트 커버리지 (기술 감사 T-01~T-13)
        # 13a) T-11: PP-05·PP-08·PP-10 개별 취약 assert (지금까지 총합으로만 확인)
        s, body = post(f"{APP}/api/scan", {"base_url": MOCK})
        data = json.loads(body) if s == 200 else {}
        _f13 = {f["rule"]: f for f in data.get("findings", [])}
        ok &= check("P2 T-11: PP-05 디버그 경로 개별 취약",
                    s == 200 and _f13.get("PP-05", {}).get("vulnerable") is True,
                    f"PP-05={_f13.get('PP-05', {}).get('vulnerable')}")
        ok &= check("P2 T-11: PP-08 보안 헤더 개별 취약",
                    _f13.get("PP-08", {}).get("vulnerable") is True,
                    f"PP-08={_f13.get('PP-08', {}).get('vulnerable')}")
        ok &= check("P2 T-11: PP-10 관리자 경로 개별 취약",
                    _f13.get("PP-10", {}).get("vulnerable") is True,
                    f"PP-10={_f13.get('PP-10', {}).get('vulnerable')}")

        # 13b) T-10: lifecycle 재오픈 시 SLA·MTTR 초기화 (P1 A-11 수정 확인)
        # 10f에서 종료됐던 PP-01/recruiter 케이스(case_id)가 취약 모드 재스캔으로
        # 재오픈됐다. 이후 스캔은 전부 취약 모드라 케이스는 '신규' 유지다.
        s, body = get(f"{APP}/api/findings?" + urllib.parse.urlencode({"system": "recruiter", "status": "신규"}))
        _cases = json.loads(body).get("findings", []) if s == 200 else []
        _reopened = next((c for c in _cases if c.get("id") == case_id), None)
        _sla_ok = False
        _sla_detail = "케이스를 찾지 못함"
        if _reopened is not None:
            try:
                _due = datetime.fromisoformat(_reopened.get("sla_due", ""))
                _days = (_due - datetime.now(timezone.utc)).total_seconds() / 86400
                _sla_ok = 0 < _days <= 3  # 심각=2일 기준으로 재계산돼야 한다
                _sla_detail = f"sla_due={_reopened.get('sla_due')}, days={_days:.2f}"
            except ValueError:
                _sla_detail = f"sla_due 파싱 실패: {_reopened.get('sla_due')}"
        ok &= check("P2 T-10 lifecycle: 재오픈 후 sla_due 재계산 (심각 2일)",
                    s == 200 and _reopened is not None and _sla_ok, _sla_detail)
        ok &= check("P2 T-10 lifecycle: 재오픈 후 resolved_at·mttr_hours 초기화",
                    _reopened is not None and _reopened.get("resolved_at") == ""
                    and _reopened.get("mttr_hours") is None,
                    f"resolved_at={_reopened.get('resolved_at') if _reopened else None}, "
                    f"mttr={_reopened.get('mttr_hours') if _reopened else None}")

        # 13c) T-02: 클라우드 상관 정확 수 — C-01 중복 제거 후 count=8, distinct=8
        # (정정: 데이터 파트가 (rule, source, reason) 기준 중복 제거를 적용해
        # 합치기 전 10건에서 중복 2쌍(PP-01 CloudTrail GetObject e2/e3,
        # PP-10 CloudTrail ConsoleLogin e6/e7)을 합쳐 distinct 8건이 됐다.
        # occurrences 필드가 있으면 중복 횟수가 남는다.)
        s, body = post(f"{APP}/api/cloud", {})
        data = json.loads(body) if s == 200 else {}
        _corr = data.get("correlations", [])
        _keys = {(c.get("rule"), c.get("source"), c.get("reason")) for c in _corr}
        ok &= check("P2 T-02 클라우드: 상관 정확히 8건 (취약 모드, 중복 제거 후)",
                    s == 200 and data.get("count") == 8 and len(_corr) == 8,
                    f"count={data.get('count')}, events={data.get('events')}, "
                    f"gd={data.get('guardduty_findings')}")
        ok &= check("P2 T-02 클라우드: distinct(rule, source, reason) 8건",
                    len(_keys) == 8,
                    f"distinct={len(_keys)}, rules={sorted({c.get('rule') for c in _corr})}")
        # 패치 모드에서는 상관 0건. /api/cloud는 STATE의 multi_findings를 쓰므로
        # 3개 시스템 전부를 패치 모드로 바꿔 scan-all로 STATE를 먼저 갱신한다
        # (/api/mode는 recruiter(8001)만 바꾸고, verify-all은 STATE를 안 바꾼다).
        # 목업 모드 직접 전환은 test_pp11.py도 쓰는 테스트용 토큰 방식이다.
        def _mock_mode_all(patched: bool) -> bool:
            _ok_all = True
            for _port in (8001, 8003, 8004):
                _req = urllib.request.Request(
                    f"http://127.0.0.1:{_port}/admin/mode",
                    data=json.dumps({"patched": patched}).encode(),
                    headers={"Content-Type": "application/json",
                             "X-Admin-Token": "perimeterproof-local"},
                    method="POST")
                try:
                    with urllib.request.urlopen(_req, timeout=5) as _r:
                        _ok_all = _ok_all and _r.status == 200
                except Exception:
                    _ok_all = False
            return _ok_all

        _mock_patched = _mock_mode_all(True)
        s, body = post(f"{APP}/api/scan-all", {})
        _patched_vuln = json.loads(body).get("total_vuln") if s == 200 else -1
        s, body = post(f"{APP}/api/cloud", {})
        data = json.loads(body) if s == 200 else {}
        ok &= check("P2 T-02 클라우드: 패치 모드 상관 0건",
                    _mock_patched and _patched_vuln == 0 and s == 200
                    and data.get("count") == 0,
                    f"mock_patched={_mock_patched}, patched_vuln={_patched_vuln}, "
                    f"count={data.get('count')}")
        _mock_restored = _mock_mode_all(False)
        s, body = post(f"{APP}/api/scan-all", {})
        ok &= check("P2 T-02 클라우드: 취약 모드 복원 (멀티 33건)",
                    _mock_restored and s == 200
                    and json.loads(body).get("total_vuln") == EXPECTED["total_vuln"],
                    f"HTTP {s}")
        s, body = post(f"{APP}/api/scan", {"base_url": MOCK})
        ok &= check("P2 T-02 클라우드: 단일 스캔 상태 복원 (취약 11건)",
                    s == 200 and json.loads(body).get("vuln_count") == 11,
                    f"HTTP {s}")

        # 13d) T-01: operator 역할 — 스캔 가능, 계정 관리 불가, 대상 등록 가능
        s, body = post(f"{APP}/api/auth/users",
                       {"username": "operator1", "password": "operator-12345", "role": "operator"})
        ok &= check("P2 T-01: operator 계정 생성",
                    s == 200, f"HTTP {s}")
        s, data = login_req("operator1", "operator-12345")
        ok &= check("P2 T-01: operator 로그인 + 초기 비밀번호 변경 필요",
                    s == 200 and data.get("role") == "operator"
                    and data.get("must_change_password") is True,
                    f"HTTP {s}")
        s, body = post(f"{APP}/api/auth/change-password",
                       {"current_password": "operator-12345", "new_password": "operator-56789"})
        ok &= check("P2 T-01: operator 초기 비밀번호 변경",
                    s == 200, f"HTTP {s}")
        s, data = login_req("operator1", "operator-56789")
        ok &= check("P2 T-01: operator 변경 비밀번호로 재로그인",
                    s == 200 and data.get("must_change_password") is False, f"HTTP {s}")
        s, body = post(f"{APP}/api/scan", {"base_url": MOCK})
        ok &= check("P2 T-01: operator 스캔 200 (operator 이상)",
                    s == 200 and json.loads(body).get("vuln_count") == 11, f"HTTP {s}")
        s, body = post(f"{APP}/api/auth/users",
                       {"username": "operator-nope", "password": "operator-12345", "role": "viewer"})
        ok &= check("P2 T-01: operator 계정 생성 403 (admin만)",
                    s == 403, f"HTTP {s}")
        s, body = post(f"{APP}/api/targets",
                       {"name": "op-target", "base_url": "http://127.0.0.1:8999",
                        "system": "test", "owner": "operator1", "type": "test"})
        ok &= check("P2 T-01: operator 대상 등록 200 (operator 이상)",
                    s == 200, f"HTTP {s}")
        s, data = login_req(TEST_ADMIN, TEST_NEW_PW)
        ok &= check("P2 T-01: 관리자 세션 복원",
                    s == 200, f"HTTP {s}")
        s, body = delete(f"{APP}/api/targets/op-target")
        ok &= check("P2 T-01: 테스트 대상 삭제",
                    s == 200, f"HTTP {s}")

        # 13e) T-05: 세션 만료 — DB에 직접 만료 세션을 심어 만료 후 401 확인
        # (TTL 환경변수를 짧게 쓰는 방법 대신, 만료 행을 직접 심는다.
        # 세션 쿠키 이름은 app/settings.py SESSION_COOKIE = "pp_session".)
        import hashlib as _hl5
        import sqlite3 as _sql5
        from datetime import timedelta as _td5
        _exp_token = "expired-test-token-0001"
        _exp_hash = _hl5.sha256(_exp_token.encode()).hexdigest()
        _past = (datetime.now(timezone.utc) - _td5(hours=1)).isoformat()
        _conn = _sql5.connect(str(TEST_DB))
        _conn.execute("INSERT INTO sessions (token_hash, username, expires_at, created_at)"
                      " VALUES (?, ?, ?, ?)", (_exp_hash, TEST_ADMIN, _past, _past))
        _conn.commit()
        _conn.close()
        s, _ = get(f"{APP}/api/auth/me", {"Cookie": f"pp_session={_exp_token}"})
        ok &= check("P2 T-05 세션: 만료 세션으로 /api/auth/me 401",
                    s == 401, f"HTTP {s}")
        _conn = _sql5.connect(str(TEST_DB))
        _gone = _conn.execute("SELECT COUNT(*) FROM sessions WHERE token_hash = ?",
                              (_exp_hash,)).fetchone()[0]
        _conn.close()
        ok &= check("P2 T-05 세션: 만료 세션은 조회 시 DB에서 삭제됨",
                    _gone == 0, f"remaining={_gone}")

        # 13f) T-06: 미테스트 엔드포인트 — me/사용자 목록·CRUD/감사 목록/404/state/logout
        s, body = get(f"{APP}/api/auth/me")
        _me = json.loads(body) if s == 200 else {}
        ok &= check("P2 T-06: GET /api/auth/me (admin)",
                    s == 200 and _me.get("username") == TEST_ADMIN and _me.get("role") == "admin",
                    f"HTTP {s}, me={_me}")
        s, body = get(f"{APP}/api/auth/users")
        _users = json.loads(body).get("users", []) if s == 200 else []
        _names = {u.get("username") for u in _users}
        ok &= check("P2 T-06: GET /api/auth/users 목록 (admin·viewer·operator 포함)",
                    s == 200 and {"admin", "viewer1", "operator1"} <= _names,
                    f"HTTP {s}, users={sorted(_names)}")
        s, body = post(f"{APP}/api/auth/users",
                       {"username": "tmpuser1", "password": "tmpuser-12345", "role": "viewer"})
        ok &= check("P2 T-06: 임시 사용자 생성 (PATCH/DELETE 대상)",
                    s == 200, f"HTTP {s}")
        s, body = patch(f"{APP}/api/auth/users/tmpuser1", {"role": "operator"})
        ok &= check("P2 T-06: PATCH /api/auth/users/{username} 200",
                    s == 200 and json.loads(body).get("ok") is True, f"HTTP {s}")
        s, body = get(f"{APP}/api/auth/users")
        _tmp = next((u for u in json.loads(body).get("users", [])
                     if u.get("username") == "tmpuser1"), {})
        ok &= check("P2 T-06: PATCH 후 목록에서 역할 operator 확인",
                    _tmp.get("role") == "operator", f"role={_tmp.get('role')}")
        s, body = patch(f"{APP}/api/auth/users/no-such-user", {"role": "viewer"})
        ok &= check("P2 T-06: PATCH 없는 사용자 404", s == 404, f"HTTP {s}")
        s, body = delete(f"{APP}/api/auth/users/tmpuser1")
        ok &= check("P2 T-06: DELETE /api/auth/users/{username}",
                    s == 200, f"HTTP {s}")
        s, body = delete(f"{APP}/api/auth/users/tmpuser1")
        ok &= check("P2 T-06: DELETE 없는 사용자 404", s == 404, f"HTTP {s}")
        s, body = get(f"{APP}/api/audit")
        _entries = json.loads(body).get("entries", []) if s == 200 else []
        ok &= check("P2 T-06: GET /api/audit 목록 (id·entry_hash 포함)",
                    s == 200 and len(_entries) > 0
                    and all("id" in e and "entry_hash" in e for e in _entries[:5]),
                    f"HTTP {s}, entries={len(_entries)}")
        s, body = get(f"{APP}/api/scans/999999")
        ok &= check("P2 T-06: GET /api/scans/{없는 id} 404", s == 404, f"HTTP {s}")
        s, body = post(f"{APP}/api/schedules/999999/run", {})
        ok &= check("P2 T-06: POST /api/schedules/{없는 id}/run 404", s == 404, f"HTTP {s}")
        s, body = get(f"{APP}/api/state")
        _state = json.loads(body) if s == 200 else {}
        ok &= check("P2 T-06: GET /api/state (assets·findings 포함)",
                    s == 200 and "assets" in _state and "findings" in _state,
                    f"HTTP {s}, keys={sorted(_state)[:8]}")
        s, body = post(f"{APP}/api/auth/logout", {})
        ok &= check("P2 T-06: POST /api/auth/logout",
                    s == 200 and json.loads(body).get("ok") is True, f"HTTP {s}")
        s, _ = get(f"{APP}/api/auth/me")
        ok &= check("P2 T-06: 로그아웃 후 /api/auth/me 401",
                    s == 401, f"HTTP {s}")
        s, data = login_req(TEST_ADMIN, TEST_NEW_PW)
        ok &= check("P2 T-06: 로그아웃 후 관리자 재로그인",
                    s == 200, f"HTTP {s}")

        # 13g) T-12: 비밀번호 변경 실패 케이스 (정책 12자 — P1 M-4)
        s, body = post(f"{APP}/api/auth/change-password",
                       {"current_password": "wrong-current-1234",
                        "new_password": "admin-e2e-9999"})
        ok &= check("P2 T-12: 틀린 현재 비밀번호로 변경 401",
                    s == 401, f"HTTP {s}")
        s, body = post(f"{APP}/api/auth/change-password",
                       {"current_password": TEST_NEW_PW, "new_password": "short-pass1"})
        ok &= check("P2 T-12: 12자 미만 새 비밀번호 400 (정책 12자)",
                    s == 400, f"HTTP {s}")
        s, data = login_req("no-such-user", "whatever-1234")
        ok &= check("P2 T-12: 존재하지 않는 사용자 로그인 401",
                    s == 401, f"HTTP {s}")

        # 13h) T-07: 에러 응답·경계값 — 422·알 수 없는 export 형식·limit 검증
        s, body = post(f"{APP}/api/auth/users", {})
        ok &= check("P2 T-07: 필드 누락 시 422 (사용자 생성)",
                    s == 422, f"HTTP {s}")
        s, body = post_raw(f"{APP}/api/auth/users", b"{invalid json")
        ok &= check("P2 T-07: 잘못된 JSON 시 422",
                    s == 422, f"HTTP {s}")
        s, body = get(f"{APP}/api/export?format=unknown-format")
        _exp = json.loads(body) if s == 200 else {}
        ok &= check("P2 T-07: 알 수 없는 export 형식은 JSON 기본값으로 반환 (400 아님)",
                    s == 200 and _exp.get("tool") == "SideDoor"
                    and "findings" in _exp,
                    f"HTTP {s}, tool={_exp.get('tool')}")
        s, body = get(f"{APP}/api/scans?limit=0")
        ok &= check("P2 T-07: /api/scans?limit=0 → 400",
                    s == 400, f"HTTP {s}")
        s, body = get(f"{APP}/api/scans?limit=-5")
        ok &= check("P2 T-07: /api/scans?limit=음수 → 400",
                    s == 400, f"HTTP {s}")
        s, body = get(f"{APP}/api/audit?limit=-1")
        ok &= check("P2 T-07: /api/audit?limit=음수 → 400",
                    s == 400, f"HTTP {s}")
        s, body = get(f"{APP}/api/scans?limit=5")
        _lim = json.loads(body).get("scans", []) if s == 200 else None
        ok &= check("P2 T-07: /api/scans?limit=5 → 200, 최대 5건",
                    s == 200 and _lim is not None and len(_lim) <= 5,
                    f"HTTP {s}, scans={len(_lim) if _lim is not None else None}")

        # 13i) T-08: 웹훅 실패 경로 — 닫힌 포트 URL로 재시도 후 실패 기록
        s, body = patch(f"{APP}/api/settings",
                        {"webhook_url": "http://127.0.0.1:8998/hook"})
        ok &= check("P2 T-08 웹훅: 닫힌 포트 URL 설정",
                    s == 200, f"HTTP {s}")
        s, body = post(f"{APP}/api/scan", {"base_url": MOCK})
        ok &= check("P2 T-08 웹훅: 실패 URL 상태에서도 스캔 200",
                    s == 200 and json.loads(body).get("vuln_count") == 11, f"HTTP {s}")
        s, body = get(f"{APP}/api/webhooks/deliveries")
        _dl = json.loads(body).get("deliveries", []) if s == 200 else []
        _fail = next((d for d in _dl
                      if d.get("url") == "http://127.0.0.1:8998/hook"), None)
        ok &= check("P2 T-08 웹훅: 재시도 후 실패 기록 (success=0, attempts=2)",
                    _fail is not None and _fail.get("success") == 0
                    and _fail.get("attempts") == 2,
                    f"HTTP {s}, delivery={_fail}")
        s, body = patch(f"{APP}/api/settings", {"webhook_url": ""})

        # 13j) T-09: 스케줄러 시각 경계 — Z·+09:00·naive 표기 UTC 정규화 (P1 B-01)
        from datetime import timedelta as _td9
        _base_t = datetime.now(timezone.utc).replace(microsecond=0) + _td9(hours=2)
        _z_str = _base_t.strftime("%Y-%m-%dT%H:%M:%SZ")
        _k_str = _base_t.astimezone(timezone(_td9(hours=9))).isoformat()
        _n_str = _base_t.strftime("%Y-%m-%dT%H:%M:%S")
        _sched_ids: list[int] = []
        for _label, _nxt in (("Z", _z_str), ("+09:00", _k_str), ("naive", _n_str)):
            s, body = post(f"{APP}/api/schedules",
                           {"target_name": "recruiter", "frequency": "hourly",
                            "next_run_at": _nxt})
            _sch = json.loads(body).get("schedule", {}) if s == 200 else {}
            _stored = _sch.get("next_run_at", "")
            _parsed_ok = False
            try:
                _parsed_ok = datetime.fromisoformat(_stored) == _base_t
            except ValueError:
                _parsed_ok = False
            ok &= check(f"P2 T-09 스케줄러: next_run_at {_label} 표기 UTC 정규화",
                        s == 200 and _stored.endswith("+00:00") and _parsed_ok,
                        f"입력={_nxt}, 저장={_stored}")
            if _sch.get("id"):
                _sched_ids.append(_sch["id"])
        # 과거 Z 시각 예약은 스케줄러 tick(5초) 안에 자동 실행돼야 한다
        s, body = get(f"{APP}/api/scans?limit=50")
        _scans_before = json.loads(body).get("scans", []) if s == 200 else []
        _max_before = max([x.get("id", 0) for x in _scans_before], default=0)
        s, body = post(f"{APP}/api/schedules",
                       {"target_name": "recruiter", "frequency": "hourly",
                        "next_run_at": "2026-12-12T00:00:00Z"})
        _past_sch = json.loads(body).get("schedule", {}) if s == 200 else {}
        if _past_sch.get("id"):
            _sched_ids.append(_past_sch["id"])
        _auto_ok = False
        for _ in range(12):
            time.sleep(5)
            s, body = get(f"{APP}/api/scans?limit=50")
            _scans = json.loads(body).get("scans", []) if s == 200 else []
            if any(x.get("scope") == "scheduled" and x.get("id", 0) > _max_before
                   for x in _scans):
                _auto_ok = True
                break
        ok &= check("P2 T-09 스케줄러: 과거 Z 시각 예약 자동 실행",
                    _past_sch.get("id") is not None and _auto_ok,
                    "60초 내 scheduled 스캔 이력 확인")
        for _sid in _sched_ids:
            delete(f"{APP}/api/schedules/{_sid}")
        s, body = get(f"{APP}/api/schedules")
        ok &= check("P2 T-09 스케줄러: 테스트 예약 정리 후 목록 비어 있음",
                    s == 200 and json.loads(body).get("schedules") == [],
                    f"HTTP {s}")

        # 13k) T-04: 동시성 — record_audit 동시 호출 체인 무결성 + 동시 스캔 2건
        # (감사 체인 단위 검사는 tests/test_p0_audit.py에도 있다. 여기는 E2E
        # 파일에서 격리 DB로 다시 확인하고, HTTP 동시 스캔까지 본다.)
        import tempfile as _tf4
        import threading as _th4
        sys.path.insert(0, str(ROOT))
        from app.store import Store as _Store4
        with _tf4.TemporaryDirectory(prefix="sidedoor-p2-") as _td4:
            _cs = _Store4(Path(_td4) / "concurrent.db")

            def _write(n: int) -> None:
                for j in range(25):
                    _cs.record_audit(f"t{n}", "concurrent", f"n={j}")

            _ths = [_th4.Thread(target=_write, args=(i,)) for i in range(2)]
            for _t in _ths:
                _t.start()
            for _t in _ths:
                _t.join()
            _va = _cs.verify_audit_chain()
            ok &= check("P2 T-04 동시성: 2스레드 x 25회 record_audit 후 체인 ok·total 50",
                        _va["ok"] is True and _va["total"] == 50,
                        json.dumps(_va, ensure_ascii=False))
            import sqlite3 as _sql4
            _conn = _sql4.connect(str(Path(_td4) / "concurrent.db"))
            _prevs = [r[0] for r in _conn.execute("SELECT prev_hash FROM audit_log")]
            _conn.close()
            ok &= check("P2 T-04 동시성: prev_hash 중복(분기) 없음",
                        len(_prevs) == 50 and len(set(_prevs)) == 50,
                        f"rows={len(_prevs)}, distinct_prev={len(set(_prevs))}")
        # 동시 스캔 2건: 서로 다른 시스템(recruiter·ods)으로 동시 POST
        _scan_results: list[tuple] = []

        def _scan_target(url: str) -> None:
            try:
                _s, _b = post(f"{APP}/api/scan", {"base_url": url})
                _d = json.loads(_b) if _s == 200 else {}
                _scan_results.append((_s, _d.get("scan_id"), _d.get("vuln_count")))
            except Exception as e:  # noqa: BLE001 — 스레드 예외도 결과로 남긴다
                _scan_results.append((0, None, str(e)))

        _t1 = _th4.Thread(target=_scan_target, args=(MOCK,))
        _t2 = _th4.Thread(target=_scan_target, args=("http://127.0.0.1:8003",))
        _t1.start()
        _t2.start()
        _t1.join()
        _t2.join()
        _both_ok = (len(_scan_results) == 2
                    and all(_s == 200 and _v == 11 for _s, _, _v in _scan_results))
        _ids_ok = False
        if _both_ok:
            _ids_ok = True
            for _, _sid, _ in _scan_results:
                _ss, _ = get(f"{APP}/api/scans/{_sid}")
                if _ss != 200:
                    _ids_ok = False
        ok &= check("P2 T-04 동시성: 동시 스캔 2건 모두 200·취약 11건·이력 기록",
                    _both_ok and _ids_ok, f"results={_scan_results}")

        # 13l) T-13: DB 마이그레이션 경로 — 구버전 스키마 DB 승격 (v2 기준)
        # (tests/test_p0_audit.py의 마이그레이션 검사와 같은 경로를 E2E
        # 파일에서도 확인한다. 스키마 버전은 v2(claimed_at/claimed_by/
        # failed_streak 추가 + 인덱스 2개 제거)다.)
        import sqlite3 as _sql13
        with _tf4.TemporaryDirectory(prefix="sidedoor-p2-") as _td13:
            _legacy = Path(_td13) / "legacy.db"
            with _sql13.connect(_legacy) as _con:
                _con.executescript("""
                CREATE TABLE targets (id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT UNIQUE NOT NULL, base_url TEXT NOT NULL,
                    system TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL);
                CREATE TABLE audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL DEFAULT '', action TEXT NOT NULL,
                    detail TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL);
                CREATE TABLE settings (key TEXT PRIMARY KEY,
                    value TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL);
                """)
                _con.execute("INSERT INTO audit_log (username, action, detail, created_at)"
                             " VALUES ('admin', 'login', 'legacy row 1', '2026-12-01T00:00:00+00:00')")
                _con.execute("INSERT INTO audit_log (username, action, detail, created_at)"
                             " VALUES ('admin', 'login', 'legacy row 2', '2026-12-01T01:00:00+00:00')")
                _con.commit()
            _lstore = _Store4(_legacy)
            with _sql13.connect(_legacy) as _con:
                _version = _con.execute("PRAGMA user_version").fetchone()[0]
                _tcols = {r[1] for r in _con.execute("PRAGMA table_info(targets)")}
                _scols = {r[1] for r in _con.execute("PRAGMA table_info(schedules)")}
                _acol = {r[1] for r in _con.execute("PRAGMA table_info(audit_log)")}
                _hashes = [r[0] for r in _con.execute(
                    "SELECT entry_hash FROM audit_log ORDER BY id")]
            ok &= check("P2 T-13 마이그레이션: 구버전 DB 승격 후 user_version=2·신규 컬럼 추가",
                        _version == 2
                        and {"owner", "type", "description", "enabled",
                             "criticality", "last_verified_at"} <= _tcols
                        and {"claimed_at", "claimed_by", "failed_streak"} <= _scols,
                        f"user_version={_version}")
            ok &= check("P2 T-13 마이그레이션: 감사 백필로 해시 체인 채워짐",
                        "prev_hash" in _acol and "entry_hash" in _acol
                        and all(h not in ("", None) for h in _hashes) and len(_hashes) == 2,
                        f"hashes={len(_hashes)}건")
            _vl = _lstore.verify_audit_chain()
            ok &= check("P2 T-13 마이그레이션: 승격 DB 체인 ok + 체크포인트 없음(구버전)",
                        _vl["ok"] is True and _vl["checkpoint"] is None and _vl["total"] == 2,
                        json.dumps(_vl, ensure_ascii=False))

        # 14) 신규 기능 1~3 — 타임랩스·증적 팩·시어터 비교 (백엔드 계약 기준)
        # 14a) 공격 표면 타임랩스: GET /api/history/timeline
        s, body = get(f"{APP}/api/history/timeline")
        _tl = json.loads(body) if s == 200 else {}
        if isinstance(_tl, dict):
            _points = _tl.get("points") or _tl.get("timeline") or []
        elif isinstance(_tl, list):
            _points = _tl
        else:
            _points = []
        _times = [p.get("started_at", "") for p in _points
                  if isinstance(p, dict)]
        ok &= check("타임랩스: 포인트 2개 이상 + started_at 오름차순",
                    s == 200 and len(_points) >= 2 and _times == sorted(_times),
                    f"HTTP {s}, points={len(_points)}")
        _tl_fields_ok = (
            len(_points) > 0
            and all(isinstance(p, dict)
                    and all(k in p for k in ("scan_id", "started_at", "assets",
                                             "vuln", "patch_rate"))
                    and isinstance(p.get("patch_rate"), (int, float))
                    and 0 <= p["patch_rate"] <= 100
                    for p in _points))
        ok &= check("타임랩스: 각 포인트에 scan_id·started_at·assets·vuln·patch_rate",
                    _tl_fields_ok,
                    f"sample={_points[0] if _points else None}")
        # patch_rate 단위 계약: 백분율(0~100). 0~1 소수를 보내도 0<=x<=100
        # 검사는 통과해 버그를 가렸으므로, 완전 패치 스캔(vuln 0)은 100%,
        # 취약이 남은 스캔은 100% 미만이어야 한다는 단위 판별 검사를 둔다.
        _tl_unit_ok = (
            any(p.get("vuln") == 0 and p.get("patch_rate") == 100
                for p in _points)
            and any(p.get("vuln", 0) > 0 and p.get("patch_rate", 100) < 100
                    for p in _points))
        ok &= check("타임랩스: patch_rate는 백분율 — 완전 패치 100%·취약 잔존 100% 미만",
                    _tl_unit_ok,
                    f"rates={[(p.get('vuln'), p.get('patch_rate')) for p in _points]}")

        # 14b) 원클릭 증적 팩: POST /api/evidence/package + 다운로드
        s, body = post(f"{APP}/api/evidence/package", {})
        ok &= check("증적 팩: 승인 없이 호출 거부 (400)",
                    s == 400, f"HTTP {s}")
        s, body = post(f"{APP}/api/evidence/package", {"approved": True})
        _man = json.loads(body) if s == 200 else {}
        _audit_m = _man.get("audit", {}) if isinstance(_man.get("audit"), dict) else {}
        _files = _man.get("files", [])
        ok &= check("증적 팩: manifest 필드 (package_id·created_at·audit·before·after·files·download_url)",
                    s == 200 and _man.get("package_id") and _man.get("created_at")
                    and "ok" in _audit_m and "total" in _audit_m
                    and "before" in _man and "after" in _man
                    and bool(_man.get("download_url")),
                    f"HTTP {s}, keys={sorted(_man)}")
        ok &= check("증적 팩: 패치 전후 스캔 ID 기록됨 (verify-before/after 스캔)",
                    isinstance(_man.get("before", {}).get("scan_id"), int)
                    and isinstance(_man.get("after", {}).get("scan_id"), int),
                    f"before={_man.get('before')}, after={_man.get('after')}")
        ok &= check("증적 팩: files 3개 + download_url",
                    len(_files) == 3
                    and all(n in json.dumps(_files, ensure_ascii=False)
                            for n in ("evidence.json", "sidedoor-report.pdf",
                                      "findings.sarif")),
                    f"files={_files}, download_url={_man.get('download_url')}")
        s, _b, _ct = get_bytes(f"{APP}/api/evidence/package/download")
        _zip_ok = False
        _names: list = []
        if s == 200 and _b[:4] == b"PK\x03\x04":
            try:
                import io as _io14
                import zipfile as _zf14
                _names = _zf14.ZipFile(_io14.BytesIO(_b)).namelist()
                _zip_ok = set(_names) >= {"evidence.json", "sidedoor-report.pdf",
                                          "findings.sarif"}
            except Exception as e:  # noqa: BLE001 — zip 파싱 실패도 결과로 남긴다
                _names = [f"zip 파싱 실패: {e}"]
        ok &= check("증적 팩: 다운로드 zip (evidence.json·pdf·sarif 3개 포함)",
                    s == 200 and "application/zip" in _ct and _zip_ok,
                    f"HTTP {s}, {_ct}, names={_names}")

        # 14c) 라이브 공격 시어터 비교: POST /api/theater/compare
        # 계약: vulnerable 쪽 exfil success + 단계 6개, patched 쪽 exfil blocked +
        # 악용 단계 제외로 단계 수 더 적음(recon + exfil-check).
        # exfil 표기는 엔드포인트 구현에 따라 status 필드 또는 evidence 문구로
        # 올 수 있어, 두 표현을 모두 인정한다(success ↔ "유출 가능",
        # blocked ↔ "유출 경로 없음"/"차단").
        def _theater_steps(side):
            if isinstance(side, dict):
                _st = side.get("steps") or side.get("results") or []
                return _st if isinstance(_st, list) else []
            return side if isinstance(side, list) else []

        def _theater_exfil(side):
            """(status, evidence) 반환. side의 exfil 필드·exfil-check 단계를 찾는다."""
            if isinstance(side, dict):
                for _k in ("exfil_status", "exfil", "exfil_result"):
                    _v = side.get(_k)
                    if isinstance(_v, str):
                        return _v, ""
                    if isinstance(_v, dict) and _v.get("status"):
                        return _v.get("status"), str(_v.get("evidence", ""))
            for _st in _theater_steps(side):
                if isinstance(_st, dict) and _st.get("id") in ("exfil-check", "exfil"):
                    return _st.get("status") or _st.get("result"), str(_st.get("evidence", ""))
            return None, ""

        def _exfil_is(status, evidence, want):
            if want == "success":
                return status == "success" or (status == "executed" and "유출 가능" in evidence)
            return status == "blocked" or (status == "executed"
                                           and ("유출 경로 없음" in evidence or "차단" in evidence))

        s, body = post(f"{APP}/api/theater/compare", {})
        ok &= check("시어터 비교: 승인 없이 호출 거부 (400)",
                    s == 400, f"HTTP {s}")
        s, body = post(f"{APP}/api/theater/compare", {"approved": True})
        _th = json.loads(body) if s == 200 else {}
        _vuln_side = _th.get("vulnerable", _th.get("vuln", {}))
        _patch_side = _th.get("patched", {})
        _v_steps = _theater_steps(_vuln_side)
        _v_st, _v_ev = _theater_exfil(_vuln_side)
        ok &= check("시어터 비교: vulnerable 쪽 6단계 + exfil success",
                    s == 200 and len(_v_steps) == 6
                    and _exfil_is(_v_st, _v_ev, "success"),
                    f"HTTP {s}, steps={len(_v_steps)}, exfil={_v_st}, ev={_v_ev[:60]}")
        _p_steps = _theater_steps(_patch_side)
        _p_ids = [_st.get("id") for _st in _p_steps if isinstance(_st, dict)]
        _p_st, _p_ev = _theater_exfil(_patch_side)
        ok &= check("시어터 비교: patched 쪽 exfil blocked + 단계 축소 (recon+exfil-check)",
                    len(_p_steps) < 6 and _p_ids == ["recon", "exfil-check"]
                    and _exfil_is(_p_st, _p_ev, "blocked"),
                    f"steps={_p_steps and len(_p_steps)}, ids={_p_ids}, "
                    f"exfil={_p_st}, ev={_p_ev[:60]}")
        s, body = post(f"{APP}/api/mode", {"patched": False, "approved": True})
        ok &= check("시어터 비교: 비교 후 취약 모드 복원",
                    s == 200, f"HTTP {s}")

        # 15) 신규 기능 4~6 — 인시던트 리플레이·인가 맵·패치 인증서 (백엔드 계약 기준,
        #    app/routers_core.py). 모드 전환은 기존 verify 흐름(/api/mode)을 쓴다.
        # 15a) 인시던트 시나리오 목록
        s, body = get(f"{APP}/api/incidents/scenarios")
        _scen = json.loads(body) if s == 200 else {}
        if isinstance(_scen, dict):
            _scen_list = _scen.get("scenarios") or _scen.get("items") or []
        elif isinstance(_scen, list):
            _scen_list = _scen
        else:
            _scen_list = []
        _scen_ids = {x.get("scenario_id") for x in _scen_list if isinstance(x, dict)}
        ok &= check("인시던트: 시나리오 6개 이상 (samsung-securities 포함)",
                    s == 200 and len(_scen_list) >= 6 and "samsung-securities" in _scen_ids,
                    f"HTTP {s}, scenarios={len(_scen_list)}, ids={sorted(_scen_ids)}")
        ok &= check("인시던트: 각 시나리오에 scenario_id·incident_name·summary·mapped_rules",
                    len(_scen_list) > 0
                    and all(isinstance(x, dict)
                            and all(k in x for k in ("scenario_id", "incident_name",
                                                    "summary", "mapped_rules"))
                            and isinstance(x.get("mapped_rules"), list)
                            and len(x["mapped_rules"]) > 0
                            for x in _scen_list),
                    f"sample={_scen_list[0] if _scen_list else None}")
        _kdb_scen = next((x for x in _scen_list
                          if x.get("scenario_id") == "kdb"), {})
        ok &= check("인시던트: kdb 시나리오에 2차 파동 메모 포함 (21:40·394·216명 확정)",
                    "2차 파동" in _kdb_scen.get("second_wave_note", "")
                    and "394" in _kdb_scen.get("second_wave_note", "")
                    and "216명 확정" in _kdb_scen.get("second_wave_note", ""),
                    f"note={_kdb_scen.get('second_wave_note', '')[:80]}")

        # 15b) 인시던트 리플레이 — 승인 거부, 취약 모드 reproduced, 패치 모드 blocked
        s, body = post(f"{APP}/api/incidents/replay", {"scenario_id": "hyundai-card"})
        ok &= check("인시던트 리플레이: 승인 없이 호출 거부 (400)",
                    s == 400, f"HTTP {s}")
        s, body = post(f"{APP}/api/mode", {"patched": False, "approved": True})
        s, body = post(f"{APP}/api/incidents/replay",
                       {"scenario_id": "hyundai-card", "approved": True})
        _rep = json.loads(body) if s == 200 else {}
        _rep_steps = _rep.get("steps", []) if isinstance(_rep, dict) else []
        ok &= check("인시던트 리플레이: 취약 모드 verdict=reproduced",
                    s == 200 and _rep.get("verdict") == "reproduced",
                    f"HTTP {s}, verdict={_rep.get('verdict')}")
        ok &= check("인시던트 리플레이: steps에 rule·status 포함",
                    len(_rep_steps) > 0
                    and all(isinstance(x, dict) and "rule" in x and "status" in x
                            for x in _rep_steps),
                    f"steps={len(_rep_steps)}, sample={_rep_steps[0] if _rep_steps else None}")
        s, body = post(f"{APP}/api/mode", {"patched": True, "approved": True})
        s, body = post(f"{APP}/api/incidents/replay",
                       {"scenario_id": "hyundai-card", "approved": True})
        _rep_p = json.loads(body) if s == 200 else {}
        ok &= check("인시던트 리플레이: 패치 모드 verdict=blocked",
                    s == 200 and _rep_p.get("verdict") == "blocked",
                    f"HTTP {s}, verdict={_rep_p.get('verdict')}")

        # 15b-2) 인시던트 리플레이 — artex-financial (PP-06·PP-09·PP-11 매핑)
        s, body = post(f"{APP}/api/mode", {"patched": False, "approved": True})
        s, body = post(f"{APP}/api/incidents/replay",
                       {"scenario_id": "artex-financial", "approved": True})
        _rep_a = json.loads(body) if s == 200 else {}
        _rep_a_steps = _rep_a.get("steps", []) if isinstance(_rep_a, dict) else []
        _rep_a_rules = [x.get("rule") for x in _rep_a_steps
                        if isinstance(x, dict)]
        ok &= check("인시던트 리플레이: artex-financial 매핑 PP-06·PP-09·PP-11",
                    _rep_a_rules == ["PP-06", "PP-09", "PP-11"],
                    f"rules={_rep_a_rules}")
        ok &= check("인시던트 리플레이: artex-financial 취약 모드 verdict=reproduced",
                    s == 200 and _rep_a.get("verdict") == "reproduced",
                    f"HTTP {s}, verdict={_rep_a.get('verdict')}")
        s, body = post(f"{APP}/api/mode", {"patched": True, "approved": True})
        s, body = post(f"{APP}/api/incidents/replay",
                       {"scenario_id": "artex-financial", "approved": True})
        _rep_ap = json.loads(body) if s == 200 else {}
        ok &= check("인시던트 리플레이: artex-financial 패치 모드 verdict=blocked",
                    s == 200 and _rep_ap.get("verdict") == "blocked",
                    f"HTTP {s}, verdict={_rep_ap.get('verdict')}")

        # 15b-3) 인시던트 리플레이 — samsung-securities (PP-01·PP-09 매핑)
        s, body = post(f"{APP}/api/mode", {"patched": False, "approved": True})
        s, body = post(f"{APP}/api/incidents/replay",
                       {"scenario_id": "samsung-securities", "approved": True})
        _rep_s = json.loads(body) if s == 200 else {}
        _rep_s_steps = _rep_s.get("steps", []) if isinstance(_rep_s, dict) else []
        _rep_s_rules = [x.get("rule") for x in _rep_s_steps
                        if isinstance(x, dict)]
        ok &= check("인시던트 리플레이: samsung-securities 매핑 PP-01·PP-09",
                    _rep_s_rules == ["PP-01", "PP-09"],
                    f"rules={_rep_s_rules}")
        ok &= check("인시던트 리플레이: samsung-securities 취약 모드 verdict=reproduced",
                    s == 200 and _rep_s.get("verdict") == "reproduced",
                    f"HTTP {s}, verdict={_rep_s.get('verdict')}")
        ok &= check("인시던트 리플레이: samsung-securities mapping_note에 대리 재현 명시",
                    "대리 확인" in _rep_s.get("mapping_note", "")
                    and "확인 못 함" in _rep_s.get("mapping_note", ""),
                    f"note={_rep_s.get('mapping_note', '')[:60]}")
        s, body = post(f"{APP}/api/mode", {"patched": True, "approved": True})
        s, body = post(f"{APP}/api/incidents/replay",
                       {"scenario_id": "samsung-securities", "approved": True})
        _rep_sp = json.loads(body) if s == 200 else {}
        ok &= check("인시던트 리플레이: samsung-securities 패치 모드 verdict=blocked",
                    s == 200 and _rep_sp.get("verdict") == "blocked",
                    f"HTTP {s}, verdict={_rep_sp.get('verdict')}")

        # 15c) 인가 맵
        s, body = get(f"{APP}/api/authz/map")
        _amap = json.loads(body) if s == 200 else {}
        _nodes = _amap.get("nodes", []) if isinstance(_amap, dict) else []
        _edges = _amap.get("edges", []) if isinstance(_amap, dict) else []
        ok &= check("인가 맵: nodes·edges 비어 있지 않음",
                    s == 200 and len(_nodes) > 0 and len(_edges) > 0,
                    f"HTTP {s}, nodes={len(_nodes)}, edges={len(_edges)}")
        ok &= check("인가 맵: 엣지에 from·to·rule·status 포함",
                    len(_edges) > 0
                    and all(isinstance(e, dict)
                            and all(k in e for k in ("from", "to", "rule", "status"))
                            for e in _edges),
                    f"sample={_edges[0] if _edges else None}")

        # 15d) 패치 인증서 — 패치 모드 발급 + PDF 다운로드, 취약 모드에서도 발급
        # (패치를 임시 적용해 검증하고 원래 모드로 복원 — scanner/certificate.py
        # 설계), 승인 거부
        s, body = post(f"{APP}/api/certificate/issue", {})
        ok &= check("패치 인증서: 승인 없이 호출 거부 (400)",
                    s == 400, f"HTTP {s}")
        # 패치 모드 유지 상태에서 발급 (15b에서 이미 패치 모드다)
        s, body = post(f"{APP}/api/certificate/issue", {"approved": True})
        _cert = json.loads(body) if s == 200 else {}
        _cert_audit = _cert.get("audit", {}) if isinstance(_cert.get("audit"), dict) else {}
        _cert_id = _cert.get("certificate_id")
        ok &= check("패치 인증서: 패치 모드 발급 (certificate_id·steps_blocked 6·audit.entry_hash)",
                    s == 200 and _cert.get("issued") is True and _cert_id
                    and _cert.get("steps_blocked") == 6
                    and bool(_cert_audit.get("entry_hash")),
                    f"HTTP {s}, cert={_cert_id}, steps_blocked={_cert.get('steps_blocked')}, "
                    f"audit={_cert_audit}")
        s, _pdf, _ct = get_bytes(f"{APP}/api/certificate/{_cert_id}/download")
        ok &= check("패치 인증서: 다운로드 PDF 200",
                    s == 200 and _pdf.startswith(b"%PDF") and "application/pdf" in _ct,
                    f"HTTP {s}, {_ct}, {len(_pdf)} bytes")
        # 취약 모드에서 발급해도 증명서는 발급된다: issue_certificate는
        # 계획을 취약 모드로 세우고 패치를 임시 적용해 검증한 뒤 원래 모드로
        # 복원한다. 따라서 취약 모드 검사는 "발급 + 원래 모드(취약) 복원"을
        # 확인한다. 패치 자체가 막지 못하면 issued=false다 (미발급 경로).
        s, body = post(f"{APP}/api/mode", {"patched": False, "approved": True})
        s, body = post(f"{APP}/api/certificate/issue", {"approved": True})
        _cert_v = json.loads(body) if s == 200 else {}
        _s_mode, _b_mode = get(f"{MOCK}/admin/mode")
        _mode_v = json.loads(_b_mode).get("patched") if _s_mode == 200 else None
        ok &= check("패치 인증서: 취약 모드에서도 발급 + 발급 후 취약 모드 복원",
                    s == 200 and _cert_v.get("issued") is True
                    and _cert_v.get("steps_blocked") == 6
                    and _mode_v is False,
                    f"HTTP {s}, issued={_cert_v.get('issued')}, "
                    f"steps_blocked={_cert_v.get('steps_blocked')}, mode_patched={_mode_v}")
    finally:
        mock.terminate()
        internal.terminate()
        ods.terminate()
        partner.terminate()
        app.terminate()
        if TEST_DB.exists():
            TEST_DB.unlink()
    log("=" * 60)
    log(f"RESULT: {'ALL PASS' if ok else 'FAILURES PRESENT'}")
    header = f"\n### test cycle {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}\n"
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(header + "\n".join(results) + "\n")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
