"""P0 엔진 수정 회귀 테스트 — 기술 감사 H-03~H-07, E4, D2/D3, N2, M-2, M-6, C-02.

실행: .venv/bin/python tests/test_p0_engine.py
- 목업(127.0.0.1:8001)·내부 서비스(8002)·대시보드(8000)를 서브프로세스로
  띄우고, 끝나면 종료하고 포트가 비었는지 확인한다.
- 대상은 로컬 목업뿐이다. 외부 요청을 하지 않는다.
- 매시간 점검 크론·다른 에이전트와 포트가 겹칠 수 있으므로, 시작 전에
  8000~8002번 포트가 비어 있는지 확인하고, 사용 중이면 60초 기다렸다가
  최대 3회까지 재시도한다. 그래도 바쁘면 라이브 테스트는 건너뛰고
  단위 테스트만 수행한 뒤 그 사실을 보고한다 (stop.sh는 실행하지 않는다).
- tests/test_cycle.log에는 쓰지 않는다 (E2E 전용 로그).

검사:
(a) PP-06 베이스라인 판정 순수 함수 + 목업 라이브 확인(취약 검출·패치 미검출)
(b) PP-11 실제 JS 오탐 방지 + 목업 합성 app.js 검출
(c) 리다이렉트: 로그인 페이지로 302 주는 가짜 서버에 PP-01/03/10을 돌려
    취약이 아닌지 확인 + 5xx 가짜 서버에 PP-04/06/07/09/11 판정 불가 확인
(d) recon 라이브: 에이전트 실행 후 recon 증거에 실제 자산 수(>0) 포함
(e) 위험도 밴드: 전 룰 score_finding 직접 호출로 band == severity 확인
(f) 포트 제한: 6379·8000 등록 400, 8999 등록 200 (API + 단위)
(g) delete_rule 경로 순회 거부
(h) Nuclei {{ 템플릿 거부 + status rejected 노출
(i) 패치 모드 발견 22개·취약 0건 + 판정 불가 보고서/PDF 렌더링
"""
from __future__ import annotations

import json
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
PY = ROOT / ".venv" / "bin" / "python"
MOCK = "http://127.0.0.1:8001"
APP = "http://127.0.0.1:8000"
ADMIN_TOKEN = "perimeterproof-local"
TEST_ADMIN = "admin"
TEST_ADMIN_PW = "admin-p0-1234"
TEST_NEW_PW = "admin-p0-5678!"
TEST_DB = ROOT / "data" / "test-p0.db"
FAKE_PORT = 8896

results: list[str] = []
COOKIE = ""


def log(msg: str) -> None:
    print(msg, flush=True)
    results.append(msg)


def check(name: str, ok: bool, detail: str = "") -> bool:
    log(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}")
    return ok


def get(url: str, headers: dict | None = None):
    h = dict(headers or {})
    if COOKIE:
        h["Cookie"] = COOKIE
    req = urllib.request.Request(url, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()
    except Exception as e:
        return 0, str(e)


def post_json(url: str, payload: dict, headers: dict | None = None):
    h = {"Content-Type": "application/json"}
    if COOKIE:
        h["Cookie"] = COOKIE
    h.update(headers or {})
    req = urllib.request.Request(url, data=json.dumps(payload).encode(),
                                 headers=h, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()
    except Exception as e:
        return 0, str(e)


def delete_req(url: str):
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
    global COOKIE
    req = urllib.request.Request(
        f"{APP}/api/auth/login",
        data=json.dumps({"username": username, "password": password}).encode(),
        headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            COOKIE = r.headers.get("Set-Cookie", "").split(";")[0]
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


def port_free(port: int) -> bool:
    with socket.socket() as s:
        return s.connect_ex(("127.0.0.1", port)) != 0


def wait_for_ports_free(ports, attempts: int = 3, wait_sec: int = 60) -> bool:
    for attempt in range(1, attempts + 1):
        busy = [p for p in ports if not port_free(p)]
        if not busy:
            return True
        log(f"포트 사용 중: {busy} (시도 {attempt}/{attempts}) — "
            f"{wait_sec}초 대기 후 재시도")
        if attempt < attempts:
            time.sleep(wait_sec)
    return all(port_free(p) for p in ports)


def set_mode(patched: bool) -> bool:
    s, _ = post_json(f"{MOCK}/admin/mode", {"patched": patched},
                     {"X-Admin-Token": ADMIN_TOKEN})
    return s == 200


LOGIN_HTML = (
    "<html><body><h1>Login</h1>"
    '<form action="/login" method="post">'
    '<input name="username"><input type="password" name="password">'
    '<button>login</button></form></body></html>'
).encode()


class _RedirectHandler(BaseHTTPRequestHandler):
    """302 로그인 리다이렉트 + 5xx를 돌려주는 가짜 서버 (H-06·E4용).

    - /recruiter/loans/75, /api/public/loans/1, /admin -> 302 /login
    - /login -> 200 로그인 페이지 (password 입력 포함)
    - /recruiter/search, /api/fetch, /recruiter/loans, /static/app.js -> 500
    - POST /recruiter/upload -> 500
    - 그 외 -> 404
    """

    def _send(self, status: int, body: bytes = b"", ctype: str = "application/json",
              extra: dict | None = None):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def do_GET(self):
        path = urlparse(self.path).path
        if path in ("/recruiter/loans/75", "/api/public/loans/1", "/admin"):
            self._send(302, extra={"Location": "/login"})
        elif path == "/login":
            self._send(200, LOGIN_HTML, ctype="text/html")
        elif path in ("/recruiter/search", "/api/fetch", "/recruiter/loans",
                      "/static/app.js"):
            self._send(500, b'{"detail":"internal error"}')
        else:
            self._send(404, b'{"detail":"not found"}')

    def do_POST(self):
        path = urlparse(self.path).path
        if path == "/recruiter/upload":
            self._send(500, b'{"detail":"internal error"}')
        else:
            self._send(404, b'{"detail":"not found"}')

    def log_message(self, *a):
        pass


REALISTIC_CLEAN_JS = (
    'function getToken() { return sessionStorage.getItem("csrf_token"); }\n'
    'const csrf_token = getToken();\n'
    'const passwordField = document.querySelector(\'input[type="password"]\');\n'
    '<input type="password" name="password" placeholder="Enter your password">\n'
    'const apiUrl = "https://example.local/api";\n'
    '// the secret is to keep the login simple\n'
)


def main() -> int:
    ok = True
    live_skipped = False

    from scanner.checks import SEVERITY, find_secret_patterns, is_sqli_vulnerable
    from scanner.risk import score_finding

    # (a) PP-06 베이스라인 판정 순수 함수 (서버 없이 가능)
    cases = [((50, 0), True), ((0, 0), False), ((100, 100), False),
             ((100, 0), True), ((0, 50), False), ((30, 50), False),
             ((1, 0), True)]
    for (inj, base), expected in cases:
        got = is_sqli_vulnerable(inj, base)
        ok &= check(f"PP-06 순수 판정 ({inj}, {base}) -> {'취약' if expected else '양호'}",
                    got is expected, f"got={got}")

    # (b) PP-11 실제 JS 오탐 방지 (서버 없이 가능)
    ok &= check("PP-11 오탐 방지: 현실적인 JS 전체 미매치",
                find_secret_patterns(REALISTIC_CLEAN_JS) == [],
                str(find_secret_patterns(REALISTIC_CLEAN_JS)))
    ok &= check("PP-11 검출: 할당 형태 샘플은 매치",
                find_secret_patterns('const DB_PASSWORD = "SYNTHETIC-PASS-2026";')
                == ["password"],
                str(find_secret_patterns('const DB_PASSWORD = "SYNTHETIC-PASS-2026";')))

    # (e) 위험도 밴드: 전 룰 band == severity (서버 없이 가능)
    for rule, (sev, _w) in sorted(SEVERITY.items()):
        f = score_finding({"rule": rule, "severity": sev, "vulnerable": True})
        ok &= check(f"위험도 밴드 {rule}: band == severity({sev})",
                    f["band"] == sev, f"score={f['score']}, band={f['band']}")
    f06 = score_finding({"rule": "PP-06", "severity": "심각", "vulnerable": True})
    ok &= check("위험도 밴드 PP-06: score 90 / 심각 밴드",
                f06["score"] == 90 and f06["band"] == "심각",
                f"score={f06['score']}, band={f06['band']}")
    f11 = score_finding({"rule": "PP-11", "severity": "높음", "vulnerable": True})
    ok &= check("위험도 밴드 PP-11: score 60 / 높음 밴드",
                f11["score"] == 60 and f11["band"] == "높음",
                f"score={f11['score']}, band={f11['band']}")
    # 불변식: 심각 룰은 심각 밴드 미만으로 떨어지지 않는다.
    sev_rules = [r for r, (s, _w) in SEVERITY.items() if s == "심각"]
    ok &= check("위험도 불변식: 심각 룰은 항상 심각 밴드",
                all(score_finding({"rule": r, "severity": "심각",
                                   "vulnerable": True})["band"] == "심각"
                    for r in sev_rules),
                f"심각 룰: {sev_rules}")

    # (f-단위) 포트 제한 (서버 없이 가능)
    from scanner.config import validate_base_url
    for port in (6379, 8000, 22, 5432, 3306, 27017):
        try:
            validate_base_url(f"http://127.0.0.1:{port}")
            blocked = False
        except ValueError:
            blocked = True
        ok &= check(f"포트 제한(단위): 127.0.0.1:{port} 거부", blocked, f"port={port}")
    for port in (8999, 8001, 8002, 8003, 8004, 8899):
        try:
            validate_base_url(f"http://127.0.0.1:{port}")
            allowed = True
        except ValueError:
            allowed = False
        ok &= check(f"포트 제한(단위): 127.0.0.1:{port} 허용", allowed, f"port={port}")

    # (g) delete_rule 경로 순회 거부 (서버 없이 가능)
    from scanner.custom_rules import delete_rule
    for bad in ("../nuclei/admin-exposed", "../../etc/passwd",
                "../nuclei/NU-admin-exposed", "CU-1", ""):
        try:
            delete_rule(bad)
            refused = False
        except ValueError:
            refused = True
        ok &= check(f"delete_rule 경로 순회 거부: {bad!r}", refused, f"id={bad!r}")
    ok &= check("delete_rule: 없는 CU-99는 False",
                delete_rule("CU-99") is False, "미존재 룰")
    # rules/custom 안의 정상 룰 파일은 삭제된다.
    cu99 = ROOT / "rules" / "custom" / "CU-99.yaml"
    cu99.write_text(
        'id: CU-99\ntitle: "P0 테스트용 임시 룰"\nseverity: "낮음"\n'
        'request: {method: GET, path: /health}\nmatch: {status: 200}\n',
        encoding="utf-8")
    try:
        ok &= check("delete_rule: CU-99 정상 삭제", delete_rule("CU-99") is True,
                    "임시 룰 삭제")
        ok &= check("delete_rule: CU-99 파일 사라짐", not cu99.exists(), str(cu99))
    finally:
        cu99.unlink(missing_ok=True)
    ok &= check("delete_rule: Nuclei 템플릿 파일 보존",
                (ROOT / "rules" / "nuclei" / "NU-admin-exposed.yaml").exists(),
                "NU-admin-exposed.yaml 존재")

    # (h) Nuclei {{ 템플릿 거부 + status rejected 노출 (서버 없이 가능)
    from scanner.nuclei import load_templates, load_templates_with_rejected
    ok &= check("Nuclei: 자사 템플릿 5종 유지",
                len(load_templates()) == 5, f"{len(load_templates())}종")
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "bad.yaml").write_text(
            "id: bad-tpl\ninfo:\n  name: bad\n  severity: high\nhttp:\n"
            "  - method: GET\n    path: [\"/api/{{endpoint}}\"]\n"
            "    matchers: [{type: status, status: [200]}]\n", encoding="utf-8")
        Path(tmp, "good.yaml").write_text(
            "id: good-tpl\ninfo:\n  name: good\n  severity: high\nhttp:\n"
            "  - method: GET\n    path: [/debug]\n"
            "    matchers: [{type: status, status: [200]}]\n", encoding="utf-8")
        tpls, rejected = load_templates_with_rejected(Path(tmp))
        ok &= check("Nuclei: {{ path 템플릿 로드 거부",
                    [t["id"] for t in tpls] == ["good-tpl"],
                    f"loaded={[t['id'] for t in tpls]}")
        ok &= check("Nuclei: 거부 목록에 파일명 + 사유 노출",
                    len(rejected) == 1 and rejected[0]["file"] == "bad.yaml"
                    and "{{" in rejected[0]["reason"],
                    str(rejected))
    from app.routers_engines import nuclei_status
    st = nuclei_status(user={"username": "admin", "role": "admin"})
    ok &= check("Nuclei: status 응답에 rejected 목록 포함",
                "rejected" in st and isinstance(st["rejected"], list)
                and st.get("templates") == 5,
                f"templates={st.get('templates')}, rejected={st.get('rejected')}")

    # (c) 리다이렉트 + 5xx 가짜 서버 (서버 없이 — 가짜 서버만 스레드로 기동)
    fake_srv = ThreadingHTTPServer(("127.0.0.1", FAKE_PORT), _RedirectHandler)
    threading.Thread(target=fake_srv.serve_forever, daemon=True).start()
    try:
        from scanner.checks import run_checks
        fakes = {f["rule"]: f for f in run_checks(f"http://127.0.0.1:{FAKE_PORT}")}
        for rule in ("PP-01", "PP-03", "PP-10"):
            ok &= check(f"리다이렉트: {rule} 취약 아님 (302 로그인 페이지)",
                        fakes.get(rule, {}).get("vulnerable") is False,
                        fakes.get(rule, {}).get("evidence", ""))
            ok &= check(f"리다이렉트: {rule} 증거에 리다이렉트 기록",
                        "리다이렉트" in fakes.get(rule, {}).get("evidence", ""),
                        fakes.get(rule, {}).get("evidence", ""))
        for rule in ("PP-04", "PP-06", "PP-07", "PP-09", "PP-11"):
            ok &= check(f"E4 판정 불가: {rule} status=판정 불가 (5xx)",
                        fakes.get(rule, {}).get("status") == "판정 불가"
                        and fakes.get(rule, {}).get("vulnerable") is False,
                        fakes.get(rule, {}).get("evidence", ""))
    finally:
        fake_srv.shutdown()
        fake_srv.server_close()

    # (i-단위) 판정 불가 보고서/PDF 렌더링 (서버 없이 가능)
    from scanner.report import build_report
    from scanner.pdf_report import build_pdf_report
    und = [{"rule": "PP-06", "title": "SQL 인젝션 입력 검증 누락", "severity": "심각",
            "vulnerable": False, "status": "판정 불가",
            "evidence": "검색 요청 실패: conn — 판정 불가", "detail": "x",
            "score": 0, "band": "양호"}]
    try:
        md = build_report(MOCK, [], und, [],
                          {"total_before": 0, "total_after": 0}, [],
                          {"synthetic": True, "count": 0, "correlations": []})
        ok &= check("보고서 렌더링: 판정 불가 포함 시 깨지지 않음",
                    "판정 불가" in md, "md 보고서에 판정 불가 표시")
    except Exception as e:
        ok &= check("보고서 렌더링: 판정 불가 포함 시 깨지지 않음", False, str(e))
    try:
        pdf = build_pdf_report(MOCK, [], und, verify={"total_before": 0, "total_after": 0},
                               cloud={"synthetic": True, "count": 0, "correlations": []})
        ok &= check("PDF 렌더링: 판정 불가 포함 시 깨지지 않음",
                    len(pdf) > 1000, f"{len(pdf)} bytes")
    except Exception as e:
        ok &= check("PDF 렌더링: 판정 불가 포함 시 깨지지 않음", False, str(e))

    # ---- 라이브 테스트 (목업·내부·대시보드 기동) ----
    if not wait_for_ports_free((8000, 8001, 8002)):
        busy = [p for p in (8000, 8001, 8002) if not port_free(p)]
        log(f"SKIP  라이브 테스트 건너뜀 — 포트 {busy} 계속 사용 중 (크론 실행 중일 수 있음)")
        live_skipped = True
    else:
        import os
        env = dict(os.environ)
        env.update({"PYTHONPATH": str(ROOT), "PYTHONUNBUFFERED": "1",
                    "PERIMETERPROOF_SECRET_KEY": "test-secret-key-for-p0-only",
                    "PERIMETERPROOF_ADMIN_USER": TEST_ADMIN,
                    "PERIMETERPROOF_ADMIN_PASSWORD": TEST_ADMIN_PW,
                    "PERIMETERPROOF_DB_PATH": str(TEST_DB)})
        if TEST_DB.exists():
            TEST_DB.unlink()
        procs = []
        try:
            mock = subprocess.Popen(
                [str(PY), "-m", "uvicorn", "mock_app.main:app",
                 "--host", "127.0.0.1", "--port", "8001"],
                cwd=ROOT, env=env,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            procs.append(mock)
            internal = subprocess.Popen(
                [str(PY), "-m", "uvicorn", "mock_app.internal_service:app",
                 "--host", "127.0.0.1", "--port", "8002"],
                cwd=ROOT, env=env,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            procs.append(internal)
            app = subprocess.Popen(
                [str(PY), "-m", "uvicorn", "app.main:app",
                 "--host", "127.0.0.1", "--port", "8000"],
                cwd=ROOT, env=env,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            procs.append(app)
            ok &= check("mock /health", wait(f"{MOCK}/health"), "8001 기동")
            ok &= check("internal /health", wait("http://127.0.0.1:8002/health"), "8002 기동")
            ok &= check("app /health", wait(f"{APP}/api/health"), "8000 기동")
            ok &= check("모드 초기화: 취약 모드", set_mode(False), "patched=False")

            from scanner.checks import run_checks
            from scanner.discovery import discover

            # (a·b) 라이브: 취약 모드 PP-06·PP-11 + 발견 24개
            assets = discover(MOCK)
            ok &= check("발견 라이브: 취약 모드 24개",
                        len(assets) == 24, f"{len(assets)}개")
            findings = {f["rule"]: f for f in run_checks(MOCK)}
            pp06 = findings.get("PP-06", {})
            ok &= check("PP-06 라이브: 취약 모드 검출 (베이스라인 비교)",
                        pp06.get("vulnerable") is True
                        and "count=100" in pp06.get("evidence", "")
                        and "baseline=0" in pp06.get("evidence", ""),
                        pp06.get("evidence", ""))
            pp11 = findings.get("PP-11", {})
            ok &= check("PP-11 라이브: 목업 합성 app.js 검출",
                        pp11.get("vulnerable") is True
                        and "api_key" in pp11.get("evidence", "")
                        and "SYNTHETIC" not in pp11.get("evidence", ""),
                        pp11.get("evidence", ""))
            vuln_n = sum(1 for f in findings.values() if f.get("vulnerable"))
            ok &= check("점검 라이브: 취약 모드 11건 전부 취약",
                        vuln_n == 11, f"취약 {vuln_n}건")
            ok &= check("점검 라이브: 취약 모드 판정 불가 0건",
                        all(f.get("status") in ("취약", "양호")
                            for f in findings.values()),
                        str(sorted({f.get("status") for f in findings.values()})))

            # (d) recon 라이브: 에이전트 실행 후 recon 증거에 실제 자산 수
            from agent.executor import run_plan
            from agent.planner import _step_dict
            plan = {"backend": "heuristic-fallback",
                    "steps": [_step_dict("recon", "P0 테스트용 정찰")]}
            run = run_plan(plan, MOCK, APP, approved=False)
            recon = (run.get("results") or [{}])[0]
            ok &= check("recon 라이브: status=executed",
                        recon.get("status") == "executed",
                        f"status={recon.get('status')}")
            ok &= check("recon 라이브: 증거에 실제 자산 수(>0)",
                        "발견 자산 24개 확인" in recon.get("evidence", ""),
                        recon.get("evidence", ""))
            # sqli-probe 증거에도 count=100 유지 (E2E assert)
            plan2 = {"backend": "heuristic-fallback",
                     "steps": [_step_dict("recon", "x"),
                               _step_dict("sqli-probe", "x")]}
            run2 = run_plan(plan2, MOCK, APP, approved=True)
            by_id = {x["id"]: x for x in run2.get("results", [])}
            ok &= check("sqli-probe 라이브: 증거 count=100 유지",
                        "count=100" in by_id.get("sqli-probe", {}).get("evidence", ""),
                        by_id.get("sqli-probe", {}).get("evidence", ""))

            # (i) 패치 모드: 발견 22개·취약 0건 (PP-06 미검출 포함)
            ok &= check("모드 전환: 패치 모드", set_mode(True), "patched=True")
            assets_p = discover(MOCK)
            ok &= check("발견 라이브: 패치 모드 22개",
                        len(assets_p) == 22, f"{len(assets_p)}개")
            findings_p = {f["rule"]: f for f in run_checks(MOCK)}
            pp06_p = findings_p.get("PP-06", {})
            ok &= check("PP-06 라이브: 패치 모드 미검출 (0건, 베이스라인과 동일)",
                        pp06_p.get("vulnerable") is False
                        and "count=0" in pp06_p.get("evidence", "")
                        and "baseline=0" in pp06_p.get("evidence", ""),
                        pp06_p.get("evidence", ""))
            vuln_p = sum(1 for f in findings_p.values() if f.get("vulnerable"))
            ok &= check("점검 라이브: 패치 모드 취약 0건",
                        vuln_p == 0, f"취약 {vuln_p}건")
            ok &= check("모드 복원: 취약 모드", set_mode(False), "patched=False")

            # (f-API) 포트 제한: 대상 등록 400/200
            s, data = login_req(TEST_ADMIN, TEST_ADMIN_PW)
            ok &= check("포트 제한(API): 관리자 로그인 + 초기 비밀번호 변경 필요",
                        s == 200 and data.get("must_change_password") is True,
                        f"HTTP {s}")
            s, _ = post_json(f"{APP}/api/auth/change-password",
                             {"current_password": TEST_ADMIN_PW,
                              "new_password": TEST_NEW_PW})
            ok &= check("포트 제한(API): 초기 비밀번호 변경", s == 200, f"HTTP {s}")
            s, data = login_req(TEST_ADMIN, TEST_NEW_PW)
            ok &= check("포트 제한(API): 변경한 비밀번호로 재로그인",
                        s == 200 and data.get("must_change_password") is False,
                        f"HTTP {s}")
            s, _ = post_json(f"{APP}/api/targets",
                             {"name": "blocked-6379",
                              "base_url": "http://127.0.0.1:6379"})
            ok &= check("포트 제한(API): 6379 등록 400", s == 400, f"HTTP {s}")
            s, _ = post_json(f"{APP}/api/targets",
                             {"name": "blocked-8000",
                              "base_url": "http://127.0.0.1:8000"})
            ok &= check("포트 제한(API): 8000 등록 400 (대시보드 자기 스캔)",
                        s == 400, f"HTTP {s}")
            s, _ = post_json(f"{APP}/api/targets",
                             {"name": "allowed-8999",
                              "base_url": "http://127.0.0.1:8999"})
            ok &= check("포트 제한(API): 8999 등록 200", s == 200, f"HTTP {s}")
            s, _ = delete_req(f"{APP}/api/targets/allowed-8999")
            ok &= check("포트 제한(API): 8999 테스트 대상 정리", s == 200, f"HTTP {s}")
        finally:
            for p in procs:
                try:
                    p.terminate()
                    p.wait(timeout=10)
                except Exception:
                    try:
                        p.kill()
                    except Exception:
                        pass
            time.sleep(1)
            for port in (8000, 8001, 8002):
                ok &= check(f"정리: 포트 {port} 비어 있음", port_free(port),
                            "서버 종료 확인")

    log("=" * 60)
    if live_skipped:
        log(f"RESULT: {'ALL PASS' if ok else 'FAILURES PRESENT'} (라이브 테스트 건너뜀 — 포트 사용 중)")
    else:
        log(f"RESULT: {'ALL PASS' if ok else 'FAILURES PRESENT'}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
