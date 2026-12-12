"""발견(ffuf 방식 강화) 테스트 — soft-404 보정·워드리스트·자산 수 회귀.

실행: .venv/bin/python tests/test_discovery.py
- 목업 3개 시스템을 서브프로세스로 띄우고(127.0.0.1만), 끝나면 종료한다.
- 대상은 로컬 목업뿐이다. 외부 요청을 하지 않는다.
- 매시간 점검 크론(약 매시간 :56분)과 다른 구현 에이전트가 같은 포트
  (8000~8004)를 쓸 수 있으니, 시작 전에 포트가 비어 있는지 확인하고
  사용 중이면 60초 기다렸다가 최대 3회까지 재시도한다.
  (stop.sh로 남의 서버를 죽이지 않는다 — 크론 실행을 방해하지 않기 위해)
- soft-404 단위 테스트용 가짜 서버는 8897 포트에 스레드로 띄운다.

검사:
1. soft-404 보정: 모든 경로에 200을 돌려주는 가짜 서버에서 발견 0개
2. 워드리스트 파일 존재, 40~60개, 기존 16개 경로 포함, 문서 경로 포함,
   실제 목업 경로(/admin/mode, /recruiter/uploads, /static/app.js) 포함
3. 단일 시스템 발견 24개 회귀 (프레임워크 문서 경로 제외)
   — 실경로 3개 추가로 21개에서 24개로 늘었다 (D3 실측)
4. 3개 시스템 발견 72개 회귀 (multisystem.discover_all 사용)
5. 재귀 긍정 케이스: 숨은 하위 경로(/api/mode)만 있는 가짜 서버에서
   재귀(ffuf)가 찾는지 확인 (D2)
"""
from __future__ import annotations

import json
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PY = ROOT / ".venv" / "bin" / "python"
MOCK = "http://127.0.0.1:8001"
MOCK_PORTS = (8001, 8003, 8004)
FAKE_PORT = 8897
RECURSION_FAKE_PORT = 8898
# 기존 고정 경로 16개 — 워드리스트에 반드시 포함되어야 한다.
ORIGINAL_16 = [
    "/", "/recruiter/loans", "/recruiter", "/recruiter/search",
    "/recruiter/upload", "/api/fetch", "/api/loans/1",
    "/api/public/loans/1", "/api/v1/loans/1", "/ods", "/staff",
    "/admin", "/debug", "/partner", "/login", "/health",
]
DOC_PATHS = ["/docs", "/openapi.json", "/redoc", "/openapi.yaml"]
# 실제 목업 라우트 — 워드리스트에 반드시 포함되어야 한다 (D3 정정).
REAL_PATHS = ["/admin/mode", "/recruiter/uploads", "/static/app.js"]

results: list[str] = []


def log(msg: str) -> None:
    print(msg, flush=True)
    results.append(msg)


def check(name: str, ok: bool, detail: str = "") -> bool:
    log(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}")
    return ok


def port_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(1)
        return s.connect_ex(("127.0.0.1", port)) != 0


def wait_for_ports_free(timeout_attempts: int = 3, wait_sec: int = 60) -> bool:
    """목업 포트(8001/8003/8004)가 빌 때까지 기다린다. 최대 3회 시도."""
    for attempt in range(1, timeout_attempts + 1):
        busy = [p for p in MOCK_PORTS if not port_free(p)]
        if not busy:
            return True
        log(f"포트 사용 중: {busy} (시도 {attempt}/{timeout_attempts}) — "
            f"{wait_sec}초 대기 후 재시도")
        if attempt < timeout_attempts:
            time.sleep(wait_sec)
    return all(port_free(p) for p in MOCK_PORTS)


def wait(url: str, timeout: int = 20) -> bool:
    for _ in range(timeout * 2):
        try:
            with urllib.request.urlopen(url, timeout=5) as r:
                if r.status == 200:
                    return True
        except Exception:
            pass
        time.sleep(0.5)
    return False


class _Soft404Handler(BaseHTTPRequestHandler):
    """모든 경로에 200 + 동일 본문을 돌려주는 가짜 soft-404 서버."""

    def do_GET(self):
        body = json.dumps({"detail": "not found"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class _RecursionHandler(BaseHTTPRequestHandler):
    """숨은 하위 경로(/api/mode)만 있는 가짜 서버 — 재귀 긍정 케이스용.

    / 와 /api/fetch는 워드리스트(깊이 1)로 발견되고, /api/mode는
    워드리스트에 없어 재귀(깊이 2, 접두사 /api/ + 단어 mode)로만
    찾을 수 있다. 그 외 경로는 404이다.
    """

    def do_GET(self):
        if self.path in ("/", "/api/fetch", "/api/mode"):
            body = b"{}"
            self.send_response(200)
        else:
            body = b'{"detail":"not found"}'
            self.send_response(404)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def main() -> int:
    ok = True
    sys.path.insert(0, str(ROOT))

    # 1) 워드리스트 파일 검사 (서버 없이 가능)
    wl_path = ROOT / "wordlists" / "paths.txt"
    ok &= check("워드리스트: 파일 존재", wl_path.exists(), str(wl_path))
    entries: list[str] = []
    if wl_path.exists():
        for line in wl_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                entries.append(line)
    ok &= check("워드리스트: 40~60개", 40 <= len(entries) <= 60,
                f"{len(entries)}개")
    ok &= check("워드리스트: 중복 없음", len(entries) == len(set(entries)),
                f"{len(entries)}개 / 고유 {len(set(entries))}개")
    missing = [p for p in ORIGINAL_16 if p not in entries]
    ok &= check("워드리스트: 기존 16개 경로 포함",
                not missing, f"누락: {missing}" if missing else "16개 전부 포함")
    missing_doc = [p for p in DOC_PATHS if p not in entries]
    ok &= check("워드리스트: FastAPI 문서 경로 포함 (탐색 대상)",
                not missing_doc, f"누락: {missing_doc}" if missing_doc else "4개 전부 포함")
    missing_real = [p for p in REAL_PATHS if p not in entries]
    ok &= check("워드리스트: 실제 목업 경로 3개 포함 (D3)",
                not missing_real, f"누락: {missing_real}" if missing_real else "3개 전부 포함")
    ok &= check("워드리스트: 52개",
                len(entries) == 52, f"{len(entries)}개")

    # 2) soft-404 보정 단위 테스트 (가짜 로컬 HTTP 서버)
    # D-03: 서버 생성을 try 안으로 옮겨, 포트가 사용 중이면 traceback
    # 크래시가 아니라 FAIL 줄을 남기고 종료한다.
    fake_srv = None
    try:
        fake_srv = ThreadingHTTPServer(("127.0.0.1", FAKE_PORT), _Soft404Handler)
        threading.Thread(target=fake_srv.serve_forever, daemon=True).start()
        from scanner.discovery import discover

        assets = discover(f"http://127.0.0.1:{FAKE_PORT}")
        ok &= check("soft-404: 200 반환 가짜 서버에서 발견 0개",
                    assets == [], f"발견 {len(assets)}개: {[a['asset'] for a in assets]}")
    except OSError as e:
        ok &= check("soft-404: 가짜 서버 기동 실패 (포트 충돌 등)",
                    False, f"{FAKE_PORT}번 포트 사용 중: {e}")
    finally:
        if fake_srv is not None:
            fake_srv.shutdown()
            fake_srv.server_close()

    # 2b) 재귀 긍정 케이스 (가짜 로컬 HTTP 서버, D2)
    rec_srv = None
    try:
        rec_srv = ThreadingHTTPServer(("127.0.0.1", RECURSION_FAKE_PORT), _RecursionHandler)
        threading.Thread(target=rec_srv.serve_forever, daemon=True).start()
        from scanner.discovery import discover

        assets = discover(f"http://127.0.0.1:{RECURSION_FAKE_PORT}")
        names = [a["asset"] for a in assets]
        ffuf = [a["asset"] for a in assets if a.get("method") == "ffuf"]
        ok &= check("재귀 긍정: 숨은 하위 경로 /api/mode를 재귀(ffuf)가 찾음",
                    "/api/mode" in ffuf, f"발견 {names}, ffuf={ffuf}")
        ok &= check("재귀 긍정: 워드리스트 경로 /api/fetch는 path-enum으로 발견",
                    "/api/fetch" in names, f"발견 {names}")
    except OSError as e:
        ok &= check("재귀 긍정: 가짜 서버 기동 실패 (포트 충돌 등)",
                    False, f"{RECURSION_FAKE_PORT}번 포트 사용 중: {e}")
    finally:
        if rec_srv is not None:
            rec_srv.shutdown()
            rec_srv.server_close()

    # 3) 목업 포트 확인 (크론·다른 에이전트와 충돌 방지: 최대 3회 재시도)
    if not wait_for_ports_free():
        busy = [p for p in MOCK_PORTS if not port_free(p)]
        # D-04: bare check 호출에 ok &=를 적용해 집계 일관성을 맞춘다.
        ok &= check("포트: 목업 포트 비어 있음", False, f"여전히 사용 중: {busy}")
        return 1

    env = dict(__import__("os").environ)
    env.update({"PYTHONPATH": str(ROOT), "PYTHONUNBUFFERED": "1",
                "PERIMETERPROOF_SECRET_KEY": "test-secret-key-for-e2e-only",
                "PERIMETERPROOF_ADMIN_USER": "admin",
                "PERIMETERPROOF_ADMIN_PASSWORD": "admin-e2e-1234",
                "PERIMETERPROOF_DB_PATH": str(ROOT / "data" / "test-discovery.db")})
    procs = []
    try:
        mock = subprocess.Popen([str(PY), "-m", "uvicorn", "mock_app.main:app",
                                 "--host", "127.0.0.1", "--port", "8001"],
                                cwd=ROOT, env=env,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        procs.append(mock)
        env_ods = dict(env)
        env_ods.update({"MOCK_SERVICE": "ods",
                        "MOCK_DB_PATH": str(ROOT / "mock_app" / "customers-ods.db")})
        ods = subprocess.Popen([str(PY), "-m", "uvicorn", "mock_app.main:app",
                                "--host", "127.0.0.1", "--port", "8003"],
                               cwd=ROOT, env=env_ods,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        procs.append(ods)
        env_partner = dict(env)
        env_partner.update({"MOCK_SERVICE": "partner",
                            "MOCK_DB_PATH": str(ROOT / "mock_app" / "customers-partner.db")})
        partner = subprocess.Popen([str(PY), "-m", "uvicorn", "mock_app.main:app",
                                    "--host", "127.0.0.1", "--port", "8004"],
                                   cwd=ROOT, env=env_partner,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        procs.append(partner)

        ok &= check("mock /health", wait(f"{MOCK}/health"), "8001 기동")
        ok &= check("ods /health", wait("http://127.0.0.1:8003/health"), "8003 기동")
        ok &= check("partner /health", wait("http://127.0.0.1:8004/health"), "8004 기동")

        from scanner.discovery import discover
        from scanner.multisystem import discover_all

        # 4) 단일 시스템 발견 24개 회귀 (실측: 취약 모드)
        assets = discover(MOCK)
        names = [a["asset"] for a in assets]
        ok &= check("발견 회귀: 단일 시스템 24개", len(assets) == 24,
                    f"{len(assets)}개: {names}")
        doc_leaked = [a for a in names if a in DOC_PATHS]
        ok &= check("발견 회귀: 문서 경로(/docs 등) 자산 제외",
                    not doc_leaked, f"포함됨: {doc_leaked}" if doc_leaked else "제외됨")
        missing_real = [p for p in REAL_PATHS if p not in names]
        ok &= check("발견 회귀: 실제 목업 경로 3개 발견됨 (D3)",
                    not missing_real, f"누락: {missing_real}" if missing_real else "3개 전부 발견")
        ffuf_found = [a["asset"] for a in assets if a.get("method") == "ffuf"]
        ok &= check("발견 회귀: 목업 재귀 신규 0개 (실경로는 워드리스트에서 발견)",
                    not ffuf_found, f"재귀 발견: {ffuf_found}" if ffuf_found else "없음")
        methods = sorted({a.get("method") for a in assets})
        ok &= check("발견 회귀: method는 path-enum/host-header만",
                    set(methods) <= {"path-enum", "host-header"},
                    f"methods={methods}")
        kinds_ok = all(a.get("kind") for a in assets)
        ok &= check("발견 회귀: 자산 dict 형식 유지 (asset/kind/method/status)",
                    kinds_ok and all(
                        set(a) >= {"asset", "kind", "method", "status"} for a in assets),
                    f"{len(assets)}개 형식 확인")

        # 5) 3개 시스템 발견 72개 회귀 (multisystem.discover_all, 실측)
        result = discover_all()
        per = {n: v.get("count") for n, v in result.get("systems", {}).items()}
        ok &= check("발견 회귀: 3개 시스템 72개 (시스템당 24개)",
                    result.get("total") == 72 and all(c == 24 for c in per.values()),
                    f"total={result.get('total')}, per={per}")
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

    # D-05: 최종 로그가 결과 줄 수가 아니라 검사 수(PASS/FAIL 줄 수)를 출력한다.
    n_checks = sum(1 for r in results if r.startswith("PASS") or r.startswith("FAIL"))
    log(f"\n{'ALL PASS' if ok else 'FAILURES PRESENT'} — 검사 {n_checks}개")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
