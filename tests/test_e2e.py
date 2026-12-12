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
                "PERIMETERPROOF_SECRET_KEY": "test-secret-key-for-e2e-only",
                "PERIMETERPROOF_ADMIN_USER": TEST_ADMIN,
                "PERIMETERPROOF_ADMIN_PASSWORD": TEST_ADMIN_PW,
                "PERIMETERPROOF_DB_PATH": str(TEST_DB),
                # B단계: 스케줄러 tick을 5초로 줄여 예약 자동 실행을 테스트에서 확인한다
                "PERIMETERPROOF_SCHEDULER_TICK_SECONDS": "5"})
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
                    s == 200 and data.get("total_vuln") == 33
                    and all(c == 11 for c in per_v.values()),
                    f"total_vuln={data.get('total_vuln')}, per={per_v}")
        # 3개 시스템 전체 검증: 33건 -> 0건 (승인 필요)
        s, body = post(f"{APP}/api/verify-all", {"approved": False})
        ok &= check("멀티 가드레일: 승인 없는 전체 검증 거부", s == 400, f"HTTP {s}")
        s, body = post(f"{APP}/api/verify-all", {"approved": True})
        data = json.loads(body) if s == 200 else {}
        ok &= check("멀티: 전체 검증 33건 -> 0건",
                    data.get("total_before") == 33 and data.get("total_after") == 0,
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
        # 대시보드에 멀티 시스템 뷰 포함
        s, body = get(f"{APP}/")
        ok &= check("대시보드: 멀티 시스템 뷰 포함",
                    s == 200 and "멀티 시스템" in body, f"HTTP {s}")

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
        s, body = post(f"{APP}/api/schedules/{sched_id}/run", {})
        data = json.loads(body) if s == 200 else {}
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
        ok &= check("B 웹훅: 스캔 실행 (심각 3건)", s == 200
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
                    s == 200 and len(items) == 33 and pp01 is not None
                    and pp01.get("평가_분야") == "접근통제" and pp01.get("결과") == "취약"
                    and pp01.get("증적") != "",
                    f"HTTP {s}, items={len(items)}")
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
