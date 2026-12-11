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

results: list[str] = []


def log(msg: str) -> None:
    line = f"[{datetime.now(timezone.utc).strftime('%H:%M:%S')}] {msg}"
    print(line, flush=True)
    results.append(line)


def check(name: str, ok: bool, detail: str = "") -> bool:
    log(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}")
    return ok


def get(url: str, headers: dict | None = None):
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()
    except Exception as e:
        return 0, str(e)


def post(url: str, payload: dict):
    req = urllib.request.Request(url, data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()
    except Exception as e:
        return 0, str(e)


def wait(url: str, timeout: int = 20) -> bool:
    for _ in range(timeout * 2):
        s, _ = get(url)
        if s == 200:
            return True
        time.sleep(0.5)
    return False


def main() -> int:
    ok = True
    # 실사용 환경과 동일하게 프록시 환경변수를 그대로 물려준다.
    # (trust_env=False가 없으면 여기서 실패해야 한다 — 회귀 방지)
    env = dict(os.environ)
    env.update({"PYTHONPATH": str(ROOT), "PYTHONUNBUFFERED": "1"})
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

        # 1) 발견
        s, body = post(f"{APP}/api/discover", {"base_url": MOCK})
        data = json.loads(body) if s == 200 else {}
        assets = [a["asset"] for a in data.get("assets", [])]
        ok &= check("발견: 자산 5개 이상", len(assets) >= 5, f"발견 {len(assets)}개: {assets}")
        ok &= check("발견: 모집인/직원/관리 자산 포함",
                    any("recruiter" in a for a in assets) and any("ods" in a for a in assets)
                    and any("admin" in a for a in assets), str(assets))

        # 2) 점검 (취약 모드) — PP-01~PP-10 전종 10건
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
        ok &= check("점검: 총 취약 10건 (PP-01~PP-10 전종)",
                    len(vuln) == 10 and len(findings) == 10, f"{len(vuln)}건 / 룰 {len(findings)}종")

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
                    "패치 전 취약: 10건" in body and "패치 후 취약: 0건" in body, "전후 비교 섹션 확인")
        ok &= check("보고서: PP-01 항목 포함", "PP-01" in body and "IDOR" in body, "")
        ok &= check("보고서: PP-04/06/07 항목 포함",
                    "PP-04" in body and "PP-06" in body and "PP-07" in body, "")

        # 5b) 대시보드 HTML 로드
        s, body = get(f"{APP}/")
        ok &= check("대시보드: HTML 로드", s == 200 and "PerimeterProof" in body, f"HTTP {s}")

        # 6) 안전 가드레일: 외부 호스트 거부
        s, body = post(f"{APP}/api/discover", {"base_url": "https://example.com"})
        ok &= check("가드레일: 외부 호스트 거부", s == 400, f"HTTP {s}")

        # 7) AI 공격 에이전트 (2단계) — 계획·실행·가드레일
        s, body = post(f"{APP}/api/agent/plan", {"base_url": MOCK})
        plan = json.loads(body) if s == 200 else {}
        steps = plan.get("steps", [])
        ok &= check("에이전트: 계획 4단계 생성",
                    s == 200 and len(steps) == 4
                    and [x["id"] for x in steps] == ["recon", "pp01-probe", "ssrf-pivot", "exfil-check"],
                    f"HTTP {s}, backend={plan.get('backend')}")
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
                    run.get("executed") == 1 and run.get("blocked") == 3
                    and by_id.get("recon", {}).get("status") == "executed"
                    and all(by_id.get(x, {}).get("status") == "blocked"
                            for x in ("pp01-probe", "ssrf-pivot", "exfil-check")),
                    f"executed={run.get('executed')}, blocked={run.get('blocked')}")
        # 승인 후 실행하면 4단계 전부 executed, 데이터 반출 없음
        s, body = post(f"{APP}/api/agent/run", {"approved": True})
        run = json.loads(body) if s == 200 else {}
        by_id = {x["id"]: x for x in run.get("results", [])}
        ok &= check("에이전트: 승인 후 4단계 전부 실행",
                    run.get("executed") == 4 and run.get("blocked") == 0,
                    f"executed={run.get('executed')}, blocked={run.get('blocked')}")
        ok &= check("에이전트: PP-01·SSRF 피벗 증거 확인",
                    "200" in by_id.get("pp01-probe", {}).get("evidence", "")
                    and "200" in by_id.get("ssrf-pivot", {}).get("evidence", ""),
                    f"pp01={by_id.get('pp01-probe', {}).get('evidence')}")
        ok &= check("에이전트: 유출 확인은 데이터 반출 없음",
                    "데이터 반출 없음" in by_id.get("exfil-check", {}).get("evidence", ""),
                    by_id.get("exfil-check", {}).get("evidence", ""))
        # 외부 대상 계획 요청은 거부
        s, body = post(f"{APP}/api/agent/plan", {"base_url": "https://example.com"})
        ok &= check("에이전트 가드레일: 외부 대상 계획 거부", s == 400, f"HTTP {s}")
        # 대시보드에 에이전트 뷰 존재
        s, body = get(f"{APP}/")
        ok &= check("대시보드: 에이전트 계획 뷰 포함",
                    s == 200 and "AI 공격 에이전트" in body, f"HTTP {s}")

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
        # 3개 시스템 전체 발견: 21개 x 3 = 63개
        s, body = post(f"{APP}/api/discover-all", {})
        data = json.loads(body) if s == 200 else {}
        per = {n: v.get("count") for n, v in data.get("systems", {}).items()}
        ok &= check("멀티: 전체 발견 63개 (시스템당 21개)",
                    s == 200 and data.get("total") == 63 and all(c == 21 for c in per.values()),
                    f"total={data.get('total')}, per={per}")
        # 3개 시스템 전체 점검: 10건 x 3 = 30건 취약
        s, body = post(f"{APP}/api/scan-all", {})
        data = json.loads(body) if s == 200 else {}
        per_v = {n: v.get("vuln_count") for n, v in data.get("systems", {}).items()}
        ok &= check("멀티: 전체 점검 취약 30건 (시스템당 10건)",
                    s == 200 and data.get("total_vuln") == 30
                    and all(c == 10 for c in per_v.values()),
                    f"total_vuln={data.get('total_vuln')}, per={per_v}")
        # 3개 시스템 전체 검증: 30건 -> 0건 (승인 필요)
        s, body = post(f"{APP}/api/verify-all", {"approved": False})
        ok &= check("멀티 가드레일: 승인 없는 전체 검증 거부", s == 400, f"HTTP {s}")
        s, body = post(f"{APP}/api/verify-all", {"approved": True})
        data = json.loads(body) if s == 200 else {}
        ok &= check("멀티: 전체 검증 30건 -> 0건",
                    data.get("total_before") == 30 and data.get("total_after") == 0,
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
    finally:
        mock.terminate()
        internal.terminate()
        ods.terminate()
        partner.terminate()
        app.terminate()
    log("=" * 60)
    log(f"RESULT: {'ALL PASS' if ok else 'FAILURES PRESENT'}")
    header = f"\n### test cycle {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}\n"
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(header + "\n".join(results) + "\n")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
