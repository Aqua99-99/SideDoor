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
    app = subprocess.Popen([str(PY), "-m", "uvicorn", "app.main:app",
                            "--host", "127.0.0.1", "--port", "8000"],
                           cwd=ROOT, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        ok &= check("mock /health", wait(f"{MOCK}/health"), "8001 기동")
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
        u = urllib.parse.quote("http://127.0.0.1:8001/health", safe="")
        s, _ = get(f"{MOCK}/api/fetch?url={u}", {"X-Recruiter-Token": "token-a"})
        ok &= check("패치 전 PP-07: 내부 fetch 200 허용", s == 200, f"HTTP {s}")
        # PP-04는 E2E에서 직접 multipart를 구성하지 않고 스캐너 판정으로 확인한다
        # (스캐너가 무해한 마커 파일을 업로드해 200 수락 여부를 본다).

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
    finally:
        mock.terminate()
        app.terminate()
    log("=" * 60)
    log(f"RESULT: {'ALL PASS' if ok else 'FAILURES PRESENT'}")
    header = f"\n### test cycle {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}\n"
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(header + "\n".join(results) + "\n")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
