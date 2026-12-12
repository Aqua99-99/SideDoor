"""P0 Stored XSS 회귀 테스트 — 대시보드 XSS 방어 검증 (H-01).

P0 당시 방식은 innerHTML + esc() 전수 적용이었으나, P2에서 렌더링을
textContent 기반으로 전환했다 (innerHTML 대입 0곳, ${...} 삽입 0개).
이 파일은 P2 방식을 검증한다: 위험 필드의 ${} 삽입 자체가 없고,
서버 데이터는 el()/tdText() + textContent로만 넣는다. esc() 정의는
남아 있어 정적 검사 1)은 유지한다 (호환용 잔존 헬퍼).

실행: .venv/bin/python tests/test_p0_xss.py

실행: .venv/bin/python tests/test_p0_xss.py
- 목업(8001)과 대시보드 앱(8000)을 서브프로세스로 띄우고, 끝나면 종료한다.
- 대상은 로컬 목업뿐이다. 외부 요청을 하지 않는다. 합성 데이터만 쓴다.
- 매시간 점검 크론(약 매시간 :56분)과 다른 구현 에이전트가 같은 포트
  (8000~8004)를 쓸 수 있어, 시작 전 포트가 비어 있는지 확인하고
  사용 중이면 70초 기다렸다가 최대 3회까지 재시도한다.
  그래도 바쁘면 라이브 테스트는 건너뛰고 그 사실을 보고한다.
- tests/test_cycle.log에는 쓰지 않는다 (E2E 전용 로그).
- 테스트용 커스텀 룰(CU-99)은 종료 시 API로 삭제하고, 격리 DB도 지운다.
"""
from __future__ import annotations

import json
import os
import re
import socket
import subprocess
import sys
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
INDEX_HTML = ROOT / "app" / "static" / "index.html"
# 테스트 전용 계정·격리 DB (실사용 DB를 건드리지 않는다)
TEST_ADMIN = "admin"
TEST_ADMIN_PW = "admin-xss-1234"
TEST_NEW_PW = "admin-xss-5678"
TEST_OPERATOR = "op-xss"
TEST_OP_PW = "op-xss-123456"
TEST_OP_NEW_PW = "op-xss-567890"
TEST_DB = ROOT / "data" / "test-p0-xss.db"
RULE_ID = "CU-99"
# 감사 H-1 재현 페이로드: operator가 만든 HTML 제목 커스텀 룰
XSS_TITLE = "<img src=x onerror=alert(1)>"
XSS_TITLE2 = "<script>alert(2)</script>"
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


def delete(url: str):
    h = {}
    if COOKIE:
        h["Cookie"] = COOKIE
    req = urllib.request.Request(url, headers=h, method="DELETE")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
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
    """8000~8004가 빌 때까지 최대 3회 재시도 (회당 70초 대기).

    매시간 점검 크론이나 다른 구현 에이전트가 포트를 쓰고 있을 수 있다.
    """
    for attempt in range(1, 4):
        busy = [p for p in range(8000, 8005) if _port_busy(p)]
        if not busy:
            return True
        log(f"포트 사용 중 {busy} — 다른 작업(매시간 점검 크론 등)이 실행 중일 수 있음. "
            f"{attempt}/3회 시도, 70초 대기 후 재시도")
        time.sleep(70)
    return False


# --- (b) 정적 검사: index.html 렌더링 코드에 무방비 서버 데이터 삽입이 없어야 한다 ---
# esc() 없이 innerHTML에 들어가면 Stored XSS가 되는 삽입 패턴들.
FORBIDDEN_RAW = [
    "${f.title}", "${f.evidence}", "${f.status}", "${f.rule}",
    "${st.name}", "${st.reasoning}", "${st.attack",
    "${rr.evidence}", "${rr.status}",
    "${a.asset}", "${a.kind}", "${a.method}", "${a.status}",
    "${s.scope}", "${s.timestamp",
    "toggleRemediation('${f.rule}'", 'id="rem-${f.rule}"',
    ">${o}</option>",
    "${name}</div>", "${attack}</div>",
]


def static_checks() -> bool:
    ok = True
    html = INDEX_HTML.read_text(encoding="utf-8")
    # 1) esc() 정의가 & < > " ' 를 모두 치환하는지 확인
    m = re.search(r"function esc\(s\) \{[^}]*\}", html)
    ok &= check("esc() 정의 존재", m is not None)
    if m:
        esc_def = m.group(0)
        for frag in ('"&amp;"', '"&lt;"', '"&gt;"', '"&quot;"', '"&#x27;"'):
            ok &= check(f"esc() 치환 포함 {frag}", frag in esc_def, esc_def)
    # 2) 무방비 삽입 패턴이 하나도 없어야 한다
    for pat in FORBIDDEN_RAW:
        ok &= check(f"무방비 삽입 없음: {pat}", pat not in html)
    # 3) P2 textContent 전환: 위험 삽입처의 ${...} 자체가 없어야 한다.
    #    esc()로 감싸는 것이 아니라 삽입 자체를 없앤 것이 P2 방식이다.
    #    (이전 검사는 ${esc(f.title)} 등의 존재를 확인했으나, 지금은
    #    textContent 렌더링이라 ${} 삽입이 0개다.)
    for pat in ("${f.title}", "${f.evidence}", "${f.status}",
                "${st.name}", "${st.reasoning}",
                "${st.attack", "${rr.evidence}", "${rr.status}",
                "${a.asset}", "${a.kind}", "${a.method}",
                "${a.status}", "${s.scope}", "${o}",
                "${f.rule}"):
        ok &= check(f"삽입 자체 없음: {pat}", pat not in html)
    ok &= check("템플릿 삽입 ${} 0개 (textContent 전환)",
                html.count("${") == 0, f"count={html.count('${')}")
    # 4) innerHTML 대입이 없어야 한다 — 서버 데이터는 textContent로만 넣는다.
    #    "innerHTML" 언급 2건은 주석뿐이다 (코드 대입 0건).
    ok &= check("innerHTML 대입 없음 (textContent 전환 완료)",
                "innerHTML =" not in html and "innerHTML+=" not in html,
                f"mentions={html.count('innerHTML')} (주석만)")
    ok &= check("textContent 렌더링 헬퍼 존재 (el/tdText/clearEl)",
                "function el(" in html and "function tdText(" in html
                and "function clearEl(" in html, "")
    # 5) ${...} 삽입 전체를 훑어 esc() 없이 들어가는 서버 문자열 필드가 없는지 확인.
    #    P2 이후 삽입이 0개라 스캐너는 빈 결과를 내지만, 회귀 가드로서 유지한다.
    #    (P0 당시에는 167개 삽입을 전수 추출했다.)
    SAFE_FNS = ("esc", "sevChip", "fmtTime", "sevColor", "sevClass",
                "sevShape", "httpClass")
    DANGEROUS = ["title", "evidence", "reasoning", "name", "asset", "kind",
                 "method", "scope", "attack", "rule", "username", "assignee",
                 "description", "owner", "system", "type", "criticality",
                 "base_url", "created_by", "target_name", "frequency",
                 "detail", "action", "event", "url", "status", "severity",
                 "timestamp", "created_at", "started_at", "last_run_at",
                 "next_run_at", "sla_due", "first_seen_at", "last_verified_at"]
    danger_pat = re.compile(r"\.(?:" + "|".join(DANGEROUS) + r")(?![\w])")
    cmp_pat = re.compile(r"[\w.]+ (?:===|!==|==|!=) (?:[\w.]+|\([^)]*\))")

    def remove_calls(expr: str, fname: str) -> str:
        out, i = [], 0
        while True:
            j = expr.find(fname + "(", i)
            if j == -1:
                out.append(expr[i:])
                break
            out.append(expr[i:j])
            depth, k = 1, j + len(fname) + 1
            while k < len(expr) and depth:
                if expr[k] == "(":
                    depth += 1
                elif expr[k] == ")":
                    depth -= 1
                k += 1
            i = k
        return "".join(out)

    exprs = []
    i = 0
    while True:
        j = html.find("${", i)
        if j == -1:
            break
        depth, k = 1, j + 2
        while k < len(html) and depth:
            if html[k] == "{":
                depth += 1
            elif html[k] == "}":
                depth -= 1
            k += 1
        exprs.append((html[:j].count("\n") + 1, html[j + 2:k - 1]))
        i = k
    flagged = []
    for line, expr in exprs:
        x = expr
        for fn in SAFE_FNS:
            x = remove_calls(x, fn)
        x = re.sub(r"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"", "''", x)
        x = cmp_pat.sub("", x)
        x = re.sub(r"\{[^{}]*\}\[[^\]]+\]", "''", x)
        x = re.sub(r"^[\w.]+ \?", "", x)
        m = danger_pat.search(x)
        if m:
            flagged.append(f"L{line}:{expr[:60]} -> {m.group(0)}")
    ok &= check("기타 무방비 문자열 삽입 없음", not flagged,
                f"flagged={flagged}" if flagged
                else f"{len(exprs)}개 삽입 전수 확인")
    return ok


def main() -> int:
    ok = True
    global COOKIE

    # (b) 정적 검사는 서버 없이도 수행한다
    ok &= static_checks()

    if not wait_for_free_ports():
        log("SKIP  라이브 테스트 건너뜀 — 8000~8004가 3회 재시도 후에도 사용 중")
        print("RESULT: STATIC ONLY (포트 충돌로 라이브 테스트 생략)")
        return 0 if ok else 1

    env = dict(os.environ)
    env.update({"PYTHONPATH": str(ROOT), "PYTHONUNBUFFERED": "1",
                "PERIMETERPROOF_SECRET_KEY": "test-secret-key-for-p0-xss-only",
                "PERIMETERPROOF_ADMIN_USER": TEST_ADMIN,
                "PERIMETERPROOF_ADMIN_PASSWORD": TEST_ADMIN_PW,
                "PERIMETERPROOF_DB_PATH": str(TEST_DB),
                # 예약 스캔이 테스트 중에 돌아가지 않게 tick을 길게 잡는다
                "PERIMETERPROOF_SCHEDULER_TICK_SECONDS": "3600"})
    if TEST_DB.exists():
        TEST_DB.unlink()
    # 혹시 이전 실행 잔재 룰 파일이 있으면 치운다
    stale = ROOT / "rules" / "custom" / f"{RULE_ID}.yaml"
    if stale.exists():
        stale.unlink()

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

        # (c) 대시보드 루트 페이지 정상 응답
        s, body = get(f"{APP}/")
        ok &= check("대시보드 루트 200", s == 200, f"HTTP {s}")
        ok &= check("대시보드 루트에 SideDoor 브랜드 + esc() 포함",
                    s == 200 and "SideDoor" in body and "function esc" in body,
                    f"len={len(body)}")
        ok &= check("대시보드 루트에 무방비 삽입 코드 없음",
                    s == 200 and "${f.title}" not in body
                    and "${st.reasoning}" not in body
                    and "${f.evidence}" not in body,
                    "서빙되는 HTML 자체가 이미 수정된 코드")

        # (a) operator 경로 재현: HTML 제목 커스텀 룰 생성 → 실행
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
        s, body = post(f"{APP}/api/auth/users",
                       {"username": TEST_OPERATOR, "password": TEST_OP_PW,
                        "role": "operator"})
        ok &= check("operator 계정 생성", s == 200, f"HTTP {s}")
        s, data = login_req(TEST_OPERATOR, TEST_OP_PW)
        ok &= check("operator 로그인 + 초기 비밀번호 변경 필요",
                    s == 200 and data.get("role") == "operator"
                    and data.get("must_change_password") is True,
                    f"HTTP {s}")
        s, _ = post(f"{APP}/api/auth/change-password",
                    {"current_password": TEST_OP_PW,
                     "new_password": TEST_OP_NEW_PW})
        s, data = login_req(TEST_OPERATOR, TEST_OP_NEW_PW)
        ok &= check("operator 변경 비밀번호로 재로그인",
                    s == 200 and data.get("must_change_password") is False,
                    f"HTTP {s}")

        # 목업 대상은 신규 DB 초기화 시 시드된다(store.py의 기본 대상 목록).
        # 커스텀 룰 실행은 등록된 대상만 허용하므로 시드된 recruiter 대상을 확인한다.
        s, body = get(f"{APP}/api/targets")
        data = json.loads(body) if s == 200 else {}
        seeded = [t for t in data.get("targets", [])
                  if t.get("base_url", "").rstrip("/") == MOCK]
        ok &= check("시드된 목업 대상(recruiter/8001) 존재",
                    s == 200 and len(seeded) >= 1,
                    f"HTTP {s}, targets={len(data.get('targets', []))}")

        # HTML 제목 + script 제목 룰 2건은 ID가 달라야 하므로 CU-99 하나만 사용하고,
        # 두 번째 페이로드는 description이 아니라 evidence 경로로 별도 확인한다.
        # 여기서는 감사 H-1의 대표 페이로드(<img onerror>)를 제목에 넣는다.
        rule_yaml = (
            f'id: {RULE_ID}\n'
            f'title: "{XSS_TITLE}"\n'
            'severity: "높음"\n'
            'description: "P0 XSS 회귀 테스트용 룰"\n'
            'request:\n'
            '  method: GET\n'
            '  path: /health\n'
            'match:\n'
            '  status: 200\n'
        )
        s, body = post(f"{APP}/api/custom-rules",
                       {"id": RULE_ID, "yaml": rule_yaml})
        ok &= check("HTML 제목 커스텀 룰 생성 (operator)",
                    s == 200 and XSS_TITLE in body, f"HTTP {s}")
        s, body = post(f"{APP}/api/custom-rules/run", {"base_url": MOCK})
        data = json.loads(body) if s == 200 else {}
        findings = {f["rule"]: f for f in data.get("findings", [])}
        xss_f = findings.get(RULE_ID, {})
        # 서버는 제목을 있는 그대로 저장한다(저장 계층은 이스케이프하지 않음).
        # 방어는 렌더링 계층(textContent)이 맡는다 — 이 둘을 분리해 검증한다.
        # P2 이후 렌더링은 ${} 삽입이 아니라 el()/tdText() + textContent이므로,
        # 악성 제목이 HTML로 해석될 경로 자체가 없다.
        ok &= check("findings API에 HTML 제목 그대로 저장됨 (서버 원문 유지)",
                    s == 200 and xss_f.get("title") == XSS_TITLE,
                    f"HTTP {s}, title={xss_f.get('title')!r}")
        ok &= check("HTML 제목 룰이 취약으로 탐지됨",
                    xss_f.get("vulnerable") is True,
                    f"status={xss_f.get('status')}")
        # 렌더링 코드는 textContent로 넣으므로, 브라우저에 HTML로 삽입되지 않는다.
        html = INDEX_HTML.read_text(encoding="utf-8")
        ok &= check("렌더링 코드에 제목 ${} 삽입 없음 (textContent)",
                    "${f.title}" not in html and "textContent" in html)
        ok &= check("렌더링 코드에 근거 ${} 삽입 없음 (textContent)",
                    "${f.evidence}" not in html and "function tdText(" in html)

        # 두 번째 페이로드(<script>)도 같은 경로로 저장되는지 확인 — 룰을 교체해 재실행
        rule_yaml2 = rule_yaml.replace(XSS_TITLE, XSS_TITLE2)
        s, body = post(f"{APP}/api/custom-rules",
                       {"id": RULE_ID, "yaml": rule_yaml2})
        ok &= check("script 제목 룰로 교체 저장", s == 200, f"HTTP {s}")
        s, body = post(f"{APP}/api/custom-rules/run", {"base_url": MOCK})
        data = json.loads(body) if s == 200 else {}
        findings = {f["rule"]: f for f in data.get("findings", [])}
        ok &= check("script 제목도 findings API에 원문 그대로 저장됨",
                    findings.get(RULE_ID, {}).get("title") == XSS_TITLE2,
                    f"title={findings.get(RULE_ID, {}).get('title')!r}")
        ok &= check("script 제목도 textContent 경로로만 노출",
                    "${f.title}" not in html and "function el(" in html)
    finally:
        # 테스트 룰 정리: 관리자 세션으로 삭제 (파일 잔재 방지)
        try:
            s, _ = login_req(TEST_ADMIN, TEST_NEW_PW)
            if s == 200:
                delete(f"{APP}/api/custom-rules/{RULE_ID}")
        except Exception:
            pass
        if stale.exists():
            stale.unlink()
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
        # 포트 비어 있음 확인
        time.sleep(1)
        busy = [p for p in range(8000, 8005) if _port_busy(p)]
        ok &= check("종료 후 포트 8000~8004 비어 있음", not busy, f"busy={busy}")
    log("=" * 60)
    log(f"RESULT: {'ALL PASS' if ok else 'FAILURES PRESENT'}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
