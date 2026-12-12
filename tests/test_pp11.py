"""PP-11 테스트 — 하드코딩 비밀정보 노출 룰 (룰셋 PP-3.2).

실행: .venv/bin/python tests/test_pp11.py
- 목업 서버(127.0.0.1:8001)만 서브프로세스로 띄우고, 끝나면 종료한다.
- 대상은 로컬 목업뿐이다. 외부 요청을 하지 않는다.
- 매시간 점검 크론(약 매시간 :56분)이 같은 포트를 쓸 수 있으므로,
  시작 전에 8001번 포트가 비어 있는지 확인하고, 사용 중이면 60초
  기다렸다가 최대 3회까지 재시도한다. stop.sh는 실행하지 않는다
  (크론의 서버를 죽일 수 있기 때문).
- tests/test_cycle.log에는 쓰지 않는다 (E2E 전용 로그).
- 비밀정보는 전부 합성(SYNTHETIC- 접두사)이며, evidence에는
  패턴 이름만 남고 값은 남지 않는지 검사한다.
"""
from __future__ import annotations

import json
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
PY = ROOT / ".venv" / "bin" / "python"
MOCK = "http://127.0.0.1:8001"
ADMIN_TOKEN = "perimeterproof-local"

results: list[str] = []


def log(msg: str) -> None:
    print(msg, flush=True)
    results.append(msg)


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


def post_json(url: str, payload: dict, headers: dict | None = None):
    h = {"Content-Type": "application/json"}
    h.update(headers or {})
    req = urllib.request.Request(url, data=json.dumps(payload).encode(),
                                 headers=h, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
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


def port_free(port: int) -> bool:
    with socket.socket() as s:
        return s.connect_ex(("127.0.0.1", port)) != 0


def set_mode(patched: bool) -> bool:
    s, _ = post_json(f"{MOCK}/admin/mode", {"patched": patched},
                     {"X-Admin-Token": ADMIN_TOKEN})
    return s == 200


# 패턴 단위 테스트용 합성 샘플 (실제 비밀정보 아님).
# AKIA 샘플은 AWS 문서 예시 키(AKIAIOSFODNN7EXAMPLE)이다. 실제 키가 아니다.
# clean 샘플은 실제 JS에 가깝게 강화했다: password 입력 필드, getToken,
# csrf_token 같은 식별자가 있어도 "키워드 + 할당 + 따옴표 값" 형태가
# 아니면 미매치여야 한다 (H-04 오탐 방지).
PATTERN_SAMPLES: dict[str, tuple[str, str]] = {
    "api_key": ('const API_KEY = "SYNTHETIC-KEY-2026";',
                'const apiUrl = "https://example.local/api"; fetch(apiUrl);'),
    "secret": ('const CLIENT_SECRET = "SYNTHETIC-SECRET-2026";',
               'const note = "the secret is to keep it simple";'),
    "token": ('const SLACK_TOKEN = "xoxb-SYNTHETIC-2026";',
              'function getToken() { return sessionStorage.getItem("csrf_token"); } '
              'const csrf_token = getToken();'),
    "password": ('const DB_PASSWORD = "SYNTHETIC-PASS-2026";',
                 '<input type="password" name="password" '
                 'placeholder="Enter your password">'),
    "private_key": ("-----BEGIN RSA PRIVATE KEY-----\nSYNTHETIC-KEY-MATERIAL-NOT-REAL",
                    "-----BEGIN PUBLIC KEY-----\nSYNTHETIC-PUBLIC-MATERIAL"),
    "aws_access_key": ("AKIAIOSFODNN7EXAMPLE", "AKIA123"),
    "slack_token": ("xoxb-SYNTHETIC-2026", "xoxo-hugs"),
}

# 현실적인 로그인 JS 전체 샘플: 입력 필드·getToken·csrf_token·apiUrl이
# 있어도 비밀정보 할당 형태가 없으므로 어떤 패턴도 매치하면 안 된다.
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
    # 0) 포트 확인: 사용 중이면 60초 대기 후 최대 3회 재시도
    free = False
    for attempt in range(1, 4):
        if port_free(8001):
            free = True
            break
        log(f"포트 8001 사용 중 — 60초 대기 후 재시도 ({attempt}/3)")
        time.sleep(60)
    if not free:
        log("FAIL  포트 8001이 계속 사용 중 — 테스트 중단 (크론 실행 중일 수 있음)")
        return 1

    import os
    env = dict(os.environ)
    env.update({"PYTHONPATH": str(ROOT), "PYTHONUNBUFFERED": "1"})
    mock = subprocess.Popen([str(PY), "-m", "uvicorn", "mock_app.main:app",
                             "--host", "127.0.0.1", "--port", "8001"],
                            cwd=ROOT, env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        ok &= check("mock /health", wait(f"{MOCK}/health"), "8001 기동")
        ok &= check("모드 초기화: 취약 모드", set_mode(False), "patched=False")

        from scanner.checks import find_secret_patterns, run_checks
        from scanner.risk import score_all

        # 1) 취약 모드: 노출 지점 확인
        s, body = get(f"{MOCK}/static/app.js")
        ok &= check("PP-11 노출 지점: 취약 모드 /static/app.js 200",
                    s == 200 and "SYNTHETIC-" in body, f"HTTP {s}")
        ok &= check("PP-11 노출 지점: 합성 표시 포함",
                    "SYNTHETIC-KEY-2026" in body, "SYNTHETIC- 접두사 확인")

        # 2) 취약 모드: 스캐너 판정
        findings = {f["rule"]: f for f in run_checks(MOCK)}
        ok &= check("PP-11: 룰 11종 반환 (PP-01~PP-11)",
                    len(findings) == 11, f"룰 {len(findings)}종")
        pp11 = findings.get("PP-11", {})
        ok &= check("PP-11 취약 모드: vulnerable=true",
                    pp11.get("vulnerable") is True,
                    f"evidence={pp11.get('evidence')}")
        ok &= check("PP-11 evidence: 패턴 이름 포함",
                    "api_key" in pp11.get("evidence", ""),
                    pp11.get("evidence", ""))
        ok &= check("PP-11 evidence: 비밀정보 값 미포함 (값 유출 방지)",
                    "SYNTHETIC" not in pp11.get("evidence", "")
                    and "xoxb-" not in pp11.get("evidence", ""),
                    pp11.get("evidence", ""))
        ok &= check("PP-11 evidence: 파일명 포함",
                    "/static/app.js" in pp11.get("evidence", ""),
                    pp11.get("evidence", ""))
        ok &= check("PP-11: 위험도 높음 + 상태 취약",
                    pp11.get("severity") == "높음" and pp11.get("status") == "취약",
                    f"{pp11.get('severity')}/{pp11.get('status')}")
        ok &= check("기존 룰 영향 없음: PP-01 여전히 취약",
                    findings.get("PP-01", {}).get("vulnerable") is True,
                    f"PP-01={findings.get('PP-01', {}).get('vulnerable')}")
        scored = {f["rule"]: f for f in score_all(run_checks(MOCK))}
        ok &= check("PP-11 위험도 산정: score 60 / 높음 밴드 (밴드는 심각도 라벨에서 파생)",
                    scored.get("PP-11", {}).get("score") == 60
                    and scored.get("PP-11", {}).get("band") == "높음",
                    f"score={scored.get('PP-11', {}).get('score')}, "
                    f"band={scored.get('PP-11', {}).get('band')}")

        # 3) 패치 모드: 파일 제거 → 404, vulnerable=false
        ok &= check("모드 전환: 패치 모드", set_mode(True), "patched=True")
        s, _ = get(f"{MOCK}/static/app.js")
        ok &= check("PP-11 패치 모드: /static/app.js 404 (파일 제거)",
                    s == 404, f"HTTP {s}")
        findings_p = {f["rule"]: f for f in run_checks(MOCK)}
        pp11_p = findings_p.get("PP-11", {})
        ok &= check("PP-11 패치 모드: vulnerable=false",
                    pp11_p.get("vulnerable") is False,
                    f"evidence={pp11_p.get('evidence')}")
        ok &= check("PP-11 패치 모드: 상태 양호",
                    pp11_p.get("status") == "양호",
                    f"status={pp11_p.get('status')}")

        # 4) 룰셋 버전 + 평가 매핑
        from app.settings import RULESET_VERSION
        from scanner.config import RULESET_VERSION as CFG_VERSION
        from scanner.eval_export import RULE_EVAL_MAP
        ok &= check("룰셋 버전: PP-3.2",
                    RULESET_VERSION == "PP-3.2" and CFG_VERSION == "PP-3.2",
                    f"app.settings={RULESET_VERSION}, scanner.config={CFG_VERSION}")
        ok &= check("평가 매핑: PP-11 존재 (데이터 보호)",
                    RULE_EVAL_MAP.get("PP-11", (None, ""))[0] == "데이터 보호",
                    str(RULE_EVAL_MAP.get("PP-11")))

        # 5) 패턴 단위 테스트: 각 패턴이 합성 샘플에 매치, 깨끗한 텍스트에는 미매치
        for name, (sample, clean) in PATTERN_SAMPLES.items():
            hits = find_secret_patterns(sample)
            clean_hits = find_secret_patterns(clean)
            ok &= check(f"패턴 {name}: 합성 샘플 매치 + 깨끗한 텍스트 미매치",
                        name in hits and name not in clean_hits,
                        f"sample->{hits}, clean->{clean_hits}")
        ok &= check("패턴: 깨끗한 일반 텍스트 전체 미매치",
                    find_secret_patterns("hello world, this is a normal config file") == [],
                    str(find_secret_patterns("hello world, this is a normal config file")))
        ok &= check("패턴: 현실적인 JS(입력 필드·getToken·csrf_token) 전체 미매치",
                    find_secret_patterns(REALISTIC_CLEAN_JS) == [],
                    str(find_secret_patterns(REALISTIC_CLEAN_JS)))

        # 6) P-02: 다중 패턴 동시 매치 + 큰 JS 파일 동작
        # SLACK_TOKEN 할당은 slack_token 패턴과 token 패턴(키워드+할당 형태)에
        # 동시에 매치되므로, 3종 할당이 4개 패턴 이름으로 나온다.
        _multi = ('const API_KEY = "SYNTHETIC-KEY-2026";\n'
                  'const DB_PASSWORD = "SYNTHETIC-PASS-2026";\n'
                  'const SLACK_TOKEN = "xoxb-SYNTHETIC-2026";\n')
        ok &= check("P-02 다중 패턴: 3종 할당 동시 매치 (api_key·password·slack_token·token)",
                    find_secret_patterns(_multi) == ["api_key", "password",
                                                     "slack_token", "token"],
                    str(find_secret_patterns(_multi)))
        ok &= check("모드 복원: 취약 모드 (P-02 evidence 확인용)", set_mode(False), "patched=False")
        _pp11_multi = next((f for f in run_checks(MOCK) if f.get("rule") == "PP-11"), {})
        _ev = _pp11_multi.get("evidence", "")
        ok &= check("P-02 evidence 형식: '파일 -> 패턴: 이름, 이름' + 값 미포함",
                    _pp11_multi.get("vulnerable") is True
                    and "/static/app.js -> 패턴: " in _ev
                    and all(n in _ev for n in ("api_key", "password", "private_key",
                                               "secret", "slack_token", "token"))
                    and "SYNTHETIC" not in _ev,
                    _ev)
        # 큰 JS: 현실적인 clean JS를 700번 반복해 200KB를 넘기고, 맨 앞에
        # 비밀정보 할당 1건을 붙인다. find_secret_patterns 자체에는 길이
        # 제한이 없어 큰 파일에서도 검출돼야 한다.
        _big_clean = REALISTIC_CLEAN_JS * 700
        _big_secret = 'const API_KEY = "SYNTHETIC-KEY-2026";\n' + _big_clean
        ok &= check("P-02 큰 JS: 200KB 초과 파일에서도 비밀정보 검출",
                    len(_big_secret) > 200_000
                    and find_secret_patterns(_big_secret) == ["api_key"],
                    f"len={len(_big_secret)}, hits={find_secret_patterns(_big_secret)}")
        ok &= check("P-02 큰 JS: 200KB 초과 clean JS는 미매치 (대규모 오탐 없음)",
                    len(_big_clean) > 200_000
                    and find_secret_patterns(_big_clean) == [],
                    f"len={len(_big_clean)}")
    finally:
        mock.terminate()
        try:
            mock.wait(timeout=10)
        except subprocess.TimeoutExpired:
            mock.kill()
    log("=" * 60)
    log(f"RESULT: {'ALL PASS' if ok else 'FAILURES PRESENT'}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
