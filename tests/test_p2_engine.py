"""P2 엔진·발견·Nuclei·대시보드 렌더링 회귀 테스트.

실행: .venv/bin/python tests/test_p2_engine.py
- 서버를 띄우지 않는다. httpx.Client를 가짜 클라이언트로 교체해
  단위 수준으로만 확인한다 (포트 충돌 방지 — ./run.sh test 전체
  실행은 코디네이터가 통합 시 돌린다).
- 대상은 로컬 목업뿐이다. 외부 요청을 하지 않는다.
"""
from __future__ import annotations

import re
import sys
import tempfile
from pathlib import Path
from unittest import mock

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

results: list[str] = []


def log(msg: str) -> None:
    print(msg, flush=True)
    results.append(msg)


def check(name: str, ok: bool, detail: str = "") -> bool:
    log(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}")
    return ok


BASE = "http://127.0.0.1:8001"


class FakeClient:
    """httpx.Client 대체. handler(method, url, headers) -> httpx.Response."""

    def __init__(self, handler, *args, **kwargs):
        self.handler = handler

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def get(self, url, **kwargs):
        return self.handler("GET", url, kwargs.get("headers") or {})

    def request(self, method, url, **kwargs):
        return self.handler(method, url, kwargs.get("headers") or {})


def _resp(status: int, text: str = "", headers: dict | None = None) -> httpx.Response:
    return httpx.Response(status, content=text.encode(), headers=headers or {})


def _req_error(url: str):
    raise httpx.RequestError("연결 실패(테스트용)", request=httpx.Request("GET", url))


def _path_of(url: str) -> str:
    return url[len(BASE):] if url.startswith(BASE) else url


def main() -> int:
    ok = True
    from scanner import discovery as disc
    from scanner import nuclei as nuc
    from scanner import risk as risk_mod
    from scanner.checks import SEVERITY
    from scanner.custom_rules import run_custom_rules

    # ---------- D4: soft-404 보정 강화 ----------
    probe_calls = {"n": 0}

    def dynamic_soft404_handler(method, url, headers):
        path = _path_of(url)
        if path.startswith("/__sidedoor_probe_"):
            probe_calls["n"] += 1
            i = probe_calls["n"]
            # 동적 에러 페이지: 요청마다 타임스탬프·요청 ID·토큰이 다르다
            return _resp(200, f"<html><body>Error — request req-{i}-abcdef123456 "
                              f"at 2026-12-12T16:00:0{i}Z. Not found.</body></html>")
        if path == "/api/public/loans/1":
            # soft-404 서버: 없는 경로와 같은 템플릿 본문으로 200 반환
            return _resp(200, "<html><body>Error — request req-9-abcdef123456 "
                              "at 2026-12-12T16:00:09Z. Not found.</body></html>")
        if path == "/debug":
            return _resp(200, '{"debug": true, "mode": "vulnerable", '
                              '"routes": ["a", "b", "c", "d", "e", "f", "g", "h"]}')
        if path == "/recruiter/upload":
            return _resp(405, "Method Not Allowed")
        return _resp(404, '{"detail": "Not Found"}')

    with mock.patch("httpx.Client", lambda *a, **k: FakeClient(dynamic_soft404_handler, *a, **k)):
        assets = disc.discover(BASE)
        names = {a["asset"] for a in assets}
        ok &= check("D4 동적 soft-404: 보정 적용됨",
                    getattr(assets, "soft404_calibrated", None) is True,
                    f"calibrated={getattr(assets, 'soft404_calibrated', None)}")
        ok &= check("D4 동적 soft-404: 같은 템플릿 200은 자산 제외",
                    "/api/public/loans/1" not in names, f"assets={sorted(names)}")
        ok &= check("D4 동적 soft-404: 본문 다른 200은 자산 유지",
                    "/debug" in names, f"assets={sorted(names)}")
        ok &= check("D1 405 자산: /recruiter/upload이 자산으로 기록",
                    "/recruiter/upload" in names, f"assets={sorted(names)}")
        up = [a for a in assets if a["asset"] == "/recruiter/upload"]
        ok &= check("D1 405 자산: status 405 + 발견 방법 기록",
                    bool(up) and up[0].get("status") == 405 and up[0].get("method") == "path-enum",
                    str(up[0]) if up else "없음")

    # D4: 보정 프로브 전부 실패 → 경고 + 보정 미적용 표시
    def failing_probe_handler(method, url, headers):
        path = _path_of(url)
        if path.startswith("/__sidedoor_probe_"):
            _req_error(url)
        if path == "/debug":
            return _resp(200, '{"debug": true, "mode": "vulnerable", '
                              '"routes": ["a", "b", "c", "d", "e", "f", "g", "h"]}')
        return _resp(404, '{"detail": "Not Found"}')

    with mock.patch("httpx.Client", lambda *a, **k: FakeClient(failing_probe_handler, *a, **k)):
        assets2 = disc.discover(BASE)
        ok &= check("D4 보정 실패: soft404_calibrated False",
                    getattr(assets2, "soft404_calibrated", None) is False,
                    f"calibrated={getattr(assets2, 'soft404_calibrated', None)}")
        ok &= check("D4 보정 실패: 'soft-404 보정 미적용' 표시",
                    getattr(assets2, "soft404_note", "") == "soft-404 보정 미적용",
                    f"note={getattr(assets2, 'soft404_note', '')!r}")
        ok &= check("D4 보정 실패에도 발견은 진행됨",
                    "/debug" in {a["asset"] for a in assets2},
                    f"assets={sorted(a['asset'] for a in assets2)}")

    # D4: 정규화·유사도 단위 확인
    ok &= check("D4 정규화: 타임스탬프·숫자·16진 토큰 제거",
                disc._normalize_body("at 2026-12-12T16:00:01Z id abcdef123456 count 42")
                == disc._normalize_body("at 2026-12-12T16:00:09Z id 999999999999 count 7"),
                disc._normalize_body("at 2026-12-12T16:00:01Z id abcdef123456 count 42"))
    ok &= check("D1 docstring: 405 근거 명시",
                "405" in (disc._is_asset.__doc__ or ""),
                (disc._is_asset.__doc__ or "")[:60])
    ok &= check("D5 docstring: Host 탐색 목업 전용 명시",
                "목업 전용" in (disc.__doc__ or "") and "host_asset" in (disc.__doc__ or ""),
                "모듈 docstring 확인")

    # ---------- A5: 심각도 표 단일화 ----------
    ok &= check("A5 checks.SEVERITY 가중치 == risk.WEIGHT",
                all(w == risk_mod.WEIGHT[label] for label, w in SEVERITY.values()),
                str(SEVERITY))
    ok &= check("A5 nuclei SEVERITY_MAP 값 ⊆ risk.WEIGHT 키",
                set(nuc.SEVERITY_MAP.values()) <= set(risk_mod.WEIGHT),
                str(nuc.SEVERITY_MAP))
    checks_src = Path(ROOT, "scanner", "checks.py").read_text(encoding="utf-8")
    ok &= check("A5 checks.py에 executor 동기화 주석",
                "executor.py" in checks_src and "동기화" in checks_src,
                "TOKEN/페이로드/PP-09 동기화 주석")

    # ---------- Nuclei {{ }} 거부 확장 ----------
    def _tpl(**over):
        base = {"id": "reject-test",
                "info": {"name": "거부 테스트", "severity": "high"},
                "http": [{"method": "GET", "path": ["/debug"],
                          "matchers": [{"type": "status", "status": [200]}]}]}
        base.update(over)
        return base

    def _rejects(tpl, why):
        try:
            nuc.validate_template(tpl)
            return False
        except ValueError as e:
            return why in str(e)

    ok &= check("N2 확장: headers {{변수}} 거부",
                _rejects(_tpl(http=[{"method": "GET", "path": ["/debug"],
                                     "headers": {"X-Api-Key": "{{api_key}}"},
                                     "matchers": [{"type": "status", "status": [200]}]}]),
                        "변수 보간"),
                "headers {{api_key}}")
    ok &= check("N2 확장: 최상위 variables 거부",
                _rejects(_tpl(variables={"x": "1"}), "variables"),
                "variables")
    ok &= check("N2 확장: http 항목 payloads 거부",
                _rejects(_tpl(http=[{"method": "GET", "path": ["/debug"],
                                     "payloads": {"x": ["a"]},
                                     "matchers": [{"type": "status", "status": [200]}]}]),
                        "payloads"),
                "payloads")
    ok &= check("N2 확장: http 항목 extractors 거부",
                _rejects(_tpl(http=[{"method": "GET", "path": ["/debug"],
                                     "extractors": [{"type": "regex", "regex": ["a"]}],
                                     "matchers": [{"type": "status", "status": [200]}]}]),
                        "extractors"),
                "extractors")
    ok &= check("N2 확장: path {{변수}} 거부 유지",
                _rejects(_tpl(http=[{"method": "GET", "path": ["/api/{{endpoint}}"],
                                     "matchers": [{"type": "status", "status": [200]}]}]),
                        "변수 보간"),
                "path {{endpoint}}")
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "bad-vars.yaml").write_text(
            "id: bad-vars\ninfo:\n  name: '변수 사용'\n  severity: high\n"
            "variables:\n  x: '1'\n"
            "http:\n  - method: GET\n    path: ['/debug']\n"
            "    matchers: [{type: status, status: [200]}]\n", encoding="utf-8")
        _, rejected = nuc.load_templates_with_rejected(Path(tmp))
        ok &= check("N2 확장: 거부 사유가 rejected 목록으로 노출",
                    len(rejected) == 1 and "variables" in rejected[0]["reason"],
                    str(rejected))
    ok &= check("Nuclei 자사 템플릿 5개 로드 유지",
                len(nuc.load_templates()) == 5,
                f"count={len(nuc.load_templates())}")

    # ---------- N3: 모든 시도 결과 보존 ----------
    def nuclei_handler(method, url, headers):
        path = _path_of(url)
        if path == "/a":
            return _resp(404, "not found")
        if path == "/b":
            return _resp(200, "hello")
        return _resp(404, "not found")

    tpl_nomatch = {"id": "n3-test", "name": "N3 테스트", "severity": "high",
                   "nuclei_severity": "high", "description": "",
                   "tags": [], "http": [{"method": "GET", "path": ["/a", "/c"],
                                          "matchers": [{"type": "status", "status": [200],
                                                        "part": "body", "negative": False}],
                                          "matchers_condition": "or"}]}
    with mock.patch("httpx.Client", lambda *a, **k: FakeClient(nuclei_handler, *a, **k)):
        res = nuc.run_nuclei_templates(BASE, templates=[tpl_nomatch])
        ok &= check("N3 매치 없음: finding은 템플릿당 1개",
                    len(res) == 1, f"count={len(res)}")
        ok &= check("N3 매치 없음: 모든 시도 결과가 evidence에 남음",
                    "/a" in res[0]["evidence"] and "/c" in res[0]["evidence"],
                    res[0]["evidence"])
        ok &= check("N3 매치 없음: attempts 리스트에 시도 2건",
                    len(res[0].get("attempts", [])) == 2
                    and [a["path"] for a in res[0]["attempts"]] == ["/a", "/c"],
                    str(res[0].get("attempts")))
        ok &= check("N3 매치 없음: vulnerable False",
                    res[0]["vulnerable"] is False, str(res[0]["status"]))
        tpl_match = dict(tpl_nomatch)
        tpl_match["http"] = [{"method": "GET", "path": ["/a", "/b"],
                              "matchers": [{"type": "status", "status": [200],
                                            "part": "body", "negative": False}],
                              "matchers_condition": "or"}]
        res2 = nuc.run_nuclei_templates(BASE, templates=[tpl_match])
        ok &= check("N3 두 번째 path 매치: vulnerable True, 시도 2건 유지",
                    res2[0]["vulnerable"] is True and len(res2[0].get("attempts", [])) == 2
                    and "/a" in res2[0]["evidence"] and "/b" in res2[0]["evidence"],
                    res2[0]["evidence"])

    # ---------- XSS: API 수준 + 대시보드 소스 ----------
    xss_rule = {"id": "CU-99", "title": "<script>alert(1)</script><b>X</b>",
                "severity": "높음", "description": "",
                "request": {"method": "GET", "path": "/debug", "headers": {}},
                "match": {"status": 200, "body_contains": "", "body_regex": ""}}

    def xss_handler(method, url, headers):
        return _resp(200, "ok")

    with mock.patch("httpx.Client", lambda *a, **k: FakeClient(xss_handler, *a, **k)):
        fx = run_custom_rules(BASE, rules=[xss_rule])
        ok &= check("XSS API: HTML 제목 룰 실행 시 finding 제목은 원본 유지(서버 저장)",
                    len(fx) == 1 and fx[0]["title"] == "<script>alert(1)</script><b>X</b>",
                    str(fx[0]["title"]) if fx else "없음")

    html = Path(ROOT, "app", "static", "index.html").read_text(encoding="utf-8")
    script = re.search(r"<script>(.*)</script>", html, re.S).group(1)
    inner_lines = [ln for ln in html.splitlines() if "innerHTML" in ln]
    ok &= check("XSS 대시보드: innerHTML 사용처 없음(주석 제외)",
                all(ln.strip().startswith("//") for ln in inner_lines),
                f"innerHTML 언급 {len(inner_lines)}줄(주석만)")
    ok &= check("XSS 대시보드: ${...} 보간 없음",
                "${" not in html, "보간 잔존")
    ok &= check("XSS 대시보드: esc(f.title) 등 innerHTML 삽입 없음",
                "esc(f.title)" not in html and "esc(st.reasoning)" not in html
                and "esc(f.evidence)" not in html,
                "esc 삽입 잔존 확인")
    ok &= check("XSS 대시보드: renderFindings가 textContent/DOM 기반",
                "textContent" in script and "createElement" in script,
                "DOM 헬퍼 확인")
    ok &= check("esc() 함수는 유지됨 (이중 이스케이프 방지용으로 textContent 경로 미사용)",
                "function esc(s)" in script, "esc 정의 확인")

    # ---------- P2 신규 뷰 6종 (정적 계약 확인) ----------
    for view_id in ("view-theater", "view-evidence", "view-timeline",
                    "view-incidents", "view-authz", "view-certificate"):
        ok &= check(f"신규 뷰 섹션 존재: {view_id}",
                    f'id="{view_id}"' in html, view_id)
    for cls in ("theater-cols", "th-step", "ev-manifest", "tl-chart",
                "inc-card", "inc-verdict", "az-map", "cert", "cert-field"):
        ok &= check(f"재설계용 안정 class 존재: {cls}",
                    cls in html, cls)
    ok &= check("극장: /api/theater/compare 호출 + 600ms 재생",
                "/api/theater/compare" in script and "setInterval" in script
                and ", 600)" in script, "재생 애니메이션")
    ok &= check("증적: /api/evidence/package + 다운로드 링크",
                "/api/evidence/package" in script
                and "/api/evidence/package/download" in html,
                "증적 패키지")
    ok &= check("타임랩스: /api/history/timeline + 순수 SVG",
                "/api/history/timeline" in script and "createElementNS" in script
                and "polyline" in script, "SVG 꺾은선")
    ok &= check("사고 재현: 시나리오 목록 + replay + verdict 배너",
                "/api/incidents/scenarios" in script
                and "/api/incidents/replay" in script
                and "inc-verdict" in script
                and "우리 환경에서도 재현됩니다" in script
                and "우리 환경에서는 차단됩니다" in script,
                "사고 재현")
    ok &= check("인가 지도: /api/authz/map + 계층 배치 + 취약 빨강/양호 초록",
                "/api/authz/map" in script and "actor" in script
                and "#b00020" in script and "#22c55e" in script,
                "인가 지도")
    ok &= check("증명서: /api/certificate/issue + pdf_url + 봉인 문구",
                "/api/certificate/issue" in script and "pdf_url" in script
                and "검증 봉인" in script, "패치 증명서")

    # ---------- 데이터 파트 신규 필드 대시보드 반영 ----------
    ok &= check("신규 필드 1: pending_verification 별도 버킷(다음 할 일)",
                "pending_verification" in script
                and "재스캔 검증 대기 케이스" in script,
                "updateBands 큐 항목")
    ok &= check("신규 필드 2: failed_streak 임계값 3 + 초과 스케줄 표시",
                "failed_streak" in script
                and "FAILING_SCHEDULE_THRESHOLD = 3" in script
                and "schedule-failing-note" in html,
                "loadSchedules 경고 표시")
    ok &= check("신규 필드 3: checkpoint_source 파일 사용 여부 표시",
                "checkpoint_source" in script
                and "체크포인트: 파일 사용" in script
                and "체크포인트: 없음" in script,
                "verifyAudit 표시")

    log("=" * 60)
    log(f"RESULT: {'ALL PASS' if ok else 'FAILURES PRESENT'}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
