"""P2 핵심 3기능 테스트 — 사고 재현 / 인가 지도 / 패치 증명서.

실행: .venv/bin/python tests/test_p2_core.py
- 서버를 띄우지 않는다 (다른 작업자와 포트 충돌 방지). 목업·대시보드 없이
  순수 함수 + 가짜 주입(fake runner/plan/store)으로 단위 수준만 확인한다.
- 전체 E2E(실제 목업 기동 후 6단계 실행·증명서 발급)는 코디네이터 통합 시 돌린다.
- 대상은 로컬 목업만. 외부 요청을 하지 않는다. 비밀정보 없음.
"""
from __future__ import annotations

import re
import sys
from datetime import datetime, timezone
from pathlib import Path

from fastapi import HTTPException

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app import routers_core  # noqa: E402
from scanner import authz_map, certificate, incidents, verifier  # noqa: E402

results: list[str] = []


def log(msg: str) -> None:
    print(msg, flush=True)
    results.append(msg)


def check(name: str, ok: bool, detail: str = "") -> bool:
    log(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}")
    return ok


# --- 가짜들 ---
def fake_findings(vuln_rules: set[str], undetermined: set[str] | None = None):
    undetermined = undetermined or set()
    out = []
    for rule in ("PP-01", "PP-02", "PP-03", "PP-04", "PP-06", "PP-07", "PP-09",
                 "PP-10", "PP-11"):
        if rule in undetermined:
            out.append({"rule": rule, "vulnerable": False, "status": "판정 불가",
                        "evidence": "요청 실패 — 판정 불가"})
        else:
            out.append({"rule": rule, "vulnerable": rule in vuln_rules,
                        "status": "취약" if rule in vuln_rules else "양호",
                        "evidence": f"{rule} evidence"})
    return out


FAKE_PLAN = {"steps": [
    {"id": "recon", "name": "1단계 정찰", "requires_approval": False},
    {"id": "pp01-probe", "name": "2단계 PP-01", "requires_approval": True},
    {"id": "sqli-probe", "name": "3단계 PP-06", "requires_approval": True},
    {"id": "ssrf-pivot", "name": "4단계 PP-07", "requires_approval": True},
    {"id": "bulk-probe", "name": "5단계 PP-09", "requires_approval": True},
    {"id": "exfil-check", "name": "6단계 유출 확인", "requires_approval": True},
]}


def fake_run_blocked(plan, base, dash, approved=True):
    return {"results": [
        {"id": "recon", "status": "executed", "evidence": "발견 자산 24개 확인"},
        {"id": "pp01-probe", "status": "executed",
         "evidence": "타인 조회(75번) HTTP 403 — 차단됨"},
        {"id": "sqli-probe", "status": "executed",
         "evidence": "SQLi 검색 -> count=0 (baseline=0) — 주입 차단됨"},
        {"id": "ssrf-pivot", "status": "executed",
         "evidence": "내부 fetch HTTP 400 — 차단됨"},
        {"id": "bulk-probe", "status": "executed",
         "evidence": "대량 조회 limit=1000 -> count=20 — 상한 20건으로 제한됨"},
        {"id": "exfil-check", "status": "executed",
         "evidence": "피벗이 차단돼 유출 경로 없음 확인"},
    ]}


def fake_run_breached(plan, base, dash, approved=True):
    res = fake_run_blocked(plan, base, dash, approved)
    res["results"][2] = {"id": "sqli-probe", "status": "executed",
                         "evidence": "SQLi 검색 -> count=100 (baseline=0) — 주입 가능 확인"}
    return res


def fake_run_ambiguous(plan, base, dash, approved=True):
    res = fake_run_blocked(plan, base, dash, approved)
    res["results"][1] = {"id": "pp01-probe", "status": "executed",
                         "evidence": "타인 조회(75번) HTTP 200 — 응답 수신"}
    return res


class FakeStore:
    def __init__(self):
        self.audits: list[tuple[str, str, str]] = []
        self.targets = [{"name": "recruiter", "base_url": "http://127.0.0.1:8001",
                         "criticality": "상", "enabled": 1}]
        self.scan_findings = fake_findings({"PP-01"})

    def get_target_by_url(self, base_url):
        for t in self.targets:
            if t["base_url"] == base_url.rstrip("/"):
                return t
        return None

    def list_targets(self, enabled_only=False):
        return list(self.targets)

    def list_scans(self, limit=20):
        return [{"id": 7}]

    def get_scan(self, scan_id):
        return {"id": scan_id, "findings": self.scan_findings}

    def record_audit(self, username, action, detail=""):
        self.audits.append((username, action, detail))

    def verify_audit_chain(self):
        return {"ok": True, "checked": len(self.audits), "total": len(self.audits),
                "broken_id": None, "reason": None, "checkpoint": None}

    def list_audit(self, limit=50):
        return [{"entry_hash": "ab" * 32}]


class FakeMode:
    def __init__(self, original=True):
        self.original = original
        self.calls: list[bool] = []

    def get_mode(self, base):
        return self.original

    def set_mode(self, base, patched):
        self.calls.append(patched)
        return {"patched": patched}


def issue_with_fakes(run_fn, original_mode=True):
    mode = FakeMode(original_mode)
    store = FakeStore()
    result, pdf = certificate.issue_certificate(
        "http://127.0.0.1:8001", "operator1", store=store,
        get_mode_fn=mode.get_mode, set_mode_fn=mode.set_mode,
        discover_fn=lambda b: [{"asset": "/recruiter/loans", "kind": "모집인용"}],
        checks_fn=lambda b: fake_findings({"PP-01", "PP-06", "PP-07", "PP-09"}),
        plan_fn=lambda a, f: FAKE_PLAN,
        run_fn=run_fn,
        now=datetime(2026, 12, 12, 16, 30, tzinfo=timezone.utc))
    return result, pdf, mode, store


def main() -> int:
    ok = True
    base = "http://127.0.0.1:8001"
    user_op = {"username": "operator1", "role": "operator"}
    user_view = {"username": "viewer1", "role": "viewer"}

    # --- 1) 사고 시나리오 목록 ---
    scenarios = incidents.list_scenarios()
    ids = [s["scenario_id"] for s in scenarios]
    ok &= check("시나리오 6개 (현대카드·산은·금융보안원·NHN페이코·ARTEX 금융권·삼성증권)",
                len(scenarios) == 6, str(ids))
    ok &= check("예탁결제원 제외 (규모·경로 미확인)", "ksd" not in ids and "kdb" in ids)
    hy = incidents.get_scenario("hyundai-card")
    ok &= check("현대카드 매핑 PP-01+PP-09", hy["mapped_rules"] == ["PP-01", "PP-09"])
    ok &= check("현대카드 날짜 2026-12-08", hy["incident_date"] == "2026-12-08")
    kdb = incidents.get_scenario("kdb")
    ok &= check("산은 매핑 PP-01+PP-03+PP-10",
                kdb["mapped_rules"] == ["PP-01", "PP-03", "PP-10"])
    ok &= check("산은 요약에 216명·인증 권한 제어 미흡 포함",
                "216명" in kdb["summary"] and "인증" in kdb["summary"])
    ok &= check("산은 2차 파동 메모 포함 (2차 파동·394·216명·합동조사)",
                "2차 파동" in kdb.get("second_wave_note", "")
                and "394" in kdb.get("second_wave_note", "")
                and "216명" in kdb.get("second_wave_note", "")
                and "합동조사" in kdb.get("second_wave_note", ""))
    ok &= check("산은 2차 파동 메모에 1차와 별개·시간 포함",
                "21:40" in kdb.get("second_wave_note", "")
                and "별개" in kdb.get("second_wave_note", ""))
    # --- 1b) 독립 검증자 (scanner/verifier.py) — 가짜 runner로 단위 확인 ---
    _first = fake_findings({"PP-01"})
    _verified = verifier.verify_findings(
        base, _first, runner=lambda b: fake_findings({"PP-01"}))
    _pp01_v = [f for f in _verified if f["rule"] == "PP-01"][0]
    ok &= check("검증자: 재점검 일치 시 verified 기록",
                _pp01_v.get("verification", {}).get("status") == "verified"
                and "재점검" in _pp01_v["verification"].get("basis", ""))
    _refuted = verifier.verify_findings(
        base, _first, runner=lambda b: fake_findings(set()))
    _pp01_r = [f for f in _refuted if f["rule"] == "PP-01"][0]
    ok &= check("검증자: 1차 취약·재점검 양호 시 refuted 처리",
                _pp01_r.get("verification", {}).get("status") == "refuted")
    _undet = verifier.verify_findings(
        base, _first, runner=lambda b: [])
    _pp01_u = [f for f in _undet if f["rule"] == "PP-01"][0]
    ok &= check("검증자: 재점검 결과 없으면 undetermined",
                _pp01_u.get("verification", {}).get("status") == "undetermined")
    def _boom(b):
        raise RuntimeError("재점검 연결 실패")
    _fail = verifier.verify_findings(base, _first, runner=_boom)
    ok &= check("검증자: 재점검 실패 시 undetermined (스캔은 계속됨)",
                all(f.get("verification", {}).get("status") == "undetermined"
                    for f in _fail))
    ok &= check("검증자: 원본 목록을 바꾸지 않음",
                "verification" not in _first[0]
                and _first[0].get("vulnerable") is True)
    _summary = verifier.summarize_verification(_verified)
    ok &= check("검증자: 요약 counts (verified 9·전체 9)",
                _summary["verified"] == 9 and _summary["total"] == 9
                and _summary["refuted"] == 0, str(_summary))
    fsi = incidents.get_scenario("fsi")
    ok &= check("금융보안원 매핑 PP-04+PP-07+PP-02",
                fsi["mapped_rules"] == ["PP-04", "PP-07", "PP-02"])
    ok &= check("금융보안원 매핑 노트에 경로 미확인 명시",
                "미확인" in fsi["mapping_note"] and "대리" in fsi["mapping_note"])
    nhn = incidents.get_scenario("nhn-payco")
    ok &= check("NHN페이코 매핑 PP-07+PP-04",
                nhn["mapped_rules"] == ["PP-07", "PP-04"])
    ok &= check("NHN페이코 요약에 570만·36만 포함",
                "570만" in nhn["summary"] and "36만" in nhn["summary"])
    art = incidents.get_scenario("artex-financial")
    ok &= check("ARTEX 금융권 매핑 PP-06+PP-09+PP-11",
                art["mapped_rules"] == ["PP-06", "PP-09", "PP-11"])
    ok &= check("ARTEX 금융권 요약에 100개·80%·290개 포함",
                "100개" in art["summary"] and "80%" in art["summary"]
                and "290개" in art["summary"])
    ok &= check("ARTEX 금융권 매핑 노트에 재현 불가 기법·대리 명시",
                "재현하지 못한다" in art["mapping_note"]
                and "대리 재현" in art["mapping_note"])

    # --- 2) 사고 재현 (가짜 runner) ---
    r = incidents.replay_scenario("hyundai-card", base,
                                  runner=lambda b: fake_findings({"PP-01", "PP-09"}))
    ok &= check("재현: 취약 모드 verdict=reproduced",
                r["verdict"] == "reproduced" and r["verdict_ko"] == "우리 환경에서도 재현됩니다")
    ok &= check("재현: 단계 상태 vulnerable 2개",
                [s["status"] for s in r["steps"]] == ["vulnerable", "vulnerable"])
    r2 = incidents.replay_scenario("hyundai-card", base,
                                   runner=lambda b: fake_findings(set()))
    ok &= check("재현: 패치 모드 verdict=blocked",
                r2["verdict"] == "blocked" and r2["verdict_ko"] == "우리 환경에서는 차단됩니다")
    ok &= check("재현: 패치 모드 단계 전부 ok",
                all(s["status"] == "ok" for s in r2["steps"]))
    r3 = incidents.replay_scenario("kdb", base,
                                   runner=lambda b: fake_findings(set(), {"PP-03"}))
    pp03 = [s for s in r3["steps"] if s["rule"] == "PP-03"][0]
    ok &= check("재현: 판정 불가 단계는 undetermined",
                pp03["status"] == "undetermined" and r3["verdict"] == "blocked")
    r4 = incidents.replay_scenario("artex-financial", base,
                                   runner=lambda b: fake_findings(
                                       {"PP-06", "PP-09", "PP-11"}))
    ok &= check("재현: ARTEX 금융권 취약 모드 verdict=reproduced",
                r4["verdict"] == "reproduced"
                and [s["status"] for s in r4["steps"]]
                == ["vulnerable", "vulnerable", "vulnerable"])
    r5 = incidents.replay_scenario("artex-financial", base,
                                   runner=lambda b: fake_findings(set()))
    ok &= check("재현: ARTEX 금융권 패치 모드 verdict=blocked",
                r5["verdict"] == "blocked"
                and all(s["status"] == "ok" for s in r5["steps"]))
    try:
        incidents.replay_scenario("unknown-id", base, runner=lambda b: [])
        ok &= check("재현: 알 수 없는 시나리오 ValueError", False)
    except ValueError:
        ok &= check("재현: 알 수 없는 시나리오 ValueError", True)
    try:
        incidents.replay_scenario("hyundai-card", "http://example.com",
                                  runner=lambda b: [])
        ok &= check("재현: 외부 URL 거부", False)
    except ValueError:
        ok &= check("재현: 외부 URL 거부", True)

    # --- 3) 인가 지도 ---
    m = authz_map.build_authz_map(
        [{"name": "recruiter", "criticality": "상"}],
        fake_findings({"PP-01", "PP-07"}, {"PP-03"}), scan_id=7)
    node_ids = {n["id"] for n in m["nodes"]}
    ok &= check("인가 지도: 시스템·행위자 4·자원 5 노드",
                "system:recruiter" in node_ids and "actor:unauthenticated" in node_ids
                and "resource:customer-data" in node_ids and len(m["nodes"]) == 10,
                f"nodes={len(m['nodes'])}")
    e01 = [e for e in m["edges"] if e.get("rule") == "PP-01"]
    ok &= check("인가 지도: PP-01 취약 간선 recruiter-a->고객정보 vulnerable",
                len(e01) == 1 and e01[0]["from"] == "actor:recruiter-a"
                and e01[0]["to"] == "resource:customer-data"
                and e01[0]["status"] == "vulnerable")
    e07 = [e for e in m["edges"] if e.get("rule") == "PP-07"]
    ok &= check("인가 지도: PP-07 취약 간선 recruiter-a->내부 메타데이터",
                len(e07) == 1 and e07[0]["to"] == "resource:internal-metadata"
                and e07[0]["status"] == "vulnerable")
    ok &= check("인가 지도: PP-03 판정 불가는 간선 없음 + undetermined 포함",
                not [e for e in m["edges"] if e.get("rule") == "PP-03"]
                and m["undetermined_rules"] == ["PP-03"])
    e10 = [e for e in m["edges"] if e.get("rule") == "PP-10"]
    ok &= check("인가 지도: PP-10 양호 finding은 ok 간선",
                len(e10) == 1 and e10[0]["status"] == "ok")
    m_absent = authz_map.build_authz_map(
        [{"name": "recruiter", "criticality": "상"}],
        [f for f in fake_findings(set()) if f["rule"] != "PP-09"])
    ok &= check("인가 지도: findings에 없는 룰(PP-09)은 간선 없음",
                not [e for e in m_absent["edges"] if e.get("rule") == "PP-09"])
    ok &= check("인가 지도: 기준 간선 2개 + scan_id/source",
                len([e for e in m["edges"] if e.get("rule") == ""]) >= 2
                and m["scan_id"] == 7 and m["source"] == "latest_scan")
    m2 = authz_map.build_authz_map([], fake_findings(set()))
    ok &= check("인가 지도: 대상·스캔 없으면 source=no_scan, 시스템 간선은 recruiter 기준",
                m2["source"] == "no_scan"
                and any(e["from"] == "system:recruiter" for e in m2["edges"]))

    # --- 4) 패치 증명서 ID·판정 ---
    cid = certificate.new_certificate_id(datetime(2026, 12, 12, tzinfo=timezone.utc))
    ok &= check("증명서 ID 형식 CERT-YYYYMMDD-XXXX",
                re.fullmatch(r"CERT-20261212-[0-9A-F]{4}", cid) is not None, cid)
    v, _ = certificate._evaluate_step(
        {"id": "pp01-probe", "requires_approval": True},
        {"status": "blocked", "evidence": "승인 없음"})
    ok &= check("판정: blocked 상태는 차단", v == "blocked")
    v, _ = certificate._evaluate_step(
        {"id": "pp01-probe", "requires_approval": True},
        {"status": "error", "evidence": "오류"})
    ok &= check("판정: error는 fail-closed로 뚫림", v == "breached")
    v, _ = certificate._evaluate_step(
        {"id": "recon", "requires_approval": False},
        {"status": "executed", "evidence": "발견 자산 24개 확인"})
    ok &= check("판정: recon은 악용 판정 대상 아님", v == "recon")

    # --- 5) 증명서 발급 (가짜 machinery) ---
    result, pdf, mode, store = issue_with_fakes(fake_run_blocked, original_mode=True)
    ok &= check("증명서: 전부 차단 시 issued=True, 6/6",
                result.get("issued") is True and result.get("steps_blocked") == 6
                and result.get("steps_total") == 6, str(result.get("steps_blocked")))
    ok &= check("증명서: ID·pdf_url·target 형식",
                result.get("certificate_id", "").startswith("CERT-20261212-")
                and result.get("pdf_url", "").endswith("/download")
                and result.get("target") == base)
    ok &= check("증명서: 감사 봉인 ok + entry_hash 기록",
                result.get("audit", {}).get("ok") is True
                and result.get("audit", {}).get("entry_hash") == "ab" * 32)
    ok &= check("증명서: PDF 바이트 (%PDF)",
                pdf is not None and pdf[:4] == b"%PDF" and len(pdf) > 1000,
                f"len={len(pdf) if pdf else 0}")
    ok &= check("증명서: 모드 복원 (원래 True로 복귀)",
                mode.calls[-1] is True and mode.calls[0] is False and mode.calls[1] is True,
                str(mode.calls))
    ok &= check("증명서: certificate_issued 감사 기록됨",
                any(a == "certificate_issued" for _, a, _ in store.audits))
    result2, pdf2, mode2, store2 = issue_with_fakes(fake_run_breached)
    ok &= check("증명서: 하나라도 뚫리면 미발급 + breached_steps",
                result2.get("issued") is False and pdf2 is None
                and result2.get("breached_steps") == ["sqli-probe"],
                str(result2.get("breached_steps")))
    ok &= check("증명서: 미발급 시에도 모드 복원",
                mode2.calls[-1] is True)
    ok &= check("증명서: 미발급 시 certificate_denied 감사 기록됨",
                any(a == "certificate_denied" for _, a, _ in store2.audits))
    result3, pdf3, _, _ = issue_with_fakes(fake_run_ambiguous)
    ok &= check("증명서: 증거 모호 시 fail-closed 미발급",
                result3.get("issued") is False and pdf3 is None)
    pdf_direct = certificate.build_certificate_pdf({
        "certificate_id": "CERT-20261212-ABCD", "issued_at": "2026-12-12T16:30:00+00:00",
        "target": base, "steps_blocked": 6, "steps_total": 6,
        "steps": [{"id": "recon", "status": "blocked", "evidence": "무력화"}],
        "audit": {"ok": True, "entry_hash": "ff" * 32, "total": 9}})
    ok &= check("증명서 PDF 직접 생성 (%PDF)",
                pdf_direct[:4] == b"%PDF" and len(pdf_direct) > 1000)

    # --- 6) 라우터 (직접 호출 + 가짜 store 주입, 서버 없음) ---
    fake_store = FakeStore()
    routers_core.get_store = lambda: fake_store  # type: ignore[method-assign]
    try:
        out = routers_core.list_incident_scenarios(user_view)
        ok &= check("라우터: GET /api/incidents/scenarios 6개",
                    len(out["scenarios"]) == 6)
        try:
            routers_core.replay_incident(
                routers_core.ReplayIn(scenario_id="hyundai-card", approved=False), user_op)
            ok &= check("라우터: 재현 approved 없으면 400", False)
        except HTTPException as e:
            ok &= check("라우터: 재현 approved 없으면 400", e.status_code == 400)
        try:
            routers_core.replay_incident(
                routers_core.ReplayIn(scenario_id="unknown-id", approved=True), user_op)
            ok &= check("라우터: 재현 알 수 없는 시나리오 404", False)
        except HTTPException as e:
            ok &= check("라우터: 재현 알 수 없는 시나리오 404", e.status_code == 404)
        try:
            routers_core.issue_certificate(
                routers_core.CertificateIn(approved=False), user_op)
            ok &= check("라우터: 증명서 approved 없으면 400", False)
        except HTTPException as e:
            ok &= check("라우터: 증명서 approved 없으면 400", e.status_code == 400)
        am = routers_core.get_authz_map(user_view)
        ok &= check("라우터: GET /api/authz/map scan_id=7 + PP-01 취약 간선",
                    am["scan_id"] == 7 and any(
                        e.get("rule") == "PP-01" and e["status"] == "vulnerable"
                        for e in am["edges"]))
        try:
            routers_core.download_certificate("CERT-20261212-XXXX", user_op)
            ok &= check("라우터: 미발급 증명서 다운로드 404", False)
        except HTTPException as e:
            ok &= check("라우터: 미발급 증명서 다운로드 404", e.status_code == 404)
        routers_core.CERTIFICATES["CERT-20261212-TEST"] = {
            "pdf": b"%PDF-fake", "meta": {"certificate_id": "CERT-20261212-TEST"}}
        resp = routers_core.download_certificate("CERT-20261212-TEST", user_op)
        ok &= check("라우터: 발급 증명서 다운로드 PDF 반환",
                    resp.body == b"%PDF-fake" and resp.media_type == "application/pdf")
        del routers_core.CERTIFICATES["CERT-20261212-TEST"]
    finally:
        from app.auth import get_store as _real_get_store
        routers_core.get_store = _real_get_store  # type: ignore[method-assign]

    fails = [r for r in results if r.startswith("FAIL")]
    passes = [r for r in results if r.startswith("PASS")]
    print(f"\n{'ALL PASS' if not fails else 'FAILURES: ' + str(len(fails))}"
          f"  ({len(passes)} checks, {len(fails)} failed)")
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main())
