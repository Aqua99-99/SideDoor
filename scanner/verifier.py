"""독립 검증자(independent verifier) — 보고 전 발견 재검증.

동기: cloudflare/security-audit-skill(MIT)의 "두 번째 에이전트가 모든
후보를 반박 시도한다"는 패턴을 SideDoor에 맞게 경량화한 것이다. LLM은
없다. 대신 스캔 발견(PP-01~PP-11)마다 보고 전에 같은 룰을 재실행(재점검
재요청)해 1차 결과와 대조하고, 각 발견에 검증 결과(verified / refuted /
undetermined + 근거)를 기록한다. 오탐이면 보고 전에 걸러내는 것이 목적이다.

설계 원칙:
- 검증은 `scanner/checks.run_checks`를 그대로 재사용한다. 새 프로브 로직을
  만들지 않는다. 재실행은 같은 대상·같은 룰로 한 번 더 요청하는 것이다.
- 검증 실패가 스캔을 망가뜨리지 않는다. 재점검에서 예외가 나면 해당 발견은
  "undetermined"(재점검 실패)로 기록하고 스캔은 그대로 반환한다.
- 상태 판정:
  - verified: 1차와 재점검 결과가 일치한다(취약↔취약, 양호↔양호).
  - refuted: 1차와 재점검 결과가 다르다(1차 취약인데 재점검에서 재현 안 됨,
    또는 그 반대). 오탐 가능성을 뜻한다.
  - undetermined: 재점검에서 해당 룰 결과가 없거나 "판정 불가"이거나
    재점검 자체가 실패했다.
- `verify_findings`는 재점검을 한 번만 실행하고 모든 발견에 대조한다
  (발견마다 run_checks를 다시 돌리면 스캔 시간만 늘어난다). `verify_finding`
  (단수)은 발견 한 개만 재검증할 때 쓴다 — 내부적으로도 같은 재점검
  결과를 재사용하므로, 단건 호출은 테스트·수동 확인용이다.
- 대상은 로컬 목업만(validate는 run_checks 경유로 강제된다). 실금융망·
  제3자 시스템 절대 금지. 합성 로그·시뮬레이션 한계 문구는 그대로 유지한다.
- 재점검은 1차 스캔과 같은 타겟 프로파일로 실행한다(profile 인자).
  profile이 없으면 기본 프로파일에 base_url만 교체한다.
"""
from __future__ import annotations

from datetime import datetime, timezone

from .checks import run_checks
from .profile import resolve_profile

METHOD = "independent re-run (재점검 재실행, LLM 없음·휴리스틱)"

VERIFIED = "verified"
REFUTED = "refuted"
UNDETERMINED = "undetermined"


def _recheck(base_url: str, runner=None, profile=None) -> dict[str, dict]:
    """재점검 1회 실행 → 룰별 finding dict.

    runner 주입 시 기존 계약대로 runner(base_url)를 호출한다(테스트용).
    기본 경로는 1차 스캔과 같은 프로파일로 run_checks를 실행한다.
    """
    if runner is not None:
        findings = runner(base_url)
    else:
        findings = run_checks(resolve_profile(profile, base_url=base_url))
    return {f.get("rule"): f for f in findings}


def _verdict_for(finding: dict, rechecked: dict | None) -> dict:
    """1차 finding과 재점검 결과를 대조해 검증 기록을 만든다."""
    rule = str(finding.get("rule") or "")
    first_vuln = bool(finding.get("vulnerable"))
    if rechecked is None:
        return {"status": UNDETERMINED,
                "basis": f"{rule} 재점검 실패 — 판정 불가",
                "method": METHOD, "rule": rule}
    second = rechecked.get(rule)
    if second is None:
        return {"status": UNDETERMINED,
                "basis": f"{rule} 재점검 결과 없음 — 판정 불가",
                "method": METHOD, "rule": rule}
    if second.get("status") == "판정 불가":
        return {"status": UNDETERMINED,
                "basis": f"{rule} 재점검 판정 불가 — {second.get('evidence', '')}",
                "method": METHOD, "rule": rule}
    second_vuln = bool(second.get("vulnerable"))
    if first_vuln == second_vuln:
        if first_vuln:
            basis = f"{rule} 재점검에서도 취약 확인 — {second.get('evidence', '')}"
        else:
            basis = f"{rule} 재점검에서도 취약 아님 확인"
        return {"status": VERIFIED, "basis": basis,
                "method": METHOD, "rule": rule}
    if first_vuln and not second_vuln:
        return {"status": REFUTED,
                "basis": f"{rule} 1차 취약이나 재점검에서 재현 안 됨 — 오탐 가능",
                "method": METHOD, "rule": rule}
    return {"status": REFUTED,
            "basis": f"{rule} 1차 양호이나 재점검에서 취약 확인 — 1차 결과와 불일치",
            "method": METHOD, "rule": rule}


def verify_finding(base_url: str, finding: dict, runner=None, profile=None) -> dict:
    """발견 한 개를 재검증한다. 원본을 바꾸지 않고 검증 기록을 더한 복사본을
    돌려준다. runner: 테스트용 가짜 run_checks(callable)."""
    try:
        rechecked = _recheck(base_url, runner, profile)
    except Exception as e:  # noqa: BLE001 — 재점검 실패는 undetermined로 기록
        rechecked = None
        err = f"{type(e).__name__}: {e}"
    else:
        err = ""
    out = dict(finding)
    record = _verdict_for(finding, rechecked)
    if err:
        record["basis"] = f"{finding.get('rule', '')} 재점검 실패({err}) — 판정 불가"
    record["rechecked_at"] = datetime.now(timezone.utc).isoformat()
    out["verification"] = record
    return out


def verify_findings(base_url: str, findings: list[dict],
                    runner=None, profile=None) -> list[dict]:
    """발견 목록 전체를 재검증한다. 재점검은 한 번만 실행한다.

    입력 목록을 바꾸지 않고, 각 finding 복사본에 "verification" 필드를
    더한 새 목록을 돌려준다.
    """
    try:
        rechecked = _recheck(base_url, runner, profile)
    except Exception as e:  # noqa: BLE001 — 재점검 실패 시 전부 undetermined
        err = f"{type(e).__name__}: {e}"
        out = []
        for f in findings:
            copy = dict(f)
            copy["verification"] = {
                "status": UNDETERMINED,
                "basis": (f"{f.get('rule', '')} 재점검 실패({err}) — 판정 불가"),
                "method": METHOD,
                "rule": str(f.get("rule") or ""),
                "rechecked_at": datetime.now(timezone.utc).isoformat(),
            }
            out.append(copy)
        return out
    out = []
    for f in findings:
        copy = dict(f)
        record = _verdict_for(f, rechecked)
        record["rechecked_at"] = datetime.now(timezone.utc).isoformat()
        copy["verification"] = record
        out.append(copy)
    return out


def summarize_verification(findings: list[dict]) -> dict:
    """검증 상태별 건수 요약."""
    counts = {VERIFIED: 0, REFUTED: 0, UNDETERMINED: 0, "unverified": 0}
    for f in findings:
        v = f.get("verification") or {}
        status = str(v.get("status") or "unverified")
        counts[status] = counts.get(status, 0) + 1
    return {
        "total": len(findings),
        "verified": counts[VERIFIED],
        "refuted": counts[REFUTED],
        "undetermined": counts[UNDETERMINED],
        "unverified": counts["unverified"],
        "method": METHOD,
    }
