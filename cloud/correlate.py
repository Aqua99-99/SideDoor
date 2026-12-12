"""클라우드 로그 상관 — 합성 CloudTrail/GuardDuty를 PP 점검 결과와 연결한다.

상관 규칙 (결정적, 합성 데이터 기준):
- GuardDuty InstanceCredentialExfiltration → PP-07 (SSRF 피벗으로 내부
  메타데이터에 닿은 경로) + PP-01 (타인 조회로 자격정보성 데이터 접근)
- GuardDuty MaliciousIPCaller 단독 → PP-10 (관리자 경로 노출)
- CloudTrail ConsoleLogin 실패(AccessDenied) 단독 → PP-10 (관리자 경로 노출)
  (C-03: 예전 docstring은 두 조건을 결합 조건처럼 적었으나, 코드는 각각
  단독으로 PP-10을 만든다. 결합 조건이 아니라 단독 조건이다.)
- CloudTrail 외부 IP GetObject(/api/public) → PP-03 (무인증 API 노출)
- CloudTrail 외부 IP GetObject(타인 loans/75) → PP-01 (IDOR/BOLA)
- CloudTrail 외부 IP PutObject(업로드) → PP-04 (업로드 무검증)
- CloudTrail 외부 IP GetObject(api/fetch) → PP-07 (SSRF)

실제 AWS 계정·실제 로그가 아니라 합성 로그 기준 상관이며, 그 사실을
결과에 명시한다.

중복 처리 (C-01): 서로 다른 이벤트가 (rule, source, reason)이 완전히 같은
상관 행을 만들면 하나로 합치고 occurrences에 건수를 남긴다. count는
distinct 건수다. 취약 모드 기준 distinct 8건(합치기 전 10건에서
PP-01 CloudTrail GetObject 2건, PP-10 ConsoleLogin 실패 2건이 각각 1건으로
합쳐짐). 패치 모드에서는 0건이다.
"""
from __future__ import annotations

import re

OFFICE_IP = "198.51.100.20"  # 합성 사무실 IP (TEST-NET-2 문서용 대역)

RULE_TITLES = {
    "PP-01": "IDOR/BOLA: 타인 고객 조회",
    "PP-03": "인증 없는 API 노출",
    "PP-04": "파일 업로드 무검증",
    "PP-07": "SSRF 가능 파라미터",
    "PP-10": "관리자 경로 외부 노출",
}


def correlate(findings: list[dict], events: list[dict],
              gd_findings: list[dict]) -> dict:
    """PP findings + CloudTrail 이벤트 + GuardDuty finding을 연관짓는다."""
    vuln_rules = {f["rule"] for f in findings if f.get("vulnerable")}
    correlations: list[dict] = []
    # C-01: (rule, source, reason) 기준 중복 제거. 같은 행을 만드는 이벤트가
    # 여러 개면 occurrences만 늘리고 행은 1개로 합친다.
    _seen: dict[tuple[str, str, str], dict] = {}

    def add(rule: str, system: str, source: str, reason: str):
        if rule not in vuln_rules:
            return
        key = (rule, source, reason)
        if key in _seen:
            _seen[key]["occurrences"] += 1
            return
        rec = {
            "rule": rule,
            "title": RULE_TITLES.get(rule, rule),
            "system": system,
            "source": source,
            "reason": reason,
            "occurrences": 1,
        }
        _seen[key] = rec
        correlations.append(rec)

    for e in events:
        ip = e.get("sourceIPAddress", "")
        name = e.get("eventName", "")
        res = ""
        try:
            res = e["resources"][0].get("ARN", "")
        except Exception:
            res = ""
        if ip == OFFICE_IP:
            continue  # 사무실 IP 정상 트래픽은 상관 대상에서 제외
        if name == "GetObject" and "/api/public/" in res:
            add("PP-03", "recruiter", f"CloudTrail {name} ({ip})",
                "외부 IP에서 무인증 공개 API로 고객 데이터 조회")
        # C-06: 부분 문자열 매칭("loans/75" in res)은 loans/750 같은 다른
        # 리소스에도 매칭된다. 숫자 경계(?![0-9])를 둔 정규식으로 바꾼다.
        if name == "GetObject" and re.search(r"loans/75(?![0-9])", res):
            add("PP-01", "recruiter", f"CloudTrail {name} ({ip})",
                "외부 IP에서 타인 고객(75번) 데이터 조회")
        if name == "PutObject" and "upload" in res:
            add("PP-04", "recruiter", f"CloudTrail {name} ({ip})",
                "외부 IP에서 업로드 API로 파일 업로드")
        if name == "GetObject" and "api/fetch" in res:
            add("PP-07", "recruiter", f"CloudTrail {name} ({ip})",
                "외부 IP에서 fetch API로 내부 메타데이터 접근 시도")
        if name == "ConsoleLogin" and e.get("errorCode") == "AccessDenied":
            add("PP-10", "recruiter", f"CloudTrail {name} ({ip})",
                "외부 IP에서 관리자 로그인 반복 실패 — 관리 경로 외부 노출 징후")

    for g in gd_findings:
        gtype = g.get("type", "")
        system = g.get("system", "recruiter")
        # C-04: CloudTrail 루프와 같은 사무실 IP 제외를 GuardDuty에도 적용한다.
        # finding의 remoteIpDetails가 사무실 IP면 정상 트래픽으로 보고 제외한다.
        gd_ip = ""
        try:
            gd_ip = (g["service"]["action"]["awsApiCallAction"]
                     ["remoteIpDetails"]["ipAddressV4"])
        except (KeyError, TypeError):
            gd_ip = ""
        if gd_ip == OFFICE_IP:
            continue  # 사무실 IP 정상 트래픽은 상관 대상에서 제외
        if "InstanceCredentialExfiltration" in gtype:
            add("PP-07", system, f"GuardDuty {g['id']}",
                "내부 메타데이터 접근 시도 — SSRF 피벗 경로와 일치")
            add("PP-01", system, f"GuardDuty {g['id']}",
                "자격정보성 데이터 접근 — 타인 조회 경로와 일치")
        if "MaliciousIPCaller" in gtype:
            add("PP-10", system, f"GuardDuty {g['id']}",
                "외부 악성 IP의 관리자 접근 시도 — 관리 경로 노출과 일치")
        # RootCredentialUsage는 PP-04(파일 업로드)와 무관하다. 루트 자격증명
        # 오용을 다루는 PP 룰이 없으므로 상관 대상에서 제외한다 (C-02 정정).
        # 이전에는 finding title("업로드 발생")을 따라 PP-04에 잘못 연결했다.

    return {
        "synthetic": True,
        "events": len(events),
        "guardduty_findings": len(gd_findings),
        "correlations": correlations,
        "count": len(correlations),
        "note": "합성 CloudTrail/GuardDuty 로그 기준 상관이다. 실제 AWS 계정·실제 로그가 아니다.",
    }
