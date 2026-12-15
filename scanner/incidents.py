"""사고 재현 모드 — 2026년 한국 금융 사고의 공격 경로를 목업 대상으로 재현한다.

- 사실 출처: FINAL_REPORT.md 23장(2026-12-12) + 25장(2026-12-12, artex-financial)
  + 31장(2026-12-13, samsung-securities)
  + hidden_files/trends-2026-12-12.md + trends-2026-12-13.md.
  문서에 있는 사실만 쓴다. 확인되지 않은 내용은 지어내지 않고 "확인 못 함"으로 표기한다.
- 재현 방법: 프로브 로직을 새로 만들지 않고 scanner/checks.py의 룰 함수
  (run_checks)를 그대로 재사용한다. 각 시나리오는 해당 사고의 통로와
  같은 계열의 PP 룰만 골라 실행한다.
- 매핑 근거:
  - hyundai-card: 통로가 "로그인 없는 가맹점별 적립률 조회 페이지"로 확인됨.
    PP-01(무인가·타인 조회) + PP-09(대량 조회)가 통로의 직접 대응이다.
  - kdb: 침해사고 신고서상 원인이 "인증·권한 제어 미흡"으로 확인됨.
    PP-01(타인 조회) + PP-03(무인증 API) + PP-10(관리자 경로)이 대응한다.
  - fsi: 48개사 약 130개 파일 유출 후 자금 탈취까지 확인되나, 침투 경로는
    미확인이다. PP-04(업로드) + PP-07(SSRF 피벗) + PP-02(과도한 응답)는
    "같은 계열의 경로가 우리 목업에 열려 있는지"를 보는 대리 재현이며,
    실제 침투 경로와 일치한다고 주장하지 않는다(mapping_note에 명시).
  - nhn-payco: NHN클라우드 테넌트 침해가 하위 서비스로 확산한 공급망형으로
    확인됨. 목업의 PP-07 + PP-04 재현은 대리 확인에 불과하고, 실제 클라우드
    테넌트 침해를 검증하지 못한다(클라우드 상관은 합성 로그 기준이라는
    기존 한계와 동일). 사실이 확인돼 포함한다.
  - artex-financial: ARTEX 에이전트 공격의 금융권 표적 사례. Sophos 보고
    (2026-10-09~11-11, 약 100개 조직 표적, 약 80% 금융권)와 CrowdStrike
    보고(2026-12-10, 중국 연계 VAPOR PANDA가 10월부터 ARTEX 사용, 약 290개
    조직·약 60개국 표적, 단일 운영자 약 200개 프롬프트)가 근거다. 확인된
    기법 중 time-based blind SQLi(PP-06), 대량 프로브(PP-09), 설정파일·Git
    기록 비밀정보 탈취(PP-11)만 매핑한다. xp_cmdshell·MySQL UDF·SSRF 내부
    포트 매핑·세션 서명 키 위조는 목업에 같은 경로가 없어 재현하지
    못한다(mapping_note에 명시). AI 에이전트 공격 자체를 재현하는 것이
    아니라, 그 공격이 노린 대표 취약 유형이 목업에 열려 있는지를 보는
    대리 재현이다.
  - samsung-securities: 통로가 "홈페이지 고객의 소리(VOC) 시스템 비인가
    접근"으로 확인됨(2026-11-21 접근, 2026-12-13 발표). 고객 첨부파일 일부
    탈취, 임직원 포함 1만3,895명 유출. 계좌 비밀번호는 100명 미만에서
    유출됐으나 항목별 출처(첨부파일에서 나왔는지)는 회사가 밝히지 않아
    확인 못 함. PP-01(무인가·타인 조회) + PP-09(대량 조회)가 통로의 직접
    대응이다. 실제 VOC 시스템의 기술적 침투 경로는 미공개라, 목업의
    PP-01·PP-09 재현은 대리 확인이다(mapping_note에 명시).
  - 제외: 한국예탁결제원 — 규모·침투 경로 모두 미확인이라 시나리오로 만들지
    않는다. 줌펀드/페이허브/이나인페이 자금 탈취 3건은 통로가 확인되지 않아
    시나리오로 만들지 않는다.
- 대상은 로컬 목업만(validate_base_url 강제). 실금융망·제3자 시스템 절대 금지.
"""
from __future__ import annotations

from .checks import run_checks
from .config import validate_base_url
from .profile import resolve_profile

# PP 룰 표시 이름 (scanner/checks.py의 title과 동일하게 유지한다).
RULE_NAMES = {
    "PP-01": "IDOR/BOLA: 타인 고객 조회",
    "PP-02": "과도한 데이터 응답",
    "PP-03": "인증 없는 API 노출",
    "PP-04": "파일 업로드 무검증",
    "PP-06": "SQL 인젝션 입력 검증 누락",
    "PP-07": "SSRF 가능 파라미터",
    "PP-09": "대량 조회 허용 (페이지네이션 없음)",
    "PP-10": "관리자 경로 외부 노출",
    "PP-11": "하드코딩 비밀정보 노출",
}

SCENARIOS: dict[str, dict] = {
    "hyundai-card": {
        "scenario_id": "hyundai-card",
        "incident_name": "현대카드 가맹점주 정보 유출",
        "incident_date": "2026-12-08",
        "summary": (
            "가맹점별 적립률 조회 페이지(로그인 없이 이용 가능)를 통해 가맹점주 정보 "
            "약 80만 건 유출. 성명·휴대전화·자택 전화번호·주소·이메일·암호화된 계좌번호. "
            "주민등록번호·카드 결제정보 유출 없음."
        ),
        "mapped_rules": ["PP-01", "PP-09"],
        "mapping_note": (
            "통로(로그인 없는 조회 페이지)가 확인된 사고라, 무인가 조회(PP-01)와 "
            "대량 조회(PP-09)가 통로의 직접 대응이다."
        ),
    },
    "kdb": {
        "scenario_id": "kdb",
        "incident_name": "한국산업은행 가입자 정보 유출",
        "incident_date": "2026-12-03",
        "summary": (
            "퇴직연금·뱅킹 시스템 가입자 216명 유출. 주민등록번호·계좌번호·휴대전화·"
            "이메일·퇴직연금 계약번호·계약일자·집/직장 주소. 침해사고 신고서상 원인: "
            "인증·권한 제어 미흡."
        ),
        "second_wave_note": (
            "2차 파동 별도 확인: 2026-12-03 21:40~12-04 01:06, 1차(10:41~17:20)와 "
            "별개의 공격. 17개국·394개 IP에서 접근. 유출 216명 확정(잠정→확정), "
            "주민등록번호·계좌번호 포함 13개 항목 유출. 금감원·금융위·금융보안원 "
            "합동조사 12-05~09, 현장점검 진행 중. 금전 피해는 아직 없음. "
            "출처: https://www.alphabiz.co.kr/news/articleView.html?idxno=202956 / "
            "https://www.alphabiz.co.kr/news/articleView.html?idxno=202697"
        ),
        "mapped_rules": ["PP-01", "PP-03", "PP-10"],
        "mapping_note": (
            "신고서상 원인(인증·권한 제어 미흡)이 확인된 사고라, 타인 조회(PP-01)·"
            "무인증 API(PP-03)·관리자 경로 노출(PP-10)이 원인에 대응한다."
        ),
    },
    "fsi": {
        "scenario_id": "fsi",
        "incident_name": "금융보안원 파일 유출 후 자금 탈취",
        "incident_date": "2026-11",
        "summary": (
            "11월 중순 48개사 관련 파일 약 130개 유출 후 자금 탈취로 확산. "
            "침투 경로·정확한 일자는 확인 못 함."
        ),
        "mapped_rules": ["PP-04", "PP-07", "PP-02"],
        "mapping_note": (
            "침투 경로 미확인 사고다. PP-04·PP-07·PP-02 재현은 같은 계열의 경로가 "
            "우리 목업에 열려 있는지를 보는 대리 확인이며, 실제 침투 경로와 "
            "일치한다고 주장하지 않는다."
        ),
    },
    "nhn-payco": {
        "scenario_id": "nhn-payco",
        "incident_name": "NHN페이코 공급망형 유출",
        "incident_date": "2026-12-05",
        "summary": (
            "NHN클라우드 해킹 여파로 클라우드 테넌트 침해가 하위 서비스로 확산. "
            "개인회원 약 570만 명, 가맹점회원 약 36만 명."
        ),
        "mapped_rules": ["PP-07", "PP-04"],
        "mapping_note": (
            "공급망형(클라우드 테넌트 침해 확산) 사고라, 목업의 PP-07·PP-04 재현은 "
            "대리 확인에 불과하고 실제 테넌트 침해를 검증하지 못한다. 클라우드 "
            "상관은 합성 로그 기준이라는 기존 한계와 동일하다."
        ),
    },
    "artex-financial": {
        "scenario_id": "artex-financial",
        "incident_name": "ARTEX 에이전트 공격의 금융권 표적",
        "incident_date": "2026-10-09~2026-11-11",
        "summary": (
            "Sophos 보고: 2026-10-09~11-11 기간 약 100개 조직 표적, 약 80%가 "
            "금융권(결제·전자지갑·디지털자산, 동남아 중심). 기법: time-based blind "
            "SQLi, xp_cmdshell, MySQL UDF, SSRF 내부 포트 매핑, 설정파일·Git 기록에서 "
            "비밀정보 탈취, 세션 서명 키 위조. CrowdStrike 보고(2026-12-10): 중국 "
            "연계 VAPOR PANDA가 10월부터 ARTEX 사용, 약 290개 조직·약 60개국 표적, "
            "단일 운영자 약 200개 프롬프트로 운용."
        ),
        "mapped_rules": ["PP-06", "PP-09", "PP-11"],
        "mapping_note": (
            "AI 에이전트 공격이 노린 대표 취약 유형 중 목업에서 재현 가능한 "
            "SQLi(PP-06)·대량 프로브(PP-09)·하드코드 비밀정보(PP-11)만 매핑한다. "
            "xp_cmdshell·MySQL UDF·SSRF 내부 포트 매핑·세션 서명 키 위조는 목업에 "
            "같은 경로가 없어 재현하지 못한다. 에이전트 공격 자체가 아니라 그 "
            "공격이 노린 취약 유형이 우리 목업에 열려 있는지를 보는 대리 재현이다."
        ),
    },
    "samsung-securities": {
        "scenario_id": "samsung-securities",
        "incident_name": "삼성증권 VOC 시스템 비인가 접근",
        "incident_date": "2026-11-21",
        "summary": (
            "홈페이지 고객의 소리(VOC) 시스템에 외부 비인가자가 접근해 고객 "
            "첨부파일 일부 탈취. 임직원 포함 1만3,895명 유출. 이름·연락처·"
            "계좌번호·HTS 아이디·주민등록번호·여권번호·거래내역·잔고, 계좌 "
            "비밀번호는 100명 미만. 2026-12-13 발표."
        ),
        "mapped_rules": ["PP-01", "PP-09"],
        "mapping_note": (
            "통로(VOC 시스템 비인가 접근)가 확인된 사고라, 무인가 조회(PP-01)와 "
            "대량 조회(PP-09)가 통로의 직접 대응이다. 다만 정확한 기술적 침투 "
            "경로는 미공개이고, 계좌 비밀번호가 첨부파일에서 나왔는지는 회사 측이 "
            "항목별 출처를 밝히지 않아 확인 못 함. 목업 재현은 실제 VOC 시스템 "
            "침투 경로와 일치한다고 주장하지 않는 대리 확인이다."
        ),
    },
}


def list_scenarios() -> list[dict]:
    """시나리오 목록 (공개 필드만)."""
    out = []
    for s in SCENARIOS.values():
        item = {
            "scenario_id": s["scenario_id"],
            "incident_name": s["incident_name"],
            "incident_date": s["incident_date"],
            "summary": s["summary"],
            "mapped_rules": list(s["mapped_rules"]),
        }
        if s.get("second_wave_note"):
            item["second_wave_note"] = s["second_wave_note"]
        out.append(item)
    return out


def get_scenario(scenario_id: str) -> dict | None:
    return SCENARIOS.get(scenario_id)


def _step_status(finding: dict | None) -> tuple[str, str]:
    """finding을 재현 단계 상태로 바꾼다.

    vulnerable=True -> "vulnerable", status "판정 불가" -> "undetermined",
    그 외 -> "ok". finding 자체가 없으면 "undetermined"(증거 없음).
    """
    if finding is None:
        return "undetermined", "점검 결과 없음 — 판정 불가"
    if finding.get("vulnerable"):
        return "vulnerable", str(finding.get("evidence", ""))
    if finding.get("status") == "판정 불가":
        return "undetermined", str(finding.get("evidence", ""))
    return "ok", str(finding.get("evidence", ""))


def replay_scenario(scenario_id: str, base_url: str,
                    runner=None, profile=None) -> dict:
    """해당 사고의 공격 경로를 목업 대상으로 재현한다.

    runner: 기본값은 타겟 프로파일로 실행하는 scanner/checks.run_checks.
    테스트에서는 가짜 findings를 돌려주는 callable을 주입할 수 있다
    (서버 없이 단위 확인용, runner(base_url) 계약 유지).
    profile: 타겟 프로파일. 없으면 기본 프로파일에 주소만 교체한다.
    """
    scenario = SCENARIOS.get(scenario_id)
    if scenario is None:
        raise ValueError(f"알 수 없는 시나리오: {scenario_id}")
    base = validate_base_url(base_url)
    if runner is not None:
        findings = runner(base)
    else:
        findings = run_checks(resolve_profile(profile, base_url=base))
    by_rule = {f.get("rule"): f for f in findings}
    steps = []
    for rule in scenario["mapped_rules"]:
        status, evidence = _step_status(by_rule.get(rule))
        steps.append({
            "rule": rule,
            "name": RULE_NAMES.get(rule, rule),
            "status": status,
            "evidence": evidence,
        })
    reproduced = any(s["status"] == "vulnerable" for s in steps)
    incident = {
        "name": scenario["incident_name"],
        "date": scenario["incident_date"],
        "summary": scenario["summary"],
    }
    if scenario.get("second_wave_note"):
        incident["second_wave_note"] = scenario["second_wave_note"]
    return {
        "scenario_id": scenario["scenario_id"],
        "incident": incident,
        "mapping_note": scenario["mapping_note"],
        "target": base,
        "steps": steps,
        "verdict": "reproduced" if reproduced else "blocked",
        "verdict_ko": ("우리 환경에서도 재현됩니다" if reproduced
                       else "우리 환경에서는 차단됩니다"),
    }
