"""SARIF 2.1.0 증거 내보내기 — 점검 결과(findings)를 SARIF JSON으로 변환한다 (P2).

용도: 은행·검사 제출용 증적을 표준 형식으로 내보낸다. GitHub 코드 스캐닝,
DefectDojo 등 SARIF를 읽는 도구가 SideDoor 점검 결과를 그대로 받아
표시·추적할 수 있게 한다. Trivy도 같은 방식으로 JSON·SARIF 내보내기를
제공한다 (docs/TRENDS.md §1.2 (4) 참조).

설계 결정 (SARIF 2.1.0, OASIS 표준):
- `$schema`는 GitHub 문서가 인용하는 표준 스키마 URL을 쓴다.
- `runs[].tool.driver`에 룰(`rules[]`)을 선언하고, `results[]`가 `ruleId`로
  참조한다. `ruleId`는 PP-01~PP-11을 그대로 쓴다 (실행 간 안정적이어야
  GitHub 코드 스캐닝이 중복 경보를 합칠 수 있다).
- 심각도 매핑 (SideDoor 판단 — SARIF는 error/warning/note 3단계뿐이다):
  심각 → error, 높음 → error, 보통 → warning, 낮음 → note.
  SARIF `security-severity`(0.0~10.0 문자열)는 심각 9.0 / 높음 7.0 /
  보통 5.0 / 낮음 3.0으로 둬서 Security 탭의 Critical/High/Medium/Low
  구분을 살린다.
- `kind`: 취약이면 "fail", 양호이면 "pass"(level "none"), "판정 불가"
  상태면 "review"(level "note")로 분리한다. 요청 실패·5xx를 "양호"로
  속이지 않는다는 E4 판정 분리 정책을 SARIF에도 그대로 적용한다.
- `locations`는 실행 중인 서비스의 엔드포인트 URI다. 소스 파일·행 번호가
  있는 정적 분석이 아니라 동적 점검(DAST)이라 `region`은 넣지 않는다.
  URI는 evidence에서 추출한 첫 번째 `/경로` + 대상 base_url로 만든다.
- `partialFingerprints`는 `ruleId + URI`의 SHA-256이라, 같은 룰·같은
  엔드포인트의 결과는 실행이 달라져도 같은 지문으로 합쳐진다.
- evidence는 있는 그대로 옮긴다. PP-11 evidence에는 패턴 이름과 파일명만
  있고 비밀정보 값 자체가 없어서 (scanner/checks.py), SARIF에도 값이
  들어가지 않는다.

찾은 finding dict 형태는 scanner/report.py·scanner/eval_export.py와 같다:
rule / title / severity(심각·높음·보통·낮음) / vulnerable(bool) /
status(취약·양호·판정 불가) / evidence / detail / score(선택) /
system(멀티 시스템 합산 시 선택). 키가 빠져 있어도 기본값으로 견딘다.

배선: 이 모듈은 순수 변환만 한다. `/api/export?format=sarif` 배선은
app/main.py에서 한다 (코디네이터 통합 시 — FINAL_REPORT 24장 참조).
원클릭 증적 패키지(백엔드 파트)는 이 모듈의 build_sarif를 import해 쓴다.

계약 (백엔드 파트와 합의):
    build_sarif(findings: list[dict], metadata: dict | None = None) -> dict
metadata 키: base_url(대상 URL, locations URI 기준), ruleset_version
(기본값은 현재 룰셋 PP-3.2), tool_name(기본값 "SideDoor").
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone

try:
    from .config import RULESET_VERSION
except Exception:  # pragma: no cover - app 설정 없이 단독 import되는 경우
    RULESET_VERSION = "PP-3.2"

SARIF_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/"
    "Schemata/sarif-schema-2.1.0.json"
)
SARIF_VERSION = "2.1.0"
TOOL_NAME = "SideDoor"

# 심각도(한국어 라벨) → SARIF level. SARIF는 error/warning/note 3단계뿐이라
# 심각·높음은 둘 다 error로 묶고 security-severity로 구분한다.
LEVEL_MAP: dict[str, str] = {
    "심각": "error",
    "높음": "error",
    "보통": "warning",
    "낮음": "note",
}

# SARIF security-severity (0.0~10.0 문자열). GitHub 코드 스캐닝이 이 값으로
# Security 탭의 Critical/High/Medium/Low 라벨을 매긴다.
SECURITY_SEVERITY: dict[str, str] = {
    "심각": "9.0",
    "높음": "7.0",
    "보통": "5.0",
    "낮음": "3.0",
}

# 룰 기본 제목 (finding에 title이 없을 때의 폴백 — scanner/checks.py와 동일).
RULE_TITLES: dict[str, str] = {
    "PP-01": "IDOR/BOLA: 타인 고객 조회",
    "PP-02": "과도한 데이터 응답",
    "PP-03": "인증 없는 API 노출",
    "PP-04": "파일 업로드 무검증",
    "PP-05": "디버그 경로 노출",
    "PP-06": "SQL 인젝션 입력 검증 누락",
    "PP-07": "SSRF 가능 파라미터",
    "PP-08": "보안 헤더 누락",
    "PP-09": "대량 조회 허용 (페이지네이션 없음)",
    "PP-10": "관리자 경로 외부 노출",
    "PP-11": "하드코딩 비밀정보 노출",
}

# 룰 설명 (finding에 detail이 없을 때의 폴백).
RULE_DESCRIPTIONS: dict[str, str] = {
    "PP-01": "타인 고객 데이터가 반환되면 인가 누락. 403이면 양호.",
    "PP-02": "화면 표시 필드 외 민감 필드 노출 여부.",
    "PP-03": "토큰 없이 200이면 취약. 401이면 양호.",
    "PP-04": ".html 업로드를 그대로 받으면 취약. 415로 거부하면 양호.",
    "PP-05": "200이면 취약. 404면 양호.",
    "PP-06": "주입 문자열 결과가 베이스라인보다 많으면 취약.",
    "PP-07": "내부 주소 fetch가 200이면 취약. 400으로 차단하면 양호.",
    "PP-08": "보안 헤더 누락 시 취약 (낮음).",
    "PP-09": "20건 초과 반환 시 취약. 패치 후 상한 20건.",
    "PP-10": "토큰 없이 200이면 취약. 401이면 양호.",
    "PP-11": "정적 파일에 하드코딩 비밀정보 패턴이 있으면 취약. 값은 기록하지 않음.",
}

_PATH_RE = re.compile(r"/[A-Za-z0-9_\-./?=&%]+")

# PP-01~PP-11 정렬용 순서. 모르는 룰(CU-* 커스텀 룰 등)은 뒤에 둔다.
_RULE_ORDER = {f"PP-{i:02d}": i for i in range(1, 12)}


def _rule_sort_key(rule_id: str) -> tuple[int, str]:
    return (_RULE_ORDER.get(rule_id, 99), rule_id)


def _severity_of(finding: dict) -> str:
    """finding의 심각도 라벨. 없거나 모르는 값이면 '보통'으로 둔다."""
    sev = str(finding.get("severity") or "").strip()
    return sev if sev in LEVEL_MAP else "보통"


def _level_of(finding: dict) -> str:
    return LEVEL_MAP[_severity_of(finding)]


def _is_indeterminate(finding: dict) -> bool:
    return str(finding.get("status") or "").strip() == "판정 불가"


def _kind_of(finding: dict) -> str:
    """SARIF result kind: 취약 fail / 양호 pass / 판정 불가 review."""
    if _is_indeterminate(finding):
        return "review"
    return "fail" if finding.get("vulnerable") else "pass"


def _result_level(finding: dict) -> str:
    """SARIF result level. pass는 'none', 판정 불가는 'note'다."""
    if _is_indeterminate(finding):
        return "note"
    if not finding.get("vulnerable"):
        return "none"
    return _level_of(finding)


def _extract_path(evidence: str) -> str | None:
    """evidence에서 첫 번째 /경로를 뽑는다. 없으면 None."""
    if not evidence:
        return None
    m = _PATH_RE.search(evidence)
    if not m:
        return None
    # 끝의 문장 부호·따옴표는 경로가 아니다.
    return m.group(0).rstrip(".,)\"'")


def _location_uri(finding: dict, base_url: str | None) -> str:
    """result locations용 URI: base_url + evidence의 첫 경로."""
    path = _extract_path(str(finding.get("evidence") or ""))
    base = (base_url or "").rstrip("/")
    if path and base:
        return base + path
    if path:
        return path
    if base:
        return base
    return "target"


def _fingerprint(rule_id: str, uri: str) -> str:
    """실행 간 안정적인 결과 지문: ruleId + URI의 SHA-256."""
    return hashlib.sha256(f"{rule_id}|{uri}".encode()).hexdigest()


def _rule_descriptor(rule_id: str, findings_for_rule: list[dict]) -> dict:
    """tool.driver.rules용 reportingDescriptor 한 개."""
    first = findings_for_rule[0] if findings_for_rule else {}
    title = str(first.get("title") or RULE_TITLES.get(rule_id, rule_id))
    detail = str(first.get("detail") or RULE_DESCRIPTIONS.get(rule_id, ""))
    severity = _severity_of(first) if first else "보통"
    rule: dict = {
        "id": rule_id,
        "name": title,
        "shortDescription": {"text": f"[{rule_id}] {title}"},
        "defaultConfiguration": {"level": LEVEL_MAP[severity]},
        "properties": {
            "severity": severity,
            "security-severity": SECURITY_SEVERITY[severity],
            "tags": ["security", "sidedoor"],
        },
    }
    if detail:
        rule["fullDescription"] = {"text": detail}
        rule["help"] = {"text": detail}
    return rule


def _result(finding: dict, base_url: str | None) -> dict:
    """finding 한 개 → SARIF result 한 개."""
    rule_id = str(finding.get("rule") or "PP-00")
    title = str(finding.get("title") or RULE_TITLES.get(rule_id, rule_id))
    status = str(finding.get("status") or ("취약" if finding.get("vulnerable") else "양호"))
    evidence = str(finding.get("evidence") or "")
    severity = _severity_of(finding)
    uri = _location_uri(finding, base_url)
    message = f"[{rule_id}] {title}: {status}"
    if evidence:
        message += f" — {evidence}"
    result: dict = {
        "ruleId": rule_id,
        "kind": _kind_of(finding),
        "level": _result_level(finding),
        "message": {"text": message},
        "locations": [
            {"physicalLocation": {"artifactLocation": {"uri": uri}}}
        ],
        "partialFingerprints": {"sidedoor-v1": _fingerprint(rule_id, uri)},
        "properties": {
            "severity": severity,
            "status": status,
            "vulnerable": bool(finding.get("vulnerable")),
            "score": finding.get("score", 0),
        },
    }
    system = finding.get("system")
    if system:
        result["properties"]["system"] = str(system)
    verification = finding.get("verification")
    if isinstance(verification, dict) and verification.get("status"):
        result["properties"]["verification_status"] = str(verification["status"])
        if verification.get("basis"):
            result["properties"]["verification_basis"] = str(verification["basis"])
        if verification.get("method"):
            result["properties"]["verification_method"] = str(verification["method"])
    return result


def build_sarif(findings: list[dict], metadata: dict | None = None) -> dict:
    """점검 결과(findings)를 SARIF 2.1.0 dict로 변환한다.

    findings: scanner/report.py가 쓰는 finding dict 목록. 키가 빠져 있어도
    기본값으로 견딘다 (rule 없으면 "PP-00", title 없으면 룰 기본 제목,
    severity 없으면 "보통", evidence 없으면 빈 문자열).
    metadata: base_url(대상 URL), ruleset_version(기본값 현재 룰셋),
    tool_name(기본값 "SideDoor")을 받는다. 모르는 키는 무시한다.
    """
    meta = metadata or {}
    base_url = meta.get("base_url") or None
    ruleset_version = str(meta.get("ruleset_version") or RULESET_VERSION)
    tool_name = str(meta.get("tool_name") or TOOL_NAME)
    findings = list(findings or [])

    # 룰 선언은 findings에 실제로 나온 ruleId만, PP-01~PP-11 순서로.
    by_rule: dict[str, list[dict]] = {}
    for f in findings:
        rid = str(f.get("rule") or "PP-00")
        by_rule.setdefault(rid, []).append(f)
    rules = [_rule_descriptor(rid, by_rule[rid])
             for rid in sorted(by_rule, key=_rule_sort_key)]

    vuln_count = sum(1 for f in findings if f.get("vulnerable"))
    indeterminate_count = sum(1 for f in findings if _is_indeterminate(f))
    verification_counts = {"verified": 0, "refuted": 0, "undetermined": 0}
    for f in findings:
        v = f.get("verification") or {}
        status = str(v.get("status") or "")
        if status in verification_counts:
            verification_counts[status] += 1

    run: dict = {
        "tool": {
            "driver": {
                "name": tool_name,
                "version": ruleset_version,
                "informationUri": "https://github.com/Aqua99-99/SideDoor",
                "rules": rules,
            }
        },
        "results": [_result(f, base_url) for f in findings],
        "properties": {
            "ruleset": ruleset_version,
            "findings": len(findings),
            "vulnerable": vuln_count,
            "indeterminate": indeterminate_count,
            "verification": verification_counts,
        },
    }
    if base_url:
        run["properties"]["base_url"] = base_url
    if meta.get("scan_id") is not None:
        run["properties"]["scan_id"] = meta.get("scan_id")

    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [run],
    }


def build_sarif_json(findings: list[dict], metadata: dict | None = None) -> str:
    """build_sarif 결과를 JSON 문자열로 만든다 (API 응답용)."""
    return json.dumps(build_sarif(findings, metadata), ensure_ascii=False, indent=2)


def sarif_generated_at() -> str:
    """내보내기 시각 (UTC, ISO 8601). run.properties에 넣을 때 쓴다."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
