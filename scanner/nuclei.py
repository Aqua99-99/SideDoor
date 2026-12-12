"""Nuclei 템플릿 호환 러너 (내장 실행기, 부분집합).

- Nuclei 바이너리가 없는 환경에서 Nuclei 형식 YAML 템플릿을 읽어
  Python으로 직접 실행한다. 외부 바이너리를 다운로드하거나
  서브프로세스로 실행하지 않는다.
- 자사 템플릿(rules/nuclei/*.yaml)만 실행한다. 외부 커뮤니티
  템플릿은 가져오지 않는다.
- 지원하는 형식: id, info{name, severity, description, tags},
  http 목록의 {method, path[], matchers[], matchers-condition}.
  매처 종류: status / word / regex. matchers-condition은 and/or
  (기본 or). word/regex 매처는 negative: true로 반전할 수 있다
  (예: 보안 헤더 부재 탐지).
- 요청은 GET/HEAD만 허용한다. POST 등 상태 변경 메소드가 있는
  템플릿은 로드 시 거부한다. 대상은 로컬 목업으로만 제한한다
  (scanner.config.validate_base_url).
- 결과는 PP 룰과 같은 finding dict 형식이지만, rule은 NU-<id>이고
  detail에 외부 엔진(호환 러너) 결과임을 명시한다. PP 룰셋
  (PP-01~PP-11)에는 영향을 주지 않는다.
- {{변수}} 보간을 지원하지 않는다. path에 {{를 포함한 템플릿은
  로드 단계에서 거부하고, headers에 {{변수}}를 참조하거나
  variables/payloads/extractors를 쓰는 템플릿도 로드 단계에서
  거부한다. 거부 사유는 load_templates_with_rejected()와
  /api/engines/nuclei/status의 rejected 목록으로 노출한다 (N2).
- 매치 없이 끝나도 모든 시도 결과가 evidence와 attempts에 남는다.
  evidence는 모든 시도 기록을 합친 문자열, attempts는 시도별
  {method, path, status, matched, reasons} 목록이다. finding은
  템플릿당 1개로 유지한다 (N3).
"""
from __future__ import annotations

import re
from pathlib import Path

import httpx
import yaml

from scanner.config import validate_base_url

ROOT = Path(__file__).resolve().parents[1]
TEMPLATES_DIR = ROOT / "rules" / "nuclei"

RUNNER_VERSION = "0.1.0"
RUNNER_NAME = "builtin"

# Nuclei severity -> 사이드도어 심각도 매핑
# A5 동기화 주의: 이 값(한국어 라벨)은 scanner/risk.py의 WEIGHT 키와
# scanner/checks.py의 SEVERITY 라벨과 같은 어휘를 써야 한다.
# 라벨을 바꾸면 risk.WEIGHT와 checks.SEVERITY도 함께 바꿔야 한다.
SEVERITY_MAP = {
    "critical": "심각",
    "high": "높음",
    "medium": "보통",
    "low": "낮음",
    "info": "낮음",
}

ALLOWED_METHODS = {"GET", "HEAD"}
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]*$")
MATCHER_TYPES = {"status", "word", "regex"}
MATCHER_PARTS = {"body", "header"}


def _require_mapping(value, what: str) -> dict:
    if not isinstance(value, dict):
        raise ValueError(f"{what}은(는) 매핑이어야 합니다.")
    return value


def _require_list(value, what: str) -> list:
    if isinstance(value, str):
        return [value]
    if not isinstance(value, list):
        raise ValueError(f"{what}은(는) 목록이어야 합니다.")
    return value


def validate_matcher(data: dict) -> dict:
    """매처 하나를 검증하고 정규화된 dict를 반환한다."""
    data = _require_mapping(data, "matcher")
    mtype = str(data.get("type", "")).strip().lower()
    if mtype not in MATCHER_TYPES:
        raise ValueError(f"matcher type은 {sorted(MATCHER_TYPES)} 중 하나여야 합니다.")
    part = str(data.get("part", "body") or "body").strip().lower()
    if part not in MATCHER_PARTS:
        raise ValueError(f"matcher part는 {sorted(MATCHER_PARTS)} 중 하나여야 합니다.")
    if mtype == "regex" and part != "body":
        raise ValueError("regex 매처는 part body만 지원합니다.")
    negative = bool(data.get("negative", False))
    if mtype == "status":
        raw = _require_list(data.get("status"), "status 매처의 status")
        status = []
        for s in raw:
            if not isinstance(s, int):
                raise ValueError("status 매처의 status는 정수 목록이어야 합니다.")
            status.append(s)
        if not status:
            raise ValueError("status 매처에는 상태 코드가 하나 이상 필요합니다.")
        return {"type": "status", "part": part, "status": status,
                "negative": negative}
    key = "words" if mtype == "word" else "regex"
    raw = _require_list(data.get(key), f"{mtype} 매처의 {key}")
    values = [str(v) for v in raw if str(v) != ""]
    if not values:
        raise ValueError(f"{mtype} 매처에는 {key}가 하나 이상 필요합니다.")
    if mtype == "regex":
        for pattern in values:
            try:
                re.compile(pattern)  # 문법 오류를 여기서 잡는다
            except re.error as e:
                raise ValueError(f"잘못된 정규식 {pattern!r}: {e}")
    return {"type": mtype, "part": part, key: values, "negative": negative}


def _rejects_template_vars(data: dict, template_id: str) -> None:
    """{{변수}} 보간·동적 기능 사용을 로드 단계에서 거부한다 (N2 확장).

    이 러너는 변수 보간·페이로드·익스트랙터를 지원하지 않으므로,
    이를 쓰는 템플릿은 통과시켜도 문자 그대로의 중괄호 URL을
    요청하거나 헤더 없이 날아가 미탐지가 된다. 조용히 빗나가는
    대신 로드 단계에서 거부 사유와 함께 거부한다.
    """
    for key in ("variables", "payloads", "extractors"):
        if key in data:
            raise ValueError(
                f"템플릿 {template_id}: '{key}'를 사용한다 — "
                "이 러너는 변수·페이로드·익스트랙터를 지원하지 않으므로 로드 거부한다.")
    for entry in data.get("http") or []:
        if not isinstance(entry, dict):
            continue
        for key in ("variables", "payloads", "extractors"):
            if key in entry:
                raise ValueError(
                    f"템플릿 {template_id}: http 항목에 '{key}'를 사용한다 — "
                    "이 러너는 변수·페이로드·익스트랙터를 지원하지 않으므로 로드 거부한다.")
        headers = entry.get("headers")
        if headers is not None:
            if not isinstance(headers, dict):
                raise ValueError(f"템플릿 {template_id}: http.headers는 매핑이어야 합니다.")
            for hk, hv in headers.items():
                if "{{" in str(hk) or "}}" in str(hk) or "{{" in str(hv) or "}}" in str(hv):
                    raise ValueError(
                        f"템플릿 {template_id}: http.headers에 {{{{변수}}}} 참조가 있다 — "
                        "이 러너는 변수 보간을 지원하지 않으므로 로드 거부한다.")


def validate_template(data: dict) -> dict:
    """Nuclei 형식 YAML 파싱 결과를 검증하고 정규화된 템플릿 dict를 반환한다.

    GET/HEAD 외 메소드가 있으면 ValueError (로드 거부).
    {{변수}} 보간·variables/payloads/extractors 사용도 로드 거부 (N2).
    """
    data = _require_mapping(data, "템플릿 YAML")
    template_id = str(data.get("id", "")).strip()
    if not ID_RE.match(template_id):
        raise ValueError("id는 영문/숫자/_/- 로 된 Nuclei 템플릿 id여야 합니다.")
    _rejects_template_vars(data, template_id)
    info = _require_mapping(data.get("info"), "info")
    name = str(info.get("name", "")).strip()
    if not name:
        raise ValueError("info.name이 필요합니다.")
    severity = str(info.get("severity", "")).strip().lower()
    if severity not in SEVERITY_MAP:
        raise ValueError(f"info.severity는 {sorted(SEVERITY_MAP)} 중 하나여야 합니다.")
    http_reqs = data.get("http")
    if not isinstance(http_reqs, list) or not http_reqs:
        raise ValueError("http는 비어 있지 않은 목록이어야 합니다.")
    requests = []
    for entry in http_reqs:
        entry = _require_mapping(entry, "http 항목")
        method = str(entry.get("method", "GET")).upper()
        if method not in ALLOWED_METHODS:
            raise ValueError(
                f"템플릿 {template_id}: {method} 메소드는 허용되지 않습니다 "
                "(읽기 전용 GET/HEAD만 실행합니다).")
        paths = _require_list(entry.get("path"), "http.path")
        clean_paths = []
        for p in paths:
            p = str(p).strip()
            if not p.startswith("/") or ".." in p:
                raise ValueError("http.path는 / 로 시작하는 상대 경로여야 합니다.")
            if "{{" in p or "}}" in p:
                # N2: {{변수}} 보간을 지원하지 않으므로, 보간 없이 문자 그대로의
                # 중괄호 URL을 요청해 미탐지되는 일을 막으려고 로드 단계에서 거부한다.
                raise ValueError(
                    "템플릿 " + template_id + ": http.path에 {{변수}} 보간이 포함돼 있다 — "
                    "이 러너는 변수 보간을 지원하지 않으므로 로드 거부한다.")
            clean_paths.append(p)
        if not clean_paths:
            raise ValueError("http.path가 하나 이상 필요합니다.")
        matchers = entry.get("matchers")
        if not isinstance(matchers, list) or not matchers:
            raise ValueError("http.matchers가 하나 이상 필요합니다.")
        condition = str(entry.get("matchers-condition", "or") or "or").strip().lower()
        if condition not in {"and", "or"}:
            raise ValueError("matchers-condition은 and/or 중 하나여야 합니다.")
        requests.append({
            "method": method,
            "path": clean_paths,
            "matchers": [validate_matcher(m) for m in matchers],
            "matchers_condition": condition,
        })
    return {
        "id": template_id,
        "name": name,
        "severity": SEVERITY_MAP[severity],
        "nuclei_severity": severity,
        "description": str(info.get("description", "") or ""),
        "tags": [str(t) for t in _require_list(info.get("tags") or [], "info.tags")],
        "http": requests,
    }


def load_templates_with_rejected(templates_dir: Path | None = None) -> tuple[list[dict], list[dict]]:
    """rules/nuclei/*.yaml을 읽어 (검증된 템플릿, 거부된 템플릿) 목록을 반환한다.

    거부된 템플릿은 {"file": 파일명, "reason": 거부 사유} 형태이며,
    /api/engines/nuclei/status 응답의 rejected 목록으로 노출한다 (N2).
    깨진 파일·거부된 템플릿(POST, {{변수}} 등)은 건너뛰고 기록한다.
    """
    directory = Path(templates_dir) if templates_dir else TEMPLATES_DIR
    if not directory.exists():
        return [], []
    templates = []
    rejected = []
    for path in sorted(directory.glob("*.y*ml")):
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        except Exception as e:  # noqa: BLE001 — 깨진 파일은 건너뛰고 기록한다
            print(f"[perimeterproof] Nuclei 템플릿 로드 실패 {path.name}: {e}", flush=True)
            rejected.append({"file": path.name, "reason": f"YAML 파싱 실패: {e}"})
            continue
        try:
            templates.append(validate_template(data))
        except ValueError as e:
            print(f"[perimeterproof] Nuclei 템플릿 검증 실패 {path.name}: {e}", flush=True)
            rejected.append({"file": path.name, "reason": str(e)})
    return templates, rejected


def load_templates(templates_dir: Path | None = None) -> list[dict]:
    """rules/nuclei/*.yaml을 읽어 검증된 템플릿 목록을 반환한다.

    깨진 파일·거부된 템플릿(POST, {{변수}} 등)은 건너뛰고 기록한다.
    거부 사유까지 필요하면 load_templates_with_rejected()를 쓴다.
    """
    templates, _ = load_templates_with_rejected(templates_dir)
    return templates


def _part_text(response: httpx.Response, part: str) -> str:
    if part == "header":
        return "\n".join(f"{k}: {v}" for k, v in response.headers.items())
    return response.text or ""


def _eval_matcher(matcher: dict, response: httpx.Response) -> tuple[bool, str]:
    """매처 하나를 평가한다. (일치 여부, 근거 문자열) 반환."""
    mtype = matcher["type"]
    if mtype == "status":
        hit = response.status_code in matcher["status"]
        reason = (f"status={response.status_code} "
                  f"(기대 {matcher['status']})")
    elif mtype == "word":
        text = _part_text(response, matcher["part"])
        hay = text.lower() if matcher["part"] == "header" else text
        found = [w for w in matcher["words"]
                 if (w.lower() if matcher["part"] == "header" else w) in hay]
        hit = bool(found)
        reason = (f"{matcher['part']} 단어 {matcher['words']} 중 일치: "
                  f"{found or '없음'}")
    else:  # regex (part body)
        text = _part_text(response, "body")
        found = [p for p in matcher["regex"] if re.search(p, text)]
        hit = bool(found)
        reason = f"정규식 {matcher['regex']} 중 일치: {found or '없음'}"
    if matcher.get("negative"):
        hit = not hit
        reason += " (negative 반전)"
    return hit, reason


def run_nuclei_templates(base_url: str, templates: list[dict] | None = None,
                         timeout: float = 5.0) -> list[dict]:
    """Nuclei 호환 템플릿을 실행한다 (GET/HEAD, 읽기 전용).

    템플릿당 finding 하나를 반환한다. 어떤 요청의 매처라도
    matchers-condition을 만족하면 취약으로 판정한다.
    매치 없이 끝나도 모든 시도 결과가 남는다: evidence는 모든 시도
    기록을 합친 문자열이고, attempts는 시도별 {method, path, status,
    matched, reasons} 목록이다 (N3). evidence를 문자열로 유지하는
    것은 report.py/pdf_report.py/eval_export.py가 evidence를 문자열로
    다루기 때문이다 (PDF는 Paragraph에 문자열을 요구한다).
    """
    base = validate_base_url(base_url)
    templates = templates if templates is not None else load_templates()
    findings: list[dict] = []
    # follow_redirects=False (H-06): 리다이렉트를 추종하지 않는다.
    with httpx.Client(timeout=timeout, follow_redirects=False, trust_env=False) as client:
        for template in templates:
            rule = f"NU-{template['id']}"
            detail = (f"Nuclei 템플릿 {template['id']} 탐지. "
                      "PP 룰이 아닌 외부 엔진(호환 러너) 결과")
            if template.get("description"):
                detail += f" — {template['description']}"
            vulnerable = False
            attempts: list[dict] = []
            for req in template["http"]:
                for path in req["path"]:
                    try:
                        r = client.request(req["method"], f"{base}{path}")
                        results = [_eval_matcher(m, r) for m in req["matchers"]]
                        if req["matchers_condition"] == "and":
                            matched = all(hit for hit, _ in results)
                        else:
                            matched = any(hit for hit, _ in results)
                        reasons = "; ".join(reason for _, reason in results)
                        attempts.append({
                            "method": req["method"],
                            "path": path,
                            "status": r.status_code,
                            "matched": matched,
                            "reasons": reasons,
                        })
                        if matched:
                            vulnerable = True
                            break
                    except Exception as e:  # noqa: BLE001 — 요청 실패는 양호가 아니라 오류로 기록
                        attempts.append({
                            "method": req["method"],
                            "path": path,
                            "status": None,
                            "matched": False,
                            "reasons": f"요청 실패: {e}",
                        })
                if vulnerable:
                    break
            if attempts:
                evidence = " | ".join(
                    f"{a['method']} {a['path']} -> "
                    f"{'HTTP ' + str(a['status']) if a['status'] is not None else '요청 실패'} · "
                    f"{a['reasons']}"
                    for a in attempts
                )
            else:
                evidence = "요청을 실행하지 못했다."
            findings.append({
                "rule": rule,
                "title": template["name"],
                "severity": template["severity"],
                "vulnerable": vulnerable,
                "status": "취약" if vulnerable else "양호",
                "evidence": evidence,
                "attempts": attempts,
                "detail": detail,
            })
    return findings
