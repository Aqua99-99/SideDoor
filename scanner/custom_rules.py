"""YAML 커스텀 룰 템플릿 (B단계, TRENDS.md P1 — Nuclei식 선언형 룰).

- PP-01~PP-11은 건드리지 않는다. 커스텀 룰은 탐지 단계에만 쓰고,
  실제 재현·검증은 기존 사람 승인 게이트를 유지한다.
- 룰 하나 = YAML 파일 하나 (rules/custom/CU-*.yaml).
  요청은 GET만 허용하고, 대상은 로컬 목업으로만 제한한다.
- 판정: match 조건(상태 코드·본문 포함·정규식)이 맞으면 취약.
- 스캔 API와는 분리된 전용 엔드포인트(/api/custom-rules/*)로 실행한다.
  기본 스캔 결과(PP-01~PP-11 전종 11건)에는 영향을 주지 않는다.
"""
from __future__ import annotations

import re
from pathlib import Path

import httpx
import yaml

from scanner.config import validate_base_url

ROOT = Path(__file__).resolve().parents[1]
RULES_DIR = ROOT / "rules" / "custom"

SEVERITIES = {"심각", "높음", "보통", "낮음"}
ID_RE = re.compile(r"^CU-[0-9]{2,}$")


def validate_rule(data: dict) -> dict:
    """YAML 파싱 결과를 검증하고 정규화된 룰 dict를 반환한다. 문제 있으면 ValueError."""
    if not isinstance(data, dict):
        raise ValueError("룰 YAML은 매핑이어야 합니다.")
    rule_id = str(data.get("id", "")).strip()
    if not ID_RE.match(rule_id):
        raise ValueError("id는 CU-01 같은 형식이어야 합니다 (PP 룰과 충돌 방지).")
    title = str(data.get("title", "")).strip()
    if not title:
        raise ValueError("title이 필요합니다.")
    severity = str(data.get("severity", "")).strip()
    if severity not in SEVERITIES:
        raise ValueError(f"severity는 {sorted(SEVERITIES)} 중 하나여야 합니다.")
    req = data.get("request") or {}
    if not isinstance(req, dict):
        raise ValueError("request는 매핑이어야 합니다.")
    method = str(req.get("method", "GET")).upper()
    if method != "GET":
        raise ValueError("커스텀 룰은 탐지 단계에서 GET만 허용합니다.")
    path = str(req.get("path", "")).strip()
    if not path.startswith("/") or ".." in path:
        raise ValueError("request.path는 / 로 시작하는 상대 경로여야 합니다.")
    headers = req.get("headers") or {}
    if not isinstance(headers, dict):
        raise ValueError("request.headers는 매핑이어야 합니다.")
    match = data.get("match") or {}
    if not isinstance(match, dict):
        raise ValueError("match는 매핑이어야 합니다.")
    status = match.get("status")
    if status is not None and not isinstance(status, int):
        raise ValueError("match.status는 정수여야 합니다.")
    body_contains = str(match.get("body_contains", "") or "")
    body_regex = str(match.get("body_regex", "") or "")
    if body_regex:
        re.compile(body_regex)  # 문법 오류를 여기서 잡는다
    if status is None and not body_contains and not body_regex:
        raise ValueError("match에 status/body_contains/body_regex 중 하나는 필요합니다.")
    return {
        "id": rule_id,
        "title": title,
        "severity": severity,
        "description": str(data.get("description", "") or ""),
        "request": {"method": method, "path": path,
                    "headers": {str(k): str(v) for k, v in headers.items()}},
        "match": {"status": status, "body_contains": body_contains,
                  "body_regex": body_regex},
    }


def load_rules() -> list[dict]:
    """rules/custom/*.yaml을 읽어 검증된 룰 목록을 반환한다."""
    if not RULES_DIR.exists():
        return []
    rules = []
    for path in sorted(RULES_DIR.glob("*.y*ml")):
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        except Exception as e:  # noqa: BLE001 — 깨진 파일은 건너뛰고 기록한다
            print(f"[perimeterproof] 커스텀 룰 로드 실패 {path.name}: {e}", flush=True)
            continue
        try:
            rules.append(validate_rule(data))
        except ValueError as e:
            print(f"[perimeterproof] 커스텀 룰 검증 실패 {path.name}: {e}", flush=True)
    return rules


def save_rule(rule_id: str, yaml_text: str) -> dict:
    """YAML 텍스트를 검증하고 파일로 저장한다."""
    try:
        data = yaml.safe_load(yaml_text)
    except Exception as e:  # noqa: BLE001 — YAML 문법 오류를 400으로 바꾼다
        raise ValueError(f"YAML 파싱 오류: {e}") from e
    rule = validate_rule(data)
    if rule["id"] != rule_id:
        raise ValueError(f"파일 id({rule_id})와 룰 id({rule['id']})가 다릅니다.")
    RULES_DIR.mkdir(parents=True, exist_ok=True)
    (RULES_DIR / f"{rule_id}.yaml").write_text(yaml_text, encoding="utf-8")
    return rule


def delete_rule(rule_id: str) -> bool:
    # M-6: ID 형식을 먼저 검증하고, 삭제 전에 resolve() 결과가
    # RULES_DIR 안에 있는지 확인한다. "../nuclei/<템플릿>" 같은 경로
    # 순회로 rules/custom 밖의 YAML을 지우지 못하게 한다.
    if not ID_RE.match(rule_id):
        raise ValueError("id는 CU-01 같은 형식이어야 합니다.")
    rules_dir = RULES_DIR.resolve()
    path = (RULES_DIR / f"{rule_id}.yaml").resolve()
    if path.parent != rules_dir:
        raise ValueError("룰 파일이 rules/custom 디렉터리 안에 있어야 합니다.")
    if not path.exists():
        return False
    path.unlink()
    return True


def run_custom_rules(base_url: str, rules: list[dict] | None = None,
                     timeout: float = 5.0) -> list[dict]:
    """커스텀 룰을 탐지 단계에서만 실행한다 (GET, 읽기 전용).

    실제 재현·검증은 하지 않는다 — 그 단계는 기존 사람 승인 게이트를 유지한다.
    """
    base = validate_base_url(base_url)
    rules = rules if rules is not None else load_rules()
    findings: list[dict] = []
    # follow_redirects=False (H-06): 리다이렉트를 추종하지 않는다.
    with httpx.Client(timeout=timeout, follow_redirects=False, trust_env=False) as client:
        for rule in rules:
            req = rule["request"]
            match = rule["match"]
            try:
                r = client.get(f"{base}{req['path']}", headers=req.get("headers") or {})
                body = r.text or ""
                ok = True
                reasons = []
                if match.get("status") is not None:
                    hit = r.status_code == match["status"]
                    ok = ok and hit
                    reasons.append(f"status={r.status_code} (기대 {match['status']})")
                if match.get("body_contains"):
                    hit = match["body_contains"] in body
                    ok = ok and hit
                    reasons.append(f"본문 포함 '{match['body_contains']}': {hit}")
                if match.get("body_regex"):
                    hit = re.search(match["body_regex"], body) is not None
                    ok = ok and hit
                    reasons.append(f"정규식 '{match['body_regex']}': {hit}")
                evidence = (f"GET {req['path']} -> HTTP {r.status_code} · "
                            + ", ".join(reasons))
            except Exception as e:  # noqa: BLE001 — 요청 실패는 양호가 아니라 오류로 기록
                ok = False
                evidence = f"GET {req['path']} 요청 실패: {e}"
            findings.append({
                "rule": rule["id"],
                "title": rule["title"],
                "severity": rule["severity"],
                "vulnerable": ok,
                "status": "취약" if ok else "양호",
                "evidence": evidence,
                "detail": rule.get("description", "") or "커스텀 룰 탐지 결과.",
            })
    return findings
