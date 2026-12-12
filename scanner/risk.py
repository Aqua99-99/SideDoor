"""위험도 산정 (기획서 6장).

위험도 = 노출도 x 데이터 민감도 x 취약점 심각도
- 노출도: 외부 노출 1.0 / 내부 전용 0.5 (목업은 외부 노출 시나리오로 1.0)
- 데이터 민감도: 주민번호·대출정보 등 1.0 / 일반 0.6
- 심각도 가중치: 심각 3.0 / 높음 2.0 / 보통 1.0 / 낮음 0.5
점수 = 가중치 합 x 10 으로 0~100 구간화하고 밴드로 표시한다.
  심각 90-100 / 높음 70-89 / 보통 40-69 / 낮음 0-39
"""
from __future__ import annotations

WEIGHT = {"심각": 3.0, "높음": 2.0, "보통": 1.0, "낮음": 0.5}
SENSITIVITY = {"PP-01": 1.0, "PP-02": 1.0, "PP-03": 1.0, "PP-05": 0.6, "PP-08": 0.6, "PP-09": 1.0, "PP-10": 0.6, "PP-11": 1.0}


def score_finding(finding: dict, exposure: float = 1.0) -> dict:
    if not finding["vulnerable"]:
        finding["score"] = 0
        finding["band"] = "양호"
        return finding
    raw = WEIGHT[finding["severity"]] * SENSITIVITY.get(finding["rule"], 0.6) * exposure * 30
    score = min(100, round(raw))
    if score >= 90:
        band = "심각"
    elif score >= 70:
        band = "높음"
    elif score >= 40:
        band = "보통"
    else:
        band = "낮음"
    finding["score"] = score
    finding["band"] = band
    finding["formula"] = (
        f"노출도 {exposure} x 민감도 {SENSITIVITY.get(finding['rule'], 0.6)} "
        f"x 심각도 {WEIGHT[finding['severity']]} x 30 = {score}"
    )
    return finding


def score_all(findings: list[dict]) -> list[dict]:
    scored = [score_finding(dict(f)) for f in findings]
    return sorted(scored, key=lambda f: f["score"], reverse=True)
