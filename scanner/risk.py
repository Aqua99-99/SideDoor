"""위험도 산정 (기획서 6장).

위험도 = 노출도 x 데이터 민감도 x 취약점 심각도
- 노출도: 외부 노출 1.0 / 내부 전용 0.5 (목업은 외부 노출 시나리오로 1.0)
- 데이터 민감도: 주민번호·대출정보 등 1.0 / 일반 0.6
- 심각도 가중치: 심각 3.0 / 높음 2.0 / 보통 1.0 / 낮음 0.5
점수 = 가중치 x 민감도 x 노출도 x 30 으로 0~100 구간화한다 (참고값).
밴드는 점수가 아니라 심각도 라벨에서 파생한다:
  심각 -> 심각, 높음 -> 높음, 보통 -> 보통, 낮음 -> 낮음.
점수식만으로 밴드를 나누면 민감도 0.6인 심각 룰(PP-06)이 "보통"으로
떨어지는 등 심각도 라벨과 밴드가 어긋나므로(H-07), 밴드는 라벨을 따른다.
대시보드의 4밴드(심각/높음/보통/낮음) 표시는 그대로 유지한다.
"""
from __future__ import annotations

# A5: 심각도 어휘(심각/높음/보통/낮음)와 가중치 WEIGHT가 단일 기준점이다.
# scanner/checks.py의 SEVERITY는 여기서 가중치를 가져오고,
# scanner/nuclei.py의 SEVERITY_MAP 값도 이 키와 같은 라벨을 쓴다.
# 라벨·가중치를 바꾸면 세 곳을 함께 확인해야 한다.
WEIGHT = {"심각": 3.0, "높음": 2.0, "보통": 1.0, "낮음": 0.5}
SENSITIVITY = {"PP-01": 1.0, "PP-02": 1.0, "PP-03": 1.0, "PP-04": 1.0, "PP-05": 0.6, "PP-06": 1.0, "PP-08": 0.6, "PP-09": 1.0, "PP-10": 0.6, "PP-11": 1.0}


def score_finding(finding: dict, exposure: float = 1.0) -> dict:
    if not finding["vulnerable"]:
        finding["score"] = 0
        finding["band"] = "양호"
        return finding
    raw = WEIGHT[finding["severity"]] * SENSITIVITY.get(finding["rule"], 0.6) * exposure * 30
    score = min(100, round(raw))
    # 밴드는 심각도 라벨에서 파생한다 (점수는 참고값). 불변식: 심각 룰은
    # 항상 심각 밴드, 높음 룰은 항상 높음 밴드이다.
    band = finding["severity"]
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
