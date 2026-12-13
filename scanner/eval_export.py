"""평가기준 형식 내보내기 — 점검 결과를 은행·검사 제출용 형식으로 내보낸다 (피벗 #1).

형식: 항목(PP 룰) · 기준(평가 분야) · 결과(취약/양호) · 증적.
금융보안원 취약점 평가기준(2026년 기준 15개 분야 869개 항목)의 "형식"에
맞춘 것이며, 아래 매핑은 사이드도어 룰 11종을 평가 분야에 연결한
참고 매핑이다. 869개 항목 전체를 매핑한 것이 아니며, 분야명·항목명은
공식 항목 코드가 아니라 사이드도어가 형식 맞춤용으로 붙인 참고
라벨이다. 검사 제출 시에는 이 표를 근거 자료로 쓰고, 공식 평가는
금융보안원·정보보호전문서비스기업의 평가를 받아야 한다.
"""
from __future__ import annotations

import csv
import io
from datetime import datetime, timezone

EVAL_DISCLAIMER = (
    "금융보안원 취약점 평가기준(15개 분야 869개 항목) 형식에 맞춘 참고 매핑이다. "
    "사이드도어 룰 11종만을 평가 분야에 연결한 것이며, 869개 항목 전체를 "
    "매핑한 것이 아니다. 분야명·항목명은 공식 항목 코드가 아니라 형식 맞춤용 "
    "참고 라벨이다."
)

# PP 룰 → 평가 분야 참고 매핑 (rule: (분야, 기준 항목))
RULE_EVAL_MAP: dict[str, tuple[str, str]] = {
    "PP-01": ("접근통제", "인가 검증 — 타인 소유 객체 조회 차단 (IDOR/BOLA)"),
    "PP-02": ("데이터 보호", "민감정보 노출 최소화 — 화면 표시 외 필드 비노출"),
    "PP-03": ("접근통제", "인증 — 인증 없는 API·서비스 노출 금지"),
    "PP-04": ("웹 보안", "파일 업로드 검증 — 허용 확장자·용량 제한 및 실행 차단"),
    "PP-05": ("시스템 보안", "불필요 경로·디버그 기능 제거"),
    "PP-06": ("웹 보안", "입력 검증 — SQL 인젝션 차단 (파라미터 바인딩)"),
    "PP-07": ("네트워크 보안", "내부망 접근통제 — SSRF를 통한 내부 서비스 접근 차단"),
    "PP-08": ("웹 보안", "보안 설정 — 보안 헤더 적용"),
    "PP-09": ("접근통제", "반복 조회 제한 — 대량 조회 상한 적용"),
    "PP-10": ("접근통제", "관리자 접근통제 — 관리자 경로 외부 노출 금지"),
    "PP-11": ("데이터 보호", "하드코딩 비밀정보 제거 — 정적 파일·설정에 API 키·토큰·개인키 노출 금지"),
}


def build_eval_export(findings: list[dict], verify: dict | None = None) -> dict:
    """점검 결과를 평가기준 형식(JSON)으로 만든다."""
    items = []
    ver_counts = {"verified": 0, "refuted": 0, "undetermined": 0, "unverified": 0}
    for f in findings:
        rule = f.get("rule", "")
        field, criterion = RULE_EVAL_MAP.get(rule, ("기타", "사이드도어 커스텀 점검 항목"))
        ver = f.get("verification") or {}
        ver_status = str(ver.get("status") or "unverified")
        ver_label = {"verified": "확인", "refuted": "반박",
                     "undetermined": "판정 불가"}.get(ver_status, "미검증")
        ver_counts[ver_status] = ver_counts.get(ver_status, 0) + 1
        items.append({
            "항목": rule,
            "항목명": f.get("title", ""),
            "기준": criterion,
            "평가_분야": field,
            "결과": "취약" if f.get("vulnerable") else "양호",
            "위험도": f.get("severity", ""),
            "점수": f.get("score", 0),
            "증적": f.get("evidence", ""),
            "검증_상태": ver_label,
            "검증_근거": str(ver.get("basis", "")) if ver else "",
        })
    vuln = sum(1 for i in items if i["결과"] == "취약")
    out: dict = {
        "형식": "금융보안원 취약점 평가기준 형식(항목·기준·결과·증적)",
        "기준_설명": "금융보안원 취약점 분석·평가 기준 15개 분야 869개 항목(2026년 기준)",
        "주의": EVAL_DISCLAIMER,
        "생성일시": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "점검_룰_수": len(items),
        "취약_건수": vuln,
        "양호_건수": len(items) - vuln,
        "독립_검증": {"확인": ver_counts["verified"], "반박": ver_counts["refuted"],
                     "판정_불가": ver_counts["undetermined"],
                     "미검증": ver_counts["unverified"],
                     "방법": "독립 재점검 재실행, LLM 없음"},
        "항목": items,
    }
    if verify:
        out["재검증"] = {
            "패치_전_취약": verify.get("before_vuln"),
            "패치_후_취약": verify.get("after_vuln"),
            "결론": verify.get("conclusion", ""),
        }
    return out


def build_eval_csv(findings: list[dict]) -> str:
    """평가기준 형식 CSV: 항목,기준(평가 분야),결과,위험도,증적."""
    data = build_eval_export(findings)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["항목", "항목명", "평가 분야", "기준", "결과", "위험도", "점수", "증적"])
    for i in data["항목"]:
        w.writerow([i["항목"], i["항목명"], i["평가_분야"], i["기준"],
                    i["결과"], i["위험도"], i["점수"], i["증적"]])
    w.writerow([])
    w.writerow(["주의", EVAL_DISCLAIMER])
    return buf.getvalue()
