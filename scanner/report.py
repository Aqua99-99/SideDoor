"""보고서 자동 생성 — 점검 형식 초안 (기획서 6장 목차).

1. 점검 개요  2. 자산 인벤토리  3. 발견 사항 요약  4. 항목별 상세
5. 조치 권고  6. 부록 (룰셋 버전, 감사 로그 해시 체인, 한계)
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone

from .config import RULESET_VERSION


def hash_chain(entries: list[str]) -> str:
    h = "0" * 64
    for e in entries:
        h = hashlib.sha256(f"{h}|{e}".encode()).hexdigest()
    return h


def build_report(base_url: str, assets: list[dict], findings: list[dict],
                 verify: dict | None = None, cloud: dict | None = None) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    vulns = [f for f in findings if f["vulnerable"]]
    evidence = [f"{f['rule']}:{f['status']}:{f['evidence']}" for f in findings]
    chain = hash_chain(evidence)
    lines = [
        "# 금융 외곽 공격면 점검 보고서 (초안)",
        "",
        "## 1. 점검 개요",
        f"- 대상: {base_url} (로컬 목업, 합성 데이터 100명)",
        f"- 일시: {now}",
        f"- 점검자: PerimeterProof MVP (룰셋 {RULESET_VERSION})",
        "- 허가 범위: 자체 목업만. 실금융망·제3자 시스템은 점검 대상이 아니다.",
        "- 방법: 발견(경로·Host 열거) → 점검(PP 룰셋, 비파괴 GET) → 검증(패치 전후 비교)",
        "",
        "## 2. 자산 인벤토리",
        f"- 발견 자산: {len(assets)}개",
        "",
    ]
    for a in assets:
        lines.append(f"- `{a['asset']}` — {a['kind']} ({a['method']}, HTTP {a['status']})")
    lines += [
        "",
        "## 3. 발견 사항 요약",
        f"- 점검 룰: {len(findings)}종, 취약 판정: {len(vulns)}건",
        "",
        "| 룰 | 항목 | 위험도 | 점수 | 판정 |",
        "|---|---|---|---|---|",
    ]
    for f in findings:
        lines.append(f"| {f['rule']} | {f['title']} | {f['severity']} | {f.get('score', 0)} | {f['status']} |")
    lines += ["", "## 4. 항목별 상세", ""]
    for f in findings:
        lines += [
            f"### {f['rule']} {f['title']} — {f['status']} ({f.get('score', 0)}점)",
            f"- 근거: {f['evidence']}",
            f"- 설명: {f['detail']}",
        ]
        if f.get("formula"):
            lines.append(f"- 산정식: {f['formula']}")
        lines.append("")
    lines += [
        "## 5. 조치 권고",
        "- 단기 차단: PP-01/PP-03 인가·인증 누락 경로는 외부 접근을 즉시 제한한다.",
        "- 근본 수정: 객체별 소유권 검증 추가, API 응답을 화면 표시 필드로 제한, 조회 상한 20건 적용,",
        "  업로드 허용 확장자·1MB 상한 적용, 검색은 리터럴 매칭만, 내부 주소 fetch 차단.",
        "- 재점검: 패치 후 동일 룰셋으로 재공격해 403 차단을 재현으로 확인한다.",
        "",
        "## 6. 부록",
        f"- 룰셋 버전: {RULESET_VERSION}",
        f"- 감사 로그 해시 체인: {chain}",
        "- 한계: 목업 기준 MVP. 실금융망에 그대로 적용할 수 없으며, 가격·시장 수치는 기획서 부록의 2차 인용 한계를 따른다.",
        "- 데이터: 합성 데이터만 사용. 실제 개인정보 없음.",
    ]
    if verify:
        lines += [
            "",
            "## 검증 결과 (패치 전후 비교)",
            f"- 패치 전 취약: {verify.get('before_vuln')}건 → 패치 후 취약: {verify.get('after_vuln')}건",
            f"- PP-01 패치 후 재공격 결과: HTTP {verify.get('patched_pp01_status')}",
            f"- 결론: {verify.get('conclusion', '')}",
        ]
    if cloud:
        lines += [
            "",
            "## 7. 클라우드 상관 (합성 로그 기준)",
            f"- CloudTrail 이벤트: {cloud.get('events')}건, "
            f"GuardDuty finding: {cloud.get('guardduty_findings')}건, "
            f"상관: {cloud.get('count')}건",
            f"- {cloud.get('note', '')}",
            "",
            "| PP 룰 | 시스템 | 근거 | 이유 |",
            "|---|---|---|---|",
        ]
        for c in cloud.get("correlations", []):
            lines.append(f"| {c['rule']} | {c['system']} | {c['source']} | {c['reason']} |")
    return "\n".join(lines) + "\n"
