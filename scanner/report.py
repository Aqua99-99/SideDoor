"""보고서 자동 생성 — 보조 시스템 인가 검증·패치 재검증·증적 보고서 (피벗 #1).

포지셔닝: "외부 공격면 스캔"이 아니라 "보조 시스템 인가 검증 + 패치
재검증 + 증적"이다. 금융보안원 Atlas ASM과는 대체가 아니라 보완 관계다
(Atlas는 외부 발견·공개 취약점 정보까지, 사이드도어는 내부 인가·
세션 검증과 패치 후 실제 재검증·증적까지).

1. 점검 개요  2. 자산 인벤토리  2b. 미등재 자산  3. 발견 사항 요약
4. 항목별 상세  5. 조치 권고  6. 평가기준 형식 매핑  7. 은행 제출용 증적
8. 부록 (룰셋 버전, 감사 로그 해시 체인, 한계)
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone

from .config import RULESET_VERSION
from .eval_export import EVAL_DISCLAIMER, RULE_EVAL_MAP
from .unregistered import classify_assets

# 증적 보존: 전자금융감독규정 제15조 제3항 — 정보보호시스템 운영결과 1년 이상 보존.
EVIDENCE_RETENTION_NOTE = (
    "증적 보존 기간: 1년 이상 (전자금융감독규정 제15조 제3항, "
    "정보보호시스템 운영결과 1년 이상 보존). 감사 로그는 해시 체인으로 위변조를 검증한다."
)

LOTTE_NOTE = (
    "미등재 자산이 왜 중요한가: 롯데카드 사고는 자산목록에서 빠진 웹로직 서버 1대가 "
    "점검 대상도 아니어서 7년 미패치 상태로 남았고, 약 297만 명의 개인신용정보 유출로 "
    "이어졌다 (검증 보고서 5.1절 기준)."
)

CORRECTION_NOTE = (
    "표현 정정: PP-04(업로드)·PP-06(SQLi)·PP-07(SSRF)은 2026년 한국 금융 사고의 확정 "
    "원인이 아니라, ARTEX가 자동으로 찾도록 설계된 대표 취약 유형이다. 2026년 한국 "
    "금융 사고에서 확정된 원인은 IDOR·인증 우회·세션 검증 미흡·반복 조회 탐지 부재 쪽이다. "
    "KB국민은행 유출 규모는 2026-10-26 추가 확인 기준 2,210명이며, 47.3만 건은 유출 정보 "
    "건수(피해자 수가 아님)이다. ISMS-P는 은행의 법정 의무가 아니며, 증적 자동화는 보조 "
    "논리이다. 전자금융감독규정 개정안은 아직 시행 전(2027년 1분기 시행 목표, 의무화 "
    "예정·행정지도 선행)이다."
)


def hash_chain(entries: list[str]) -> str:
    h = "0" * 64
    for e in entries:
        h = hashlib.sha256(f"{h}|{e}".encode()).hexdigest()
    return h


def build_report(base_url: str, assets: list[dict], findings: list[dict],
                 verify: dict | None = None, cloud: dict | None = None,
                 targets: list[dict] | None = None,
                 unregistered: dict | None = None,
                 audit: dict | None = None) -> str:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    vulns = [f for f in findings if f["vulnerable"]]
    evidence = [f"{f['rule']}:{f['status']}:{f['evidence']}" for f in findings]
    chain = hash_chain(evidence)
    if unregistered is None and targets is not None:
        unregistered = classify_assets(assets, targets)
    lines = [
        "# 보조 시스템 인가 검증·패치 재검증 점검 보고서",
        "",
        "> 포지셔닝: 외부 공격면 스캔이 아니라 보조 시스템 인가 검증 + 패치 재검증 + 증적이다. "
        "금융보안원 Atlas ASM과는 대체가 아니라 보완 관계다 (Atlas는 외부 발견까지, "
        "사이드도어는 내부 인가·세션 검증과 패치 후 실제 재검증·증적까지).",
        "",
        "## 1. 점검 개요",
        f"- 대상: {base_url} (로컬 목업, 합성 데이터 100명)",
        f"- 일시: {now}",
        f"- 점검자: 사이드도어 MVP (룰셋 {RULESET_VERSION})",
        "- 허가 범위: 자체 목업만. 실금융망·제3자 시스템은 점검 대상이 아니다.",
        "- 방법: 발견(경로·Host 열거) → 점검(PP 룰셋, 비파괴 GET) → 검증(패치 전후 비교)",
        "- 점검 대상: 외주·협력사 시스템과 중소 금융기관의 보조 시스템",
        "",
        "## 2. 자산 인벤토리",
        f"- 발견 자산: {len(assets)}개",
        "",
    ]
    for a in assets:
        reg = ""
        if a.get("registered") is False:
            reg = " — **미등재 자산**"
        lines.append(f"- `{a['asset']}` — {a['kind']} ({a['method']}, HTTP {a['status']}){reg}")
    if targets:
        lines += ["", "### 등록 대상 목록 (책임자·중요도·최종 확인일)", ""]
        for t in targets:
            lines.append(
                f"- {t.get('name', '')} ({t.get('base_url', '')}) — 책임자: "
                f"{t.get('owner') or '미지정'}, 중요도: {t.get('criticality') or '미분류'}, "
                f"유형: {t.get('type') or '-'}, 최종 확인일: "
                f"{(t.get('last_verified_at') or '')[:19] or '미확인'}")
    if unregistered is not None:
        lines += [
            "",
            "## 2b. 미등재 자산",
            f"- 미등재 자산: {unregistered.get('unregistered_count', 0)}건 "
            f"(등재 {unregistered.get('registered_count', 0)}건 / 전체 {len(assets)}건)",
            "",
        ]
        for a in unregistered.get("unregistered", []):
            lines.append(f"- `{a['asset']}` — {a['kind']} ({a['method']}, HTTP {a['status']})")
        lines += ["", f"- {LOTTE_NOTE}"]
    lines += [
        "",
        "## 3. 발견 사항 요약",
        f"- 점검 룰: {len(findings)}종, 취약 판정: {len(vulns)}건",
        "",
        "| 룰 | 항목 | 위험도 | 점수 | 판정 | 독립 검증 |",
        "|---|---|---|---|---|---|",
    ]
    for f in findings:
        ver = f.get("verification") or {}
        ver_label = {"verified": "확인", "refuted": "반박",
                     "undetermined": "판정 불가"}.get(
                         str(ver.get("status") or ""), "미검증")
        lines.append(f"| {f['rule']} | {f['title']} | {f['severity']} | {f.get('score', 0)} | {f['status']} | {ver_label} |")
    lines += ["", "## 4. 항목별 상세", ""]
    for f in findings:
        lines += [
            f"### {f['rule']} {f['title']} — {f['status']} ({f.get('score', 0)}점)",
            f"- 근거: {f['evidence']}",
        ]
        ver = f.get("verification") or {}
        if ver.get("status"):
            ver_label = {"verified": "확인", "refuted": "반박",
                         "undetermined": "판정 불가"}.get(
                             str(ver.get("status") or ""), "미검증")
            lines.append(f"- 독립 검증: {ver_label} — {ver.get('basis', '')}")
        lines += [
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
        "## 6. 평가기준 형식 매핑 (금융보안원 평가기준 형식)",
        "",
        f"- {EVAL_DISCLAIMER}",
        "",
        "| PP 룰 | 평가 분야 | 기준 | 결과 | 증적 |",
        "|---|---|---|---|---|",
    ]
    for f in findings:
        field, criterion = RULE_EVAL_MAP.get(
            f.get("rule", ""), ("기타", "사이드도어 커스텀 점검 항목"))
        lines.append(f"| {f.get('rule', '')} | {field} | {criterion} | "
                     f"{f.get('status', '')} | {f.get('evidence', '')} |")
    lines += [
        "",
        "## 7. 은행 제출용 증적 (외주사 → 은행 제출용)",
        "",
        "### 점검 범위",
        f"- 대상 시스템: {base_url} (등록 대상 목록 2장 참고, 책임자·중요도·최종 확인일 포함)",
        f"- 발견 자산: {len(assets)}개"
        + (f", 미등재 자산: {unregistered.get('unregistered_count', 0)}건"
           if unregistered is not None else ""),
        "- 점검 룰: PP-01~PP-11 (인가·세션 검증, 업로드·SQLi·SSRF, 하드코딩 비밀정보 등 ARTEX 대표 취약 유형)",
        "",
        "### 점검 방법",
        "- 발견: 경로 열거 + Host 헤더 서브도메인 탐색 (워드리스트 기반, DNS/CT 로그 연동 없음)",
        "- 점검: PP 룰셋 비파괴 GET 중심 재현 (PP-04 실제 샌드박스 저장, PP-06 실제 SQLite SQL, "
        "PP-07 실제 내부 서비스 요청 — 실행 금지, 점검 후 업로드 파일 삭제)",
        "- 검증: 동일 룰셋으로 패치 전후 재공격 비교 (사람 승인 후 실행)",
        "",
        "### 점검 결과",
        f"- 점검 룰 {len(findings)}종 중 취약 {len(vulns)}건",
        f"- 취약 룰: {', '.join(f['rule'] for f in vulns) or '없음'}",
        "",
        "### 재검증 결과",
    ]
    if verify:
        lines += [
            f"- 패치 전 취약: {verify.get('before_vuln')}건 → 패치 후 취약: {verify.get('after_vuln')}건",
            f"- PP-01 패치 후 재공격 결과: HTTP {verify.get('patched_pp01_status')}",
            f"- 결론: {verify.get('conclusion', '')}",
        ]
    else:
        lines += ["- 아직 패치 전후 검증을 실행하지 않았다. 승인 후 검증하면 여기에 결과가 남는다."]
    lines += [
        "",
        "### 감사 로그 해시",
        f"- 보고서 해시 체인: {chain}",
    ]
    if audit is not None:
        lines.append(
            f"- 감사 로그 체인 검증: {'통과' if audit.get('ok') else '실패'} "
            f"(확인 {audit.get('checked', 0)}건 / 전체 {audit.get('total', 0)}건)")
    lines += [
        "",
        f"- {EVIDENCE_RETENTION_NOTE}",
        f"- {LOTTE_NOTE}",
        "",
        "## 8. 부록",
        f"- 룰셋 버전: {RULESET_VERSION}",
        f"- 감사 로그 해시 체인: {chain}",
        "- 한계: 목업 기준 MVP. 실금융망에 그대로 적용할 수 없으며, 가격·시장 수치는 기획서 부록의 2차 인용 한계를 따른다.",
        "- 데이터: 합성 데이터만 사용. 실제 개인정보 없음.",
        f"- {CORRECTION_NOTE}",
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
            "## 9. 클라우드 상관 (합성 로그 기준)",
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
