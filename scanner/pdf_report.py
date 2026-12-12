"""보고서 PDF 내보내기 (B단계, 오프라인 동작).

- reportlab Platypus로 만든다. 외부 폰트 CDN을 쓰지 않고, 리포에 내장한
  Noto Sans KR 서브셋 폰트(app/fonts/NotoSansKR-*.ttf, OFL)를 쓴다.
  폰트 준비 과정은 scripts/subset_font.py와 docs/PDF_FONT.md를 본다.
- 내용: 스캔 요약, 규칙별 결과, 패치 전후 비교, 클라우드 상관, lifecycle 요약.
- 폰트 파일이 없으면 RuntimeError를 내고, 원인은 docs/PDF_FONT.md에 적는다.
"""
from __future__ import annotations

import io
from datetime import datetime, timezone
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (Paragraph, SimpleDocTemplate, Spacer,
                                Table, TableStyle)

from scanner.config import RULESET_VERSION

ROOT = Path(__file__).resolve().parents[1]
FONT_DIR = ROOT / "app" / "fonts"
FONT_REG = FONT_DIR / "NotoSansKR-Regular.ttf"
FONT_BOLD = FONT_DIR / "NotoSansKR-Bold.ttf"

NAVY = colors.HexColor("#1B2A4A")
LIGHT = colors.HexColor("#EAF0F8")
RED = colors.HexColor("#C0392B")
GREEN = colors.HexColor("#2B9E44")
GREY = colors.HexColor("#555555")

_fonts_registered = False


def _ensure_fonts() -> None:
    global _fonts_registered
    if _fonts_registered:
        return
    if not FONT_REG.exists() or not FONT_BOLD.exists():
        raise RuntimeError(
            "한글 PDF 폰트(app/fonts/NotoSansKR-*.ttf)가 없습니다. "
            "scripts/subset_font.py로 폰트를 준비하세요 (docs/PDF_FONT.md 참고)."
        )
    pdfmetrics.registerFont(TTFont("NotoKR", str(FONT_REG)))
    pdfmetrics.registerFont(TTFont("NotoKR-Bold", str(FONT_BOLD)))
    pdfmetrics.registerFontFamily("NotoKR", normal="NotoKR", bold="NotoKR-Bold")
    _fonts_registered = True


def _styles() -> dict:
    _ensure_fonts()
    return {
        "title": ParagraphStyle("title", fontName="NotoKR-Bold", fontSize=18,
                                leading=24, textColor=NAVY, spaceAfter=4 * mm),
        "h1": ParagraphStyle("h1", fontName="NotoKR-Bold", fontSize=13,
                             leading=18, textColor=NAVY, spaceBefore=6 * mm,
                             spaceAfter=2 * mm),
        "body": ParagraphStyle("body", fontName="NotoKR", fontSize=10,
                               leading=15, textColor=colors.black),
        "small": ParagraphStyle("small", fontName="NotoKR", fontSize=9,
                                leading=13, textColor=GREY),
        "cell": ParagraphStyle("cell", fontName="NotoKR", fontSize=9, leading=12),
        "cell_b": ParagraphStyle("cell_b", fontName="NotoKR-Bold", fontSize=9,
                                 leading=12),
    }


def _table(header: list[str], rows: list[list[str]], widths: list[float],
           st: dict) -> Table:
    data = [[Paragraph(f"<b>{h}</b>", st["cell_b"]) for h in header]]
    for r in rows:
        data.append([Paragraph(c, st["cell"]) for c in r])
    t = Table(data, colWidths=widths, repeatRows=1)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), LIGHT),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#B0BEC5")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
    ]))
    return t


def build_pdf_report(base_url: str, assets: list[dict], findings: list[dict],
                     verify: dict | None = None, cloud: dict | None = None,
                     lifecycle: dict | None = None) -> bytes:
    """점검 결과를 A4 PDF 바이트로 만든다."""
    st = _styles()
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    vulns = [f for f in findings if f.get("vulnerable")]
    by_sev: dict[str, int] = {}
    for f in vulns:
        by_sev[f.get("severity", "")] = by_sev.get(f.get("severity", ""), 0) + 1

    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, title="PerimeterProof 점검 보고서",
                            author="PerimeterProof",
                            leftMargin=18 * mm, rightMargin=18 * mm,
                            topMargin=15 * mm, bottomMargin=15 * mm)
    story: list = [
        Paragraph("금융 외곽 공격면 점검 보고서", st["title"]),
        Paragraph(f"대상: {base_url} (로컬 목업, 합성 데이터 100명)", st["body"]),
        Paragraph(f"일시: {now} · 점검자: PerimeterProof (룰셋 {RULESET_VERSION})", st["body"]),
        Paragraph("허가 범위: 자체 목업만. 실금융망·제3자 시스템은 점검 대상이 아니다.",
                  st["small"]),
        Paragraph("1. 스캔 요약", st["h1"]),
        Paragraph(
            f"발견 자산 {len(assets)}개 · 점검 룰 {len(findings)}종 · "
            f"취약 판정 {len(vulns)}건 "
            f"(심각 {by_sev.get('심각', 0)}건 · 높음 {by_sev.get('높음', 0)}건 · "
            f"보통 {by_sev.get('보통', 0)}건 · 낮음 {by_sev.get('낮음', 0)}건)",
            st["body"]),
        Paragraph("2. 규칙별 결과", st["h1"]),
        _table(
            ["룰", "항목", "위험도", "점수", "판정", "근거"],
            [[f.get("rule", ""), f.get("title", ""), f.get("severity", ""),
              str(f.get("score", 0)), f.get("status", ""),
              (f.get("evidence", "") or "")[:120]]
             for f in findings],
            [14 * mm, 42 * mm, 14 * mm, 12 * mm, 12 * mm, 80 * mm], st),
    ]
    if verify:
        story += [
            Paragraph("3. 패치 전후 비교", st["h1"]),
            Paragraph(
                f"패치 전 취약: {verify.get('before_vuln')}건 → "
                f"패치 후 취약: {verify.get('after_vuln')}건 · "
                f"PP-01 패치 후 재공격: HTTP {verify.get('patched_pp01_status')} · "
                f"결론: {verify.get('conclusion', '')}",
                st["body"]),
        ]
    if cloud:
        rows = [[c.get("rule", ""), c.get("system", ""), c.get("source", ""),
                 c.get("reason", "")]
                for c in cloud.get("correlations", [])]
        story += [
            Paragraph("4. 클라우드 상관 (합성 로그 기준)", st["h1"]),
            Paragraph(
                f"CloudTrail 이벤트 {cloud.get('events')}건 · "
                f"GuardDuty finding {cloud.get('guardduty_findings')}건 · "
                f"상관 {cloud.get('count')}건 — 실제 AWS 로그가 아니라 합성 로그 기준이다.",
                st["body"]),
            Spacer(1, 2 * mm),
            _table(["PP 룰", "시스템", "근거", "이유"], rows,
                   [18 * mm, 22 * mm, 55 * mm, 79 * mm], st),
        ]
    if lifecycle:
        story += [
            Paragraph("5. 발견 lifecycle 요약", st["h1"]),
            Paragraph(
                f"전체 케이스 {lifecycle.get('total', 0)}건 · 미종료 "
                f"{lifecycle.get('open', 0)}건 · SLA 초과 {lifecycle.get('sla_overdue', 0)}건 · "
                f"평균 MTTR {lifecycle.get('mttr_hours_avg')}시간",
                st["body"]),
        ]
    story += [
        Paragraph("부록", st["h1"]),
        Paragraph(
            f"룰셋 버전: {RULESET_VERSION} · 한계: 목업 기준. 실금융망에 그대로 "
            "적용할 수 없으며, 데이터는 합성 데이터만 사용했다.",
            st["small"]),
    ]
    doc.build(story)
    return buf.getvalue()
