"""멀티 시스템 점검 — 3개 목업 시스템을 모두 훑는다.

대상 시스템:
- recruiter: 대출모집인 조회 앱 (8001)
- ods: ODS 직원 포털 (8003)
- partner: 외주 파트너 포털 (8004)

로컬 모드에서는 127.0.0.1 포트로, Compose 모드에서는 서비스 이름으로
접근한다 (scanner/config.py의 COMPOSE_MODE 참고). 각 시스템은 같은
목업 이미지(같은 취약 표면)를 쓰되 별도 프로세스·별도 DB로 동작한다.
발견·점검·검증 결과를 시스템 태그와 함께 반환한다.
"""
from __future__ import annotations

import os

from .checks import run_checks
from .config import COMPOSE_MODE
from .discovery import discover
from .risk import score_all
from .verify import verify


def targets() -> list[dict]:
    if COMPOSE_MODE:
        return [
            {"name": "recruiter", "base_url": "http://recruiter:8001"},
            {"name": "ods", "base_url": "http://ods:8003"},
            {"name": "partner", "base_url": "http://partner:8004"},
        ]
    return [
        {"name": "recruiter", "base_url": "http://127.0.0.1:8001"},
        {"name": "ods", "base_url": "http://127.0.0.1:8003"},
        {"name": "partner", "base_url": "http://127.0.0.1:8004"},
    ]


def discover_all() -> dict:
    """시스템별 발견 결과. {"systems": {name: {"count", "assets"}}, "total"}."""
    systems: dict = {}
    total = 0
    for t in targets():
        assets = discover(t["base_url"])
        for a in assets:
            a["system"] = t["name"]
        systems[t["name"]] = {"base_url": t["base_url"], "count": len(assets),
                              "assets": assets}
        total += len(assets)
    return {"systems": systems, "total": total}


def scan_all() -> dict:
    """시스템별 점검 결과. {"systems": {name: {...}}, "total_findings", "total_vuln"}."""
    systems: dict = {}
    total_findings = 0
    total_vuln = 0
    for t in targets():
        findings = score_all(run_checks(t["base_url"]))
        for f in findings:
            f["system"] = t["name"]
        vuln = sum(1 for f in findings if f["vulnerable"])
        systems[t["name"]] = {"base_url": t["base_url"], "count": len(findings),
                              "vuln_count": vuln, "findings": findings}
        total_findings += len(findings)
        total_vuln += vuln
    return {"systems": systems, "total_findings": total_findings,
            "total_vuln": total_vuln}


def verify_all() -> dict:
    """시스템별 패치 전후 검증. {"systems": {name: verify 결과}, "total_before", "total_after"}."""
    systems: dict = {}
    total_before = 0
    total_after = 0
    for t in targets():
        result = verify(t["base_url"])
        systems[t["name"]] = {
            "before_vuln": result["before_vuln"],
            "after_vuln": result["after_vuln"],
            "before_pp01_status": result["before_pp01_status"],
            "patched_pp01_status": result["patched_pp01_status"],
            "conclusion": result["conclusion"],
        }
        total_before += result["before_vuln"]
        total_after += result["after_vuln"]
    return {"systems": systems, "total_before": total_before,
            "total_after": total_after}
