"""점검 이력·추세 — 점검 결과를 스냅샷으로 남기고 이전 실행과 비교한다.

인기 취약점 관리 도구(DefectDojo·Contrast·Complynz)의 공통 패턴인
"스캔 이력 + 신규/해결 추세"를 PerimeterProof 방식으로 옮겼다.
PerimeterProof의 핵심 이야기인 "패치 전후 증명"을 한 번의 검증이 아니라
실행 이력 전체로 보여준다: 이번 점검에서 새로 생긴 취약, 해결된 취약,
계속 남아 있는 취약이 몇 건인지 비교한다.

스냅샷은 생성 데이터다. outputs/history/ 아래 JSON으로 저장하고
.gitignore로 제외한다. 외부 전송은 하지 않는다.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HISTORY_DIR = ROOT / "outputs" / "history"
MAX_SNAPSHOTS = 50


def _summary(findings: list[dict]) -> dict:
    return {
        f["rule"]: {
            "vulnerable": bool(f.get("vulnerable")),
            "score": int(f.get("score", 0)),
            "severity": f.get("severity", ""),
        }
        for f in findings
    }


def save_snapshot(scope: str, assets: list[dict], findings: list[dict],
                  verify: dict | None = None) -> dict:
    """현재 점검 결과를 스냅샷으로 저장하고 요약 기록을 반환한다."""
    HISTORY_DIR.mkdir(parents=True, exist_ok=True)
    ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-%f")
    snap = {
        "id": f"{ts}-{scope}",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "scope": scope,
        "assets_count": len(assets),
        "vuln_count": sum(1 for f in findings if f.get("vulnerable")),
        "findings": _summary(findings),
        "verify": verify,
    }
    path = HISTORY_DIR / f"snapshot-{snap['id']}.json"
    path.write_text(json.dumps(snap, ensure_ascii=False, indent=2), encoding="utf-8")
    _prune(scope)
    return snap


def _prune(scope: str) -> None:
    files = sorted(HISTORY_DIR.glob(f"snapshot-*-{scope}.json"))
    for old in files[:-MAX_SNAPSHOTS]:
        try:
            old.unlink()
        except OSError:
            pass


def list_snapshots(scope: str | None = None, limit: int = 20) -> list[dict]:
    """스냅샷 요약 목록을 최신순으로 반환한다."""
    if not HISTORY_DIR.exists():
        return []
    files = sorted(HISTORY_DIR.glob("snapshot-*.json"), reverse=True)
    out = []
    for path in files:
        try:
            snap = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if scope and snap.get("scope") != scope:
            continue
        out.append({
            "id": snap["id"],
            "timestamp": snap["timestamp"],
            "scope": snap["scope"],
            "assets_count": snap["assets_count"],
            "vuln_count": snap["vuln_count"],
        })
        if len(out) >= limit:
            break
    return out


def _load_snapshot(snap_id: str) -> dict | None:
    path = HISTORY_DIR / f"snapshot-{snap_id}.json"
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def compare_snapshots(new: dict, old: dict) -> dict:
    """두 스냅샷을 비교해 신규/해결/지속 취약 룰을 구한다."""
    new_vuln = {r for r, f in new["findings"].items() if f["vulnerable"]}
    old_vuln = {r for r, f in old["findings"].items() if f["vulnerable"]}
    return {
        "new": sorted(new_vuln - old_vuln),
        "fixed": sorted(old_vuln - new_vuln),
        "persisted": sorted(new_vuln & old_vuln),
        "new_count": len(new_vuln - old_vuln),
        "fixed_count": len(old_vuln - new_vuln),
        "persisted_count": len(new_vuln & old_vuln),
        "before_vuln": len(old_vuln),
        "after_vuln": len(new_vuln),
        "before_id": old["id"],
        "after_id": new["id"],
    }


def latest_delta(scope: str) -> dict | None:
    """같은 scope의 최신 스냅샷 2개를 비교한다. 2개 미만이면 None."""
    snaps = list_snapshots(scope=scope, limit=2)
    if len(snaps) < 2:
        return None
    new = _load_snapshot(snaps[0]["id"])
    old = _load_snapshot(snaps[1]["id"])
    if not new or not old:
        return None
    return compare_snapshots(new, old)


def history_overview() -> dict:
    """대시보드용 이력 요약: 스냅샷 목록 + scope별 최신 추세."""
    snaps = list_snapshots(limit=10)
    return {
        "snapshots": snaps,
        "count": len(snaps),
        "delta_single": latest_delta("single"),
        "delta_multi": latest_delta("multi"),
    }
