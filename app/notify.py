"""심각 finding 웹훅 알림 (B단계).

- 심각(Critical/심각) finding이 있는 스캔이 끝나면 설정된 웹훅 URL로
  JSON을 POST한다. 실패하면 1회만 재시도한다.
- 웹훅 URL은 DB settings(webhook_url)가 기준이며, 환경변수는 초기 시드값이다.
- 웹훅 대상도 로컬(127.0.0.1/localhost)만 허용한다 — 외부로 결과를
  유출하지 않는다 (scanner/config.validate_base_url 재사용).
- 발송 기록은 webhook_deliveries 테이블에 남긴다.
- 이메일 발송은 이번 단계에서 구현하지 않는다 (설정 항목만 존재).
"""
from __future__ import annotations

from datetime import datetime, timezone

import httpx

from app.store import Store
from scanner.config import validate_base_url


def get_webhook_url(store: Store) -> str:
    return store.get_setting("webhook_url", "")


def notify_critical_findings(store: Store, scan_id: int, base_url: str,
                             findings: list[dict]) -> dict | None:
    """심각 finding이 있으면 웹훅으로 알린다. 없으면 None을 반환한다."""
    critical = [f for f in findings
                if f.get("vulnerable") and f.get("severity") == "심각"]
    if not critical:
        return None
    url = get_webhook_url(store)
    if not url:
        return {"skipped": True, "reason": "webhook_url 미설정"}
    try:
        validate_base_url(url)
    except ValueError as e:
        return {"skipped": True, "reason": str(e)}
    payload = {
        "event": "critical_findings",
        "tool": "PerimeterProof",
        "scan_id": scan_id,
        "base_url": base_url,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "critical_count": len(critical),
        "findings": [
            {"rule": f.get("rule"), "title": f.get("title"),
             "severity": f.get("severity"), "score": f.get("score", 0),
             "system": f.get("system", ""), "evidence": f.get("evidence", "")}
            for f in critical
        ],
        "note": "합성 데이터 기준 로컬 목업 점검 결과. 실금융망 데이터가 아니다.",
    }
    attempts = 0
    status_code = 0
    detail = ""
    success = False
    for attempt in (1, 2):  # 최초 1회 + 재시도 1회
        attempts = attempt
        try:
            with httpx.Client(timeout=5, trust_env=False) as client:
                r = client.post(url, json=payload)
            status_code = r.status_code
            success = 200 <= r.status_code < 300
            detail = f"HTTP {r.status_code}"
            if success:
                break
        except Exception as e:  # noqa: BLE001 — 발송 실패는 기록만 남긴다
            status_code = 0
            detail = f"{type(e).__name__}: {e}"
    store.record_webhook("critical_findings", url, status_code, success,
                         attempts, detail)
    return {"sent": success, "status_code": status_code, "attempts": attempts,
            "critical_count": len(critical), "detail": detail}
