"""심각 finding 웹훅 + 이메일 알림 (B단계 + P2 이메일).

- 심각(Critical/심각) finding이 있는 스캔이 끝나면 설정된 웹훅 URL로
  JSON을 POST한다. 실패하면 1회만 재시도한다.
- 웹훅 URL은 DB settings(webhook_url)가 기준이며, 환경변수는 초기 시드값이다.
- 웹훅 대상도 로컬(127.0.0.1/localhost)만 허용한다 — 외부로 결과를
  유출하지 않는다 (scanner/config.validate_base_url 재사용).
- 발송 기록은 webhook_deliveries 테이블에 남긴다.
- 이메일(P2): EMAIL_ENABLED=1이고 SMTP_HOST·EMAIL_FROM·EMAIL_TO가
  모두 설정돼 있을 때만 심각 finding 알림 메일을 보낸다. 설정이
  없으면 아무것도 하지 않는다. 발송 실패는 예외를 삼키고 로그만 남겨
  스캔·알림 흐름을 깨뜨리지 않는다. SMTP 인증은 별도 비밀번호 설정이
  없어 시도하지 않는다 (로컬 릴레이/더미 서버용).
"""
from __future__ import annotations

import smtplib
from datetime import datetime, timezone
from email.message import EmailMessage

import httpx

from app.store import Store
from scanner.config import validate_base_url


def get_webhook_url(store: Store) -> str:
    return store.get_setting("webhook_url", "")


def _email_config(store: Store) -> dict:
    """이메일 설정: DB settings가 기준, 비어 있으면 환경변수(app/settings)
    값을 쓴다. email_to(수신자)는 DB 설정만 존재한다."""
    from app import settings as _settings

    enabled_raw = store.get_setting("email_enabled", "")
    if enabled_raw == "":
        enabled = bool(_settings.EMAIL_ENABLED)
    else:
        enabled = enabled_raw == "1"
    host = store.get_setting("smtp_host", "") or _settings.SMTP_HOST
    port_raw = store.get_setting("smtp_port", "") or _settings.SMTP_PORT
    try:
        port = int(port_raw) if port_raw else 25
    except ValueError:
        port = 0  # 파싱 실패 → 미설정 취급 (발송 안 함)
    return {
        "enabled": enabled,
        "host": host,
        "port": port,
        "from": store.get_setting("email_from", "") or _settings.EMAIL_FROM,
        "to": store.get_setting("email_to", ""),
    }


def _send_email_alert(cfg: dict, scan_id: int, base_url: str,
                      critical: list[dict]) -> dict:
    """심각 finding 이메일 1건을 보낸다. 실패해도 예외를 밖으로 내보내지
    않고 결과 dict만 반환한다 (스캔·알림 흐름을 깨뜨리지 않는다)."""
    msg = EmailMessage()
    msg["Subject"] = (f"[SideDoor] 심각 finding {len(critical)}건 — "
                      f"스캔 #{scan_id}")
    msg["From"] = cfg["from"]
    msg["To"] = cfg["to"]
    lines = [
        f"SideDoor 심각 finding 알림 (스캔 #{scan_id})",
        f"대상: {base_url}",
        f"발생 시각: {datetime.now(timezone.utc).isoformat()}",
        f"심각 건수: {len(critical)}건",
        "",
    ]
    for f in critical:
        lines.append(f"- {f.get('rule', '')} {f.get('title', '')} "
                     f"(점수 {f.get('score', 0)}, 시스템 {f.get('system', '')})")
    lines.append("")
    lines.append("합성 데이터 기준 로컬 목업 점검 결과. 실금융망 데이터가 아니다.")
    msg.set_content("\n".join(lines))
    try:
        if not (1 <= cfg["port"] <= 65535):
            raise ValueError(f"SMTP 포트 범위 밖: {cfg['port']}")
        with smtplib.SMTP(cfg["host"], cfg["port"], timeout=5) as smtp:
            smtp.ehlo()
            smtp.send_message(msg)
    except Exception as e:  # noqa: BLE001 — 발송 실패는 기록만 남긴다
        detail = f"{type(e).__name__}: {e}"
        print(f"[sidedoor] 이메일 알림 발송 실패: {detail}")
        return {"sent": False, "detail": detail}
    return {"sent": True, "to": cfg["to"], "critical_count": len(critical)}


def _maybe_send_email(store: Store, scan_id: int, base_url: str,
                      critical: list[dict]) -> dict | None:
    """이메일 설정이 완비돼 있을 때만 발송한다. 미비 시 None(무동작)."""
    cfg = _email_config(store)
    if not cfg["enabled"]:
        return None
    if not cfg["host"] or not cfg["from"] or not cfg["to"]:
        return None
    return _send_email_alert(cfg, scan_id, base_url, critical)


def notify_critical_findings(store: Store, scan_id: int, base_url: str,
                             findings: list[dict]) -> dict | None:
    """심각 finding이 있으면 웹훅·이메일로 알린다. 없으면 None을 반환한다.

    웹훅과 이메일은 같은 트리거(심각 finding 발생)에서 각각 동작한다.
    한쪽 설정이 없어도 다른 쪽은 그대로 동작한다.
    """
    critical = [f for f in findings
                if f.get("vulnerable") and f.get("severity") == "심각"]
    if not critical:
        return None
    # --- 이메일: 웹훅 설정 여부와 무관하게 같은 트리거로 동작한다.
    email_result = _maybe_send_email(store, scan_id, base_url, critical)
    # --- 웹훅
    url = get_webhook_url(store)
    if not url:
        return {"skipped": True, "reason": "webhook_url 미설정",
                "critical_count": len(critical), "email": email_result}
    try:
        validate_base_url(url)
    except ValueError as e:
        return {"skipped": True, "reason": str(e),
                "critical_count": len(critical), "email": email_result}
    payload = {
        "event": "critical_findings",
        "tool": "SideDoor",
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
            "critical_count": len(critical), "detail": detail,
            "email": email_result}
