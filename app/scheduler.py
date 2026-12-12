"""예약 스캔 스케줄러 (B단계).

- 가벼운 백그라운드 스레드 방식이다. 외부 의존성(Celery/Redis)을 쓰지 않는다.
- 예약은 DB schedules 테이블에 저장되고, 서버 기동 시 DB에서 그대로
  복원된다. 기동 중 놓친 실행은 다음 tick에서 1회만 실행하고 다음
  시각으로 넘어간다 (밀린 횟수만큼 반복하지 않는다).
- 스캔 실행 자체는 main.py에서 주입하는 콜백(scan_fn)이 한다.
  스케줄러는 '언제 실행할지'만 결정한다.
- tick 간격은 PERIMETERPROOF_SCHEDULER_TICK_SECONDS 환경변수(기본 60초).
"""
from __future__ import annotations

import threading
import time
from datetime import datetime, timezone

from app.store import Store

# 스캔 중 다른 예약/수동 실행이 겹치지 않게 직렬화한다.
_scan_lock = threading.Lock()


class Scheduler:
    def __init__(self, store: Store, tick_seconds: int = 60,
                 scan_fn=None):
        self.store = store
        self.tick_seconds = max(1, tick_seconds)
        self.scan_fn = scan_fn
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread is not None:
            return
        self._thread = threading.Thread(target=self._loop, daemon=True,
                                        name="perimeterproof-scheduler")
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)

    def _loop(self) -> None:
        while not self._stop.wait(self.tick_seconds):
            try:
                self.run_due()
            except Exception as e:  # noqa: BLE001 — 스케줄러는 죽지 않는다
                print(f"[perimeterproof] 스케줄러 오류: {e}", flush=True)

    def run_due(self) -> list[dict]:
        """실행 시각이 지난 예약을 1회씩 실행한다."""
        results = []
        for sched in self.store.due_schedules():
            results.append(self.run_schedule(sched))
        return results

    def run_schedule(self, sched: dict) -> dict:
        """예약 1건을 실행한다. 대상이 없거나 비활성화됐으면 건너뛴다."""
        sid = sched["id"]
        target = self.store.get_target(sched["target_name"])
        if not target:
            # A-04: 대상이 없으면 next_run_at을 미루지 않고 예약을 비활성화한다.
            # (대상을 지울 때 예약도 함께 지우므로 이 분기는 직접 DB를 건드린
            # 경우 등의 안전망이다. 비활성화하면 매 tick "건너뜀" 감사가
            # 영원히 쌓이지 않는다.)
            self.store.update_schedule(sid, enabled=False)
            self.store.record_audit("scheduler", "schedule_skipped",
                                    f"예약 {sid}: 대상 '{sched['target_name']}' 없음"
                                    " — 예약 비활성화")
            return {"schedule_id": sid, "status": "skipped", "reason": "대상 없음"}
        if not target.get("enabled"):
            self.store.mark_schedule_run(sid)
            self.store.record_audit("scheduler", "schedule_skipped",
                                    f"예약 {sid}: 대상 '{sched['target_name']}' 비활성화됨")
            return {"schedule_id": sid, "status": "skipped", "reason": "대상 비활성화"}
        if self.scan_fn is None:
            return {"schedule_id": sid, "status": "error", "reason": "스캔 콜백 없음"}
        try:
            with _scan_lock:
                scan_id = self.scan_fn(sched["target_name"], target["base_url"])
        except Exception as e:  # noqa: BLE001 — 실패해도 다음 시각으로 넘긴다
            self.store.mark_schedule_run(sid)
            self.store.record_audit("scheduler", "schedule_failed",
                                    f"예약 {sid} ({sched['target_name']}): {e}")
            return {"schedule_id": sid, "status": "failed", "reason": str(e)}
        self.store.mark_schedule_run(sid)
        self.store.record_audit("scheduler", "schedule_run",
                                f"예약 {sid} ({sched['target_name']}) 실행 완료"
                                f" scan_id={scan_id}")
        return {"schedule_id": sid, "status": "done", "scan_id": scan_id}

    def run_now(self, sched: dict) -> dict:
        """수동 실행: 다음 시각과 무관하게 즉시 1회 실행한다."""
        return self.run_schedule(sched)


def next_run_display(next_run_at: str) -> str:
    try:
        return datetime.fromisoformat(next_run_at).astimezone(timezone.utc).isoformat()
    except ValueError:
        return next_run_at
