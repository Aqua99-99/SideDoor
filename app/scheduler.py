"""예약 스캔 스케줄러 (B단계).

- 가벼운 백그라운드 스레드 방식이다. 외부 의존성(Celery/Redis)을 쓰지 않는다.
- 예약은 DB schedules 테이블에 저장되고, 서버 기동 시 DB에서 그대로
  복원된다. 기동 중 놓친 실행은 다음 tick에서 1회만 실행하고 다음
  시각으로 넘어간다 (밀린 횟수만큼 반복하지 않는다).
- 스캔 실행 자체는 main.py에서 주입하는 콜백(scan_fn)이 한다.
  스케줄러는 '언제 실행할지'만 결정한다.
- tick 간격은 PERIMETERPROOF_SCHEDULER_TICK_SECONDS 환경변수(기본 60초).
- B-02: 멀티 프로세스·멀티 워커 중복 실행 방지는 schedules 행의 원자적
  클레임(Store.claim_schedule)으로 한다. 프로세스 내 직렬화(_scan_lock)는
  그대로 유지한다.
"""
from __future__ import annotations

import os
import socket
import threading
import time
from datetime import datetime, timezone

from app.store import Store

# 스캔 중 다른 예약/수동 실행이 겹치지 않게 직렬화한다.
_scan_lock = threading.Lock()


def _worker_id() -> str:
    """B-02: 클레임 소유자 표시. 호스트:프로세스 형태다."""
    return f"{socket.gethostname()}:{os.getpid()}"


class Scheduler:
    def __init__(self, store: Store, tick_seconds: int = 60,
                 scan_fn=None):
        self.store = store
        self.tick_seconds = max(1, tick_seconds)
        self.scan_fn = scan_fn
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        # B-05: 현재 스캔 실행 중 여부. stop()이 종료 시 이 상태를 남긴다.
        self._scan_running = threading.Event()
        self.stopped_while_scan_running = False

    @property
    def scan_running(self) -> bool:
        """B-05: 지금 스캔이 실행 중인지."""
        return self._scan_running.is_set()

    def start(self) -> None:
        if self._thread is not None:
            return
        self._thread = threading.Thread(target=self._loop, daemon=True,
                                        name="perimeterproof-scheduler")
        self._thread.start()

    def stop(self, timeout: float = 30) -> None:
        """B-05: 종료 대기 시간을 5초에서 30초로 늘렸다. 그래도 스레드가
        끝나지 않으면 데몬 스레드에서 스캔이 계속될 수 있으므로, 그 사실을
        stopped_while_scan_running에 남기고 감사 로그에도 기록한다."""
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=timeout)
        # 루프 스레드가 끝났어도 수동 실행(run_now)은 API 스레드에서 스캔을
        # 돌릴 수 있으므로, 스캔 실행 중 여부는 스레드 생사와 무관하게 본다.
        if self._scan_running.is_set():
            self.stopped_while_scan_running = True
            msg = "스케줄러 종료 시 스캔 실행 중 — 데몬 스레드에서 계속될 수 있음"
            print(f"[perimeterproof] {msg}", flush=True)
            try:
                self.store.record_audit(
                    "scheduler", "scheduler_stop_scan_running", msg)
            except Exception:  # noqa: BLE001 — 종료 중 감사 실패는 무시
                pass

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

    def run_schedule(self, sched: dict, manual: bool = False) -> dict:
        """예약 1건을 실행한다. 대상이 없거나 비활성화됐으면 건너뛴다.

        B-02: 실행 전에 원자적 클레임을 잡는다. 다른 워커가 먼저 잡았으면
        조용히 건너뛴다 (이긴 워커가 실행·감사를 맡는다).
        """
        sid = sched["id"]
        worker = _worker_id()
        claimed = self.store.claim_schedule(sid, claimed_by=worker,
                                            require_due=not manual)
        if claimed is None:
            return {"schedule_id": sid, "status": "skipped",
                    "reason": "다른 워커가 실행 중"}
        sched = claimed
        try:
            return self._run_claimed(sched)
        finally:
            # mark_schedule_run이 이미 클레임을 해제했으면 no-op이다.
            # 그 전에 예외가 나도 클레임이 10분간 stuck되지 않게 해제한다.
            self.store.release_schedule_claim(sid, worker)

    def _run_claimed(self, sched: dict) -> dict:
        """클레임을 잡은 뒤의 실제 실행. 클레임 해제는 run_schedule이 맡는다."""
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
            self.store.mark_schedule_run(sid, success=None)
            self.store.record_audit("scheduler", "schedule_skipped",
                                    f"예약 {sid}: 대상 '{sched['target_name']}' 비활성화됨")
            return {"schedule_id": sid, "status": "skipped", "reason": "대상 비활성화"}
        if self.scan_fn is None:
            # B-03: 콜백 미주입도 감사에 남기고 다음 시각으로 넘긴다.
            # mark_schedule_run 없이 반환하면 매 tick 무음으로 재시도한다.
            self.store.mark_schedule_run(sid, success=None)
            self.store.record_audit("scheduler", "schedule_error",
                                    f"예약 {sid} ({sched['target_name']}):"
                                    " 스캔 콜백 없음 — 다음 주기에 재시도")
            return {"schedule_id": sid, "status": "error", "reason": "스캔 콜백 없음"}
        try:
            with _scan_lock:
                self._scan_running.set()
                try:
                    scan_id = self.scan_fn(sched["target_name"], target["base_url"])
                finally:
                    self._scan_running.clear()
        except Exception as e:  # noqa: BLE001 — 실패해도 다음 시각으로 넘긴다
            # B-06: 실패 시 failed_streak 1 증가 (mark_schedule_run).
            self.store.mark_schedule_run(sid, success=False)
            self.store.record_audit("scheduler", "schedule_failed",
                                    f"예약 {sid} ({sched['target_name']}): {e}")
            return {"schedule_id": sid, "status": "failed", "reason": str(e)}
        self.store.mark_schedule_run(sid, success=True)
        self.store.record_audit("scheduler", "schedule_run",
                                f"예약 {sid} ({sched['target_name']}) 실행 완료"
                                f" scan_id={scan_id}")
        return {"schedule_id": sid, "status": "done", "scan_id": scan_id}

    def run_now(self, sched: dict) -> dict:
        """수동 실행: 다음 시각과 무관하게 즉시 1회 실행한다.

        B-04: 비활성화된 예약의 수동 실행은 막는다. status="blocked"를
        반환하며 스캔을 실행하지 않는다. main.py의 /api/schedules/{id}/run
        핸들러는 "blocked"를 403으로 매핑해야 한다 (코디네이터 참고:
        현재 핸들러는 "failed"만 500으로 바꾸고 나머지는 200으로 반환한다).
        """
        fresh = self.store.get_schedule(sched["id"])
        if fresh is None:
            return {"schedule_id": sched["id"], "status": "error",
                    "reason": "예약을 찾을 수 없습니다."}
        if not fresh.get("enabled"):
            self.store.record_audit(
                "scheduler", "schedule_manual_run_blocked",
                f"예약 {sched['id']}: 비활성화된 예약의 수동 실행 차단")
            return {"schedule_id": sched["id"], "status": "blocked",
                    "reason": "비활성화된 예약은 수동 실행할 수 없습니다."
                              " 예약을 먼저 활성화하세요.",
                    "http_status": 403}
        return self.run_schedule(fresh, manual=True)


def next_run_display(next_run_at: str) -> str:
    try:
        return datetime.fromisoformat(next_run_at).astimezone(timezone.utc).isoformat()
    except ValueError:
        return next_run_at
