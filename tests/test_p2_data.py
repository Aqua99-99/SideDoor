"""P2 데이터·스케줄러·클라우드 회귀 테스트
(A-01/A-02/A-03/A-05/A-07/A-10/A-12/A-13/A-14,
 B-02/B-03/B-04/B-05/B-06/B-07, C-01/C-03/C-04/C-06).

실행: .venv/bin/python tests/test_p2_data.py
- 서버를 띄우지 않고 Store/Scheduler/correlate를 직접 테스트한다. 임시 DB
  파일만 사용하므로 포트 충돌이 없고, data/perimeterproof.db 같은 실제 DB는
  건드리지 않는다. 실제 시스템은 스캔하지 않는다.
- tests/test_cycle.log에는 쓰지 않는다 (E2E 전용 로그).
"""
from __future__ import annotations

import io
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
PY = ROOT / ".venv" / "bin" / "python"
if not PY.exists():
    PY = Path(sys.executable)

from app.scheduler import Scheduler  # noqa: E402
from app.store import Store  # noqa: E402
from cloud.correlate import correlate  # noqa: E402
from cloud.synth import (  # noqa: E402
    generate_cloudtrail_events,
    generate_guardduty_findings,
)
from scanner.lifecycle import sync_from_scan, sync_from_verify  # noqa: E402

results: list[str] = []


def log(msg: str) -> None:
    print(msg, flush=True)
    results.append(msg)


def check(name: str, ok: bool, detail: str = "") -> bool:
    log(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}")
    return ok


def main() -> int:
    ok = True
    now = datetime.now(timezone.utc)
    past_iso = (now - timedelta(hours=1)).isoformat()
    future_iso = (now + timedelta(hours=5)).isoformat()

    with tempfile.TemporaryDirectory(prefix="sidedoor-p2-") as td:
        td = Path(td)

        # ---- (a) 스키마 v2 + 인덱스 (A-01/A-02/A-03) ----
        d = td / "a"
        d.mkdir()
        store = Store(d / "t.db")
        with sqlite3.connect(d / "t.db") as con:
            version = con.execute("PRAGMA user_version").fetchone()[0]
            idx = {r[0] for r in con.execute(
                "SELECT name FROM sqlite_master WHERE type='index'")}
            scols = {r[1] for r in con.execute("PRAGMA table_info(schedules)")}
            assets_sql = con.execute(
                "SELECT sql FROM sqlite_master WHERE name='scan_assets'").fetchone()[0]
            findings_sql = con.execute(
                "SELECT sql FROM sqlite_master WHERE name='scan_findings'").fetchone()[0]
        ok &= check("스키마: 신규 DB user_version=2", version == 2,
                    f"user_version={version}")
        ok &= check("A-01: 인덱스 idx_schedules_due/idx_targets_url/idx_cases_sla 존재",
                    {"idx_schedules_due", "idx_targets_url", "idx_cases_sla"} <= idx,
                    f"idx={sorted(idx)}")
        ok &= check("A-02: 중복·미사용 인덱스 idx_sessions_token/idx_audit_created 없음",
                    "idx_sessions_token" not in idx and "idx_audit_created" not in idx,
                    f"idx={sorted(idx)}")
        ok &= check("B-02/B-06: schedules에 claimed_at/claimed_by/failed_streak 컬럼",
                    {"claimed_at", "claimed_by", "failed_streak"} <= scols,
                    f"cols={sorted(scols)}")
        ok &= check("A-03: scan_assets/scan_findings 외래키 ON DELETE CASCADE",
                    "ON DELETE CASCADE" in assets_sql
                    and "ON DELETE CASCADE" in findings_sql,
                    "FK 정의 확인")
        scan_id = store.record_scan(
            "test", "http://127.0.0.1:8001",
            [{"asset": "a", "kind": "endpoint", "status": 200}],
            [{"rule": "PP-01", "title": "t", "severity": "높음", "score": 1,
              "vulnerable": 1, "status": "", "evidence": "e", "system": "recruiter"}])
        with sqlite3.connect(d / "t.db") as con:
            con.execute("PRAGMA foreign_keys = ON")
            con.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
            con.commit()
            left_a = con.execute("SELECT COUNT(*) FROM scan_assets").fetchone()[0]
            left_f = con.execute("SELECT COUNT(*) FROM scan_findings").fetchone()[0]
        ok &= check("A-03: 스캔 삭제 시 자산·발견 행도 함께 삭제됨",
                    left_a == 0 and left_f == 0, f"assets={left_a} findings={left_f}")

        # ---- (b) 체크포인트 파일 (H-09 외부 기준) ----
        d = td / "b"
        d.mkdir()
        bstore = Store(d / "b.db")
        v0 = bstore.verify_audit_chain()
        ok &= check("체크포인트 파일: 빈 DB는 checkpoint=None, 파일 없음",
                    v0["ok"] is True and v0["checkpoint"] is None
                    and not (d / "audit_checkpoint.json").exists(),
                    json.dumps(v0, ensure_ascii=False))
        bstore.record_audit("admin", "login", "첫 기록")
        cp_file = d / "audit_checkpoint.json"
        file_data = json.loads(cp_file.read_text(encoding="utf-8"))
        v1 = bstore.verify_audit_chain()
        last = bstore.list_audit(1)[0]
        ok &= check("체크포인트 파일: 첫 기록 후 파일 생성 + count=1 + db_id 포함",
                    cp_file.exists() and file_data["count"] == 1
                    and file_data["last_hash"] == last["entry_hash"]
                    and bool(file_data.get("db_id")),
                    json.dumps(file_data, ensure_ascii=False))
        ok &= check("체크포인트 파일: verify는 파일 기준, checkpoint는 {count, last_hash}",
                    v1["ok"] is True and v1.get("checkpoint_source") == "file"
                    and v1["checkpoint"] == {"count": 1, "last_hash": last["entry_hash"]},
                    json.dumps(v1, ensure_ascii=False))
        for i in range(4):
            bstore.record_audit("admin", "act", f"row {i}")
        with sqlite3.connect(d / "b.db") as con:
            con.execute("DELETE FROM audit_log WHERE id = (SELECT MAX(id) FROM audit_log)")
            con.commit()
        vb = bstore.verify_audit_chain()
        ok &= check("체크포인트 파일: 꼬리 삭제 후 verify ok=False (파일 기준)",
                    vb["ok"] is False and vb.get("checkpoint_source") == "file"
                    and vb["reason"] is not None,
                    json.dumps(vb, ensure_ascii=False))
        cp_file.unlink()
        vb2 = bstore.verify_audit_chain()
        ok &= check("체크포인트 파일: 파일이 없으면 settings로 폴백해 꼬리 삭제 검출",
                    vb2["ok"] is False and vb2.get("checkpoint_source") == "settings",
                    json.dumps(vb2, ensure_ascii=False))
        # 같은 디렉터리의 다른 DB가 쓴 파일은 이 DB의 기준으로 쓰지 않는다.
        other = Store(d / "other.db")
        other.record_audit("admin", "login", "other db")
        va = bstore.verify_audit_chain()
        ok &= check("체크포인트 파일: 다른 DB의 파일은 무시하고 settings로 폴백",
                    va["ok"] is False and va.get("checkpoint_source") == "settings",
                    json.dumps(va, ensure_ascii=False))
        vo = other.verify_audit_chain()
        ok &= check("체크포인트 파일: 파일 소유 DB는 파일 기준으로 ok=True",
                    vo["ok"] is True and vo.get("checkpoint_source") == "file",
                    json.dumps(vo, ensure_ascii=False))

        # ---- (c) A-07 레거시 DB 백필 1회 + 마커 + 경고 ----
        d = td / "c"
        d.mkdir()
        legacy = d / "legacy.db"
        with sqlite3.connect(legacy) as con:
            con.executescript("""
            CREATE TABLE targets (id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT UNIQUE NOT NULL, base_url TEXT NOT NULL,
                system TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL);
            CREATE TABLE audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL DEFAULT '', action TEXT NOT NULL,
                detail TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL);
            CREATE TABLE settings (key TEXT PRIMARY KEY,
                value TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL);
            """)
            con.execute("INSERT INTO audit_log (username, action, detail, created_at)"
                        " VALUES ('admin', 'login', 'legacy row 1', '2026-12-01T00:00:00+00:00')")
            con.execute("INSERT INTO audit_log (username, action, detail, created_at)"
                        " VALUES ('admin', 'login', 'legacy row 2', '2026-12-01T01:00:00+00:00')")
            con.commit()
        buf = io.StringIO()
        with redirect_stdout(buf):
            lstore = Store(legacy)
        marker = json.loads(lstore.get_setting("audit_backfill"))
        ok &= check("A-07: 승격 시 백필 경고 출력 + 마커 backfilled_rows=2",
                    "백필 2건" in buf.getvalue()
                    and marker["backfilled_rows"] == 2,
                    f"warn={buf.getvalue().strip()!r} marker={marker}")
        vl = lstore.verify_audit_chain()
        ok &= check("A-07: 승격 DB 체인 ok + 체크포인트 없음(구버전)",
                    vl["ok"] is True and vl["checkpoint"] is None and vl["total"] == 2,
                    json.dumps(vl, ensure_ascii=False))
        with sqlite3.connect(legacy) as con:
            version = con.execute("PRAGMA user_version").fetchone()[0]
            scols = {r[1] for r in con.execute("PRAGMA table_info(schedules)")}
        ok &= check("A-07: 승격 후 user_version=2 + v2 컬럼 추가됨",
                    version == 2
                    and {"claimed_at", "claimed_by", "failed_streak"} <= scols,
                    f"user_version={version}")
        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            lstore2 = Store(legacy)
        ok &= check("A-07: 두 번째 열기에는 백필이 다시 일어나지 않음",
                    "백필" not in buf2.getvalue()
                    and json.loads(lstore2.get_setting("audit_backfill"))["backfilled_rows"] == 2,
                    f"out={buf2.getvalue().strip()!r}")

        # ---- (d) A-10 절단 시 '…' 표시 ----
        d = td / "d"
        d.mkdir()
        dstore = Store(d / "d.db")
        dstore.record_audit("admin", "long", "A" * 1500)
        det = dstore.list_audit(1)[0]["detail"]
        ok &= check("A-10: 감사 detail 절단 시 '…' 표시, 길이 1000 유지",
                    len(det) == 1000 and det.endswith("…"), f"len={len(det)}")
        sid = dstore.record_scan(
            "test", "http://127.0.0.1:8001", [],
            [{"rule": "PP-01", "title": "t", "severity": "높음", "score": 1,
              "vulnerable": 1, "status": "", "evidence": "E" * 2500,
              "system": "recruiter"}])
        ev = dstore.get_scan(sid)["findings"][0]["evidence"]
        ok &= check("A-10: 스캔 evidence 절단 시 '…' 표시, 길이 2000 유지",
                    len(ev) == 2000 and ev.endswith("…"), f"len={len(ev)}")

        # ---- (e) A-12 finding_metrics: open에서 '재스캔 검증' 분리 ----
        d = td / "e"
        d.mkdir()
        mstore = Store(d / "m.db")
        mstore.upsert_finding_case("PP-01", "recruiter", "t", "높음", "신규")
        mstore.upsert_finding_case("PP-02", "recruiter", "t", "높음", "재스캔 검증")
        mstore.upsert_finding_case("PP-03", "recruiter", "t", "높음", "종료")
        m = mstore.finding_metrics()
        ok &= check("A-12: open은 OPEN_STATUSES만 세고 재스캔 검증은 별도 버킷",
                    m["open"] == 1 and m["pending_verification"] == 1
                    and m["total"] == 3,
                    json.dumps(m, ensure_ascii=False))

        # ---- (f) B-02 클레임 + B-06 실패 카운터 ----
        d = td / "f"
        d.mkdir()
        fstore = Store(d / "f.db")
        sch = fstore.create_schedule("recruiter", "hourly", next_run_at=past_iso)
        c1 = fstore.claim_schedule(sch["id"], "worker-A")
        c2 = fstore.claim_schedule(sch["id"], "worker-B")
        ok &= check("B-02: 첫 클레임 성공, 두 번째 클레임 차단",
                    c1 is not None and c2 is None, f"c1={c1 is not None} c2={c2 is None}")
        ok &= check("B-02: 남의 클레임 해제는 안 되고 소유자 해제만 됨",
                    fstore.release_schedule_claim(sch["id"], "worker-B") is False
                    and fstore.get_schedule(sch["id"])["claimed_by"] == "worker-A"
                    and fstore.release_schedule_claim(sch["id"], "worker-A") is True
                    and fstore.get_schedule(sch["id"])["claimed_by"] == "",
                    "release 동작 확인")
        fut = fstore.create_schedule("recruiter", "hourly", next_run_at=future_iso)
        ok &= check("B-02: 미래 예약은 due 클레임 불가",
                    fstore.claim_schedule(fut["id"], "w", require_due=True) is None,
                    "미래 예약 클레임 차단")
        ok &= check("B-02: 미래 예약도 수동 클레임은 가능",
                    fstore.claim_schedule(fut["id"], "w", require_due=False) is not None,
                    "수동 클레임 허용")
        fstore.release_schedule_claim(fut["id"], "w")
        # 오래된(죽은 워커) 클레임은 회수 가능
        fstore.claim_schedule(sch["id"], "dead-worker")
        with sqlite3.connect(d / "f.db") as con:
            old = (now - timedelta(minutes=30)).isoformat()
            con.execute("UPDATE schedules SET claimed_at = ? WHERE id = ?",
                        (old, sch["id"]))
            con.execute("UPDATE schedules SET next_run_at = ? WHERE id = ?",
                        (past_iso, sch["id"]))
            con.commit()
        ok &= check("B-02: 10분 지난 클레임은 다른 워커가 회수 가능",
                    fstore.claim_schedule(sch["id"], "worker-C") is not None,
                    "stale 클레임 회수")
        fstore.release_schedule_claim(sch["id"], "worker-C")
        fstore.mark_schedule_run(sch["id"], success=False)
        fstore.mark_schedule_run(sch["id"], success=False)
        ok &= check("B-06: 실패 2회면 failed_streak=2, 임계값(3) 미달이라 목록에 없음",
                    fstore.get_schedule(sch["id"])["failed_streak"] == 2
                    and fstore.failing_schedules() == [],
                    "streak=2")
        fstore.mark_schedule_run(sch["id"], success=False)
        ok &= check("B-06: 실패 3회면 failing_schedules에 노출됨",
                    fstore.get_schedule(sch["id"])["failed_streak"] == 3
                    and len(fstore.failing_schedules()) == 1,
                    "streak=3, 목록 1건")
        fstore.mark_schedule_run(sch["id"], success=True)
        ok &= check("B-06: 성공 시 failed_streak=0으로 초기화 + 클레임 해제됨",
                    fstore.get_schedule(sch["id"])["failed_streak"] == 0
                    and fstore.get_schedule(sch["id"])["claimed_at"] == "",
                    "streak reset")
        ok &= check("B-06: list_schedules 응답에 failed_streak 포함됨",
                    all("failed_streak" in s for s in fstore.list_schedules()),
                    "API 노출 확인")

        # ---- (g) 스케줄러: B-03/B-04/B-06/B-02/B-05 ----
        d = td / "g"
        d.mkdir()
        gstore = Store(d / "g.db")
        # B-03: scan_fn 없음 → 감사 + 다음 시각 전진 (매 tick 무음 재시도 중단)
        s3 = gstore.create_schedule("recruiter", "hourly", next_run_at=past_iso)
        before_next = gstore.get_schedule(s3["id"])["next_run_at"]
        r3 = Scheduler(gstore, scan_fn=None).run_schedule(gstore.get_schedule(s3["id"]))
        after3 = gstore.get_schedule(s3["id"])
        ok &= check("B-03: 콜백 없음 → error + schedule_error 감사 + next_run_at 전진",
                    r3["status"] == "error" and r3["reason"] == "스캔 콜백 없음"
                    and after3["next_run_at"] != before_next
                    and any(a["action"] == "schedule_error"
                            for a in gstore.list_audit(10)),
                    json.dumps(r3, ensure_ascii=False))
        # B-04: 비활성화 예약 수동 실행 차단
        s4 = gstore.create_schedule("recruiter", "hourly", next_run_at=past_iso)
        gstore.update_schedule(s4["id"], enabled=False)
        calls: list[str] = []
        sched4 = Scheduler(gstore, scan_fn=lambda t, u: calls.append(t) or 99)
        r4 = sched4.run_now(gstore.get_schedule(s4["id"]))
        ok &= check("B-04: 비활성화 예약 수동 실행 차단(blocked/403), 스캔 미실행",
                    r4["status"] == "blocked" and r4.get("http_status") == 403
                    and calls == []
                    and any(a["action"] == "schedule_manual_run_blocked"
                            for a in gstore.list_audit(10)),
                    json.dumps(r4, ensure_ascii=False))
        # 활성화 예약은 미래 next_run_at이어도 수동 실행 가능
        s5 = gstore.create_schedule("recruiter", "hourly", next_run_at=future_iso)
        r5 = sched4.run_now(gstore.get_schedule(s5["id"]))
        ok &= check("B-04: 활성화 예약 수동 실행은 next_run_at과 무관하게 실행됨",
                    r5["status"] == "done" and r5.get("scan_id") == 99 and calls == ["recruiter"],
                    json.dumps(r5, ensure_ascii=False))
        # B-06: 스케줄러 실패 경로에서 streak 증가 → 성공 시 초기화
        def _boom(t, u):
            raise RuntimeError("mock fail")
        s6 = gstore.create_schedule("recruiter", "hourly", next_run_at=past_iso)
        sched6 = Scheduler(gstore, scan_fn=_boom)
        for _ in range(3):
            gstore.update_schedule(s6["id"], next_run_at=past_iso)
            sched6.run_schedule(gstore.get_schedule(s6["id"]))
        ok &= check("B-06: 스케줄러 실패 3회 → streak=3, failing 목록 1건",
                    gstore.get_schedule(s6["id"])["failed_streak"] == 3
                    and len(gstore.failing_schedules()) == 1,
                    "streak=3")
        gstore.update_schedule(s6["id"], next_run_at=past_iso)
        r6 = Scheduler(gstore, scan_fn=lambda t, u: 7).run_schedule(
            gstore.get_schedule(s6["id"]))
        ok &= check("B-06: 이후 성공 시 streak=0으로 초기화",
                    r6["status"] == "done"
                    and gstore.get_schedule(s6["id"])["failed_streak"] == 0,
                    json.dumps(r6, ensure_ascii=False))
        # B-02: 두 스케줄러가 같은 예약을 동시에 실행하려 하면 한쪽만 실행
        started = threading.Event()

        def _slow(t, u):
            started.set()
            time.sleep(30)
            return 1

        s7 = gstore.create_schedule("recruiter", "hourly", next_run_at=past_iso)
        sched_slow = Scheduler(gstore, scan_fn=_slow)
        t = threading.Thread(
            target=lambda: sched_slow.run_schedule(gstore.get_schedule(s7["id"])),
            daemon=True)
        t.start()
        started.wait(timeout=5)
        r7 = Scheduler(gstore, scan_fn=lambda t, u: 2).run_schedule(
            gstore.get_schedule(s7["id"]))
        ok &= check("B-02: 다른 워커 실행 중이면 두 번째 실행은 skipped",
                    r7["status"] == "skipped" and r7["reason"] == "다른 워커가 실행 중",
                    json.dumps(r7, ensure_ascii=False))
        # B-05: 스캔 실행 중 stop() → 상태 남김 + 감사 기록
        sched_slow.stop(timeout=1)
        ok &= check("B-05: 스캔 중 stop() 시 stopped_while_scan_running=True + 감사 기록",
                    sched_slow.stopped_while_scan_running is True
                    and any(a["action"] == "scheduler_stop_scan_running"
                            for a in gstore.list_audit(10)),
                    "종료 시 스캔 실행 중 상태")
        sched_idle = Scheduler(gstore)
        sched_idle.start()
        time.sleep(0.2)
        sched_idle.stop(timeout=5)
        ok &= check("B-05: 유휴 상태 stop()은 오탐 없이 종료됨",
                    sched_idle.stopped_while_scan_running is False
                    and not sched_idle._thread.is_alive(),
                    "유휴 종료")

        # ---- (h) lifecycle: A-13/A-14 ----
        d = td / "h"
        d.mkdir()
        lstore = Store(d / "l.db")
        for sysname in ("recruiter", "partner"):
            lstore.upsert_finding_case("PP-01", sysname, "t", "높음", "해결")
        before = [{"rule": "PP-01", "system": "recruiter", "title": "t",
                   "severity": "높음", "vulnerable": True},
                  {"rule": "PP-01", "system": "partner", "title": "t",
                   "severity": "높음", "vulnerable": True}]
        after = [{"rule": "PP-01", "system": "recruiter", "title": "t",
                  "severity": "높음", "vulnerable": True},
                 {"rule": "PP-01", "system": "partner", "title": "t",
                  "severity": "높음", "vulnerable": False}]
        sync_from_verify(lstore, before, after)
        ok &= check("A-13: 시스템별 검증 — recruiter는 조치 중, partner만 재스캔 검증",
                    lstore.get_finding_case_by_rule("PP-01", "recruiter")["status"] == "조치 중"
                    and lstore.get_finding_case_by_rule("PP-01", "partner")["status"] == "재스캔 검증",
                    "시스템 구분 확인")
        lstore2 = Store(d / "l2.db")
        lstore2.upsert_finding_case("PP-01", "recruiter", "t", "높음", "신규")
        lstore2.upsert_finding_case("PP-02", "recruiter", "t", "높음", "신규")
        lstore2.upsert_finding_case("PP-03", "recruiter", "t", "높음", "종료")
        unseen: list[dict] = []
        sync_from_scan(lstore2, 1, [{"rule": "PP-01", "system": "recruiter",
                                     "title": "t", "severity": "높음",
                                     "vulnerable": True}], unseen=unseen)
        ok &= check("A-14: 스캔에 안 나온 열린 케이스만 unseen으로 별도 표시",
                    len(unseen) == 1 and unseen[0]["rule"] == "PP-02"
                    and unseen[0].get("not_in_scan") is True,
                    f"unseen={[u['rule'] for u in unseen]}")

        # ---- (i) 클라우드 상관: C-01/C-03/C-04/C-06 ----
        vuln = [{"rule": r, "vulnerable": True}
                for r in ("PP-01", "PP-03", "PP-04", "PP-07", "PP-10")]
        res = correlate(vuln, generate_cloudtrail_events(),
                        generate_guardduty_findings())
        ct_pp01 = [c for c in res["correlations"]
                   if c["rule"] == "PP-01" and "CloudTrail" in c["source"]]
        ct_pp10 = [c for c in res["correlations"]
                   if c["rule"] == "PP-10" and "CloudTrail" in c["source"]]
        ok &= check("C-01: 상관 distinct 8건 (합치기 전 10건에서 중복 2쌍 제거)",
                    res["count"] == 8 and len(res["correlations"]) == 8
                    and len(ct_pp01) == 1 and ct_pp01[0]["occurrences"] == 2
                    and len(ct_pp10) == 1 and ct_pp10[0]["occurrences"] == 2,
                    f"count={res['count']}")
        patched = correlate(
            [{"rule": r, "vulnerable": False}
             for r in ("PP-01", "PP-03", "PP-04", "PP-07", "PP-10")],
            generate_cloudtrail_events(), generate_guardduty_findings())
        ok &= check("C-01: 패치 모드 상관은 0건",
                    patched["count"] == 0, f"count={patched['count']}")
        ev = [dict(e) for e in generate_cloudtrail_events()]
        for i in (2, 3):
            ev[i] = dict(ev[i])
            ev[i]["resources"] = [{"ARN": "arn:aws:s3:::synthetic-bucket/recruiter/loans/750"}]
        r750 = correlate(vuln, ev, generate_guardduty_findings())
        ok &= check("C-06: loans/750은 loans/75로 매칭되지 않음 (PP-01 CloudTrail 소멸)",
                    r750["count"] == 7
                    and not any(c["rule"] == "PP-01" and "CloudTrail" in c["source"]
                                for c in r750["correlations"]),
                    f"count={r750['count']}")
        gd = generate_guardduty_findings()
        gd[0]["service"]["action"]["awsApiCallAction"]["remoteIpDetails"]["ipAddressV4"] = \
            "198.51.100.20"
        r_office = correlate(vuln, generate_cloudtrail_events(), gd)
        ok &= check("C-04: 사무실 IP GuardDuty finding은 상관 대상에서 제외됨",
                    r_office["count"] == 6, f"count={r_office['count']}")
        import cloud.correlate as corr_mod
        doc = corr_mod.__doc__ or ""
        ok &= check("C-03: docstring이 단독 조건(MaliciousIPCaller 단독·ConsoleLogin 단독)과 일치",
                    "MaliciousIPCaller 단독" in doc
                    and "ConsoleLogin 실패(AccessDenied) 단독" in doc
                    and "MaliciousIPCaller + ConsoleLogin" not in doc,
                    "docstring 확인")

        # ---- (j) B-07 숫자형 환경변수 안전 파싱 (서브프로세스) ----
        script = td / "env_int.py"
        script.write_text(
            "import sys\n"
            f"sys.path.insert(0, {str(ROOT)!r})\n"
            "import app.settings as st\n"
            "print(f'{st.SESSION_TTL_HOURS}|{st.SCHEDULER_TICK_SECONDS}')\n",
            encoding="utf-8")
        env_bad = dict(os.environ)
        env_bad["PERIMETERPROOF_SESSION_HOURS"] = "abc"
        env_bad["PERIMETERPROOF_SCHEDULER_TICK_SECONDS"] = "xyz"
        proc = subprocess.run([str(PY), str(script)], capture_output=True,
                              text=True, env=env_bad, timeout=60)
        ok &= check("B-07: 숫자 아닌 환경변수 → 경고 + 기본값(12/60)으로 기동",
                    proc.returncode == 0 and proc.stdout.strip().endswith("12|60")
                    and "경고" in proc.stdout,
                    f"rc={proc.returncode} out={proc.stdout.strip()!r}")
        env_good = dict(os.environ)
        env_good["PERIMETERPROOF_SESSION_HOURS"] = "5"
        env_good["PERIMETERPROOF_SCHEDULER_TICK_SECONDS"] = "30"
        proc = subprocess.run([str(PY), str(script)], capture_output=True,
                              text=True, env=env_good, timeout=60)
        ok &= check("B-07: 정상 숫자 환경변수는 그대로 적용(5/30)",
                    proc.returncode == 0 and proc.stdout.strip() == "5|30",
                    f"out={proc.stdout.strip()!r}")
        env_empty = dict(os.environ)
        env_empty["PERIMETERPROOF_SESSION_HOURS"] = ""
        env_empty["PERIMETERPROOF_SCHEDULER_TICK_SECONDS"] = ""
        proc = subprocess.run([str(PY), str(script)], capture_output=True,
                              text=True, env=env_empty, timeout=60)
        ok &= check("B-07: 빈 문자열 환경변수도 기본값(12/60)으로 떨어짐",
                    proc.returncode == 0 and proc.stdout.strip() == "12|60",
                    f"out={proc.stdout.strip()!r}")

    n_checks = sum(1 for r in results if r.startswith("PASS") or r.startswith("FAIL"))
    log("=" * 60)
    log(f"CHECKS: {n_checks}")
    log(f"RESULT: {'ALL PASS' if ok else 'FAILURES PRESENT'}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
