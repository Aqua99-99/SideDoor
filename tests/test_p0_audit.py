"""P0 감사 체인·스토어·스케줄러 회귀 테스트 (H-08/H-09/A-06/A-11/A-04/B-01/H-14).

실행: .venv/bin/python tests/test_p0_audit.py
- 서버를 띄우지 않고 Store/Scheduler를 직접 테스트한다. 임시 DB 파일만
  사용하므로 포트 충돌이 없고, data/perimeterproof.db 같은 실제 DB는
  건드리지 않는다. 실제 시스템은 스캔하지 않는다.
- tests/test_cycle.log에는 쓰지 않는다 (E2E 전용 로그).
"""
from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
PY = ROOT / ".venv" / "bin" / "python"
if not PY.exists():
    PY = Path(sys.executable)

from app.scheduler import Scheduler  # noqa: E402
from app.store import Store, normalize_next_run_at  # noqa: E402

results: list[str] = []


def log(msg: str) -> None:
    print(msg, flush=True)
    results.append(msg)


def check(name: str, ok: bool, detail: str = "") -> bool:
    log(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}")
    return ok


def _sla_days(sla_due: str, now: datetime) -> float:
    return (datetime.fromisoformat(sla_due) - now).total_seconds() / 86400


def main() -> int:
    ok = True
    now = datetime.now(timezone.utc)
    past_iso = (now - timedelta(hours=1)).isoformat()

    with tempfile.TemporaryDirectory(prefix="sidedoor-p0-") as td:
        td = Path(td)

        # ---- (c) 체크포인트 수립 전/후 + (h) 로컬 시드 URL ----
        store = Store(td / "c.db")
        v0 = store.verify_audit_chain()
        ok &= check("체크포인트: 빈 DB는 checkpoint=None, ok=True",
                    v0["ok"] is True and v0["checkpoint"] is None and v0["total"] == 0,
                    json.dumps(v0, ensure_ascii=False))
        ok &= check("H-14 시드: 로컬 모드는 127.0.0.1 URL",
                    store.get_target("recruiter")["base_url"] == "http://127.0.0.1:8001"
                    and store.get_target("ods")["base_url"] == "http://127.0.0.1:8003"
                    and store.get_target("partner")["base_url"] == "http://127.0.0.1:8004",
                    str([(t["name"], t["base_url"]) for t in store.list_targets()]))
        store.record_audit("admin", "login", "첫 기록")
        v1 = store.verify_audit_chain()
        last = store.list_audit(1)[0]
        ok &= check("체크포인트: 첫 기록 후 count=1, last_hash=마지막 행 해시",
                    v1["ok"] is True and v1["checkpoint"] == {"count": 1, "last_hash": last["entry_hash"]},
                    json.dumps(v1["checkpoint"], ensure_ascii=False))
        ok &= check("A-06: 신규 DB user_version=1",
                    sqlite3.connect(td / "c.db").execute(
                        "PRAGMA user_version").fetchone()[0] == 1,
                    "user_version 확인")

        # ---- (a) H-08 동시 쓰기: 8스레드 x 25회 ----
        cstore = Store(td / "a.db")
        threads = []
        for i in range(8):
            t = threading.Thread(
                target=lambda i=i: [cstore.record_audit(f"t{i}", "concurrent", f"n={j}")
                                    for j in range(25)])
            threads.append(t)
            t.start()
        for t in threads:
            t.join()
        va = cstore.verify_audit_chain()
        ok &= check("H-08 동시 쓰기: 8x25회 후 verify ok=True, total=200",
                    va["ok"] is True and va["total"] == 200,
                    json.dumps(va, ensure_ascii=False))
        with sqlite3.connect(td / "a.db") as con:
            prevs = [r[0] for r in con.execute("SELECT prev_hash FROM audit_log")]
            counts = [r[0] for r in con.execute(
                "SELECT COUNT(*) FROM audit_log WHERE entry_hash != ''")]
        ok &= check("H-08 동시 쓰기: prev_hash 중복(분기) 없음",
                    len(set(prevs)) == 200 and len(prevs) == 200,
                    f"rows={len(prevs)} distinct_prev={len(set(prevs))}")
        ok &= check("H-09 동시 쓰기: 체크포인트 count=200",
                    va["checkpoint"] == {"count": 200,
                                         "last_hash": cstore.list_audit(1)[0]["entry_hash"]},
                    json.dumps(va["checkpoint"], ensure_ascii=False))

        # ---- (b) H-09 꼬리 삭제 검출 + 중간 행 삭제 검출 ----
        bstore = Store(td / "b.db")
        for i in range(5):
            bstore.record_audit("admin", "act", f"row {i}")
        with sqlite3.connect(td / "b.db") as con:
            con.execute("DELETE FROM audit_log WHERE id = (SELECT MAX(id) FROM audit_log)")
            con.commit()
        vb = bstore.verify_audit_chain()
        ok &= check("H-09 꼬리 삭제: 마지막 행 삭제 후 verify ok=False",
                    vb["ok"] is False and vb["reason"] is not None,
                    json.dumps(vb, ensure_ascii=False))
        mstore = Store(td / "m.db")
        for i in range(5):
            mstore.record_audit("admin", "act", f"row {i}")
        with sqlite3.connect(td / "m.db") as con:
            con.execute("DELETE FROM audit_log WHERE id = "
                        "(SELECT id FROM audit_log ORDER BY id LIMIT 1 OFFSET 2)")
            con.commit()
        vm = mstore.verify_audit_chain()
        ok &= check("H-09 중간 행 삭제: 체인 불일치로 ok=False, broken_id 있음",
                    vm["ok"] is False and vm["broken_id"] is not None,
                    json.dumps(vm, ensure_ascii=False))

        # ---- (d) A-06 구버전 DB 마이그레이션 ----
        legacy = td / "legacy.db"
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
        lstore = Store(legacy)
        with sqlite3.connect(legacy) as con:
            version = con.execute("PRAGMA user_version").fetchone()[0]
            tcols = {r[1] for r in con.execute("PRAGMA table_info(targets)")}
            acol = {r[1] for r in con.execute("PRAGMA table_info(audit_log)")}
            hashes = [r[0] for r in con.execute(
                "SELECT entry_hash FROM audit_log ORDER BY id")]
        ok &= check("A-06 마이그레이션: 구버전 DB 승격 후 user_version=1",
                    version == 1, f"user_version={version}")
        ok &= check("A-06 마이그레이션: targets 신규 컬럼(owner/criticality 등) 추가됨",
                    {"owner", "type", "description", "enabled",
                     "criticality", "last_verified_at"} <= tcols,
                    f"cols={sorted(tcols)}")
        ok &= check("A-06 마이그레이션: 감사 백필로 해시 체인 채워짐",
                    "prev_hash" in acol and "entry_hash" in acol
                    and all(h not in ("", None) for h in hashes) and len(hashes) == 2,
                    f"hashes={hashes}")
        vl = lstore.verify_audit_chain()
        ok &= check("A-06 마이그레이션: 승격 DB 체인 ok + 체크포인트 없음(구버전)",
                    vl["ok"] is True and vl["checkpoint"] is None and vl["total"] == 2,
                    json.dumps(vl, ensure_ascii=False))
        lstore.record_audit("admin", "login", "승격 후 첫 기록")
        vl2 = lstore.verify_audit_chain()
        ok &= check("A-06 마이그레이션: 승격 후 첫 기록부터 체크포인트 생성됨",
                    vl2["checkpoint"] is not None and vl2["checkpoint"]["count"] == 3,
                    json.dumps(vl2["checkpoint"], ensure_ascii=False))

        # ---- (e) A-11 재오픈 시 SLA·MTTR 초기화 ----
        estore = Store(td / "e.db")
        case = estore.upsert_finding_case("PP-01", "recruiter", "t", "심각", "신규")
        estore.update_finding_case(case["id"], status="종료")
        closed = estore.get_finding_case(case["id"])
        ok &= check("A-11 전제: 종료 시 resolved_at·mttr_hours 기록됨",
                    closed["resolved_at"] != "" and closed["mttr_hours"] is not None,
                    f"resolved_at={closed['resolved_at']} mttr={closed['mttr_hours']}")
        reopened = estore.upsert_finding_case("PP-01", "recruiter", "t", "높음", "신규")
        ok &= check("A-11 재오픈: sla_due가 새 심각도(높음=7일) 기준으로 재계산됨",
                    6.9 < _sla_days(reopened["sla_due"], now) < 7.1,
                    f"sla_due={reopened['sla_due']}")
        ok &= check("A-11 재오픈: resolved_at 비워짐, mttr_hours NULL",
                    reopened["resolved_at"] == "" and reopened["mttr_hours"] is None,
                    f"resolved_at={reopened['resolved_at']!r} mttr={reopened['mttr_hours']}")
        case2 = estore.upsert_finding_case("PP-02", "recruiter", "t", "심각", "신규")
        old_sla = case2["sla_due"]
        changed = estore.upsert_finding_case("PP-02", "recruiter", "t", "보통", "신규")
        ok &= check("A-11 심각도 변경: 열린 케이스도 sla_due 재계산(보통=30일)",
                    changed["sla_due"] != old_sla
                    and 29.9 < _sla_days(changed["sla_due"], now) < 30.1,
                    f"old={old_sla} new={changed['sla_due']}")

        # ---- (f) A-04 고아 예약 + 스케줄러 대상 없음 비활성화 ----
        fstore = Store(td / "f.db")
        fstore.create_target("victim", "http://127.0.0.1:8001", "recruiter")
        s1 = fstore.create_schedule("victim", "hourly", next_run_at=past_iso)
        fstore.delete_target("victim")
        ok &= check("A-04 대상 삭제: 해당 대상의 예약도 함께 삭제됨",
                    fstore.get_schedule(s1["id"]) is None,
                    f"schedule {s1['id']} 잔존 여부")
        s2 = fstore.create_schedule("ghost2", "hourly", next_run_at=past_iso)
        sched = Scheduler(fstore)
        res = sched.run_schedule(fstore.get_schedule(s2["id"]))
        after = fstore.get_schedule(s2["id"])
        ok &= check("A-04 스케줄러: 대상 없음 시 skipped 반환",
                    res["status"] == "skipped" and res["reason"] == "대상 없음",
                    json.dumps(res, ensure_ascii=False))
        ok &= check("A-04 스케줄러: 대상 없음 시 예약 비활성화 + next_run_at 유지",
                    after["enabled"] == 0 and after["next_run_at"] == s2["next_run_at"],
                    f"enabled={after['enabled']} next_run_at={after['next_run_at']}")
        ok &= check("A-04 스케줄러: 비활성화된 고아 예약은 due 목록에서 빠짐",
                    s2["id"] not in {d["id"] for d in fstore.due_schedules()},
                    "due 목록 확인")

        # ---- (g) B-01 next_run_at 표기별 due 판정 + normalize 계약 ----
        gstore = Store(td / "g.db")
        past_z = (now - timedelta(hours=1)).isoformat().replace("+00:00", "Z")
        past_kst = (now - timedelta(hours=1)).astimezone(
            timezone(timedelta(hours=9))).isoformat()
        past_naive = (now - timedelta(hours=1)).replace(tzinfo=None).isoformat()
        future_z = (now + timedelta(hours=2)).isoformat().replace("+00:00", "Z")
        future_kst = (now + timedelta(hours=2)).astimezone(
            timezone(timedelta(hours=9))).isoformat()
        ids = {}
        for name, nxt in (("past_z", past_z), ("past_kst", past_kst),
                          ("past_naive", past_naive), ("future_z", future_z),
                          ("future_kst", future_kst)):
            ids[name] = gstore.create_schedule(
                "recruiter", "hourly", next_run_at=nxt)["id"]
        due_ids = {d["id"] for d in gstore.due_schedules()}
        ok &= check("B-01 due: 과거 Z·+09:00·naive 예약이 모두 due로 잡힘",
                    {ids["past_z"], ids["past_kst"], ids["past_naive"]} <= due_ids,
                    f"due={sorted(due_ids)}")
        ok &= check("B-01 due: 미래 Z·+09:00 예약은 due가 아님",
                    ids["future_z"] not in due_ids and ids["future_kst"] not in due_ids,
                    f"due={sorted(due_ids)}")
        ok &= check("B-01 normalize: Z 접미사 → +00:00",
                    normalize_next_run_at("2026-12-12T05:00:00Z")
                    == "2026-12-12T05:00:00+00:00",
                    normalize_next_run_at("2026-12-12T05:00:00Z"))
        ok &= check("B-01 normalize: +09:00 → UTC +00:00",
                    normalize_next_run_at("2026-12-12T14:00:00+09:00")
                    == "2026-12-12T05:00:00+00:00",
                    normalize_next_run_at("2026-12-12T14:00:00+09:00"))
        ok &= check("B-01 normalize: naive → UTC로 간주해 +00:00",
                    normalize_next_run_at("2026-12-12T05:00:00")
                    == "2026-12-12T05:00:00+00:00",
                    normalize_next_run_at("2026-12-12T05:00:00"))
        for bad in ("not-a-date", "", "2026-13-40T99:99:99"):
            try:
                normalize_next_run_at(bad)
                raised = False
            except ValueError:
                raised = True
            ok &= check(f"B-01 normalize: 파싱 실패 시 ValueError ({bad!r})", raised)

        # ---- (h) H-14 Compose 시드: 서브프로세스에서 환경변수로 확인 ----
        script = td / "compose_seed.py"
        script.write_text(
            "import sys\n"
            f"sys.path.insert(0, {str(ROOT)!r})\n"
            "from app.store import Store\n"
            "s = Store(sys.argv[1])\n"
            "print('|'.join(t['base_url'] for t in s.list_targets()))\n",
            encoding="utf-8")
        env = dict(os.environ)
        env["PERIMETERPROOF_COMPOSE"] = "1"
        proc = subprocess.run([str(PY), str(script), str(td / "compose.db")],
                              capture_output=True, text=True, env=env, timeout=60)
        urls = proc.stdout.strip()
        ok &= check("H-14 시드: Compose 모드는 서비스 이름 URL을 심음",
                    proc.returncode == 0
                    and "http://recruiter:8001" in urls
                    and "http://ods:8003" in urls
                    and "http://partner:8004" in urls
                    and "127.0.0.1" not in urls,
                    f"rc={proc.returncode} urls={urls} err={proc.stderr.strip()[-200:]}")

    n_checks = sum(1 for r in results if r.startswith("PASS") or r.startswith("FAIL"))
    log("=" * 60)
    log(f"CHECKS: {n_checks}")
    log(f"RESULT: {'ALL PASS' if ok else 'FAILURES PRESENT'}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
