"""P2 SARIF 테스트 — scanner/sarif.py (SARIF 2.1.0 증거 내보내기).

실행: .venv/bin/python tests/test_p2_sarif.py
- 서버를 띄우지 않는다. 순수 변환 함수만 검사한다 (발견·점검 API 미사용).
- 대상은 로컬 목업뿐이다. 외부 요청을 하지 않는다.
- findings는 scanner/report.py가 쓰는 finding dict 형태이며, 키가 빠져
  있어도 기본값으로 견뎌야 한다.
- tests/test_cycle.log에는 쓰지 않는다 (E2E 전용 로그).
- 비밀정보는 전부 합성(SYNTHETIC- 접두사)이며, SARIF 출력에 비밀값이
  들어가지 않는지 검사한다.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scanner.sarif import (  # noqa: E402
    LEVEL_MAP,
    SECURITY_SEVERITY,
    build_sarif,
    build_sarif_json,
)

results: list[str] = []


def log(msg: str) -> None:
    print(msg, flush=True)
    results.append(msg)


def check(name: str, ok: bool, detail: str = "") -> bool:
    log(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}")
    return ok


# 취약 모드 전체 점검 결과와 같은 형태의 샘플 (11종, scanner/checks.py 기준).
SAMPLE_FINDINGS = [
    {"rule": "PP-01", "title": "IDOR/BOLA: 타인 고객 조회", "severity": "심각",
     "vulnerable": True, "status": "취약",
     "evidence": "GET /recruiter/loans/75 as token-a -> HTTP 200 (고객 데이터 확인)",
     "detail": "타인 고객 데이터가 반환되면 인가 누락. 403이면 양호.", "score": 90},
    {"rule": "PP-02", "title": "과도한 데이터 응답", "severity": "높음",
     "vulnerable": True, "status": "취약",
     "evidence": "GET /recruiter/loans/1 -> 노출 필드: ['rrn', 'phone']",
     "detail": "화면 표시 필드 외 민감 필드 노출 여부.", "score": 60},
    {"rule": "PP-03", "title": "인증 없는 API 노출", "severity": "심각",
     "vulnerable": True, "status": "취약",
     "evidence": "GET /api/public/loans/1 (토큰 없음) -> HTTP 200",
     "detail": "토큰 없이 200이면 취약. 401이면 양호.", "score": 90},
    {"rule": "PP-04", "title": "파일 업로드 무검증", "severity": "높음",
     "vulnerable": True, "status": "취약",
     "evidence": "POST /recruiter/upload test.html -> HTTP 200 (on_disk=True)",
     "detail": ".html 업로드를 그대로 받으면 취약. 415로 거부하면 양호.", "score": 60},
    {"rule": "PP-05", "title": "디버그 경로 노출", "severity": "보통",
     "vulnerable": True, "status": "취약",
     "evidence": "GET /debug -> HTTP 200",
     "detail": "200이면 취약. 404면 양호.", "score": 30},
    {"rule": "PP-06", "title": "SQL 인젝션 입력 검증 누락", "severity": "심각",
     "vulnerable": True, "status": "취약",
     "evidence": "GET /recruiter/search?q=' OR '1'='1 -> count=100 (baseline=0, real_sql, )",
     "detail": "주입 문자열 결과가 베이스라인보다 많으면 취약.", "score": 90},
    {"rule": "PP-07", "title": "SSRF 가능 파라미터", "severity": "높음",
     "vulnerable": True, "status": "취약",
     "evidence": "GET /api/fetch?url=http://127.0.0.1:8002/metadata -> HTTP 200",
     "detail": "내부 주소 fetch가 200이면 취약. 400으로 차단하면 양호.", "score": 60},
    {"rule": "PP-08", "title": "보안 헤더 누락", "severity": "낮음",
     "vulnerable": True, "status": "취약",
     "evidence": "누락 헤더: ['X-Content-Type-Options', 'X-Frame-Options']",
     "detail": "목업은 헤더를 설정하지 않으므로 기본적으로 취약 판정(낮음).", "score": 9},
    {"rule": "PP-09", "title": "대량 조회 허용 (페이지네이션 없음)", "severity": "높음",
     "vulnerable": True, "status": "취약",
     "evidence": "GET /recruiter/loans?limit=1000 -> count=100",
     "detail": "20건 초과 반환 시 취약. 패치 후 상한 20건.", "score": 60},
    {"rule": "PP-10", "title": "관리자 경로 외부 노출", "severity": "높음",
     "vulnerable": True, "status": "취약",
     "evidence": "GET /admin (토큰 없음) -> HTTP 200",
     "detail": "토큰 없이 200이면 취약. 401이면 양호.", "score": 60},
    {"rule": "PP-11", "title": "하드코딩 비밀정보 노출", "severity": "높음",
     "vulnerable": True, "status": "취약",
     "evidence": "/static/app.js -> 패턴: api_key, secret (값은 기록하지 않음)",
     "detail": "정적 파일에 비밀정보 패턴이 있으면 취약.", "score": 60},
]


def main() -> int:
    ok = True
    base = "http://127.0.0.1:8001"
    doc = build_sarif(SAMPLE_FINDINGS, {"base_url": base})
    run = doc["runs"][0]
    driver = run["tool"]["driver"]
    rules = {r["id"]: r for r in driver["rules"]}
    res_by_rule = {r["ruleId"]: r for r in run["results"]}

    ok &= check("최상위: $schema가 SARIF 2.1.0 표준 스키마 URL",
                doc.get("$schema", "").endswith("sarif-schema-2.1.0.json"),
                str(doc.get("$schema")))
    ok &= check("최상위: version이 2.1.0",
                doc.get("version") == "2.1.0", str(doc.get("version")))
    ok &= check("최상위: runs가 1개",
                isinstance(doc.get("runs"), list) and len(doc["runs"]) == 1,
                str(len(doc.get("runs") or [])))
    ok &= check("driver: name이 SideDoor",
                driver.get("name") == "SideDoor", str(driver.get("name")))
    ok &= check("driver: version이 현재 룰셋 PP-3.2",
                driver.get("version") == "PP-3.2", str(driver.get("version")))
    ok &= check("룰: PP-01~PP-11 전종 11개 선언",
                len(driver["rules"]) == 11 and set(rules) == {f"PP-{i:02d}" for i in range(1, 12)},
                f"rules={len(driver['rules'])}")
    ok &= check("결과: findings 11건이 그대로 results 11건",
                len(run["results"]) == 11, f"results={len(run['results'])}")
    ok &= check("결과: 모든 result에 ruleId·message·locations 존재",
                all(r.get("ruleId") and r.get("message", {}).get("text")
                    and r.get("locations") for r in run["results"]),
                "")
    ok &= check("심각도 매핑: 심각→error, 높음→error, 보통→warning, 낮음→note",
                LEVEL_MAP == {"심각": "error", "높음": "error", "보통": "warning", "낮음": "note"},
                str(LEVEL_MAP))
    ok &= check("level: PP-01(심각) error, PP-05(보통) warning, PP-08(낮음) note",
                res_by_rule["PP-01"]["level"] == "error"
                and res_by_rule["PP-05"]["level"] == "warning"
                and res_by_rule["PP-08"]["level"] == "note",
                f"PP-01={res_by_rule['PP-01']['level']}, PP-05={res_by_rule['PP-05']['level']}, "
                f"PP-08={res_by_rule['PP-08']['level']}")
    ok &= check("kind: 취약 11건 전부 fail",
                all(r["kind"] == "fail" for r in run["results"]),
                str({r["kind"] for r in run["results"]}))
    ok &= check("security-severity: 심각 9.0 / 높음 7.0 / 보통 5.0 / 낮음 3.0",
                SECURITY_SEVERITY == {"심각": "9.0", "높음": "7.0", "보통": "5.0", "낮음": "3.0"}
                and rules["PP-01"]["properties"]["security-severity"] == "9.0"
                and rules["PP-05"]["properties"]["security-severity"] == "5.0"
                and rules["PP-08"]["properties"]["security-severity"] == "3.0",
                str(SECURITY_SEVERITY))
    ok &= check("locations: PP-01 URI가 base_url + evidence 경로",
                res_by_rule["PP-01"]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                == "http://127.0.0.1:8001/recruiter/loans/75",
                res_by_rule["PP-01"]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"])
    ok &= check("locations: PP-11 URI가 base_url + /static/app.js",
                res_by_rule["PP-11"]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                == "http://127.0.0.1:8001/static/app.js",
                res_by_rule["PP-11"]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"])
    ok &= check("지문: partialFingerprints가 ruleId+URI SHA-256",
                res_by_rule["PP-01"]["partialFingerprints"]["sidedoor-v1"]
                == hashlib.sha256("PP-01|http://127.0.0.1:8001/recruiter/loans/75".encode()).hexdigest(),
                res_by_rule["PP-01"]["partialFingerprints"]["sidedoor-v1"][:16])
    ok &= check("지문: 같은 입력이면 두 번 빌드해도 지문 동일",
                build_sarif(SAMPLE_FINDINGS, {"base_url": base})["runs"][0]["results"][0]
                ["partialFingerprints"]
                == run["results"][0]["partialFingerprints"],
                "")
    ok &= check("지문: 룰이 다르면 지문도 다름",
                res_by_rule["PP-01"]["partialFingerprints"]
                != res_by_rule["PP-03"]["partialFingerprints"],
                "")
    ok &= check("집계: run.properties에 findings 11·vulnerable 11",
                run["properties"]["findings"] == 11 and run["properties"]["vulnerable"] == 11,
                str(run["properties"]))
    ok &= check("속성: result properties에 severity·status·score 보존",
                res_by_rule["PP-01"]["properties"]["severity"] == "심각"
                and res_by_rule["PP-01"]["properties"]["status"] == "취약"
                and res_by_rule["PP-01"]["properties"]["score"] == 90,
                str(res_by_rule["PP-01"]["properties"]))

    # 패치 모드 (양호) + 판정 불가 혼합.
    mixed = [
        {"rule": "PP-01", "title": "IDOR/BOLA: 타인 고객 조회", "severity": "심각",
         "vulnerable": False, "status": "양호",
         "evidence": "GET /recruiter/loans/75 as token-a -> HTTP 403", "score": 0},
        {"rule": "PP-06", "title": "SQL 인젝션 입력 검증 누락", "severity": "심각",
         "vulnerable": False, "status": "판정 불가",
         "evidence": "검색 요청 실패: SYNTHETIC-ERROR — 판정 불가", "score": 0},
    ]
    mdoc = build_sarif(mixed, {"base_url": base})
    mres = {r["ruleId"]: r for r in mdoc["runs"][0]["results"]}
    ok &= check("양호: kind pass + level none",
                mres["PP-01"]["kind"] == "pass" and mres["PP-01"]["level"] == "none",
                f"kind={mres['PP-01']['kind']}, level={mres['PP-01']['level']}")
    ok &= check("판정 불가: kind review + level note (양호로 속이지 않음)",
                mres["PP-06"]["kind"] == "review" and mres["PP-06"]["level"] == "note",
                f"kind={mres['PP-06']['kind']}, level={mres['PP-06']['level']}")
    ok &= check("룰 선언: 나온 룰만 선언 (부분 findings면 2개)",
                len(mdoc["runs"][0]["tool"]["driver"]["rules"]) == 2,
                str(len(mdoc["runs"][0]["tool"]["driver"]["rules"])))
    ok &= check("집계: indeterminate 1건 카운트",
                mdoc["runs"][0]["properties"]["indeterminate"] == 1,
                str(mdoc["runs"][0]["properties"]))

    # 키 누락 내성.
    sparse = [{}, {"rule": "PP-03"}, {"rule": "CU-01", "title": "커스텀 룰",
                                       "severity": "보통", "vulnerable": True,
                                       "status": "취약", "evidence": "GET /debug -> HTTP 200"}]
    sdoc = build_sarif(sparse, {"base_url": base})
    sres = sdoc["runs"][0]["results"]
    ok &= check("키 누락: 빈 finding dict도 예외 없이 변환",
                len(sres) == 3 and all(r.get("ruleId") for r in sres),
                str([r["ruleId"] for r in sres]))
    ok &= check("키 누락: rule 없으면 PP-00, 양호 판정이라 kind pass + level none",
                sres[0]["ruleId"] == "PP-00" and sres[0]["kind"] == "pass"
                and sres[0]["level"] == "none",
                f"ruleId={sres[0]['ruleId']}, kind={sres[0]['kind']}, level={sres[0]['level']}")
    ok &= check("키 누락: severity 없으면 룰 기본 level은 보통(warning)",
                [r for r in sdoc["runs"][0]["tool"]["driver"]["rules"] if r["id"] == "PP-00"][0]
                ["defaultConfiguration"]["level"] == "warning",
                "")
    ok &= check("키 누락: title 없으면 룰 기본 제목 사용",
                sres[1]["message"]["text"].startswith("[PP-03] 인증 없는 API 노출"),
                sres[1]["message"]["text"][:40])
    ok &= check("커스텀 룰: PP 밖 룰(CU-01)도 선언·결과 생성",
                any(r["id"] == "CU-01" for r in sdoc["runs"][0]["tool"]["driver"]["rules"])
                and sres[2]["ruleId"] == "CU-01",
                "")
    ok &= check("룰 순서: 입력이 뒤섞여도 PP-01~PP-11 순서로 선언",
                [r["id"] for r in build_sarif(list(reversed(SAMPLE_FINDINGS)),
                                              {"base_url": base})["runs"][0]["tool"]["driver"]["rules"]]
                == [f"PP-{i:02d}" for i in range(1, 12)],
                "")

    # 빈 입력·메타데이터·직렬화.
    edoc = build_sarif([])
    ok &= check("빈 findings: 유효한 SARIF (rules/results 빈 배열)",
                edoc["runs"][0]["tool"]["driver"]["rules"] == []
                and edoc["runs"][0]["results"] == []
                and edoc["runs"][0]["properties"]["findings"] == 0,
                "")
    ok &= check("metadata 없음: base_url 없이도 변환 (URI는 경로만)",
                build_sarif([SAMPLE_FINDINGS[0]])["runs"][0]["results"][0]
                ["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                == "/recruiter/loans/75",
                "")
    ok &= check("metadata 없음: 경로도 없으면 URI는 'target'",
                build_sarif([{"rule": "PP-08", "severity": "낮음", "vulnerable": True,
                              "status": "취약", "evidence": "누락 헤더: 없음"}])
                ["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
                ["artifactLocation"]["uri"] == "target",
                "")
    ok &= check("metadata: ruleset_version·tool_name 오버라이드",
                build_sarif([], {"ruleset_version": "PP-9.9", "tool_name": "SideDoor-test"})
                ["runs"][0]["tool"]["driver"]["version"] == "PP-9.9"
                and build_sarif([], {"tool_name": "SideDoor-test"})
                ["runs"][0]["tool"]["driver"]["name"] == "SideDoor-test",
                "")
    ok &= check("metadata: base_url이 run.properties에 남음",
                build_sarif([], {"base_url": base})["runs"][0]["properties"]["base_url"] == base,
                "")
    js = build_sarif_json(SAMPLE_FINDINGS, {"base_url": base})
    ok &= check("JSON: build_sarif_json이 직렬화 가능하고 라운드트립 됨",
                json.loads(js)["version"] == "2.1.0"
                and len(json.loads(js)["runs"][0]["results"]) == 11,
                f"len={len(js)}")
    ok &= check("JSON: ensure_ascii=False — 한글 그대로",
                "타인 고객 조회" in js,
                "")

    # 멀티 시스템 findings (system 키) + 비밀값 미포함.
    multi = [dict(SAMPLE_FINDINGS[0], system="recruiter"),
             dict(SAMPLE_FINDINGS[10], system="partner")]
    mdoc2 = build_sarif(multi, {"base_url": base})
    ok &= check("멀티: system 키가 result properties에 보존",
                mdoc2["runs"][0]["results"][0]["properties"]["system"] == "recruiter"
                and mdoc2["runs"][0]["results"][1]["properties"]["system"] == "partner",
                "")
    dumped = json.dumps(build_sarif(SAMPLE_FINDINGS, {"base_url": base}), ensure_ascii=False)
    ok &= check("비밀값: 출력에 합성 비밀값 패턴이 없음 (값은 기록하지 않음)",
                "AKIA" not in dumped and "SYNTHETIC-SECRET" not in dumped
                and "xoxb-" not in dumped,
                "")

    log("=" * 60)
    log(f"RESULT: {'ALL PASS' if ok else 'FAILURES PRESENT'}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
