# PerimeterProof 최종완료 결과보고서

2027년 영남이공대학교 사이버보안과 졸업작품 — 금융 외곽 공격면 점검기
작성일: 2026-12-11 · 룰셋 버전: PP-2.0 (PP-01~PP-10 전종 10종 + 진짜 재현 + AI 에이전트 + 멀티 시스템/클라우드)
기준 기획서: `~/workspace/goals/graduation-project-topic-for-2027/files/geumyung-oegwak-gonggyeongmyeon-gihoekseo/geumyung-oegwak-gonggyeongmyeon-gihoekseo.pdf`

> **확장 완료:** 1단계 진짜 재현, 2단계 AI 공격 에이전트, 3단계 멀티 시스템 +
> 클라우드 전부 완료 (PP-2.0). 단계별 기록은 9~11장 참고.

> **한 문장 요약 (발표·면접용):** 핵심 뱅킹이 아니라, 2026년에 실제로 뚫린
> 직원용 보조 시스템을 자동으로 찾아서 AI 공격으로 검증하고 패치까지
> 증명하는 도구입니다.

---

## 1. 최종 구조

위치: `~/workspace/goals/graduation-project-topic-for-2027/perimeterproof/`

```
perimeterproof/
├── FINAL_REPORT.md           이 문서 (최종완료 결과보고서)
├── README.md                 실행 방법, 데모 5분 흐름, 룰셋 10종 (최종 기준 업데이트)
├── requirements.txt          fastapi 0.167.0, uvicorn, httpx, python-multipart
├── run.sh / stop.sh          실행 / 종료
├── Dockerfile                Docker 격리용 (이 VM에는 Docker가 없어 로컬 격리로 구현)
├── mock_app/                 취약한 대출모집인 조회 앱 목업 (8001)
│   ├── main.py               PP-01~PP-10 전종이 심어진 API, vulnerable/patched 모드 전환
│   ├── data.py               합성 고객 100명 (실제 식별번호 형식 사용 안 함)
│   ├── db.py                 실제 SQLite DB — PP-06 진짜 SQL 실행 (1단계)
│   └── internal_service.py   내부 메타데이터 서비스 목업 (8002) — PP-07 진짜 fetch 대상 (1단계)
├── scanner/                  점검 엔진 (룰셋 PP-2.0)
│   ├── config.py             허용 대상 127.0.0.1/localhost 강제 (Compose 모드에서만 서비스 이름 허용)
│   ├── discovery.py          경로 열거 + Host 헤더 서브도메인 탐색 (자산 21개/시스템)
│   ├── multisystem.py        3개 시스템 전체 발견·점검·검증 (3단계)
│   ├── checks.py             PP-01~PP-10 전종, 교차 계정(token-a/token-b), 비파괴 중심
│   ├── risk.py               위험도 = 노출도 x 민감도 x 심각도 (기획서 6장 산정식)
│   ├── report.py             점검 형식 보고서(Markdown) 자동 생성, 해시 체인 감사 로그
│   └── verify.py             패치 전후 비교 샌드박스 검증 (승인 필요)
├── cloud/                      클라우드 상관 (3단계, 합성 로그만)
│   ├── synth.py              합성 CloudTrail/GuardDuty 로그 생성
│   └── correlate.py          로그를 PP 점검 결과와 연관
├── docker-compose.yml        멀티 시스템 구성 (5개 서비스, edge/internal 분리)
├── docs/NETWORK.md           네트워크 분리 설계 문서
├── agent/                      AI 공격 에이전트 (2단계)
│   ├── planner.py            발견+점검 결과로 4단계 공격 체인 계획 (LLM or 휴리스틱 폴백)
│   ├── executor.py           가드레일 안에서만 실행 — 승인 필요, 파괴적 행동 금지
│   └── llm.py                플러그형 LLM 백엔드 (OpenAI 호환, 환경변수로 설정)
├── app/                      대시보드 백엔드 + 프론트 (8000)
│   ├── main.py               발견/점검/검증/보고서/에이전트 API (검증·모드 전환은 사람 승인 필요)
│   └── static/index.html     자산 지도, 위험 순위, 승인 화면, 에이전트 계획 뷰
├── tests/
│   ├── test_e2e.py           발견→점검→검증→보고서 E2E 테스트 (19개 검사)
│   └── test_cycle.log        테스트 사이클 전 기록 (MVP 3회 + FINAL 3회)
└── outputs/reports/          생성된 보고서 (latest.md = 최종 6140 bytes)
```

## 2. 실행 방법

```bash
cd ~/workspace/goals/graduation-project-topic-for-2027/perimeterproof
chmod +x run.sh stop.sh
./run.sh            # 목업 8001 + 대시보드 8000 기동 (Ctrl+C로 종료)
./run.sh test       # E2E 테스트 1회 실행 (서버 자동 기동·종료)
./stop.sh           # 종료
```

- 대시보드: http://127.0.0.1:8000
- 목업 상태: http://127.0.0.1:8001/health
- 첫 실행 시 `.venv`를 만들고 의존성을 설치한다 (Python 3.12, FastAPI 0.167 확인됨).
- **제출 시 `.venv/`(약 59MB)는 가져가지 않는다.** `.gitignore`로 제외되어 있다.
  코드 + README + FINAL_REPORT + 테스트 로그만 가져가면 된다.

### 데모 5분 흐름 (기획서 7장, 최종 기준)

| 시간 | 행동 | 보여줄 증거 |
|---|---|---|
| 0:00 | 대시보드에서 ① 발견 실행 | 서브도메인·API 21개가 자산 지도에 나타남 |
| 1:00 | ② 점검 실행 | PP-01, PP-02, PP-04, PP-06, PP-07, PP-09 고위험 발견 (전종 10건) |
| 2:00 | 승인 체크 후 ③ 패치 전후 검증 | 패치 전: 타인 조회 200, 주입 검색 100건, 내부 fetch 200으로 뚫림 |
| 3:30 | 같은 화면에서 패치 후 결과 확인 | 패치 후: 403 차단, 주입 검색 0건, 내부 fetch 400 차단, 업로드 415 거부 |
| 4:30 | ④ 보고서 생성 | 점검 형식 보고서 초안 완성 (6140 bytes) |

## 3. 사이클별 테스트 결과

### MVP 단계 (이전 작업, 2026-12-11 03:02~03:03 UTC)

| 사이클 | 결과 | 내용 |
|---|---|---|
| 1 | ALL PASS (12개 검사) | 발견 19개, 취약 7건, 검증 7→1건. 단, 404 경로 1개가 자산에 잘못 포함되고 패치 후 PP-08 1건이 남는 문제 발견 |
| 2 | ALL PASS (15개 검사) | 404 제외 → 자산 18개로 정정. 패치 모드 보안 헤더 미들웨어 추가 → 검증 7→0건. 보고서에 전후 비교 추가 |
| 3 | ALL PASS | `run.sh` + curl 실제 흐름에서 프록시 환경변수(`HTTP_PROXY`)로 httpx 500 버그 발견 → 모든 `httpx.Client`에 `trust_env=False` 적용 + 테스트 하네스가 프록시 환경을 그대로 물려받도록 변경해 회귀 방지 |

### FINAL 단계 (이번 작업, 2026-12-11 03:20~03:21 UTC)

| 사이클 | 결과 | 내용 |
|---|---|---|
| FINAL 4 | **ALL PASS (19개 검사)** | PP-04/06/07 추가 후 첫 실행. 발견 21개, 점검 취약 **10건 전종**, 검증 **10→0건**, PP-01 패치 후 403, 보고서 6140 bytes 생성, 외부 호스트 400 거부. 첫 시도에 실패 없이 통과 |
| FINAL 5 | **ALL PASS (사용자 흐름 검증)** | `run.sh` 기동 + curl로 발견 21개 / 점검 취약 10건 / 검증 10→0건 / PP-01 200→403 / 보고서 생성 재확인. 패치 모드 직접 확인: PP-06 주입 검색 count=0, PP-07 내부 fetch 400, PP-04 .pdf 200 허용. PP-04 .html 직접 curl 1회 실패는 테스트 스크립트가 `/tmp/pp_test.html` 파일을 만들지 않은 스크립트 오류였고(앱 버그 아님), 파일 생성 후 재검증해 **취약 모드 .html 200 수락 / 패치 모드 .html 415 거부 / 패치 모드 .exe 415 거부** 확인. 서버 종료 확인 |
| FINAL closing | **ALL PASS (19개 검사)** | README 10종 업데이트 후 최종 E2E 재확인. 발견 21개, 취약 10건, 검증 10→0건, PP-01 403, 보고서 재생성 확인. 서버 종료 확인 (8000/8001 모두 응답 없음) |

**최종 수치 (FINAL closing 기준): 발견 21개, 점검 룰 10종, 취약 모드 취약 10건,
검증 패치 전 10건 → 패치 후 0건, PP-01 200 → 403, 보고서 6140 bytes,
E2E 19개 검사 전 항목 통과, 전체 사이클 6회 중 최종 3회 연속 ALL PASS.**

## 4. PP-01~PP-10 전체 결과표

| 룰 | 항목 | 위험도 | 취약 모드 (패치 전) | 패치 모드 (패치 후) | 패치 내용 |
|---|---|---|---|---|---|
| PP-01 | IDOR/BOLA 타인 고객 조회 | 심각 | 200으로 타인 조회 성공 | **403 차단** | 객체별 소유권 검증 추가 |
| PP-02 | 과도한 데이터 응답 | 높음 | 민감 필드 6개 노출 (rrn, phone, address, workplace, account_no, loan_limit) | 최소 필드만 반환 (id, name, loan_status) | API 응답을 화면 표시 필드로 제한 |
| PP-03 | 인증 없는 API 노출 | 심각 | 토큰 없이 200 | **401 차단** | 무인증 공개 API에 인증 필수 |
| PP-04 | 파일 업로드 무검증 | 높음 | `.html` 200 수락 (샌드박스 실제 저장) | **415 거부** (.html/.exe 모두) | 허용 확장자(.pdf/.jpg/.png) + 1MB 상한. 샌드박스 저장, 실행 금지, 점검 후 삭제 |
| PP-05 | 디버그 경로 노출 | 보통 | `/debug` 200 | **404** | 디버그 경로 제거 |
| PP-06 | SQL 인젝션 입력 검증 누락 | 심각 | `' OR '1'='1` 검색에 실제 SQLite에서 전체 **100건** 반환 | **0건** (파라미터 바인딩) | 실제 SQL 실행. 취약은 문자열 연결 쿼리, 패치는 파라미터 바인딩 |
| PP-07 | SSRF 가능 파라미터 | 높음 | 내부 서비스 fetch **200 허용** (실제 요청) | **400 차단** | 내부 주소 차단 + `https://mock.local/*`만 허용. fetch 대상은 루프백으로만 제한 |
| PP-08 | 보안 헤더 누락 | 낮음 | 헤더 누락 | 헤더 설정 (`X-Content-Type-Options`, `X-Frame-Options`) | 패치 모드 보안 헤더 미들웨어 |
| PP-09 | 대량 조회 허용 | 높음 | limit=1000에 100건 반환 | **20건 상한** | 조회 상한 20건 적용 |
| PP-10 | 관리자 경로 외부 노출 | 높음 | 토큰 없이 200 | **401 차단** | 관리자 경로 인증 필수 |

## 5. 이번 FINAL 작업에서 만든/고친 파일

| 파일 | 변경 |
|---|---|
| `mock_app/main.py` | PP-04 업로드(`POST /recruiter/upload`, 확장자·크기 검증, 디스크 저장 없음), PP-06 검색(`GET /recruiter/search`, 리터럴 매칭 / 주입 시뮬레이션), PP-07 fetch(`GET /api/fetch`, 내부 주소 결정 시뮬레이션, 실제 요청 없음) 엔드포인트 추가 |
| `scanner/checks.py` | PP-04/06/07 룰 추가, 룰셋 10종 완성. PP-04는 무해한 마커 파일 업로드로 판정, PP-06/07은 비파괴 GET만 사용 |
| `scanner/discovery.py` | 경로 후보에 `/recruiter/search`, `/recruiter/upload`, `/api/fetch` 추가 (발견 18개 → 21개) |
| `scanner/config.py` | 룰셋 버전 PP-1.0 → **PP-1.1** |
| `scanner/report.py` | 조치 권고에 PP-04/06/07 근본 수정안 추가 |
| `requirements.txt` | `python-multipart==0.0.20` 추가 (업로드 엔드포인트용) |
| `tests/test_e2e.py` | 10종 기준 기대값 업데이트 (취약 10건, 보고서 "10건→0건" 문구, PP-04/06/07 항목 포함, 패치 전 PP-06/07 직접 확인 추가) |
| `tests/test_cycle.log` | FINAL 사이클 4·5·closing 기록 이어서 추가 (전 114줄) |
| `README.md` | 10종 기준 전면 업데이트 (구조, 기대 결과, 데모 흐름, 룰셋표, 한계) |
| `FINAL_REPORT.md` | 신규 작성 (이 문서) |
| `outputs/reports/latest.md` | 최종 보고서 재생성 (6140 bytes, PP-04/06/07 포함) |

## 6. 아직 안 되는 것 / 한계 (솔직하게)

- **발견은 워드리스트 기반 열거다.** 실제 DNS/CT 로그 연동은 미구현이다.
- **PP-04/06/07은 1단계 확장으로 진짜 재현이 됐다.** PP-06은 실제
  SQLite에 진짜 SQL을 실행하고, PP-04는 샌드박스 임시 디렉토리에 실제
  저장(실행 금지, 점검 후 삭제)하며, PP-07은 내부 서비스(8002)로 실제
  HTTP 요청을 보낸다. fetch 대상은 루프백으로만 제한하고
  169.254.169.254와 사설 대역은 절대 요청하지 않는다.
- **클라우드 상관은 합성 로그 기준이다.** 실제 AWS 계정·실제
  CloudTrail/GuardDuty 로그 연동이 아니다.
- **Docker Compose는 파일로 구성돼 있고 문법 검증이 되지만, 이 VM에는
  Docker가 없어 실제 컨테이너 기동 검증은 발표 환경에서 해야 한다.**
  로컬 모드로는 전체 테스트가 돌아간다.
- **Celery/Redis 작업 큐**는 미구현이다.
- **대시보드는 단일 사용자 로컬용이다.** 다중 사용자·로그인 기능이 없다.
- **실금융망·제3자 시스템에는 절대 적용할 수 없다.** 대상은 로컬 목업뿐이며,
  스캐너는 코드 차원에서 외부 호스트를 거부한다(테스트에서 400 거부 확인).
- 시장 수치·가격 가설은 기획서 부록의 2차 인용 한계를 그대로 따른다.

## 7. 안전 가드레일 확인 결과

- 스캐너 대상은 `127.0.0.1/localhost`로 코드 강제 (`config.validate_base_url`).
  외부 호스트(`https://example.com`) 발견 요청은 **400으로 거부**됨을 테스트에서 확인.
- 검증·모드 전환은 사람 승인(`approved=true`)이 없으면 **400으로 거부**됨.
- 데이터는 합성 데이터 100명뿐. 주민등록번호 등 실제 식별번호 형식은 일절 사용하지 않음.
- PP-04 업로드 파일은 샌드박스 임시 디렉토리에만 저장하고 실행하지 않는다.
  점검 후 `/admin/uploads/cleanup`으로 삭제한다 (테스트에서 삭제 확인).
- PP-06은 실제 SQLite DB에 진짜 SQL을 실행한다. 취약 모드는 문자열 연결
  쿼리, 패치 모드는 파라미터 바인딩이다. 데이터는 합성 데이터 100명뿐이다.
- PP-07은 내부 서비스(127.0.0.1:8002)로만 실제 요청을 보낸다.
  169.254.169.254와 사설 대역, 외부 인터넷 요청은 코드로 차단한다.
- 테스트 종료 후 서버는 모두 종료됨을 확인했다 (8000/8001/8002 응답 없음).

## 8. 다음에 할 수 있는 일 (우선순위 순)

1. **데모 영상 백업** — 기획서 7장의 5분 흐름을 녹화해 현장 네트워크 문제에 대비.
2. **발표 환경 Docker 기동 검증** — `docker compose up --build`로 5개
   컨테이너가 뜨는지, 네트워크 분리가 동작하는지 확인.
3. **Celery/Redis 작업 큐** — 대량 자산 점검의 병렬 처리.
4. **실제 LLM 연결 데모** — `PERIMETERPROOF_LLM_*` 환경변수로 LLM을 붙여
   에이전트 계획이 LLM 추론으로 바뀌는 것을 시연 (키 노출 금지).

## 11. 확장 3단계 — 멀티 시스템 + 클라우드 (PP-2.0, 2026-12-11)

목업이 하나뿐이라 "외곽 공격면"이라는 말에 비해 무대가 좁다는 지적을
받고, 시스템을 3개로 늘리고 클라우드 로그 상관까지 붙였다.

**멀티 시스템:**
- 대출모집인(8001), ODS 직원 포털(8003), 외주 파트너 포털(8004).
  같은 목업 이미지를 별도 프로세스·별도 SQLite DB로 띄운다.
- 발견 21개/시스템 → 전체 63개, 점검 취약 10건/시스템 → 전체 30건,
  전체 검증 30건 → 0건.
- `docker-compose.yml`: 서비스 5개(dashboard, recruiter, ods, partner,
  internal), 네트워크 2개(edge/internal). 대시보드는 internal 네트워크에
  없어 내부 서비스에 직접 닿지 못하고, 목업의 `/api/fetch`로만 닿는다.
  호스트 게시 포트는 전부 127.0.0.1 전용. 설계는 `docs/NETWORK.md` 참고.
- 이 VM에는 Docker가 없어 compose 파일은 E2E 테스트에서 PyYAML로 문법을
  검증하고, `./run.sh`는 로컬 멀티 모드로 같은 구성을 띄운다.
  `./run.sh compose`는 Docker가 있으면 compose로, 없으면 로컬 멀티 모드로
  기동한다.
- 스캐너 가드레일은 유지된다. 서비스 이름(recruiter/ods/partner/internal)은
  `PERIMETERPROOF_COMPOSE=1`일 때만 대상으로 허용하고, 로컬 모드에서는
  127.0.0.1/localhost만 허용한다.

**클라우드 상관 (합성 로그만, 실제 AWS 계정 없음):**
- `cloud/synth.py`: 합성 CloudTrail 이벤트 12건 + GuardDuty 형식 finding 3건 생성.
- `cloud/correlate.py`: 외부 IP GetObject → PP-03, 타인 조회 → PP-01,
  외부 업로드 → PP-04, fetch 접근 → PP-07, GuardDuty 자격정보 유출 징후 →
  PP-07/PP-01 등으로 연관. 상관 11건 도출 (PP-01/03/04/07/10 포함).
- 대시보드 7번 섹션과 보고서 7장에 클라우드 상관 섹션을 추가했다.

**3단계 최종 수치:** 전체 발견 63개(시스템당 21개), 점검 룰 10종/시스템,
취약 모드 취약 30건(시스템당 10건), 전체 검증 패치 전 30건 → 패치 후 0건,
보고서 17109 bytes(클라우드 상관 섹션 포함),
클라우드 상관 11건(CloudTrail 12건·GuardDuty 3건 기준),
E2E **49개 검사 전 항목 통과 (ALL PASS)**, 서버 종료 확인.

**3단계에서 만든/고친 파일:**
| 파일 | 변경 |
|---|---|
| `docker-compose.yml` | 신규. 서비스 5개, edge/internal 네트워크 분리, 127.0.0.1 전용 포트 게시 |
| `docs/NETWORK.md` | 신규. 네트워크 분리 설계 문서 |
| `scanner/multisystem.py` | 신규. 3개 시스템 전체 발견·점검·검증 (`discover_all`/`scan_all`/`verify_all`) |
| `cloud/synth.py` | 신규. 합성 CloudTrail/GuardDuty 로그 생성 |
| `cloud/correlate.py` | 신규. 로그를 PP 점검 결과와 연관 (결정적 규칙) |
| `cloud/__init__.py` | 신규. 모듈 설명 |
| `scanner/config.py` | Compose 모드 허용 호스트 + `internal_metadata_url()` 추가, 룰셋 버전 PP-1.3 → **PP-2.0** |
| `scanner/checks.py` | PP-07 대상을 `internal_metadata_url()`로 변경 |
| `scanner/report.py` | 클라우드 상관 섹션(7장) 추가 |
| `agent/executor.py` | 내부 메타데이터 URL을 `internal_metadata_url()`로 변경 |
| `mock_app/main.py` | `_fetchable`에 Compose 모드 `internal` 호스트 허용 추가 |
| `app/main.py` | `/api/discover-all`, `/api/scan-all`, `/api/verify-all`, `/api/cloud` 추가, 보고서를 멀티 기준·클라우드 포함으로 변경, `PERIMETERPROOF_BASE_URL` 지원 |
| `app/static/index.html` | 7번 섹션 "멀티 시스템 + 클라우드" 뷰 추가 |
| `tests/test_e2e.py` | ODS(8003)/파트너(8004) 기동 + 3단계 검사 13개 추가 (49개 검사) |
| `run.sh` / `stop.sh` | 로컬 멀티 모드 5개 프로세스 기동·종료 (이미 1단계에서 추가, 3단계에서 확정) |
| `README.md` / `FINAL_REPORT.md` | 3단계 기준 업데이트 (이 문서) |

## 9. 확장 1단계 — 진짜 재현 (PP-1.2, 2026-12-11)

졸업작품으로 내밀기엔 PP-04/06/07이 시뮬레이션이라는 지적을 받고, 세 룰을
진짜 재현으로 바꿨다.

| 항목 | 전 (시뮬레이션) | 후 (진짜 재현) | 확인 방법 |
|---|---|---|---|
| PP-06 | 메모리 목록 리터럴 매칭 | 실제 SQLite DB에 진짜 SQL 실행. 취약은 문자열 연결 쿼리, 패치는 파라미터 바인딩 | 주입 검색 100건 + DB 파일 직접 쿼리 100건 |
| PP-04 | 디스크 저장 없음, 메모리 기록만 | 샌드박스 임시 디렉토리에 실제 저장, 실행 금지 | 업로드 목록에서 test.html `exists_on_disk=True` 확인 후 cleanup으로 삭제 |
| PP-07 | 결정만 시뮬레이션, 요청 없음 | 내부 서비스(127.0.0.1:8002/metadata)로 실제 HTTP 요청 | 응답 본문에 `internal-metadata` 수신 확인 |

**1단계 최종 수치:** 발견 21개, 점검 룰 10종, 취약 모드 취약 10건,
검증 패치 전 10건 → 패치 후 0건, PP-01 200 → 403, 보고서 6276 bytes,
E2E **26개 검사 전 항목 통과 (ALL PASS)**, 서버 종료 확인.

**1단계에서 만든/고친 파일:**
| 파일 | 변경 |
|---|---|
| `mock_app/db.py` | 신규. 실제 SQLite DB 초기화·시딩·검색 (문자열 연결 vs 파라미터 바인딩) |
| `mock_app/internal_service.py` | 신규. 내부 메타데이터 서비스 목업 (8002, 합성 더미) |
| `mock_app/main.py` | PP-04 실제 샌드박스 저장 + `/recruiter/uploads` + `/admin/uploads/cleanup`, PP-06 DB 검색 연동, PP-07 루프백 한정 실제 fetch, `MOCK_SERVICE` 라벨(3단계 준비) |
| `scanner/checks.py` | PP-04 저장 여부 확인, PP-06 `real_sql`/`query_kind` 확인, PP-07 대상을 8002/metadata로 변경 |
| `scanner/config.py` | 룰셋 버전 PP-1.1 → **PP-1.2** |
| `tests/test_e2e.py` | 내부 서비스(8002) 기동 + 진짜 재현 검사 7개 추가 (26개 검사) |
| `run.sh` / `stop.sh` | 내부 서비스(8002) 기동·종료 추가, compose 모드 뼈대 추가 (3단계) |
| `.gitignore` | `mock_app/customers*.db`, `cloud/logs/*.json` 제외 추가 |
| `requirements.txt` | `pyyaml==6.0.2` 추가 (3단계 compose 검증용) |
| `README.md` / `FINAL_REPORT.md` | 1단계 기준 업데이트 (이 문서) |

## 10. 확장 2단계 — AI 공격 에이전트 (PP-1.3, 2026-12-11)

"AI 공격"이라는 말을 쓰면서 정작 AI가 없던 문제를 해결했다. 발견+점검
결과를 보고 다단계 공격 체인을 계획하고, 가드레일 안에서만 실행하는
에이전트를 붙였다.

**공격 체인 (4단계 고정):**

| 단계 | 내용 | 승인 필요 | 실행 방식 |
|---|---|---|---|
| 1 정찰 | 발견 자산 목록 확인 | 불필요 | 대시보드 `/api/discover` 호출 |
| 2 PP-01 타인 조회 | 모집인 A 토큰으로 B 담당 고객(75번) 조회 | 필요 | 읽기 전용 GET |
| 3 PP-07 피벗 | `/api/fetch`로 내부 서비스(8002) 도달 시도 | 필요 | 읽기 전용 GET |
| 4 유출 경로 확인 | 내부 메타데이터 응답 필드 수만 확인 | 필요 | 데이터 반출 없음 |

**가드레일 (테스트로 확인):**
- 대상은 127.0.0.1/localhost로 강제. 외부 대상 계획 요청은 400 거부.
- 승인 없으면 악용 단계 3개가 blocked, 정찰만 executed.
- 허용 행동은 읽기 전용 4종뿐. 허용 목록 밖 행동은 refused.
- LLM은 플러그형: `PERIMETERPROOF_LLM_BASE_URL`·`PERIMETERPROOF_LLM_API_KEY`·
  `PERIMETERPROOF_LLM_MODEL` 환경변수로 OpenAI 호환 API를 연결하고, 키가
  없으면 결정적 휴리스틱 플래너로 동작하며 계획에 `heuristic-fallback`이라고
  명시한다. 키를 코드에 넣지 않는다.

**2단계 최종 수치:** 발견 21개, 점검 룰 10종, 취약 모드 취약 10건,
검증 패치 전 10건 → 패치 후 0건, 보고서 6276 bytes,
에이전트 계획 4단계 / 승인 없이 실행 시 executed 1·blocked 3 /
승인 후 executed 4·blocked 0, 유출 확인은 데이터 반출 없음,
E2E **35개 검사 전 항목 통과 (ALL PASS)**, 서버 종료 확인.

**2단계에서 만든/고친 파일:**
| 파일 | 변경 |
|---|---|
| `agent/planner.py` | 신규. 4단계 체인 계획, LLM 추론 or 휴리스틱 폴백 |
| `agent/executor.py` | 신규. 가드레일 실행기 — 승인·대상·허용 행동 검증, 읽기 전용 실행 |
| `agent/llm.py` | 신규. OpenAI 호환 백엔드 (환경변수 설정, 실패 시 None → 폴백) |
| `agent/__init__.py` | 신규. 모듈 안전 원칙 문서화 |
| `app/main.py` | `/api/agent/plan`, `/api/agent/run` 추가 |
| `app/static/index.html` | 6번 섹션 "AI 공격 에이전트" 계획 뷰 추가 |
| `scanner/config.py` | 룰셋 버전 PP-1.2 → **PP-1.3** |
| `tests/test_e2e.py` | 에이전트 검사 9개 추가 (35개 검사) |
| `README.md` / `FINAL_REPORT.md` | 2단계 기준 업데이트 (이 문서) |

## 12. 대시보드 UI 재디자인 (2026-12-11)

한국 보안엔지니어가 실무에서 쓰기 쉽게 `app/static/index.html`을 전면 재디자인했다. 단일 HTML 파일(인라인 CSS/JS만, 외부 CDN 의존성 없음 — 오프라인 환경에서도 열림)이며, 기존 API(`/api/discover`, `/api/scan`, `/api/verify`, `/api/mode`, `/api/report`, `/api/state`, `/api/agent/plan`, `/api/agent/run`, `/api/discover-all`, `/api/scan-all`, `/api/verify-all`, `/api/cloud`)와 기존 element id·JS 함수 구조는 그대로 유지해 E2E 테스트가 깨지지 않는다. 상단 헤더에 제품명·룰셋 PP-2.0·현재 모드(취약/패치, 목업 `/health`의 patched 플래그로 표시)·대상을 표시하고, 핵심 지표 카드(발견 자산·취약 건수·검증 전후·보고서) → ① 발견 → ② 점검 → ③ 검증 → ④ 보고서 단계 카드(각 단계 실행 버튼 + 대기/실행 중/완료/오류 상태 표시) → 자산 지도(진입점/API/직원용/모집인용/관리용/외주별 필터, HTTP 상태 칩) → 위험 순위(위험도 칩 심각/높음/보통/낮음 색상 구분, 점수 바, 취약/양호 판정 칩, 패치 전후 비교 배너) → 검증 결과 → 보고서 → 6번 AI 공격 에이전트 → 7번 멀티 시스템 + 클라우드 순서다. 승인(approved) 체크박스는 상단 승인 카드에 눈에 띄게 배치했고 승인 상태를 "승인됨/미승인"으로 표시한다. 승인 없이는 검증·모드 전환·에이전트 악용 단계가 실행되지 않으며(400 오류로 안내) 이를 라이브 스모크 테스트로도 확인했다. 반응형 레이아웃으로 노트북 화면에서 표가 넘치지 않게 했다. 재디자인 후 `./run.sh test` E2E **49개 검사 전 항목 통과 (ALL PASS)**, JS 문법 검사(node --check) 통과, 서버 종료 확인.

**재디자인에서 고친 파일:** `app/static/index.html` 전면 재작성, `README.md`·`FINAL_REPORT.md`에 대시보드 설명 추가(이 문서), `tests/test_cycle.log`에 사이클 기록 추가.
