# 사이드도어(SideDoor) 최종완료 결과보고서

2027년 영남이공대학교 사이버보안과 졸업작품 — 보조 시스템 인가 검증·패치 재검증·증적 플랫폼
작성일: 2026-12-11 · 룰셋 버전: PP-3.2 (PP-3.1 + PP-11 하드코딩 비밀정보 점검 룰)
기준 기획서: `~/workspace/goals/graduation-project-topic-for-2027/files/geumyung-oegwak-gonggyeongmyeon-gihoekseo/geumyung-oegwak-gonggyeongmyeon-gihoekseo.pdf`

> **확장 완료:** 1단계 진짜 재현, 2단계 AI 공격 에이전트, 3단계 멀티 시스템 +
> 클라우드 전부 완료 (PP-2.0). 단계별 기록은 9~11장 참고.
> **제품화 완료:** v3.0 A단계(영속 저장소·인증·설정 정리, 13장),
> B단계(대상 관리·예약 스캔·알림·내보내기·해시 체인·lifecycle·커스텀 룰, 14장),
> C단계(GUI 운영 콘솔, 15장), D단계(검증·문서·배포, 16장).
> **피벗 #1 (2026-12-12):** 금융권 수요 검증 결과에 따라 타깃을 외주·협력사 +
> 중소 금융기관의 보조 시스템으로 바꾸고, 자산 책임자·분류·최종 확인일,
> 미등재 자산 찾기, 평가기준 형식 내보내기, 은행 제출용 증적을 추가했다 (16장).
> 현재 기준: 제품 버전 v3.3.1 · E2E 256개 검사 ALL PASS, 발견 72개, 취약 33건 → 패치 후 0건.
> **GitHub 트렌드 사이클 (2026-12-12):** Nuclei 템플릿 호환 러너, ffuf 방식 발견 강화,
> PP-11 하드코딩 비밀정보 점검을 추가했다 (20장).

> **한 문장 요약 (발표·면접용):** 외주·협력사 시스템과 중소 금융기관의 보조
> 시스템을 대상으로, 인가 검증을 자동으로 하고 패치가 실제로 막는지 재검증해,
> 은행·검사 제출용 증적까지 남기는 도구입니다. 금융보안원 Atlas ASM과는 대체가
> 아니라 보완 관계입니다.

---

## 1. 최종 구조

위치: `~/workspace/goals/graduation-project-topic-for-2027/perimeterproof/`

```
perimeterproof/
├── FINAL_REPORT.md           이 문서 (최종완료 결과보고서)
├── README.md                 실행 방법, 데모 5분 흐름, 룰셋 11종 (최종 기준 업데이트)
├── requirements.txt          fastapi 0.167.0, uvicorn, httpx, python-multipart
├── run.sh / stop.sh          실행 / 종료
├── Dockerfile                Docker 격리용 (이 VM에는 Docker가 없어 로컬 격리로 구현)
├── mock_app/                 취약한 대출모집인 조회 앱 목업 (8001)
│   ├── main.py               PP-01~PP-11 전종이 심어진 API, vulnerable/patched 모드 전환
│   ├── data.py               합성 고객 100명 (실제 식별번호 형식 사용 안 함)
│   ├── db.py                 실제 SQLite DB — PP-06 진짜 SQL 실행 (1단계)
│   └── internal_service.py   내부 메타데이터 서비스 목업 (8002) — PP-07 진짜 fetch 대상 (1단계)
├── scanner/                  점검 엔진 (룰셋 PP-3.2)
│   ├── config.py             허용 대상 127.0.0.1/localhost 강제 (Compose 모드에서만 서비스 이름 허용)
│   ├── discovery.py          경로 열거 + Host 헤더 서브도메인 탐색 (자산 24개/시스템)
│   ├── multisystem.py        3개 시스템 전체 발견·점검·검증 (3단계, B단계: 대상 필터)
│   ├── checks.py             PP-01~PP-11 전종, 교차 계정(token-a/token-b), 비파괴 중심
│   ├── risk.py               위험도 = 노출도 x 민감도 x 심각도 (기획서 6장 산정식)
│   ├── report.py             점검 형식 보고서(Markdown) 자동 생성, 해시 체인 감사 로그
│   ├── pdf_report.py         보고서 PDF 내보내기 (B단계, 내장 한글 폰트, 오프라인)
│   ├── lifecycle.py          발견 lifecycle 동기화·전이표·SLA·MTTR (B단계)
│   ├── custom_rules.py       YAML 커스텀 룰 로드·검증·실행, GET 탐지만 (B단계)
│   └── verify.py             패치 전후 비교 샌드박스 검증 (승인 필요)
├── cloud/                      클라우드 상관 (3단계, 합성 로그만)
│   ├── synth.py              합성 CloudTrail/GuardDuty 로그 생성
│   └── correlate.py          로그를 PP 점검 결과와 연관
├── docker-compose.yml        멀티 시스템 구성 (5개 서비스, edge/internal 분리)
├── agent/                      AI 공격 에이전트 (2단계)
│   ├── planner.py            발견+점검 결과로 6단계 조건부 공격 체인 계획 (LLM or 휴리스틱 폴백)
│   ├── executor.py           가드레일 안에서만 실행 — 승인 필요, 파괴적 행동 금지
│   └── llm.py                플러그형 LLM 백엔드 (OpenAI 호환, 환경변수로 설정)
├── app/                      대시보드 백엔드 + 프론트 (8000)
│   ├── main.py               발견/점검/검증/보고서/에이전트 API (검증·모드 전환은 사람 승인 필요)
│   ├── settings.py           설정 로딩 한 곳 (.env + 환경변수, B단계: 웹훅·스케줄러)
│   ├── store.py              SQLite 영속 저장소 (B단계: 대상 필드·예약·설정·웹훅 기록·케이스·해시 체인)
│   ├── auth.py               로그인·bcrypt 해시·세션·역할 3종 (v3.0 A단계)
│   ├── notify.py             심각 finding 웹훅 알림, 재시도 1회 (B단계)
│   ├── scheduler.py          예약 스캔 백그라운드 스레드 스케줄러 (B단계)
│   ├── fonts/                PDF용 한글 서브셋 폰트 Noto Sans KR Regular/Bold (B단계, OFL)
│   └── static/index.html     자산 지도, 위험 순위, 승인 화면, 에이전트 계획 뷰
├── rules/custom/             YAML 커스텀 룰 (B단계, 샘플 CU-01)
├── scripts/subset_font.py    PDF 폰트 서브셋 빌드 스크립트 (B단계)
├── docs/
│   ├── INSTALL.md            설치·환경 설정·문제 해결·망분리 설치
│   ├── OPERATIONS.md         운영 매뉴얼 — 대상·예약·승인·lifecycle·감사·알림
│   ├── SALES.md              판매 관점 문서 — 구매자·도입 효과·차별점
│   ├── ATTACK-TTP.md         PP 룰 ↔ ARTEX TTP 매핑·재현 범위·비임베드 근거
│   ├── NETWORK.md            네트워크 분리 설계 문서
│   ├── DOCKER.md             Docker 실제 실행 검증 기록 (v3.0 A단계)
│   ├── TRENDS.md             트렌드·디자인 조사 (P1 커스텀 룰, P2 lifecycle 근거)
│   ├── PDF_FONT.md           PDF 한글 폰트 선정·준비 방법 (B단계)
│   ├── brand/                브랜드 가이드라인·로고 SVG·파비콘
│   └── screenshots/          README용 실제 화면 스크린샷 7장
├── tests/
│   ├── test_e2e.py           발견→점검→검증→보고서 E2E 테스트 (168개 검사, 현재 기준)
│   └── test_cycle.log        테스트 사이클 전 기록
└── outputs/reports/          생성된 보고서 (latest.md)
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
| 0:00 | 대시보드에서 ① 발견 실행 | 서브도메인·API 24개가 자산 지도에 나타남 |
| 1:00 | ② 점검 실행 | PP-01, PP-02, PP-04, PP-06, PP-07, PP-09 고위험 발견 (전종 11건) |
| 2:00 | 승인 체크 후 ③ 패치 전후 검증 | 패치 전: 타인 조회 200, 주입 검색 100건, 내부 fetch 200으로 뚫림 |
| 3:30 | 같은 화면에서 패치 후 결과 확인 | 패치 후: 403 차단, 주입 검색 0건, 내부 fetch 400 차단, 업로드 415 거부 |
| 4:30 | ④ 보고서 생성 | 점검 형식 보고서 초안 완성 (30,214 bytes, 2026-12-12 현재 `outputs/reports/latest.md` 실측) |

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

## 4. PP-01~PP-11 전체 결과표

| 룰 | 항목 | 위험도 | 취약 모드 (패치 전) | 패치 모드 (패치 후) | 패치 내용 |
|---|---|---|---|---|---|
| PP-01 | IDOR/BOLA 타인 고객 조회 | 심각 | 200으로 타인 조회 성공 | **403 차단** | 객체별 소유권 검증 추가 |
| PP-02 | 과도한 데이터 응답 | 높음 | 민감 필드 6개 노출 (rrn, phone, address, workplace, account_no, loan_limit) | 최소 필드만 반환 (id, name, loan_status) | API 응답을 화면 표시 필드로 제한 |
| PP-03 | 인증 없는 API 노출 | 심각 | 토큰 없이 200 | **401 차단** | 무인증 공개 API에 인증 필수 |
| PP-04 | 파일 업로드 무검증 | 높음 | `.html` 200 수락 (샌드박스 실제 저장) | **415 거부** (.html/.exe 모두) | 허용 확장자(.pdf/.jpg/.png) + 1MB 상한. 샌드박스 저장, 실행 금지, 점검 후 삭제 |
| PP-05 | 디버그 경로 노출 | 보통 | `/debug` 200 | **404** | 디버그 경로 제거 |
| PP-06 | SQL 인젝션 입력 검증 누락 | 심각 | `' OR '1'='1` 검색에 실제 SQLite에서 전체 **100건** 반환 (베이스라인 0건보다 많으면 취약 판정) | **0건** (파라미터 바인딩) | 실제 SQL 실행. 취약은 문자열 연결 쿼리, 패치는 파라미터 바인딩 |
| PP-07 | SSRF 가능 파라미터 | 높음 | 내부 서비스 fetch **200 허용** (실제 요청) | **400 차단** | 내부 주소 차단 + `https://mock.local/*`만 허용. fetch 대상은 루프백으로만 제한 |
| PP-08 | 보안 헤더 누락 | 낮음 | 헤더 누락 | 헤더 설정 (`X-Content-Type-Options`, `X-Frame-Options`) | 패치 모드 보안 헤더 미들웨어 |
| PP-09 | 대량 조회 허용 | 높음 | limit=1000에 100건 반환 | **20건 상한** | 조회 상한 20건 적용 |
| PP-10 | 관리자 경로 외부 노출 | 높음 | 토큰 없이 200 | **401 차단** | 관리자 경로 인증 필수 |
| PP-11 | 하드코딩 비밀정보 노출 | 높음 | `/static/app.js`에 합성 키·토큰·개인키 패턴 6종 검출 (값은 evidence에 기록 안 함) | **404** (파일 제거) | 정적 파일에서 비밀정보 제거, 환경변수·비밀정보 저장소 주입, 배포 전 시크릿 스캔 게이트 |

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
  다만 2026-12-12 트렌드 사이클에서 soft-404 보정 + 재귀(깊이 2) + 외부
  워드리스트(52개 경로) 방식을 추가했다. 여전히 워드리스트 열거이며,
  Amass식 CT 로그·패시브 발견은 미구현이다.
- **Nuclei 호환 러너는 템플릿 부분집합만 실행한다.**
  `id`·`info`·`http`·`matchers`(status/word/regex)·`matchers-condition`만
  지원하고, payloads·extractors·DSL·fuzzing·raw 요청은 미지원이다.
  Nuclei 바이너리 서브프로세스 연동도 미구현이다 (이 VM에 Go·바이너리 없음).
  자사 템플릿 5종만 실행하며 외부 커뮤니티 템플릿은 가져오지 않는다.
- **PP-11은 값 형식 기반 패턴 탐지다.** 2026-12-12 감사 수정(H-04)으로
  키워드 단독 매치를 폐지하고 "키워드 + 할당 + 따옴표 값 8자 이상"일 때만
  매치하게 바꿨다. 일반 단어 단독(`getToken`, `csrf_token` 등)은 더 이상
  탐지하지 않는다. 엔트로피 검사는 향후 과제다. evidence에는 패턴 이름과
  파일명만 기록하고 값은 기록하지 않는다.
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
- **대시보드는 단일 서버 로컬용이다.** 로그인·역할 3종(v3.0 A단계)은 있으나
  다중 조직(테넌트) 분리는 없다. OEM 엔진(피벗 2순위)은 별도 작업이다.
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

목업이 하나뿐이라 보조 시스템 점검이라는 말에 비해 무대가 좁다는 지적을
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
E2E **48개 검사 전 항목 통과 (ALL PASS)**, 서버 종료 확인.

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
| `tests/test_e2e.py` | ODS(8003)/파트너(8004) 기동 + 3단계 검사 13개 추가 (48개 검사) |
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

한국 보안엔지니어가 실무에서 쓰기 쉽게 `app/static/index.html`을 전면 재디자인했다. 단일 HTML 파일(인라인 CSS/JS만, 외부 CDN 의존성 없음 — 오프라인 환경에서도 열림)이며, 기존 API(`/api/discover`, `/api/scan`, `/api/verify`, `/api/mode`, `/api/report`, `/api/state`, `/api/agent/plan`, `/api/agent/run`, `/api/discover-all`, `/api/scan-all`, `/api/verify-all`, `/api/cloud`)와 기존 element id·JS 함수 구조는 그대로 유지해 E2E 테스트가 깨지지 않는다. 상단 헤더에 제품명·룰셋 PP-2.0·현재 모드(취약/패치, 목업 `/health`의 patched 플래그로 표시)·대상을 표시하고, 핵심 지표 카드(발견 자산·취약 건수·검증 전후·보고서) → ① 발견 → ② 점검 → ③ 검증 → ④ 보고서 단계 카드(각 단계 실행 버튼 + 대기/실행 중/완료/오류 상태 표시) → 자산 지도(진입점/API/직원용/모집인용/관리용/외주별 필터, HTTP 상태 칩) → 위험 순위(위험도 칩 심각/높음/보통/낮음 색상 구분, 점수 바, 취약/양호 판정 칩, 패치 전후 비교 배너) → 검증 결과 → 보고서 → 6번 AI 공격 에이전트 → 7번 멀티 시스템 + 클라우드 순서다. 승인(approved) 체크박스는 상단 승인 카드에 눈에 띄게 배치했고 승인 상태를 "승인됨/미승인"으로 표시한다. 승인 없이는 검증·모드 전환·에이전트 악용 단계가 실행되지 않으며(400 오류로 안내) 이를 라이브 스모크 테스트로도 확인했다. 반응형 레이아웃으로 노트북 화면에서 표가 넘치지 않게 했다. 재디자인 후 `./run.sh test` E2E **48개 검사 전 항목 통과 (ALL PASS)**, JS 문법 검사(node --check) 통과, 서버 종료 확인.

**재디자인에서 고친 파일:** `app/static/index.html` 전면 재작성, `README.md`·`FINAL_REPORT.md`에 대시보드 설명 추가(이 문서), `tests/test_cycle.log`에 사이클 기록 추가.

## 13. v3.0 A단계 — 제품화 기반 (영속 저장소·인증·설정 정리, 2026-12-12)

PP-2.0을 "실제로 팔고 운영할 수 있는 제품"으로 바꾸는 첫 단계다.
PP-01~PP-10, AI 에이전트, 멀티 시스템, 클라우드 상관은 그대로 두고
기반만 바꿨다. 룰셋 버전 PP-2.1 → **PP-3.0**.

**영속 저장소 (`app/store.py`, SQLite `data/perimeterproof.db`):**
- 테이블 7개: users, sessions, targets, scans, scan_assets, scan_findings, audit_log.
- 스캔 1회 = scans 행 1개 + 자산·발견 행들. `/api/scans`, `/api/scans/{id}`로 조회.
- 기본 대상 3개(recruiter/ods/partner)가 DB에 시드된다. DB 파일은 `.gitignore` 제외.
- `scanner/history.py`의 JSON 스냅샷은 가벼운 추세 요약(신규/해결/지속) 전용으로 남기고,
  이 DB를 정식 저장소로 했다. `scanner/remediation.py`는 정적 조치 가이드로 그대로 유지.

**인증 (`app/auth.py`, `app/main.py`):**
- bcrypt 비밀번호 해시, 서버 DB 저장 세션 토큰(HttpOnly 쿠키, 12시간),
  역할 3종 — viewer(읽기만), operator(스캔·검증·승인·에이전트 실행), admin(전부 + 계정 관리).
- 초기 관리자 계정은 환경변수 `PERIMETERPROOF_ADMIN_USER`/`PERIMETERPROOF_ADMIN_PASSWORD`로
  최초 1회만 생성하고, 초기 비밀번호 로그인 시 변경이 강제된다
  (변경 전에는 변경·조회·로그아웃 외 API가 403).
- `SECRET_KEY`는 환경변수·`.env`로만 읽고, 없으면 프로세스별 임시 키(재시작 시 세션 무효화).
  코드에 비밀은 없다. `ADMIN_TOKEN`(목업 내부용)은 설정으로 분리했다.

**설정 (`app/settings.py`, `.env.example`):**
- 모든 `PERIMETERPROOF_*` 변수를 한 곳에서 읽는다 (`.env` → 환경변수 순).
  `scanner/config.py`는 이제 settings에서 COMPOSE 모드·ADMIN_TOKEN·룰셋 버전을 가져온다.
  `agent/llm.py`는 호출 시점에 환경변수를 읽어 `.env` 로딩이 그대로 적용된다.
- `run.sh`는 `.env`가 있으면 자동 로드한다.

**Docker 실제 실행 검증 (`docs/DOCKER.md`):**
- 이 VM에 `docker.io 29.1.3`을 직접 설치하고, `--iptables=false --bridge=none --storage-driver=vfs`
  옵션으로 데몬을 띄웠다. standalone Compose v2.39.1 설치, `docker-compose config` 검증 통과.
- **컨테이너 실행은 이 VM에서 불가능하다.** 컨테이너 시작 시 네임스페이스 진입(`setns`)과
  브리지 네트워크 생성이 샌드박스 권한 제한으로 거부된다. 데몬의 레지스트리 직접 접근도
  egress 프록시 문제로 TLS 타임아웃이 난다 (curl로 레지스트리 API를 직접 호출해
  `python:3.12-slim`을 받아 `docker load`로 확보).
- 대신 이미지 내용을 chroot로 끝까지 검증했다: Debian slim 루트파일시스템에 의존성 전종 설치 후
  목업·대시보드를 띄워 로그인 → 비밀번호 변경 강제 → 스캔(취약 10건) → DB 이력·감사 로그까지 확인.
- Compose 파일에는 dashboard 환경변수(SECRET_KEY·관리자 계정), DB 영속 볼륨 `pp-data`,
  healthcheck를 추가했고, `.dockerignore`를 새로 만들었다.
- **발표 환경에서 `docker compose up --build`로 5개 서비스 기동과 edge/internal 분리를
  직접 확인해야 한다** (체크리스트는 `docs/DOCKER.md` 4장).

**테스트:** E2E **70개 검사 전 항목 통과 (ALL PASS)** — 기존 48개 + 이력·조치·내보내기
10개 + 인증 11개(미로그인 401, 틀린 비밀번호 401, 초기 비밀번호 변경 강제,
조회자 스캔 403 등) + 영속 저장소 1개(DB 스캔 이력 조회). 테스트는 격리 DB
(`data/test-e2e.db`, 실행 후 삭제)와 테스트 전용 비밀키·계정을 쓴다.

**A단계에서 만든/고친 파일:**
| 파일 | 변경 |
|---|---|
| `app/settings.py` | 신규. 설정 로딩 한 곳 (`.env` + 환경변수) |
| `app/store.py` | 신규. SQLite 영속 저장소 (7개 테이블) |
| `app/auth.py` | 신규. bcrypt 해시·DB 세션·역할 3종·비밀번호 변경 강제 |
| `app/main.py` | 인증·DB 통합, `/api/auth/*`·`/api/targets`·`/api/scans`·`/api/audit` 추가, 기존 API 응답 형태 유지 |
| `app/static/index.html` | 로그인 카드·비밀번호 변경 카드·사용자 표시 추가, 룰셋 PP-3.0 표기 |
| `scanner/config.py` | 설정 소스를 app/settings.py로 일원화 |
| `.env.example` | 신규. 모든 환경변수 항목·설명 |
| `.gitignore` / `.dockerignore` | `.env`·`data/*.db` 제외, `.dockerignore` 신규 |
| `requirements.txt` | `bcrypt==4.3.0` 추가 |
| `Dockerfile` | EXPOSE 5개 포트, `/app/data` 생성, 주석 정리 |
| `docker-compose.yml` | dashboard 비밀키·관리자 env, `pp-data` 볼륨, healthcheck |
| `docs/DOCKER.md` | 신규. Docker 검증 기록 + 발표 환경 체크리스트 |
| `run.sh` | `.env` 자동 로드 |
| `tests/test_e2e.py` | 로그인 헬퍼 + 인증 검사 11개 + 영속 저장소 검사, 격리 DB, 시작 시 잔존 서버 정리, 룰셋 PP-3.0 |
| `README.md` / `FINAL_REPORT.md` | A단계 기준 업데이트 (이 문서) |

**A단계에서 발견해 고친 버그 2건 (둘 다 A단계 이전 코드의 잠재 문제):**
- `app/store.py create_user`: 커밋 전 같은 트랜잭션 안에서 새 연결로 조회해
  `None`을 반환하고 409를 내는 버그 — 같은 연결로 조회하게 수정.
- `app/main.py api_scan_all`의 스냅샷 코드(직전 트렌드 리뷰 에이전트 추가):
  `scan_all()`의 systems 값에는 `name` 키가 없어 `KeyError: 'name'`으로
  500이 났다 — 이름은 dict 키에서 가져오게 수정. (`tests/test_e2e.py` 시작 시
  잔존 서버 정리도 추가했다.)

**B단계에 넘길 API 목록:** 아래 표가 B단계(대상 관리·예약 스캔·운영 콘솔) 출발점이다.
인증이 필요한 API는 모두 `pp_session` 쿠키(로그인 후 발급)를 쓴다.
미로그인 시 401, 권한 부족 시 403, 초기 비밀번호 미변경 시 403(`X-Auth-Required: change-password`)이다.

| 엔드포인트 | 방법 | 역할 | 요청 | 응답 |
|---|---|---|---|---|
| `/api/auth/login` | POST | 공개 | `{"username","password"}` | `{"username","role","must_change_password"}` + Set-Cookie |
| `/api/auth/logout` | POST | 로그인 | — | `{"ok":true}` |
| `/api/auth/me` | GET | 로그인 | — | `{"username","role","must_change_password"}` |
| `/api/auth/change-password` | POST | 로그인 | `{"current_password","new_password"}` (8자 이상) | `{"ok":true,"detail"}` (세션 초기화됨) |
| `/api/auth/users` | GET | admin | — | `{"users":[{id,username,role,must_change_password,created_at}]}` |
| `/api/auth/users` | POST | admin | `{"username","password","role"}` (role 기본 viewer) | `{"ok":true,"username","role","must_change_password":true}` |
| `/api/auth/users/{username}` | PATCH | admin | `{"role","password","must_change_password"}` (선택) | `{"ok":true,"username"}` |
| `/api/auth/users/{username}` | DELETE | admin | — | `{"ok":true}` (자기 계정 삭제 불가) |
| `/api/targets` | GET | viewer+ | — | `{"targets":[{id,name,base_url,system,created_at,updated_at}]}` |
| `/api/targets` | POST | operator+ | `{"name","base_url","system"}` (base_url은 127.0.0.1/localhost만) | `{"target":{...}}` |
| `/api/targets/{name}` | DELETE | admin | — | `{"ok":true}` |
| `/api/scans` | GET | viewer+ | `?limit=20` | `{"scans":[{id,scope,base_url,system,vuln_count,assets_count,status,created_by,started_at,finished_at}]}` |
| `/api/scans/{id}` | GET | viewer+ | — | 스캔 1건 + `assets[]` + `findings[]` |
| `/api/audit` | GET | admin | `?limit=50` | `{"entries":[{id,username,action,detail,created_at}]}` |
| `/api/health` | GET | 공개 | — | `{"status","base_url","assets","findings"}` |
| `/api/discover`, `/api/scan` | POST | operator+ | `{"base_url"}` | 기존 형태 유지 (`/api/scan`은 `scan_id` 추가) |
| `/api/discover-all`, `/api/scan-all` | POST | operator+ | `{}` | 기존 형태 유지 (`/api/scan-all`은 `scan_id` 추가) |
| `/api/verify`, `/api/verify-all` | POST | operator+ | `{"approved":true}` | 기존 형태 유지 |
| `/api/mode` | POST | operator+ | `{"patched","approved":true}` | `{"patched":bool}` |
| `/api/agent/plan`, `/api/agent/run` | POST | operator+ | `{"base_url"}` / `{"approved"}` | 기존 형태 유지 |
| `/api/cloud` | POST | operator+ | `{}` | 기존 형태 유지 |
| `/api/report` | GET | viewer+ | — | Markdown 보고서 본문 |
| `/api/history`, `/api/remediation`, `/api/export`, `/api/state` | GET | viewer+ | — | 기존 형태 유지 |

## 14. v3.0 B단계 — 운영 기능 (대상 관리·예약 스캔·알림·내보내기·해시 체인·lifecycle·커스텀 룰, 2026-12-12)

A단계 기반(영속 저장소·인증) 위에 운영 제품의 뼈대를 얹었다.
PP-01~PP-10, AI 에이전트, 멀티 시스템, 클라우드 상관은 그대로 두고
운영 기능만 추가했다. 룰셋 버전 PP-3.0 → **PP-3.1**.

**1) 대상 관리 완성 (`app/store.py`, `/api/targets`):**
- 대상 필드: 이름·URL·시스템 + 소유자(owner)·유형(type)·설명(description)·
  활성화(enabled). 등록(POST, 중복 이름/URL 409), 수정(PATCH, operator+),
  삭제(DELETE, admin), 활성화·비활성화(PATCH enabled).
- URL 유효성 검사: `validate_base_url`로 127.0.0.1/localhost만 허용하고,
  외부 호스트는 400으로 거부한다.
- **스캔 허용목록:** `/api/scan`·`/api/discover`·`/api/agent/plan`·
  `/api/custom-rules/run`은 DB에 등록되고 활성화된 대상만 받는다.
  미등록 URL은 403, 비활성화 대상도 403이다. 멀티 스캔(`scan-all` 등)은
  활성화된 대상만 대상으로 삼는다. 기존 가드레일(로컬 목업만,
  실금융망·제3자 절대 금지)은 그대로 유지된다.

**2) 스캔 예약 (`app/scheduler.py`, schedules 테이블, `/api/schedules`):**
- 대상별 주기 스캔: hourly/daily/weekly + 수동 실행(`POST /{id}/run`).
- 예약은 DB에 저장되고 서버 기동 시 그대로 복원된다. 기동 중 놓친 실행은
  다음 tick에서 1회만 실행하고 다음 시각으로 넘어간다 (밀린 횟수만큼 반복 안 함).
- 스케줄러는 가벼운 백그라운드 스레드(기본 tick 60초,
  `PERIMETERPROOF_SCHEDULER_TICK_SECONDS`로 조절)이며, Celery/Redis 같은
  외부 의존성을 쓰지 않는다. 예약 실행 결과는 같은 스캔 이력에
  scope=`scheduled`, created_by=`scheduler`로 남는다.
- 스캔 실행 자체는 main.py의 콜백이 한다 (발견→점검→DB 이력→lifecycle 동기화→
  웹훅 알림). 스케줄러는 '언제 실행할지'만 결정한다.

**3) 알림 (`app/notify.py`, settings/webhook_deliveries 테이블, `/api/settings`):**
- 심각(Critical/심각) finding이 있는 스캔이 끝나면 설정된 웹훅 URL로
  JSON을 POST한다 (`{"event":"critical_findings","scan_id","critical_count",
  "findings":[...]}`). 실패하면 1회만 재시도한다.
- 웹훅 URL은 DB settings(`webhook_url`)가 기준이고 환경변수는 초기 시드값이다.
  웹훅 대상도 로컬(127.0.0.1/localhost)만 허용해 외부 유출을 막는다.
  발송 기록은 `webhook_deliveries`에 남기고 `/api/webhooks/deliveries`로 조회한다.
- **이메일 발송은 이번 단계에서 구현하지 않았다.** `email_enabled`·`smtp_host`·
  `smtp_port`·`smtp_user`·`email_from`은 설정 항목으로만 존재한다
  (SMTP 연결을 하지 않는다).

**4) 보고서 내보내기 (`scanner/pdf_report.py`, `/api/export` 확장):**
- PDF: reportlab으로 오프라인 생성한다. 외부 폰트 CDN을 쓰지 않고 리포에
  내장한 Noto Sans KR 서브셋 폰트(`app/fonts/NotoSansKR-*.ttf`, OFL)를 쓴다.
  이 VM의 시스템 CJK 폰트는 CFF 기반 .ttc라 reportlab이 읽지 못해서,
  Noto Sans KR 가변 TTF를 받아 Regular(400)/Bold(700)로 만들고 한글 음절만
  서브셋으로 잘라 내장했다 (각 약 2.8MB, 준비 과정은 `scripts/subset_font.py`
  와 `docs/PDF_FONT.md`). 내용: 스캔 요약, 규칙별 결과, 패치 전후 비교,
  클라우드 상관, lifecycle 요약.
- JSON/Markdown: 기존 `/api/export`를 확장했다. `format=md`는 보고서
  Markdown을, `format=pdf`는 PDF를 내린다. JSON에는 lifecycle 요약을 추가했다.
  JSON/CSV는 기존 동작(현재 단일 스캔 상태 기준)을 유지하고, md/PDF는
  `/api/report`와 같은 기준(멀티 결과가 있으면 3개 시스템 합산)이다.

**5) 감사 로그 해시 체인 (`app/store.py`, `/api/audit/verify`):**
- `audit_log`에 `prev_hash`·`entry_hash`를 붙였다.
  `entry_hash = SHA256(prev_hash | username | action | detail | created_at)`.
  기존 행은 마이그레이션 시 id 순서로 체인에 연결해 백필한다.
- `GET /api/audit/verify`가 체인을 처음부터 다시 계산해 위변조를 검증한다
  (`{"ok","checked","total","broken_id"}`).
- 스캔·검증·모드 변경·로그인(성공·실패)·대상 변경·예약·설정·발견 변경·
  커스텀 룰 변경을 전부 기록한다.

**6) 발견 lifecycle (`scanner/lifecycle.py`, finding_cases 테이블, `/api/findings`):**
- 상태 흐름: 신규 → 담당자 지정 → 조치 중 → 해결 → 재스캔 검증 → 종료.
  수동 전이는 허용표로 검증한다 (잘못된 전이는 400).
- 스캔 동기화: 취약이 나온 룰+시스템에 케이스가 없으면 '신규'로 만들고,
  종료/재스캔 검증된 케이스가 다시 취약이면 '신규'로 재오픈하고,
  '해결'을 주장한 뒤 재스캔에서 여전히 취약이면 '조치 중'으로 되돌리고,
  열려 있는 케이스의 룰이 재스캔에서 양호가 되면 '재스캔 검증'으로 옮긴다.
- 검증 연결: `verify`/`verify-all` 결과도 lifecycle과 연결한다
  ('해결' 상태 케이스가 패치 후 양호면 '재스캔 검증', 여전히 취약이면 '조치 중').
- 담당자(assignee), SLA 기한(심각 2일/높음 7일/보통 30일/낮음 90일,
  TRENDS.md 인용 가이드 — 한국 금융권 권고값은 미확인), MTTR 지표
  (`GET /api/findings/metrics`: 전체·미종료·상태별·심각도별·SLA 초과·평균 MTTR)를
  DB/API에 추가했다. MTTR은 최초 발견부터 종료까지의 시간이다.

**7) YAML 커스텀 룰 템플릿 (`scanner/custom_rules.py`, `rules/custom/`, `/api/custom-rules`):**
- PP-01~PP-10을 건드리지 않고 YAML로 새 탐지 룰을 추가할 수 있다
  (룰 하나 = 파일 하나, id는 `CU-01` 형식). 요청은 GET만 허용하고,
  판정은 상태 코드·본문 포함·정규식 매치다.
- 탐지 단계에만 쓰고, 실제 재현·검증은 기존 사람 승인 게이트를 유지한다.
  기본 스캔 결과(PP 10종)에는 영향을 주지 않고 전용 엔드포인트
  (`GET/POST/DELETE /api/custom-rules`, `POST /api/custom-rules/run`)로 실행한다.
- 샘플 룰 `CU-01`(디버그 경로 노출)을 포함했다.

**테스트:** E2E **125개 검사 전 항목 통과 (ALL PASS)** — 기존 70개 +
B단계 55개(대상 13개·예약 9개·웹훅/이메일 8개·내보내기 3개·감사 2개·
lifecycle 11개·커스텀 룰 8개 = 내역 합계 54개, 내역에 없는 검사 1개 포함).
2회 연속 ALL PASS 확인. 테스트는 격리 DB와
테스트 전용 비밀키·계정을 쓰고, 스케줄러 tick을 5초로 줄여 예약 자동 실행을
확인하며, 로컬 웹훅 수신기(127.0.0.1:8899)를 띄워 실제 POST 수신을 검증한다.
감사 체인 위변조 검사는 테스트 DB의 감사 행을 직접 바꿔 검증 실패를 확인한다.
서버 종료 확인.

**B단계에서 만든/고친 파일:**
| 파일 | 변경 |
|---|---|
| `app/store.py` | targets 필드(owner/type/description/enabled) + settings/schedules/webhook_deliveries/finding_cases 테이블 + 감사 해시 체인(record/verify/백필 마이그레이션) + 관련 메서드 |
| `app/settings.py` | 룰셋 PP-3.1, WEBHOOK_URL·SCHEDULER_TICK_SECONDS·이메일 설정 항목(발송 미구현) |
| `app/notify.py` | 신규. 심각 finding 웹훅 발송 (재시도 1회, 로컬 URL만, 발송 기록) |
| `app/scheduler.py` | 신규. 백그라운드 스레드 예약 스케줄러 (DB 복원, tick 간격 설정 가능) |
| `app/main.py` | 스캔 허용목록 가드레일, 대상 PATCH, 예약·설정·웹훅·감사 검증·발견 lifecycle·커스텀 룰 API, 내보내기 md/pdf 확장, 스캔/검증 lifecycle·웹훅 연결, 로그인 실패 감사, 스케줄러 기동/종료 |
| `scanner/lifecycle.py` | 신규. lifecycle 동기화·전이표·SLA·MTTR |
| `scanner/pdf_report.py` | 신규. reportlab 한국어 PDF 보고서 (내장 서브셋 폰트) |
| `scanner/custom_rules.py` | 신규. YAML 커스텀 룰 로드·검증·실행 (GET 탐지만) |
| `scanner/multisystem.py` | discover/scan/verify_all에 대상 이름 필터(비활성화 제외) + verify_all 전후 findings 반환 |
| `rules/custom/CU-01-debug-path.yaml` | 신규. 샘플 커스텀 룰 |
| `app/fonts/NotoSansKR-Regular.ttf` / `NotoSansKR-Bold.ttf` | 신규. PDF용 한글 서브셋 폰트 (OFL, 각 약 2.8MB) |
| `scripts/subset_font.py` | 신규. 폰트 서브셋 빌드 스크립트 |
| `docs/PDF_FONT.md` | 신규. PDF 폰트 선정 이유·준비 방법·없을 때 동작 |
| `.env.example` | 웹훅·스케줄러·이메일(설정만) 환경변수 추가 |
| `requirements.txt` | `reportlab==5.1.3` 추가 |
| `app/static/index.html` | 룰셋 PP-3.1 표기 |
| `tests/test_e2e.py` | B단계 검사 54개 추가 (10a~10g), 격리 DB·tick 5초·로컬 웹훅 수신기, ruleset 기대값 PP-3.1 |
| `README.md` / `FINAL_REPORT.md` | B단계 기준 업데이트 (이 문서) |

**B단계에서 발견해 고친 테스트 하네스 함정 1건 (앱 버그 아님):**
- `tests/test_e2e.py`의 `ok &= check(...)` 패턴에서, 검사식
  `... and data.get("scan_id")`가 정수(scan_id=8)를 반환하면 `ok`가
  정수가 되고 다음 `& True`에서 비트 연산으로 0이 돼 전체 결과가
  FAILURES PRESENT로 찍히는 문제가 있었다 (125개 검사가 전부 PASS로
  찍히는데 결과만 실패로 나오는 증상). 검사식을 `... is not None`으로
  고쳐 해결했다. 앱 코드는 건드리지 않았다.

**B단계 이후 남은 한계 (솔직하게):**
- 이메일 알림은 설정 항목만 있고 발송이 미구현이다.
- 대시보드 GUI 운영 콘솔은 C단계(15장)에서 완성했다.
- 스케줄러는 단일 프로세스 스레드 방식이다. 서버가 꺼져 있으면 예약이
  실행되지 않고, 기동 시 밀린 실행은 1회만 따라잡는다.
- PDF는 내장 서브셋 폰트 범위(현대 한글 음절·ASCII·일반 문장부호) 안의
  텍스트만 그릴 수 있다. 희귀 한자·이모지는 서브셋에 없어 빈 네모로 나올 수 있다.

**B단계에 넘길 API 목록:** 아래 표가 C단계(GUI 운영 콘솔) 출발점이다.
인증이 필요한 API는 모두 `pp_session` 쿠키(로그인 후 발급)를 쓴다.
미로그인 시 401, 권한 부족 시 403, 초기 비밀번호 미변경 시 403이다.
13장 표의 API는 그대로 유지되고, 아래는 B단계에서 추가·바뀐 것만 적는다.

| 엔드포인트 | 방법 | 역할 | 요청 | 응답 |
|---|---|---|---|---|
| `/api/targets` | POST | operator+ | `{"name","base_url","system","owner","type","description"}` (base_url은 127.0.0.1/localhost만, 중복 시 409) | `{"target":{id,name,base_url,system,owner,type,description,enabled,created_at,updated_at}}` |
| `/api/targets/{name}` | PATCH | operator+ | `{"base_url","system","owner","type","description","enabled"}` (선택) | `{"target":{...}}` |
| `/api/targets/{name}` | DELETE | admin | — | `{"ok":true}` |
| `/api/schedules` | GET | viewer+ | — | `{"schedules":[{id,target_name,frequency,enabled,last_run_at,next_run_at,created_by,created_at,updated_at}]}` |
| `/api/schedules` | POST | operator+ | `{"target_name","frequency":"hourly\|daily\|weekly","next_run_at"?}` (ISO 8601, 미지정 시 다음 주기) | `{"schedule":{...}}` |
| `/api/schedules/{id}` | PATCH | operator+ | `{"frequency","enabled","next_run_at"}` (선택) | `{"schedule":{...}}` |
| `/api/schedules/{id}` | DELETE | admin | — | `{"ok":true}` |
| `/api/schedules/{id}/run` | POST | operator+ | — | `{"schedule_id","status":"done\|skipped\|failed","scan_id"?,"reason"?}` |
| `/api/settings` | GET | admin | — | `{"settings":{webhook_url,email_enabled,smtp_host,smtp_port,smtp_user,email_from},"note"}` |
| `/api/settings` | PATCH | admin | `{"webhook_url","email_enabled","smtp_host","smtp_port","smtp_user","email_from"}` (선택, webhook_url은 로컬만) | `{"settings":{...}}` |
| `/api/webhooks/deliveries` | GET | admin | `?limit=20` | `{"deliveries":[{id,event,url,status_code,success,attempts,detail,created_at}]}` |
| `/api/audit/verify` | GET | admin | — | `{"ok":bool,"checked":int,"total":int,"broken_id":int\|null}` |
| `/api/findings` | GET | viewer+ | `?status=&severity=&assignee=&system=` | `{"findings":[{id,rule,system,title,severity,status,assignee,sla_due,first_seen_at,resolved_at,last_scan_id,mttr_hours,created_at,updated_at}]}` |
| `/api/findings/metrics` | GET | viewer+ | — | `{"total","open","by_status":{},"open_by_severity":{},"sla_overdue","mttr_hours_avg"}` |
| `/api/findings/{id}` | PATCH | operator+ | `{"status","assignee","sla_due"}` (선택, status는 전이표 검증) | `{"finding":{...}}` |
| `/api/custom-rules` | GET | viewer+ | — | `{"rules":[{id,title,severity,description,request,match}],"count"}` |
| `/api/custom-rules` | POST | operator+ | `{"id":"CU-01","yaml":"..."}` (GET만, id는 CU- 숫자 형식) | `{"rule":{...}}` |
| `/api/custom-rules/{id}` | DELETE | admin | — | `{"ok":true}` |
| `/api/custom-rules/run` | POST | operator+ | `{"base_url"}` (등록·활성화된 대상만) | `{"findings":[...],"vuln_count":int}` (탐지만, 재현 없음) |
| `/api/export?format=pdf` | GET | viewer+ | — | PDF 바이트 (`application/pdf`, 첨부 파일명 perimeterproof-report.pdf — 개명 전 파일명, 현재는 sidedoor-report.pdf) |
| `/api/export?format=md` | GET | viewer+ | — | Markdown 보고서 본문 (`text/markdown`) |
| `/api/export?format=json` | GET | viewer+ | — | 기존 JSON + `"lifecycle"` 요약 추가 |
| `/api/scan`, `/api/discover`, `/api/agent/plan`, `/api/custom-rules/run` | POST | operator+ | 기존 형태 | 변경 없음. 단, 미등록·비활성화 대상은 403 |

## 15. v3.0 C단계 — GUI 운영 콘솔 (2026-12-12)

B단계까지 API로만 있던 운영 기능을 한국 보안엔지니어가 실무에서 쓸 수 있는
GUI 운영 콘솔로 전면 개편했다. PP-01~PP-10, AI 에이전트, 멀티 시스템,
클라우드 상관은 그대로 두고 화면만 바꿨다. 룰셋 버전은 PP-3.1 유지.
**새 API는 추가하지 않았다.** 콘솔이 쓰는 데이터는 전부 기존 API로 충당된다.

**화면 구성 (좌측 네비게이션 9개 뷰, 단일 파일 `app/static/index.html` 약 81KB):**

| 뷰 | 내용 |
|---|---|
| 전체 현황 | TRENDS.md 4밴드 — ① 신뢰 상태(상태 스트립: 스캔 상태·승인 대기·수집 건강·시간 + 핵심 지표) → ② 변화(이전 스캔 대비 신규/해결/지속 + 신규 발견) → ③ 다음 할 일(승인 대기·SLA 초과·미종료 심각 큐) → ④ 추세(위험 순위·검증 전후 배너·점검 이력) + 자산 지도 + 멀티 시스템·클라우드 상관 |
| 대상 관리 | 등록/활성화·비활성화/삭제(admin), 필드 이름·URL·시스템·소유자·유형·설명 |
| 스캔 실행·이력 | 발견→점검→검증→보고서 워크플로우 + 모드 전환, 예약 스캔(매시간/매일/매주·수동 실행), 스캔 이력 상세(자산·발견) |
| 발견 lifecycle | 상태·담당자·SLA 기한·MTTR 보드, 전이표에 맞는 상태 드롭다운, SLA 초과 표시, 상태·심각도·시스템 필터 |
| 승인 센터 | 실행 승인 카드(노란 테두리) + 패치 전후 검증 + AI 에이전트 계획·실행 |
| 커스텀 룰 | YAML 룰 목록·추가·삭제·탐지 실행 |
| 보고서 | 보고서 생성 + PDF/JSON/MD/CSV 내보내기 |
| 감사 로그 | 해시 체인 검증 표시 + 항목 목록 (admin만) |
| 설정·계정 | 웹훅·이메일 설정 항목 + 웹훅 발송 기록 + 계정 관리 (admin만) |

**역할별 뷰 (TRENDS.md 방향 4):** viewer는 읽기만 — 실행·승인·수정 버튼이
숨겨지고 승인 체크박스가 비활성화된다. operator는 스캔·승인 가능,
admin은 전부 + 계정 관리·감사·설정. 로그인하지 않으면 로그인 화면만 보이고
콘솔 본체는 렌더링되지 않는다. 초기 비밀번호 변경 강제 화면은 그대로 유지된다.

**빠른 시작/온보딩 (TRENDS.md 방향 6):** 첫 로그인 시 3단계 체크리스트
(대상 등록 → 첫 스캔 → 첫 승인·보고서)를 상단에 보여준다. 각 단계는 실제
상태(대상 존재·스캔 이력·검증/보고서 완료)로 완료 여부를 판단하고,
전부 완료되거나 '나중에 하기'를 누르면 사라진다.

**디자인 (TRENDS.md 방향 2·3·5):** 네이비 기조 유지, 한국어 UI 전면.
심각도는 색·위치·좌측 4px 레일·도형(심각 ◆/높음 ▲/보통 ●/낮음 –)+글자
병기로 표현해 색만으로 의미를 전달하지 않는다(색맹 대응). 색상은 심각도
상태에만 쓰고 나머지는 중립 표면으로 절제한다. 발견 행은 요약만 보이고
조치 가이드는 펼침으로 보는 점진적 공개(깊이 2단계)를 유지한다.
오프라인 동작, 외부 CDN 없음(인라인 CSS/JS만, 시스템 폰트),
단일 HTML 파일 원칙 유지. 다크 모드 토글 유지.

**기존 기능 유지:** PP-01~PP-10 결과표·조치 가이드, AI 에이전트 계획 뷰,
멀티 시스템 + 클라우드 상관 뷰는 콘솔 안에 그대로 있다. 기존 API와
element id(`kpi-assets`, `step1-status`, `approve`, `agent-status`,
`multi-status`, `history-delta` 등 120개 id, 중복 없음)를 바꾸지 않아
E2E 테스트가 그대로 통과한다.

**테스트:** E2E **129개 검사 전 항목 통과 (ALL PASS)** — 기존 125개 +
C단계 대시보드 검사 4개(9개 뷰 존재·온보딩/승인/lifecycle 문구·역할별
뷰+상태 스트립+4밴드·외부 CDN 없음 및 기존 id 유지). JS 문법 검사
(node --check) 통과. 라이브 스모크 테스트(격리 DB, curl 기반):
미로그인 401 → 로그인(must_change_password=true) → 비밀번호 변경 전 스캔
403 → 비밀번호 변경 → 재로그인 → 대시보드 마커 확인 → 현황 조회 →
스캔 실행(취약 10건, scan_id=1) → 스캔 이력· lifecycle 지표(신규 10건,
심각 3/높음 5/보통 1/낮음 1)·감사 체인 검증(5/5 정상) 확인 → JSON 내보내기
200 → 로그아웃 후 401 확인 → 서버 종료 확인(8000/8001 응답 없음).

**C단계에서 만든/고친 파일:**
| 파일 | 변경 |
|---|---|
| `app/static/index.html` | 전면 개편 (약 27KB → 약 81KB, 단일 파일 유지). 9개 뷰 + 상태 스트립 + 온보딩 + 역할별 뷰 + lifecycle 보드 + 대상/예약/룰/감사/설정 화면 |
| `tests/test_e2e.py` | C단계 대시보드 검사 4개 추가 (129개 검사) |
| `tests/test_cycle.log` | C단계 사이클 기록 추가 |
| `README.md` / `FINAL_REPORT.md` | C단계 기준 업데이트 (이 문서) |

**C단계 이후 남은 한계 (솔직하게):**
- 이메일 알림은 설정 항목만 있고 발송이 미구현이다 (B단계부터).
- 스케줄러는 단일 프로세스 스레드 방식이다. 서버가 꺼져 있으면 예약이
  실행되지 않고, 기동 시 밀린 실행은 1회만 따라잡는다.
- PDF는 내장 서브셋 폰트 범위 안의 텍스트만 그릴 수 있다. 희귀 한자·
  이모지는 빈 네모로 나올 수 있다.
- 콘솔은 단일 파일(약 81KB)이라 뷰가 더 늘면 static/ 아래 JS/CSS 분리를
  검토해야 한다. 외부 CDN은 여전히 금지다.
- 온보딩 완료 여부는 브라우저 localStorage에 저장돼 기기·브라우저마다
  따로 관리된다 (서버 DB 기준이 아님).

## 16. v3.0 D단계 — 검증·문서·배포 (2026-12-12)

A~C단계를 통합 검증하고, 설치·운영·판매 문서를 추가한 뒤 GitHub에 통합 푸시했다.

**통합 검증:** 코디네이터가 직접 `./run.sh test`를 돌려 E2E **129개 검사
ALL PASS**를 재확인했다(FAIL 0건). 서버 종료도 확인했다(8000/8001 응답 없음).
룰셋은 PP-3.1, 발견 63개 자산, 취약 30건 → 패치 후 0건 기준은 그대로 유지된다.

**D단계에서 만든 문서:**

| 파일 | 내용 |
|---|---|
| `docs/INSTALL.md` | Docker Compose 한 번 실행 설치 가이드, .env 설정, 5분 온보딩, 문제 해결 |
| `docs/OPERATIONS.md` | 사용자용 운영 매뉴얼 — 역할, 4밴드 현황, 대상·예약·승인·발견 lifecycle·보고서·감사·알림·커스텀 룰·백업 |
| `docs/SALES.md` | 판매 관점 문서 — 구매자, 도입 효과, 차별점, 요금제 형태(가설), 도입 절차, 정직한 한계. 가격은 미검증 가설이라고 명시했고 구체 금액은 적지 않았다 |

**v3.0 최종 수치:** E2E 129개 검사 ALL PASS, 발견 63개, 취약 30건 → 패치 후 0건,
룰셋 PP-3.1, 보고서 PDF 내보내기 포함. 데모 모드(목업 3종)는 유지된다.

**v3.0 이후 남은 한계 (솔직하게):**
- Docker Compose 실제 컨테이너 기동은 발표 환경에서 확인이 필요하다.
  이 VM 샌드박스에서는 네임스페이스 제한으로 컨테이너 실행이 불가했다
  (이미지 내용은 chroot로 검증, 체크리스트는 `docs/DOCKER.md` 4장).
- 클라우드 상관은 합성 로그 기준이다. 실제 AWS 계정 연동은 아니다.
- 발견은 워드리스트 기반 열거다. 실제 DNS/CT 로그 연동은 미구현이다.
- LLM 경로는 실제 키로 테스트되지 않았다(휴리스틱 폴백만 검증).
- 이메일 알림은 설정 항목만 있고 발송이 미구현이다.
- 스케줄러는 단일 프로세스 스레드 방식이다(서버가 꺼져 있으면 예약 미실행).
- PDF는 내장 서브셋 폰트 범위 안의 텍스트만 그릴 수 있다.
- 시장 수치·가격은 2차 인용 또는 미검증 가설이다.

## 17. 피벗 #1 — 타깃 전환 + 증적 강화 (2026-12-12)

금융권 수요 검증 보고서(`~/workspace/research_notes/finance-demand-validation-20261212/report.md`)
결론은 "조건부 강함"이었다. 문제는 진짜고 규제 동인도 진짜지만, 지금 형태 그대로
은행 본점에 팔기는 어렵고, 타깃·채널·포지셔닝을 바꾸면 팔릴 수 있다. 그래서 제품
설명을 "외부 공격면 스캔"에서 **"보조 시스템 인가 검증 + 패치 재검증 + 증적"**으로
바꾸고, 1차 고객을 **외주 개발·운영사, 중소 금융·저축은행·상호금융, 핀테크**로
명시했다. 은행 본점 직판이 아니라 외주 관리·지속 점검·증적 제출이 가치이며,
금융보안원 Atlas ASM과는 **대체**가 아니라 **보완** 관계다 (Atlas는 외부 발견까지,
PerimeterProof는 내부 인가 검증·패치 재검증·증적까지).

**새로 만든 기능:**
| 기능 | 내용 |
|---|---|
| 자산 책임자·분류·최종 확인일 | targets에 `criticality`(상/중/하 또는 핵심/일반)와 `last_verified_at`(목록 최신화일) 추가. `_migrate` 패턴으로 기존 DB에 컬럼 추가. 등록·수정 API, 대시보드 대상 관리 화면, 보고서에 노출. 책임자(owner)는 이미 있었고 UI·보고서에서 실제로 보이게 했다. 최종 확인일은 `POST /api/targets/{name}/verify`로 사람이 직접 확인할 때만 찍는다 (스캔 완료 시 자동 기입하지 않음). 전자금융감독규정 개정안 제14조 형식이며, 개정안은 아직 시행 전(2027년 1분기 시행 목표)이다 |
| 미등재 자산 찾기 | `scanner/unregistered.py` — Host 헤더 탐색으로 찾은 서브도메인 자산 중 등록 대상 이름·시스템과 맞지 않는 자산을 "미등재"로 구분. 스캔 결과·대시보드 자산 지도("미등재" 배지)·보고서(MD·PDF)에 미등재 자산 섹션을 추가. 롯데카드 사고는 자산목록에서 빠진 서버 1대가 약 297만 명 유출의 출발점이 됐다 (검증 보고서 5.1절) |
| 평가기준 형식 내보내기 | `scanner/eval_export.py` + `/api/export?format=eval`(JSON)·`eval-csv` — 항목·기준·결과·증적 형식. PP 룰 10종을 평가 분야에 연결한 참고 매핑이며, 금융보안원 평가기준 869개 항목 전체를 매핑한 것이 아님을 내보내기 본문에 명시 |
| 은행 제출용 증적 | 보고서(MD·PDF)에 제출용 증적 섹션 추가 — 점검 범위·방법·결과·재검증·감사 로그 해시. 증적 보존 기간 1년 이상(전자금융감독규정 제15조 제3항, 정보보호시스템 운영결과 1년 이상 보존)을 문구로 명시 |

**함께 적용한 과장 정정:**
- PP-04(업로드)·PP-06(SQLi)·PP-07(SSRF)은 2026년 한국 금융 사고의 확정 원인이 아니라,
  ARTEX가 자동으로 찾도록 설계된 대표 취약 유형이다. 확정된 원인은 IDOR·인증 우회·
  세션 검증 미흡·반복 조회 탐지 부재 쪽이다.
- KB국민은행 유출 규모는 2026-10-26 추가 확인 기준 2,210명이다. 47.3만 건은 유출 정보
  건수이며 피해자 수가 아니다.
- ISMS-P는 은행의 법정 의무가 아니다. 증적 자동화는 보조 논리로만 쓴다.
- 전자금융감독규정 개정안은 아직 시행 전이다 (의무화 예정·행정지도 선행).
- `docs/SALES.md`를 피벗 기준으로 갱신했다. 1차 고객은 외주 개발·운영사, 중소 금융·
  저축은행·상호금융, 핀테크이며, 가격은 미검증 가설이고 구체 금액은 적지 않았다.
  OEM 엔진(2순위)은 언급만 했다.

**유지한 것:** 데모 모드(목업 3종), PP-01~PP-10, AI 에이전트, 멀티시스템, 클라우드
상관관계. 한계도 그대로 정직하게 적는다 (합성 로그, 워드리스트 발견, Docker 발표
환경 확인 필요, LLM 실제 키 미테스트).

**테스트:** `./run.sh test`로 E2E **151개 검사 전 항목 통과 (ALL PASS)** — 기존
129개 + 피벗 #1 검사 22개 (대상 중요도·최종 확인일 5개, 미등재 자산 4개,
평가기준 형식 3개, 보고서·증적 5개, 대시보드·문서 포지셔닝 4개, 정리 1개).
발견 63개, 취약 30건 → 패치 후 0건 기준은 그대로 유지된다. 테스트 후 서버 종료 확인.

## 18장. 제품명 개명 — PerimeterProof → 사이드도어(SideDoor) (2026-12-12)

**결정:** 사용자가 2026-12-12 새 제품명을 사이드도어(SideDoor), 태그라인을 "보조 시스템 인가 검증 · 패치 재검증 · 증적 플랫폼"으로 정했다. 이유: 2026년 금융 사고가 정문이 아니라 보조 시스템, 즉 "옆문"으로 들어왔기 때문이다. 이전 한글명 "금융 외곽 공격면 점검기"는 폐기했다.

**바꾼 것:** 대시보드 헤더·타이틀·로그인 화면·온보딩 문구·푸터, 보고서(MD·PDF·평가기준) 제목과 포지셔닝 문구, README·FINAL_REPORT 제목, docs 7종(설치·운영·판매·트렌드·Docker·네트워크·PDF 폰트), FastAPI 타이틀과 export payload의 `tool` 값, 다운로드 파일명(sidedoor-report.pdf / sidedoor-eval.csv / sidedoor-report.md / sidedoor-findings.csv), 기획서 표지·제목·쪽바닥과 태그라인, 기획서 PDF 재생성(13쪽 A4 유지).

**바꾸지 않은 것:** 디렉터리명(perimeterproof/), 모듈·파일명, API 경로, 내부 식별자(PERIMETERPROOF_* 환경변수, 로그 접두사, 내부 토큰), GitHub 저장소명(PerimeterProof — 저장소 이름 변경은 사용자가 github.com에서 직접 해야 함). FINAL_REPORT 17장 피벗 서술 안의 당시 명칭은 역사 기록으로 유지했다.

**테스트:** `./run.sh test`로 E2E **152개 검사 전 항목 통과 (ALL PASS)** — 기존 151개 + 대시보드 제품명 표시 검사 1개 추가. 테스트 후 서버 종료 확인.

## 19장. ARTEX TTP 매핑과 에이전트 신뢰도 강화 (2026-12-12)

**배경:** 2026-12-12 사용자가 "공격 에이전트가 ARTEX 같은 실제 공격 도구보다 신뢰가 떨어진다"고 지적했다. 방향은 타당했다. 다만 해결책은 ARTEX를 제품에 내장하는 것이 아니라, **ARTEX의 문서화된 TTP를 합법 엔진과 자체 체커로 재현하고, 그 범위를 정확히 표기**하는 것이다. 근거는 ARTEX TTP 조사 보고서(`~/workspace/research_notes/artex-ttp-mapping-20261212/report.md`, 공개 자료 조사만 수행, 공격 도구 다운로드·실행 없음)다.

**범위 한정 (필수 문구):** "ARTEX가 악용한 것과 같은 초기 접근 결함(IDOR·SQLi·SSRF·업로드·인증 없는 API)을 목업 환경에서 실제 재현으로 검증합니다. 권한 상승 이후 킬체인(자격증명 탈취·지속성·C2)은 범위 밖이며, 탐지 규칙으로만 다룹니다." **"ARTEX와 동일한 공격"이라는 표현은 쓰지 않는다.**

### 19.1 P0 — 문서·표기 (이번 장에서 완료)

| 항목 | 내용 |
|---|---|
| P0-1 단계별 ATT&CK 표기 | 대시보드 AI 에이전트 뷰의 에이전트 테이블에 "ATT&CK" 컬럼을 추가했다. plan 단계의 `attack` 필드를 표시하고, 없으면 단계별 폴백 매핑(recon T1595·T1595.003, pp01-probe T1190·T1078, sqli-probe T1190, ssrf-pivot T1190(SSRF)·T1552.005 유사, bulk-probe T1530 유사·T1110 유사, exfil-check T1074(존재 확인만)·T1530 유사)을 쓴다 |
| P0-2 매핑표 문서화 | `docs/ATTACK-TTP.md`를 새로 만들었다. PP-01~PP-10 ↔ ARTEX TTP 매핑표(보고서 §5.3), 6단계 체인별 ATT&CK 기법과 사고 사례, "ARTEX 수준" 한정 문구, ARTEX 내장 불가 판단 근거, 차단 목록, 범위 밖 TTP 목록을 담았다 |
| P0-3 표현 정리 | §0의 한정 문구를 `docs/ATTACK-TTP.md`와 대시보드 공격 경로 그래프 안내 문구에 넣었다 |
| P0-4 내장 불가 판단 문서화 | 아래 19.2 참조. `docs/ATTACK-TTP.md` §3에 근거를 남겼다 |
| P1-6 공격 경로 그래프 | 대시보드에 `#attack-graph`를 추가했다. 노드는 `apg-node` 클래스와 `data-step` 속성을 갖고, 상태 클래스는 `apg-executed` / `apg-blocked` / `apg-refused` / `apg-planned` 중 하나다. 노드 순서는 recon → pp01-probe → sqli-probe → ssrf-pivot → bulk-probe → exfil-check이며, 기존 렌더 함수에서 `s.agent_plan.steps`와 `s.agent_run.results`를 보고 그린다. 아직 계획에 없는 단계는 "계획됨(현재 계획에 없음)"으로 표시한다 |

### 19.2 ARTEX 내장 불가 판단

**판단: ARTEX를 제품에 직접 내장하지 않는다.** 근거 6가지:

1. **공식 출처 소멸** — 원 저장소는 2026-10-08 비공개 전환됐다. 현재 공개 버전은 "공식 업스트림 릴리스가 아닌 독립 포크"라는 것이 CERT-EU의 평가다. 어떤 사본이 "정품"인지 검증할 기준이 없다.
2. **트로이 이미지 백도어 전례** — 2026-10-08 저녁 Docker Hub 계정 `tomicdd`가 백도어 이미지를 푸시했고, 약 9,000회 풀됐다. 로그인 폼(`POST /api/auth/login`)에서 비밀번호 검사 전에 임의 명령을 루트로 실행하는 숨은 경로였다. 이미지는 2026-11-05 Docker Hub에서 제거됐다. 트로이 이미지 SHA-256 `d5070f52262effe216b840711343bff8f2787f39208d887d8dfd9c673f8d1573`은 차단 목록으로만 둔다. 다운로드·수령 금지.
3. **AGPL-3.0 카피레프트** — 네트워크로 서비스를 제공하면 대응 소스 코드를 공개해야 하는 조건을 포함한다. 상용·폐쇄형 제품 방향과 충돌한다 (법률 자문 필요, 이 보고서는 자문이 아님).
4. **범위 강제력 부재** — CERT-EU 평가대로 스코프를 하드 강제하는 기능이 없고, 승인 체계는 설정으로 끌 수 있다. 안전장치를 켠 상태에서도 실험 데이터가 의도치 않게 삭제됐다는 Theori 통제 실험 보고가 있다.
5. **외부 LLM 통신 필수** — ARTEX는 자체 모델이 없고 외부 LLM 제공자에 연결하는 구조다. 한국 금융 캠페인에서는 DeepSeek v4.1-flash가 주 모델로 쓰였다(CrowdStrike 분석).
6. **프롬프트 인젝션 결함 GHSA-9fqx-7xv3-gj58** — Endor Labs 2026-12-01 공개. 표적 페이지에 심은 한 문장이 에이전트를 조종해 함대 전체를 장악할 수 있었다. 모든 방어책이 켜진 상태에서도 재현됐다. 교훈: 도구 출력은 데이터이지 지시가 아니다. SideDoor는 허용 목록(allowlist) 방식의 기본 거부(default-deny) 게이트를 유지한다 — ARTEX의 기본 허용(default-allow)과 정반대 설계다.

**정정:** "ARTEX = C2 악성코드"는 과장이다. ARTEX 내장 C2의 공개 근거는 없으며, 운용자가 배치한 WISP/vshell/AdaptixC2·BLOODALCHEMY는 별도 도구다. 원본 ARTEX 자체에 백도어가 있었다는 보고도 없다. 문제는 공식 출처가 없어 사본의 진위·무결성을 보증할 주체가 없다는 점이다.

### 19.3 PP-01~PP-10 ↔ ARTEX TTP 매핑표 (축소본)

범례: ● 실제 재현 / ◐ 부분 재현 / ○ ARTEX TTP와 직접 대응 없음. 상세는 `docs/ATTACK-TTP.md` §1 참조.

| 룰 | ARTEX 문서화 TTP | ATT&CK | 커버리지 | 체인 포함 |
|---|---|---|---|---|
| PP-01 | IDOR (한국 금융 사고 확인 원인) | T1190, T1078 | ● | 예 (pp01-probe) |
| PP-02 | 수집 단계 대량 blob 읽기 계열 | T1530(유사), T1005(유사) | ● | 아니오 |
| PP-03 | 인증 없는 웹 API, 인증 우회 | T1190, T1078 | ● | 아니오 |
| PP-04 | 익명 파일 업로드, 웹셸 배포 계열 | T1190, T1505.003 | ◐ (수용+저장까지만, 실행 증명 안 함) | 아니오 |
| PP-05 | 정찰 능동 스캔·디렉터리 퍼징 계열 | T1595 | ◐ (존재 확인) | 아니오 |
| PP-06 | SQL 인젝션 (Sophos 사례 블라인드 SQLi, xp_cmdshell 연계) | T1190, T1059.003(연계 시) | ● | 예 (sqli-probe, P1 추가) |
| PP-07 | SSRF (Sophos 사례 내부 포트 매핑) | T1190, T1552.005(유사) | ● | 예 (ssrf-pivot) |
| PP-08 | FBI 매핑에 직접 대응 없음 (기본 위생) | — | ○ | 아니오 |
| PP-09 | 수집 단계 대량 조회·순차 열거 | T1530(유사), T1110(유사) | ● | 예 (bulk-probe, P1 추가) |
| PP-10 | 노출 관리면, 취약한 관리자 자격증명 계열 | T1190, T1595, T1087(유사) | ● | 아니오 |

**종합:** 룰은 ARTEX의 초기 접근 TTP를 잘 덮는다(IDOR·SQLi·SSRF·업로드·인증 없는 API가 FBI 목록과 1:1 대응, 실제 재현). 에이전트 체인은 그보다 좁았다 — 4단계 체인은 PP-01·PP-07만 직접 실행했고 PP-06(SQLi) 단계가 없었다. P1 강화(체인에 sqli-probe·bulk-probe 추가, 조건부 플래너, 기본 거부 신뢰 경계)는 에이전트 핵심 작업으로 별도 진행 중이며, 이 장의 P0·그래프 작업과는 파일을 나누어 충돌 없이 진행한다.

### 19.4 출처

- FBI FLASH-20261113-001 (2026-11-13): `https://www.ic3.gov/CSA/2026/261113.pdf`
- CISA, "Defending Against Malicious Use of Agentic Offensive Frameworks" (2026-11-30): `https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks`
- CSA 연구 노트 (트로이 이미지 백도어, 2026-11-06): `https://labs.cloudsecurityalliance.org/research/csa-research-note-trojanized-offensive-ai-tooling-20261106-c/`
- 상세 근거·확인 못 한 항목은 조사 보고서 `~/workspace/research_notes/artex-ttp-mapping-20261212/report.md` (§3, §4, §8) 참조.

---

## 20장. GitHub 트렌드 사이클 — Nuclei·ffuf·PP-11 (2026-12-12)

**배경:** 2026-12-12 사용자가 "깃허브를 살펴보고 최근 인기 있는 보안기술, 사이드도어에 관련된 기술을 비교해보고 평가하고 넣을건 넣고 하자"고 지시했다. 조사 근거는 `~/workspace/research_notes/github-trending-security-20261212/report.md`(트렌드 조사, 372줄)와 `p2-engine-design.md`(P2 엔진 연동 설계)다. 평가 기준은 (a) 포지셔닝 적합성, (b) 외주·협력사 + 중소 금융 타깃 도움, (c) 구현 비용·안전성, (d) 라이선스 호환성(상용 판매)이다. 평가표 전문은 `docs/TRENDS.md` §7 참조. 유행만 따라가지 않고 방향에 맞는 것만 넣었다.

### 20.1 평가 요약

| 기술 | 결정 | 이유 |
|---|---|---|
| Nuclei (33.7k★, MIT) | 넣는다 | PP 룰의 공백(CVE·오설정 탐지)을 메움. 템플릿=룰 확장성이 판매 포인트 |
| ffuf (17.2k★, MIT) | 넣는다 | 고정 16경로 열거의 한계를 메움. 미등재 자산 찾기와 직결 |
| PP-11 하드코딩 비밀정보 (Gitleaks/Betterleaks 기법, MIT) | 넣는다 | 외주 시스템 설정·JS 번들에 박힌 키 탐지. PP 룰의 자연스러운 확장 |
| BOLA/IDOR 심화 (BreakCurl식 교차 검증) | 보류 | PP-01이 1차 커버 중. 다음 사이클에 PP-01 확장으로 검토 |
| Amass (15.5k★, Apache-2.0) | 보류 | 외부 CT 로그 네트워크 필요, 오프라인 테스트 불가 |
| OWASP ZAP (16.4k★, Apache-2.0) | 보류 | PP 룰과 중복 크고 데몬 운영 부담(Java). 패시브부터 다음 단계 검토 |
| sqlmap (39k★, GPL-2.0) | 보류 | PP-06 교차 검증 외 새 기여 없음. GPL 법무 검토 선행 필요 |
| Strix·PentAGI·Probo·DefectDojo | 설계 참고만 | 아이디어만 참고, 통째로 내장하지 않음 |
| Trivy·OSV-Scanner·Semgrep | 보류 | 컨테이너·의존성·정적 점검은 다음 확장 시 검토 |
| OASM·reNgine·Shannon·TruffleHog·Tracecat·Comp AI | 안 넣는다 | AGPL/GPL-3.0 내장 금지. 참고·외부 호출만 |
| Wazuh·SIEM / Decepticon / ARTEX | 안 넣는다 | 범위 밖(C2·풀체인·관제) 또는 내장 금지 확정 |

### 20.2 구현 내용 (상위 3개)

**① Nuclei 템플릿 호환 러너** — `scanner/nuclei.py` + `rules/nuclei/` 자사 템플릿 5종 + `app/routers_engines.py`(`POST /api/engines/nuclei/run`, `GET /api/engines/nuclei/status`). 이 VM에 Nuclei 바이너리·Go가 없어 바이너리 서브프로세스 연동이 아니라 Nuclei 템플릿 형식을 읽는 Python 러너(부분집합)를 구현했다. GET/HEAD 탐지만, 자사 템플릿 화이트리스트, 대상은 `validate_base_url()`로 목업만, 재현 단계는 승인 게이트 유지. 취약 모드 4건 탐지(NU-debug-path·NU-admin-exposed·NU-public-api·NU-missing-sec-headers), 패치 모드 0건. Nuclei 바이너리 서브프로세스 연동은 배포 환경에 바이너리가 있을 때 후속 단계로 남겼다.

**② ffuf 방식 발견 강화** — `scanner/discovery.py`에 soft-404 보정(무작위 경로 기준 응답과 비교해 제외) + 재귀(깊이 2, `visited` 집합으로 중복 방지) + 외부 워드리스트 `wordlists/paths.txt`(49개, 기존 16개 필수 포함, 버전 고정, 다운로드 없음). FastAPI 자동 문서(`/docs`·`/openapi.json`·`/redoc`)는 프레임워크 메타데이터라 자산에서 제외한다. 자산 수 회귀 유지: 시스템당 21개·전체 63개.

**③ PP-11 하드코딩 비밀정보 점검** — `scanner/checks.py` 신규 룰. 목업 취약 모드의 `GET /static/app.js`에 합성 비밀정보(`SYNTHETIC-` 접두사)가 포함되고 패치 모드에서는 404(파일 제거)다. 패턴 7종(api_key·secret·token·password·private_key·aws_access_key·slack_token). evidence에는 패턴 이름과 파일명만 기록하고 값은 절대 기록하지 않는다. 룰셋 PP-3.1 → **PP-3.2**. 조치 가이드(`scanner/remediation.py`)와 평가 매핑(`scanner/eval_export.py`)에도 PP-11을 추가했다.

**대시보드 문구 정정 (같은 사이클):** 승인 센터 AI 에이전트 설명이 ARTEX P0+P1 이전의 4단계 체인으로 적혀 있어, 실제 6단계 체인(정찰 → PP-01 타인 조회 → PP-06 SQLi 검색 → PP-07 경유 내부 피벗 → PP-09 대량 조회 → 유출 경로 확인, 조건부)으로 고쳤다. 같은 파일의 "PP-01~PP-10" 표기 4곳도 "PP-01~PP-11"로 고쳤다. README 개편 코디네이터의 후속 요청 사항이며, 승인 화면 스크린샷(06)은 수정 후 다시 찍어야 한다.

### 20.3 검증 결과

- E2E **`tests/test_e2e.py` 167개 검사 ALL PASS** (신규 8개: Nuclei 상태·401·취약 4건·패치 0건, PP-11 포함·evidence 비밀값 미포함, 워드리스트 49개, 대시보드 6단계 문구).
- 독립 테스트: `tests/test_nuclei.py` 26개, `tests/test_pp11.py` 26개, `tests/test_discovery.py` 15개 — 각자 ALL PASS.
- 최종 수치: 발견 63개(시스템당 21개), 점검 룰 11종, 취약 모드 **33건**(시스템당 11건) → 패치 후 **0건**, 평가기준 내보내기 항목 33개(룰 11종 × 시스템 3개).
- 테스트 후 서버 종료 확인 (8000~8004 포트 비어 있음).

### 20.4 한계 (솔직하게)

- Nuclei 호환 러너는 부분집합이다(payloads·extractors·DSL·fuzzing 미지원). 외부 커뮤니티 템플릿을 그대로 가져오면 대부분 로드 거부·건너뜀 처리된다.
- 발견은 여전히 워드리스트 열거다. DNS/CT 로그 연동은 미구현(Amass 보류).
- PP-11은 이름 기반 패턴이라 오탐이 가능하다(정밀도 개선은 향후 과제).
- ZAP·sqlmap·Amass 바이너리 연동은 미구현이며, 각각 안전·라이선스 검토가 선행돼야 한다.

## 21장. 브랜드 구축 — 진짜 제품 수준의 브랜드·리드미·뼈대 (2026-12-12)

### 21.1 배경

사용자가 리드미를 하나하나 보고 "디자인 자체가 아쉽고 허접하다, AI가 만든 느낌이 강하다"고 지적했다. 원하는 것은 진짜 본인이 만든 시스템으로서 판매되는 수준 — 로고(마크)가 있고 진짜 브랜드가 되는 것, 작은 개발 느낌이 아니라 큰 프로젝트의 뼈대다. 이에 따라 브랜드 아이덴티티 설계 → 대시보드 적용 → 리드미 전문 제품 수준 재작성 → 큰 프로젝트 뼈대(CHANGELOG·SECURITY) → 스크린샷 7장 재촬영 순서로 진행했다. GitHub 푸시는 하지 않았다(PNG는 스냅샷 푸시 불가라 부모 에이전트가 웹 업로드로 이미지를 먼저 올린 뒤 README를 푸시한다).

### 21.2 브랜드 시스템 (`docs/brand/`)

- **조사 기준:** Nuclei(33,711★)·ZAP(약 16,400★)·Semgrep(약 18,000★)의 README·브랜드를 조사했다. 공통 기준 5가지 — 로고 1개·정의 1줄·배지 1행으로 최상단 고정, 숫자는 검증 가능한 것만, 스크린샷은 실제 화면만, 색 3~5개·서체 2개 고정, 이름의 근거·한계를 밝히는 것이 신뢰를 만든다.
- **로고 마크 (SVG 벡터, 직접 디자인):** "옆문(side door)" + 검증(체크) 모티브. 둥근 네이비 타일 안에 문틀, 비스듬히 서 있는 열린 문짝, 문 안쪽 초록 체크. 패스·도형만으로 그려 서체 의존이 없다. `logo.svg`(라이트 배경용, 타일 `#16283f`), `logo-dark.svg`(다크 배경용, 타일 `#1e3a5f`), `favicon.svg`(마크만). librsvg로 직접 렌더링해 밝은 배경·다크 배경·16px 파비콘 크기까지 확인했다. SVG는 텍스트 파일이라 스냅샷 푸시가 가능하다.
- **브랜드 가이드라인 (`docs/brand/BRAND.md`, v1.0):** 팔레트(Deep Navy `#0b1220`, Brand Navy `#16283f`, Verified Green `#22c55e`, Approval Yellow `#e6c200`, Critical Red `#b00020` 등), 타이포그래피(CDN 없이 시스템 폰트 스택), 톤앤매너(한국어·전문적·직접적, "혁신적·완벽·최첨단" 같은 빈말·과장·이모지 남발 금지, 한계를 먼저 밝히기), 로고 사용 규칙(최소 여백 마크 높이 1/4, 최소 크기 160px/16px).

### 21.3 대시보드 브랜드 적용 (`app/static/index.html`만 수정)

- 헤더: 기존 "PP" 자리 표시자를 로고 마크 인라인 SVG(44×44)로 교체. 워드마크(`사이드도어(SideDoor)` + 태그라인)는 그대로 두어 "사이드도어/SideDoor 포함" 테스트 단언을 유지했다.
- 로그인 화면: 로그인 카드 최상단에 Deep Navy 패널(`.login-brand`)을 두고 `logo-dark.svg` 전체(마크 + 워드마크)를 인라인으로 삽입(너비 204px).
- 파비콘: `favicon.svg` 내용을 URL 인코딩한 data URI(1,248자)로 `<head>`에 삽입. 외부 파일 의존 없음, 단일 파일·CDN 없음 원칙 유지.
- 팔레트: 라이트 테마 `--navy`·`--accent` 등을 Brand Navy `#16283f`·Ink `#334155`·Muted `#475569`·High Orange `#d97706`으로 정리. 다크 테마는 이미 브랜드 값과 일치해 변경 없음. 다크 모드 링크/버튼 파랑(`--accent: #60a5fa`)은 링크 색과 버튼 배경을 겸하고 있어 팔레트 색으로 바꾸면 한쪽 대비가 깨지므로 기존 값을 의도적으로 유지했다.
- "4단계 체인" 잔재는 없었다(0건). "6단계 체인" 문구는 이미 올바른 상태였다.

### 21.4 README 전문 제품 수준 재작성 (`README.md`만 수정)

- 최상단: `docs/brand/logo.svg` 히어로(너비 320px) + 한 줄 정의 + shields.io 배지 3개(버전 v3.2.0, 룰셋 PP-3.2, E2E 167 ALL PASS).
- 검증된 숫자 표(E2E·자산·룰·취약·평가기준·감사·발견 방식, 출처 `tests/test_cycle.log`·`FINAL_REPORT.md` 명시), 사용 과정 7단계 + 스크린샷, 핵심 기능, 룰셋 PP-01~PP-11 표(에이전트 체인 순서 PP-06 → PP-07 → PP-09로 정정), 구조·빠른 시작·문서 링크(CHANGELOG·SECURITY 포함)·안전 원칙·솔직한 한계.
- 톤 검수: 빈말("혁신적·완벽·최첨단") 0건, 이모지 0건. ARTEX 표현은 `docs/ATTACK-TTP.md` 한정 문구 그대로("초기 접근·정찰 단계까지 재현, ARTEX 자체는 임베드하지 않음").
- 저장소 개명 반영: 클론 URL을 `https://github.com/Aqua99-99/SideDoor.git`로, `cd PerimeterProof`를 `cd SideDoor`로 고쳤다. `docs/INSTALL.md` 클론 URL·디렉터리도 같이 고쳤다. sync 기록(`perimeterproof.muse-github-snapshot-sync.json`)의 `repo` 필드 10건도 `PerimeterProof` → `SideDoor`로 갱신했다(같은 저장소의 개명이라 커밋 SHA는 그대로).

### 21.5 큰 프로젝트 뼈대

- **`CHANGELOG.md` (신규):** Keep a Changelog 스타일, 간결한 한국어. 제품 버전(v3.0부터 부여)과 룰셋 버전(PP-x.y)을 구분 표기. v1 MVP → PP-2.0 → v3.0 A~D단계 → 피벗 #1·SideDoor 개명·ARTEX P0+P1 → v3.2.0 트렌드 사이클. 날짜·검사 수는 FINAL_REPORT와 test_cycle.log에 기록된 것만 사용했다.
- **`SECURITY.md` (신규):** 지원 버전(v3.2.0만 지원), 신고 방법(이메일 채널은 "추후 공개"로 정직하게 표기, 주소 지어내지 않음; GitHub Issues는 공개 이슈에 세부 내용 올리지 않는 조건으로 안내), 책임 있는 공개 절차(기한 숫자 지어내지 않음), 지원 범위(목업·격리 환경 전용, 등록·활성화 대상만), 범위 밖(실금융망·제3자 시스템 금지, 후반 킬체인 범위 밖, ARTEX 내장 안 함).
- **버전 단일 기준점 (신규):** 코드 어디에도 제품 버전 상수가 없어 `app/settings.py`에 `APP_VERSION = "3.2.0"`을 추가하고, `SETTINGS_SUMMARY`에 `version`을 넣고, `app/main.py`의 `FastAPI(title="SideDoor", version=...)`와 `/api/health` 응답(`version`·`ruleset`)에 연결했다. 룰셋은 이미 `RULESET_VERSION = "PP-3.2"`로 일원화돼 있었다. `py_compile` 통과, 임포트 확인(3.2.0 / PP-3.2).
- FINAL_REPORT 버전 표기 최소 수정 6건: 헤더 배너 "제품화 진행 중" → "제품화 완료 (v3.0 A~D단계)", 헤더 "현재 기준" 줄에 "제품 버전 v3.2.0" 추가, §1 구조도 `scanner/` "룰셋 PP-3.1" → PP-3.2, `agent/planner.py` "4단계 공격 체인" → "6단계 조건부 공격 체인", `tests/test_e2e.py` "(125개 검사, B단계 기준)" → "(167개 검사, 현재 기준)", `README.md` "룰셋 10종" → "룰셋 11종". §1 구조도의 `docs/` 목록도 현재 문서(ATTACK-TTP·INSTALL·OPERATIONS·SALES·NETWORK·DOCKER·TRENDS·PDF_FONT·brand/·screenshots/)로 고쳤다.

### 21.6 스크린샷 7장 재촬영 (`docs/screenshots/`만 교체)

브랜드 적용 후 실제 앱을 기동해 7장을 전부 새로 찍었다(1280×800). 01-login(로그인 카드 + 헤더 로고, 입력란 비어 있음), 02-dashboard(헤더 로고, 최근 스캔 #3·취약 33건), 03-targets(대상 3개 + 등록 폼), 04-scan(워크플로우·예약·이력 3건), 05-findings(케이스 33건·SLA), 06-approval(6단계 공격 체인 계획표 + ATT&CK 매핑 + 공격 경로 그래프 — "6단계 공격 체인(정찰 → PP-01 타인 조회 → PP-06 SQLi 검색 → PP-07 경유 내부 피벗 → PP-09 대량 조회 → 유출 경로 확인)" 문구 확인), 07-report(보고서 생성 완료 + Markdown 본문). 비밀번호·비밀키 노출 없음, 로컬 목업 합성 데이터만 사용. 촬영용 임시 DB와 임시 관리자 계정을 썼고 실제 DB(`data/perimeterproof.db`)는 작업 전후 SHA-256 동일하게 유지했다.

### 21.7 검증 결과

- `./run.sh test`를 코디네이터가 직접 2회 실행: **E2E 167개 검사 ALL PASS (PASS 167건, FAIL 0건)**. 테스트 후 서버 종료 확인(8000~8004 포트 비어 있음).
- **검사 수 정정 (중요):** 기존에 쓰던 "168개"는 `grep -c "check("` 집계에 `def check` 정의 줄 1개가 포함된 오류였다. `tests/test_e2e.py`의 실제 `check()` 호출은 167개이고, 전부 조건문 밖에서 항상 실행된다. 직접 실행한 2회의 PASS 줄 수도 167건이다. README·FINAL_REPORT·CHANGELOG·TRENDS의 "168개" 표기를 전부 167개로 고쳤다. [P2 정정: 이후 P0+P1 수정으로 recon 실제 자산 수 검사 1개가 추가돼 E2E 기준이 168개가 됐고, `test_cycle.log`에 168 PASS 줄이 나온 실행이 2회(2026-12-12 05:48·06:57 UTC) 확인됐다. 그 전 167건 실행은 7회 연속이었다. E2E 기준 168개는 22장·23.6절과 일치한다.]
- E2E 역사 수치 주의: PP-2.0은 로그 48건 vs FINAL_REPORT 49건, v3.0 A단계는 로그 70건 vs FINAL_REPORT 71건으로 1건씩 차이가 있다(CHANGELOG 각주에 기록). 다음 검증 사이클에서 정정 필요.

### 21.8 한계 (솔직하게)

- 다크 모드 링크 파랑(`--accent: #60a5fa`)은 브랜드 팔레트 색으로 바꾸지 않았다(의도된 미적용, 21.3 참조).
- 대시보드 로고의 시각적 모습(여백·크기·대비)은 HTML 소스 수준에서만 확인했고, 브라우저 화면으로 직접 보지 못했다. 단, 로고 SVG 자체는 librsvg 렌더링 검증을 마쳤고, 스크린샷 7장은 파일을 직접 열어 로고·6단계 문구·한글을 확인했다.
- 저장소 개명 후에도 디렉터리·모듈·API 이름과 `PERIMETERPROOF_*` 환경 변수는 그대로다(이전 개명 결정 유지). 기획서 PDF는 이 사이클에서 건드리지 않았다.

## 22장. 기술 감사 P0+P1 수정 (2026-12-12)

### 22.1 배경

- 2026-12-12 종합 기술 감사(보고서 `~/workspace/research_notes/sidedoor-tech-audit-20261212/report.md` + 부분 보고서 4건, 1,049줄): Critical 0건, **High 14건**, Medium 약 31건, Low 약 43건.
- 이번 사이클에서 **P0(High 전부) + P1(문서 정정 + Medium 핵심)**을 구현했다. P2(나머지 Medium·Low 일괄 + Docker 실기동 10개 항목)는 발표 환경 확인이 필요해 미뤘다.
- **감사 전제 오류 1건 정정:** H-14의 "대상 시드 코드가 없다"는 오판이다. `app/store.py`의 `_init()`에 `DEFAULT_TARGETS` 시드(`INSERT OR IGNORE`)가 이미 있었다. 진짜 문제는 Compose 모드에서도 127.0.0.1 URL을 심는 것이어서, 시드를 COMPOSE_MODE 대응(서비스 이름 URL)으로 고쳤다.

### 22.2 P0 수정 (High 14건 전부)

| 항목 | 수정 내용 |
|---|---|
| H-01 대시보드 Stored XSS | `app/static/index.html`의 innerHTML 28곳 전수 확인, `${...}` 삽입 167개 분류. `${f.title}`·`${f.evidence}`·`${st.reasoning}` 등 서버·사용자 데이터 삽입처를 전부 `esc()`로 감쌌다. `esc()`를 `"`·`'`까지 치환하게 확장해 속성값 컨텍스트도 커버한다. |
| H-02 로그인 속도 제한 | `app/main.py` `api_login`에 (사용자명, IP)별 연속 실패 추적. 5회 연속 실패 시 15분 잠금, 이후 시도는 429 + `Retry-After`. 잠금 시간은 `PERIMETERPROOF_LOGIN_LOCKOUT_SECONDS` 환경변수(기본 900초). 단일 워커 전제(프로세스 내 메모리) 한계를 코드 주석에 명시. |
| H-03 에이전트 recon | `agent/executor.py`의 recon이 인증 없이 `POST /api/discover`를 호출해 항상 0개를 기록하던 문제를 고쳤다. 이제 `scanner.discovery.discover()`를 직접 호출해 실제 자산 수를 기록한다(취약 모드 "발견 자산 24개 확인"). `/api/discover` 인증은 그대로 둔다. |
| H-04 PP-11 패턴 | 키워드 단독 매치를 폐지하고 "키워드 + 할당 + 따옴표 값 8자 이상"일 때만 매치하게 바꿨다. 형식 패턴(`BEGIN PRIVATE KEY`, `AKIA`, `xox`)은 유지. 목업 합성 app.js는 할당 형태라 계속 검출된다. evidence에는 패턴 이름과 파일명만 기록한다. |
| H-05 PP-06 임계값 | `count >= 100` 고정을 베이스라인 비교로 바꿨다. 순수 헬퍼 `is_sqli_vulnerable(inj, baseline)`으로 `inj > baseline and inj > 0`일 때 취약. `scanner/checks.py`와 `agent/executor.py`가 같은 헬퍼를 써서 판정이 동기화된다. 증거에 `count={inj} (baseline={base})` 형식을 유지한다. |
| H-06 리다이렉트 차단 | `follow_redirects=True` 4곳(`scanner/checks.py`, `discovery.py`, `custom_rules.py`, `nuclei.py`)을 전부 `False`로 바꿨다. 3xx는 "리다이렉트 — 추적 안 함"으로 기록하고, 200 판정 시 본문도 검증한다(PP-01은 JSON에 `id`·`name` 필드 필요, PP-03/PP-10은 로그인 페이지면 취약 아님). |
| H-07 위험도 밴드 | `SENSITIVITY`에 PP-04·PP-06(둘 다 1.0)을 추가하고, 밴드를 심각도 라벨에서 파생하게 재설계했다(심각→심각, 높음→높음…). 점수는 참고값으로 유지한다. SQLi가 "보통"이 되던 문제가 사라졌다. PP-11은 score 60 / 밴드 **높음**으로 바뀌었다. |
| H-08+H-09 감사 해시 체인 | `record_audit()`를 락 + `BEGIN IMMEDIATE` 트랜잭션으로 직렬화했다. `settings` 테이블에 체크포인트(`audit_checkpoint`, `{"count", "last_hash"}`)를 두고 `verify_audit_chain()`이 행 수·마지막 해시를 대조해 꼬리 삭제를 검출한다. |
| H-10~H-14 문서 정정 | INSTALL.md·SALES.md "취약 30건" → 33건, OPERATIONS.md "4단계 체인" → 6단계 조건부 체인, ATTACK-TTP.md 내부 모순("추가 중"·"후속 과제") 정정, INSTALL.md 5장 시드 문구 + 8장 오프라인 순서 정정(폰트 준비가 빌드보다 먼저), 환경변수 접두사 `PERIMETERPROOF_*` 유지 결정 문구 추가. |

### 22.3 P1 수정 (문서 정정 + Medium 핵심)

- **스키마 버전 관리:** `PRAGMA user_version` 기반 마이그레이션(`SCHEMA_VERSION = 1`, 기존 동작은 `_migrate_to_v1()`으로 유지).
- **스케줄러 시각 정규화:** `normalize_next_run_at()` 모듈 함수(`app/store.py`)로 Z·`+09:00`·naive를 UTC `+00:00`으로 정규화. `due_schedules()`는 datetime 비교로 전환. `app/main.py` 예약 생성·수정 핸들러에서 호출한다.
- **재오픈 시 SLA·MTTR 초기화:** `upsert_finding_case()`에서 재오픈 시 `sla_due` 재계산, `resolved_at`·`mttr_hours` 비움. 단, `resolved_at` 컬럼이 `NOT NULL`이라 `''`로 비웠다(NULL 아님).
- **고아 예약 정리:** 대상 삭제 시 해당 예약도 함께 삭제. `run_schedule()` "대상 없음" 분기는 `next_run_at`을 미루지 않고 예약을 비활성화한다.
- **RootCredentialUsage → PP-04 오매핑 제거:** `cloud/correlate.py`에서 제거. 상관 건수가 11건 → 10건으로 줄었다(22.4 참조).
- **대상 포트 제한:** `validate_base_url`에 거부 포트 목록(8000 대시보드 자기 스캔, 22, 6379, 5432, 3306, 27017). 허용 목록 방식이 아니다 — E2E 테스트용 8999번은 허용된다.
- **비밀번호 정책 강화:** 공용 헬퍼 `_validate_new_password()`를 변경·생성·관리자 수정 3곳에 적용. 최소 12자, 최대 72바이트, 4종 중 3종 이상, 변경 시 현재 비밀번호와 동일하면 거부.
- **커스텀 룰 `delete_rule` 경로 순회 검증:** `ID_RE` 형식 검증 + `path.resolve()`가 `RULES_DIR` 안인지 확인. 무효 ID 삭제 시 `app/main.py` 핸들러가 400을 반환하게 했다(기존 500).
- **Nuclei 거부 사유 API 노출:** `{{` 포함 path를 가진 템플릿은 로드 단계에서 거부하고, `/api/engines/nuclei/status` 응답에 `rejected: [{file, reason}]`를 추가했다. 자사 5종은 `{{`가 없어 `templates == 5` 유지.
- **워드리스트 실경로 3개 추가 + 재귀 정리:** `/admin/mode`, `/recruiter/uploads`, `/static/app.js`를 `wordlists/paths.txt`에 추가(49개 → 52개). `RECURSION_WORDS`에 `mode`, `uploads` 추가.
- **"판정 불가" 상태 도입:** PP-04/06/07/09/11에서 요청 실패·5xx면 `status="판정 불가"`(취약 아님, "양호" 아님)로 기록한다. 목업에서는 실패가 없어 취약 건수가 바뀌지 않았다.
- **stop.sh 종료 보장 강화:** pkill 후 포트 8000~8004를 확인하고, 남은 리스너는 `ss -tlnp`로 PID를 찾아 SIGTERM → SIGKILL로 정리한다. 남은 포트가 있으면 포트 번호를 명시하고 exit 1. 정상·SIGTERM·SIGKILL 3개 경로를 직접 검증했다.

### 22.4 수치 변화 (실측)

| 항목 | 변경 전 | 변경 후 | 원인 |
|---|---|---|---|
| 발견 자산 | 63개(시스템당 21개) | **72개(시스템당 24개)**, 패치 모드 22개/시스템 | 실경로 3개 워드리스트 추가 |
| 취약 건수 | 33건 → 패치 후 0건 | **유지 (33건 → 0건)** | PP-11 패턴·PP-06 베이스라인 변경 후에도 동일 |
| 클라우드 상관 | 11건 | **10건** | RootCredentialUsage → PP-04 오매핑 제거 |
| 워드리스트 | 49개 | **52개** | 실경로 3개 추가 |
| PP-11 밴드 | 보통(score 60) | **높음(score 60 동일)** | 밴드 재설계(심각도 파생) |
| E2E 검사 수 | 167개 | **168개** | recon 실제 자산 수 검사 1개 추가 |

README·FINAL_REPORT §1/§2·INSTALL.md·ATTACK-TTP.md의 관련 숫자를 전부 맞췄다. 역사 장(PP-2.0·v3.0·트렌드 사이클 장)의 옛 숫자는 역사 기록이라 그대로 뒀다. `docs/TRENDS.md`의 "현재 기준(PP-2.0)" 줄도 당시 스냅샷이라 그대로 뒀다.

### 22.5 검증 결과

- **E2E 168개 검사 ALL PASS** (`./run.sh test`, 168 PASS / 0 FAIL). 1회차는 워드리스트 기대값(49개) 1건만 FAIL했고, 52개로 정정해 재실행하니 ALL PASS가 됐다.
- **독립 테스트 전부 ALL PASS:** `tests/test_p0_xss.py` 66개, `tests/test_p0_audit.py` 31개, `tests/test_p0_engine.py` 88개, `tests/test_p0_appsec.py` 33개, `tests/test_pp11.py` 27개, `tests/test_discovery.py` 20개, `tests/test_nuclei.py` 26개 — 합계 291개. E2E와 합치면 **459개 검사 전부 통과**.
- 테스트 후 서버 종료 확인(8000~8004 포트 비어 있음, `./stop.sh` 1회로 정리됨).

### 22.6 통합 시 결정 사항

- **H-14 시드:** `Store._init()` 자동 시드를 정식 구현으로 인정하고, 환경변수 게이트 배선(`app/main.py`의 `getattr` lifespan 호출, `run.sh`·`docker-compose.yml`의 `PERIMETERPROOF_SEED_DEMO_TARGETS=1`)을 제거했다. 시드 자체는 무조건 실행되므로 E2E가 기대하는 3개 대상 등록이 그대로 유지된다.
- **E2E·`test_nuclei.py` viewer 비밀번호:** 새 비밀번호 정책(최소 12자)에 걸리는 11자 비밀번호(`viewer-1234`/`viewer-5678`)를 12자로 바꿨다(`viewer-12345`/`viewer-56789`). admin 비밀번호(`admin-e2e-1234`/`admin-e2e-5678`, 15자)는 정책을 통과한다.
- **`delete_rule` 무효 ID:** `ValueError`를 던지게 바뀌면서 API가 500을 내던 문제를 `app/main.py` 핸들러에 try/except를 넣어 400으로 바꿨다.
- **FINAL_REPORT.md 복구 사건:** 통합 중 같은 파일에 대한 병렬 편집 경합으로 파일이 0줄이 됐다. GitHub head(5f55a642)에서 원본(926줄)을 내려받아 복원한 뒤, 작업자 E의 M-2 정정과 숫자 정정을 재적용했다. 이후 같은 파일은 절대 병렬로 편집하지 않는다.

### 22.7 남은 한계 (솔직하게)

- 로그인 속도 제한은 프로세스 내 메모리라 단일 워커 전제다. 멀티 워커에서는 잠금이 공유되지 않는다.
- 감사 체크포인트는 같은 DB(`settings` 테이블) 안에 있어, DB 파일 전체에 접근 가능한 공격자가 감사 행과 체크포인트를 함께 지우면 검출이 안 된다.
- `resolved_at`은 `NOT NULL` 제약 때문에 재오픈 시 `''`로 비웠다(NULL 아님). 스키마 변경이 필요하면 별도 마이그레이션이 필요하다.
- PP-06 베이스라인은 "무의미한 검색어가 0건"이라는 전제에 의존한다.
- "판정 불가" 상태는 PP-04/06/07/09/11에만 적용된다. 다른 룰은 요청 예외 시 여전히 예외가 상위로 전파될 수 있다.
- XSS 근본 대책인 `textContent` 기반 렌더링 전환은 하지 않았다. 브라우저에서 실제 XSS 실행 여부도 확인하지 않았다.
- Docker 컨테이너 실기동 검증은 이 VM에서 불가해 발표 환경에서 확인해야 한다.
- LLM 경로는 실제 키로 검증하지 않았다(휴리스틱 폴백만).

### 22.8 P2로 미룬 것

- 나머지 Medium·Low 일괄(감사 보고서 참조): B-02 원자적 클레임, A-07 백필 사후 정당화, 체크포인트 외부 기준 저장, 이메일 알림, Nuclei `{{` 거부의 headers/변수 필드 확장 등.
- Docker 실기동 10개 항목(발표 환경 확인 필요).
- `textContent` 기반 대시보드 렌더링 전환, 브라우저 실실행 XSS 검증.

## 23장. 2026년 12월 신규 사고·AI 에이전트 공격 동향 반영 (2026-12-12)

### 23.1 신규 금융 사고 — 피벗 #1 테제가 12월에도 반복 확인됐다

| 사고 | 확인·발표 | 통로 | 확인된 유출 |
|---|---|---|---|
| 현대카드 | 2026-12-06 대량 조회 확인, 12-08 유출 확인 | 가맹점별 적립률 조회 페이지 — 로그인 없이 이용 가능 | 가맹점주 정보 약 80만 건(중복 제거 기준). 성명·휴대전화·자택 전화번호·주소·이메일·암호화된 계좌번호. 주민등록번호·카드 결제정보 유출 없음 |
| 한국산업은행 | 2026-12-03 확인, 12-07 발표 | 퇴직연금·뱅킹 시스템 — 로그인 인증 절차 없이 개인정보 조회 가능 구조 | 가입자 216명. 주민등록번호·계좌번호·휴대전화·이메일·퇴직연금 계약번호·계약일자·집/직장 주소. 침해사고 신고서상 원인: 인증·권한 제어 미흡 |
| NHN페이코 | 2026-12-05 발생, 12-08 발표 | NHN클라우드 해킹 여파 — 클라우드 테넌트 침해가 하위 서비스로 확산 | 개인회원 약 570만 명, 가맹점회원 약 36만 명 |
| 한국예탁결제원 | 2026-12-08 보도 | 미확인 | 규모·침투 경로 미확인 (보도 시점) |
| 금융보안원 | 11월 중순 | 미확인 | 48개사 관련 파일 130여 개 유출로 추가 확인 |

- **자금 직접 탈취로 확산:** 줌펀드 3억 3천만 원, 페이허브 2억 원, 이나인페이 25억 원. 정보 유출을 넘어 금전 피해다.
- **당국 집계:** 금융위 기준 37개사 40건 신고, 유출 정보 약 47만 3천 건(정보 건수이며 피해자 수가 아님). 금감원은 타 부서 인력을 충원해 긴급 점검반을 가동 중이며, 산업은행·제주은행·삼성증권 현장 점검 진행 중.
- **해석 (과장 금지):** 현대카드·산업은행은 피벗 #1 테제("로그인 없는 보조 시스템이 통로")를 그대로 재확인한다. NHN페이코는 다른 축이다. 외주·위탁 경로가 아니라 클라우드 공급망형 경로이며, 사이드도어의 클라우드 상관(합성 로그)으로는 실제 테넌트 침해를 검증할 수 없다는 한계가 그대로 남는다. 예탁결제원은 규모·경로 미확인이라 테제 근거로 쓰지 않는다.

### 23.2 AI 에이전트 공격 동향 — ARTEX가 실제 침해에 쓰이고 있다

- **FBI ARTEX FLASH (2026-11-13) + AI 에이전트 공격 경보 I-120526-PSA (2026-12-05):** ARTEX가 2026년 8월부터 금융·정부·기술·에너지·의료 등 여러 업종 침해에 쓰였다. 12월 경보가 지목한 행태는 빠른 재시도, 즉시 자격증명 재사용, User-Agent 변경이다.
- **AWS MadPot (2026-12-03):** AI 표적 익스플로잇 시도가 2026년 1분기 약 68만 건에서 3분기 620만 건으로 증가. 미끼 MCP 서버를 상대로 한 공격 에이전트가 12.7분 동안 94개 행위를 실행했고, 도구 목록을 읽은 지 348밀리초 만에 행동했다. 새로운 AI 표적 센서를 공격자가 찾는 시간 중앙값은 2024년 19.5시간에서 2026년 107분으로 줄었다.
- **Hex.pm (2026-11-23 침해, 12-07 후속 발표):** 보안 연구자의 AI 에이전트가 로컬 복사본을 대상으로 하려던 익스플로잇을 실제 hex.pm에 실행해 웹 서버 6대에 명령을 실행했다. 이용자 데이터 대량 열람 증거는 없으나, 에이전트 대화 기록이 남지 않아 "명령은 있으나 추론은 없다"는 감사 공백이 남았다.
- **기타 12월 초 확인분:** Cato ReLeak — Microsoft 365 Copilot 제로클릭 데이터 유출 체인 3종(12-03 공개, MS 패치 완료). CrowdStrike — Apereo CAS SSO 대상 침입 3건(5일간, 토큰 서명·MFA 자료 탈취, 12-07). Unit 42 — 코딩 에이전트에 저장소를 공격자 원격지로 푸시하라는 웹 호스팅 지시문(12-08). CrowdStrike 관측 — AI 활용 시스템 침입이 7월 이후 약 100배 증가, 10~11월 600건.
- **사이드도어 설계에 주는 의미:** 이 동향은 19장의 ARTEX TTP 매핑과 5장·9장의 설계(사람 승인 게이트, 감사 로그 해시 체인, 기본 거부 신뢰 경계)를 사후 검증한다. Hex 사례의 "대화 기록 없음"은 사이드도어의 감사 로그가 에이전트 행위와 승인자를 함께 남기는 이유와 직접 맞닿는다. 다만 사이드도어의 에이전트는 목업 대상에만 동작하는 시뮬레이션이며, 실제 ARTEX 수준의 자율 침해 능력을 갖춘 것이 아니라는 한계는 그대로 유지한다.

### 23.3 규제 — 신규 변화 없음

- AI 기본법은 2026-01-22 이미 시행 중이다. ISMS-P·전자금융거래법 개정안 관련 이번 사이클 신규 보도 없음(개정안은 아직 시행 전 — 검증 보고서 기준 유지).
- 금융사고 과징금법(매출액 최대 3%)은 1년 넘게 국회에서 공회전 중이다. 통과 시 외주·보조 시스템 점검 수요가 커질 수 있으나, 아직 법안이 아니므로 기획서·영업 문서의 근거로 쓰지 않는다.

### 23.4 반영 내용

- 기획서 원본(`.src/index.html`)을 v2.3으로 개정하고 PDF를 재생성했다. 1장 사례표에 12월 4건 추가(그림 2는 10월 기준 4건만 표시한다는 주석 추가), 2장에 FBI 12월 경보·MadPot 수치·Hex 사례 추가, 부록에 12월 수치 추가.
- `README.md` 대상 관리 절에 12월 반복 사례를 한 문장으로 추가했다.
- 본 장(23장)을 FINAL_REPORT.md에 추가했다.

### 23.5 GitHub 트렌드 (2026-12-12)

- **BitterSecurity/Decepticon**은 주간 트렌딩 #7 유지(2026-12-11 기준). 자율 레드팀 에이전트, 킬체인별 16개 전문 에이전트, XBOW 102/104. 사이드도어에 직접 이식하기엔 무겁고, 공격 경로 그래프 시각화 아이디어만 후보로 유지한다.
- **DRA3V50/SOC-Simulation**(6★, 신규): 합성 알림·티켓을 자동 생성하는 SOC 시뮬레이터. 사이드도어의 실제 재현 철학과 맞지 않아 도입하지 않는다.
- **sivolko/cybersec-oss-showcase** 주간 트렌딩: Nuclei(33.7k★)가 다시 상위에 있다. 사이드도어가 이미 내장한 Nuclei 템플릿 러너 방향과 일치한다. `agentic_security`(2.1k★)는 AI 에이전트 보안 테스트 도구로, 동향만 기록한다.
- **다음 사이클 후보 유지:** SARIF 2.1.0 형식 증거 내보내기(은행 제출용 증적 강화, 피벗 #1 방향과 일치). 이번 사이클은 문서 반영·푸시를 우선했다.

### 23.6 검증 결과

- **E2E 168개 검사 ALL PASS** (`./run.sh test`, 168 PASS / 0 FAIL, 2026-12-12 15:56 KST 사이클). 테스트 후 서버 종료 확인(8000~8004 포트 비어 있음). 이번 사이클은 코드 변경이 없어 테스트를 재실행해 재확인만 했다.
- **GitHub 푸시:** P0+P1 수정(22장) 이후 푸시가 완료되지 않아 원격 head가 5f55a642에 머물러 있었다. 이번 사이클에서 23장 문서 반영분과 함께 스냅샷 푸시를 진행한다 (결과는 아래 23.7절).

### 23.7 GitHub 푸시 결과

- **스냅샷 푸시 완료 — 커밋 `2e83cee`** (2026-12-12 16:01 KST). 78개 텍스트 파일, P0+P1 수정분(22장) + 23장 문서 반영분 포함. 제외: `.venv/`, `__pycache__/`, `*.pyc`, `outputs/reports/*.md`, `dashboard-data/`, `cloud/logs/*.json`, `mock_app/customers*.db`, 폰트·스크린샷·DB 등 바이너리, sync 기록. 푸시 뒤 GitHub에서 확인: 원격 head가 `2e83cee`이고, `FINAL_REPORT.md`에 23장과 NHN페이코 내용이 들어 있다. sync 기록(`perimeterproof.muse-github-snapshot-sync.json`)에 12번째 항목으로 추가했다.
- 본 절(23.7)은 2e83cee 푸시 직후(16:01 KST) 로컬에 추가된 것으로, 이 스냅샷에서 `FINAL_REPORT.md`만 따로 푸시해 원격과 로컬을 일치시킨다.
- **기획서 PDF v2.3 재생성 완료:** 13쪽 A4 유지, 폰트 누락 없음(Noto Sans CJK KR), overflow 없음, 전 페이지 직접 확인. 1쪽 개정 이력 v2.3, 3쪽 사례표 12월 4건, 4쪽 FBI 12월 경보·MadPot·Hex, 13쪽 부록 12월 수치 반영. 12월 추가분 때문에 1·3·13쪽이 넘쳐 `.tight` 국소 압축(표 셀 패딩·차트 높이·여백 축소)으로 내용을 자르지 않고 13쪽으로 되돌렸다. 3쪽 차트(그림 2)는 다소 작아졌으나 축·수치 라벨 판독 가능. PDF는 바이너리라 GitHub 스냅샷 푸시 대상이 아니다.

## 24장. P2 사이클 — 상용 완성도 (SARIF·문서·배포 + 확정 6기능) (2026-12-12)

### 24.1 배경

- 전체 기술 감사(Critical 0건·High 14건·Medium 약 31건·Low 약 43건)의 P0+P1
  수정이 끝나고(22장), P2 잔여 항목(문서·배포 Medium/Low + Docker 실기동)을
  처리하는 사이클이다.
- 사용자가 "전체적으로 아쉽다"고 했다 — 기능은 있으나 "와, 이 기능" 하고
  끌리는 지점이 없고, 디자인이 프리미엄처럼 느껴지지 않는다는 진단이다.
  이에 따라 6개 기능을 **기본 포함으로 확정**하고, 디자인 고급화를 별도
  작업으로 시작했다.
- 이 장의 범위: SARIF 2.1.0 증거 내보내기 구현, 문서·배포 Medium/Low 정정,
  Docker M-10, 상용 갭 분석, 대시보드 사용 흐름 점검. 6개 기능의 구현은
  병렬 작업으로 진행 중이며, 이 장은 스펙·매핑·상태를 기록한다.
  전체 E2E 실행은 이 사이클에서 하지 않았다(병렬 작업 중 포트 충돌 방지) —
  코디네이터 통합 시 실행한다.
- 버전 bump(3.2.0 → 3.3.0)는 하지 않았다. `APP_VERSION`은 `app/settings.py`에
  있어 다른 작업자 파일이며, CHANGELOG 항목은 버전 미정 형태로 적고
  코디네이터가 통합 시 결정한다.

### 24.2 SARIF 2.1.0 증거 내보내기 (구현 완료)

- **새 파일:** `scanner/sarif.py` — 점검 결과(findings)를 SARIF 2.1.0 JSON으로
  변환하는 순수 함수. 서버를 띄우지 않고 동작한다.
- **계약 (원클릭 증적 패키지 백엔드 파트와 합의):**
  `build_sarif(findings: list[dict], metadata: dict | None = None) -> dict`.
  findings는 `scanner/report.py`가 쓰는 finding dict 형태이며, 키가 빠져
  있어도 기본값으로 견딘다 (rule 없으면 "PP-00", title 없으면 룰 기본 제목,
  severity 없으면 "보통", evidence 없으면 빈 문자열).
  metadata 키: `base_url`(대상 URL), `ruleset_version`(기본값 현재 룰셋 PP-3.2),
  `tool_name`(기본값 "SideDoor").
- **심각도 매핑 (SideDoor 판단 — SARIF는 error/warning/note 3단계뿐이다):**

  | SideDoor 심각도 | SARIF level | security-severity |
  |---|---|---|
  | 심각 | error | 9.0 |
  | 높음 | error | 7.0 |
  | 보통 | warning | 5.0 |
  | 낮음 | note | 3.0 |

- **kind 분리 (E4 판정 분리 정책을 SARIF에도 적용):** 취약이면 "fail",
  양호이면 "pass"(level "none"), "판정 불가" 상태면 "review"(level "note")다.
  요청 실패·5xx를 "양호"로 속이지 않는다.
- **룰 선언:** `runs[].tool.driver.rules[]`에 findings에 실제로 나온 ruleId만
  PP-01~PP-11 순서로 선언한다. `ruleId`는 PP-01~PP-11을 그대로 써서 실행 간
  안정적이다 (GitHub 코드 스캐닝이 중복 경보를 합칠 수 있다).
- **locations:** 실행 중인 서비스의 엔드포인트 URI다
  (`base_url` + evidence에서 추출한 첫 번째 `/경로`). 소스 파일·행 번호가
  있는 정적 분석이 아니라 동적 점검(DAST)이라 `region`은 넣지 않는다.
- **partialFingerprints:** `ruleId + URI`의 SHA-256이라, 같은 룰·같은
  엔드포인트의 결과는 실행이 달라져도 같은 지문으로 합쳐진다.
- **비밀값:** evidence는 있는 그대로 옮긴다. PP-11 evidence에는 패턴 이름과
  파일명만 있고 비밀정보 값 자체가 없어서 (H-04 정정), SARIF에도 값이
  들어가지 않는다.
- **`/api/export?format=sarif` 배선 (코디네이터 통합 시 — 이 사이클에서는
  배선하지 않았다. `app/main.py`는 앱 보안 파트가 동시에 고치고 있다):**

  ```python
  # app/main.py — import (파일 상단, eval_export import 옆에 추가)
  from scanner.sarif import build_sarif_json

  # app/main.py — api_export() 안, format == "eval-csv" 분기 다음에 추가
  if format == "sarif":
      # P2: SARIF 2.1.0 증거 내보내기. multi가 있으면 3개 시스템 합산 기준.
      return PlainTextResponse(
          build_sarif_json(report_findings, {"base_url": BASE_URL}),
          media_type="application/json",
          headers={"Content-Disposition":
                   "attachment; filename=sidedoor-findings.sarif"})
  ```

  `report_findings`·`BASE_URL`·`PlainTextResponse`는 `api_export()`에 이미
  있는 이름이다. 대시보드 보고서 뷰의 내보내기 링크에도
  `/api/export?format=sarif`를 같은 방식으로 추가한다 (엔진 파트).
- **검증:** `tests/test_p2_sarif.py` **38개 검사 ALL PASS**
  (서버 없이 실행, `.venv/bin/python tests/test_p2_sarif.py`).
  구조($schema·version 2.1.0·driver)·룰 11종·level 매핑·kind 분리·
  locations URI·지문 안정성·키 누락 내성·빈 입력·JSON 라운드트립·
  비밀값 미포함을 검사한다.
- **한계 (솔직하게):** GitHub 코드 스캐닝에 실제로 업로드해 경보로 뜨는지
  검증하지 않았다 (이 VM에서는 GitHub 업로드·Actions 실행이 범위 밖이다).
  `region`(파일·행)이 없어 코드 스캐닝의 줄 단위 annotation은 안 된다.
  SARIF **가져오기**(외부 스캐너 결과 흡수)는 미구현이다.

### 24.3 확정 6개 기능 (기본 포함 — 구현 완료)

사용자가 기본 포함으로 확정한 6개 기능이다. 병렬 작업으로 구현 중이며,
이 절은 각 기능의 스펙과 근거 매핑을 기록한다. 완료 여부는 코디네이터
통합 시 확인한다.

| # | 기능 | 내용 | 상태 |
|---|---|---|---|
| 1 | 라이브 공격 극장 | 6단계 AI 공격 실시간 재현 뷰. 취약 모드(주입 검색 100건 반환 성공)와 패치 모드(1단계 차단: PP-01 타인 조회 403)를 나란히 비교한다. 승인 게이트 유지, 데이터 반출 없음 | 확정·구현 중 |
| 2 | 원클릭 증적 패키지 | 해시 체인 검증 + 패치 전후 비교 + PDF/SARIF 내보내기를 한 번에 뽑는 제출용 기능. 백엔드 엔드포인트가 `scanner/sarif.py`의 `build_sarif`를 import해 쓴다 (24.2 계약 참조) | 확정·구현 중 |
| 3 | 공격면 타임랩스 | 자산 수·취약 건수·패치율의 시간축 뷰 (스캔 이력 기반). "점점 안전해지는지"를 한눈에 보여준다 | 확정·구현 중 |
| 4 | 사고 재현 모드 | 2026년 실제 금융 사고의 공격 경로를 그대로 재현해 "그 사고가 우리 회사에서도 일어나는지" 확인한다. 시나리오별 룰 매핑은 아래 표 참조 | 확정·구현 중 |
| 5 | 인가 지도 | 모든 보조 시스템을 "누가·어떻게·무엇을 볼 수 있는지" 한 장의 그래프로 표시한다. 노드: 계정(token-a/token-b)·시스템·경로·데이터 필드, 간선: 조회 가능 여부. PP-01/PP-02/PP-03/PP-10 기반 | 확정·구현 중 |
| 6 | 패치 증명서 | 패치마다 AI 공격 6단계로 막히는지 증명하고 해시 체인으로 봉인한 증명서를 발급한다. 내용: 패치 전후 비교 + 에이전트 실행 결과 + 감사 해시 + SARIF 첨부 | 확정·구현 중 |

**사고 재현 모드 — 시나리오별 룰 매핑 (23.1절 사고표 기준):**

| 사고 | 통로 (확인됨) | 재현 매핑 룰 | 비고 |
|---|---|---|---|
| 현대카드 (2026-12-08) | 로그인 없는 가맹점 적립률 조회 페이지 | PP-03 (인증 없는 노출) + PP-01 (타인 조회) + PP-09 (대량 조회) | 가맹점주 정보 약 80만 건 |
| 산업은행 (2026-12-03) | 로그인 인증 절차 없이 개인정보 조회 가능 구조 | PP-03 + PP-01 | 가입자 216명, 원인: 인증·권한 제어 미흡 |
| 롯데카드 (과거, 자산 누락) | 자산목록에서 빠진 웹로직 서버 7년 미패치 | 미등재 자산 찾기 + PP-05 (불필요 경로) | 약 297만 명 유출의 출발점 |
| 우리은행 외주 개발업체 | 외주 개발업체 과실 | PP-03 + PP-01 | 17,551건 유출 |
| BNK | 미사용 외주관리 시스템 침해 | PP-03 + PP-05 | 외주 시스템이 통로 |
| 금융보안원 (11월 중순) | 경로 미확인 | **재현 불가** — 패턴만 참고 | 48개사 관련 파일 130여 개 |
| NHN페이코 (2026-12-05) | NHN클라우드 테넌트 침해 확산 (공급망형) | **범위 밖** — 합성 클라우드 상관으로는 실제 테넌트 침해 검증 불가 | 개인 약 570만·가맹점 약 36만 |
| 한국예탁결제원 (2026-12-08) | 규모·경로 미확인 | **재현 불가** | 보도 시점 미확인 |

- 재현은 목업 환경에서만 한다. 실제 사고 시스템·실금융망은 대상이 아니다.
- "경로 미확인" 사고는 시나리오로 만들지 않는다. 과장하지 않는다.

### 24.4 디자인 변경 근거

- **사용자 진단:** 기능은 있으나 디자인이 프리미엄처럼 느껴지지 않는다.
  상용 보안 콘솔 수준으로 끌어올리는 것이 목표다. 벤치마크 대상은
  Wiz, Snyk, CrowdStrike Falcon, Datadog, Tenable, Cortex, Nuclei,
  Semgrep, ZAP이다.
- **디자인 스펙:** `research_notes/sidedoor-design-20261212/design-spec.md`
  (641행, 2026-12-12 작성, 변경 전 스크린샷 12장 포함). 9개 제품의 공식
  문서·UX 연구·제품 분석을 조사해 제품마다 가져올 점 2~3개씩을 출처 URL과
  함께 기록했다. 스펙이 읽은 `index.html`은 1,560행 기준이라 줄 번호는
  참고용이다 (통합 시점 파일은 textContent 전환 + 신규 뷰 6개로 2,548행).
- **스펙의 핵심 진단(현재 대시보드 문제 10가지):** 첫 화면이 텍스트 벽(범위
  안내문부터 시작), '와우' 요소가 첫 화면에 없음, KPI 숫자 위계 약함(27px),
  차트 없음, 다크 모드 강조색(#60a5fa)이 브랜드 팔레트 이탈, 로딩·빈 상태
  미완성, 버튼 위계 흐릿, 사이드 네비 글자만 있음, 표 빽빽, 한 화면 정보량
  기준 없음.
- **가져온 원칙(제품별):** Wiz — 공격 경로를 선형 스토리로, toxic combination을
  하나의 발견으로 합치기. Snyk — 첫 화면은 "지금 할 일 5개 + 상태 확인 +
  발견 검토", 조치까지 클릭 2회. Falcon — 위젯형 첫 화면, 심각도 색 전 모듈
  통일, 알림 행 1클릭 대응. Datadog — 그림자 없이 1px 테두리+틴트, 숫자
  고정폭(tabular-nums). Tenable — 첫 화면은 Top 10 요약 집합, 최상단 요약 행.
  Cortex — 목록+상세 좌우 2분할(메일함 뷰), 인과관계 체인. Nuclei/PDCP —
  왼쪽 필터 패널(건수 표시), 결과 1건은 템플릿 ID+심각도+대상+근거 4요소.
  Semgrep — "주의가 필요한 것"만 첫 화면에, 미측정은 `--`(0과 구분),
  커버리지 도넛. ZAP — 하단 고정 상태 바, 빠른 시작은 큰 버튼 하나.
- **공통 원칙 10가지:** 첫 화면은 3가지 일만 한다 / 공격 경로는 선형 스토리 /
  헤드라인 숫자 1개만 크게(32px 이상) / 심각도 색은 전 모듈 동일 HEX /
  그림자 없이 1px 테두리+틴트 / 숫자 고정폭, 미측정 `--` / 빈 상태는
  제목+설명+행동 버튼 / 목록+상세 좌우 2분할 / 모든 행·위젯에 "다음 행동"
  버튼 / 하단 고정 상태 바.
- **첫 화면 구성안(1440×900, 결론부터 시작):** 헤드라인 1줄("공격 경로 1개가
  열려 있습니다 — 6단계 중 4단계까지 재현됨") + 주 버튼 2개(새 스캔, 증적
  패키지 내보내기) → KPI 4개(32px 숫자 + 전회 대비 변화량) → 공격 재현
  극장(2/3) + 인가 지도 미니(1/3) → 타임랩스(1/2) + 지금 할 일(1/2, 최대
  5개) → 발견 Top 5 표 + 시스템별 요약 + 사고 리플레이 티저 → 하단 고정
  상태 바(마지막 스캔·스캔 상태·감사 체인·룰셋·합성 데이터).
- **적용:** 스펙 적용은 별도 작업자가 스펙 §10(섹션별 재설계 지시 21개)·
  §11(적용 체크리스트 8단계)대로 수행하고, 적용 전후 스크린샷 12장을 같은
  조건으로 찍어 비교한다. 적용 전 발견된 기능 결함 1건(개요 새로고침
  `el.appendChild(bar)` 버그 — 취약이 1건이라도 있으면 KPI·배너·발견 표가
  갱신되지 않음)은 통합 시 수정했다(24.9절 참조).

### 24.5 상용 갭 분석

포지셔닝은 "보조 시스템 인가 검증 + 패치 재검증 + 증적"이다 (피벗 #1).
유행만 따라가지 않고 이 포지션에 맞는 것만 골랐다. 근거는
`docs/TRENDS.md` 1·7절, 2차 트렌드 평가, 그리고 이번 사이클 웹 검색
(GitHub 코드 스캐닝 SARIF 요구사항, Wiz ASM·Security Graph)이다.

| 항목 | 상태 | 근거·이유 |
|---|---|---|
| SARIF 2.1.0 증거 내보내기 | **이번 사이클 구현** | 은행 제출용 증적 강화. GitHub 코드 스캐닝·DefectDojo가 표준으로 읽는다. Trivy도 같은 방식 (24.2절) |
| 라이브 공격 극장 | **확정·구현 중** | 6단계 재현을 "보는" 데모로 만드는 것. 발표장에서 와우 포인트 (24.3절) |
| 원클릭 증적 패키지 | **확정·구현 중** | 해시 체인 + 패치 전후 + PDF/SARIF를 한 번에. 제출용 증적의 완성형 (24.3절) |
| 공격면 타임랩스 | **확정·구현 중** | 스캔 이력 기반 시간축 뷰. "점점 안전해지는지"를 보여주는 운영 제품의 기본 (24.3절) |
| 사고 재현 모드 | **확정·구현 중** | 2026 금융 사고를 목업에서 재현. "우리도 뚫리는지"를 묻는 영업 질문에 직접 답한다 (24.3절) |
| 인가 지도 | **확정·구현 중** | Wiz Security Graph의 축소판. "누가 무엇을 볼 수 있는지"를 한 장으로 (24.3절) |
| 패치 증명서 | **확정·구현 중** | 패치마다 6단계로 막히는지 증명 + 해시 체인 봉인. 증적의 최종 형태 (24.3절) |
| Docker 비루트·재시작·헬스체크 | **이번 사이클 구현** | M-10. `USER sidedoor`, `restart: unless-stopped`, mock `/health` 헬스체크, `depends_on: service_healthy` |
| Nuclei 바이너리 서브프로세스 연동 | 다음 후보 | 내장 러너는 자사 템플릿 5종만 실행한다. 커뮤니티 템플릿 11,000개를 쓰려면 바이너리 연동이 필요하나, 배포 환경 바이너리·안전 게이트가 먼저다 |
| ZAP 패시브 스캔 보완 | 다음 후보 | 발견 단계 보완용으로만 제한적 가치. PP 룰과 중복이 크고 Java 데몬 운영 부담이 있다 |
| BOLA/IDOR 심화 (두 사용자 교차 검증) | 다음 후보 | PP-01이 1차 커버 중. 심화 룰은 PP-01 확장으로 검토 |
| SARIF 가져오기 (외부 스캐너 결과 흡수) | 다음 후보 | DefectDojo식 단일 창구. 내보내기(24.2절)가 먼저고, 가져오기는 파서·중복 제거와 함께 다음 단계 |
| 중복 제거 (해시 기반) | 데이터 파트 진행 중 | C-01. 상관은 (rule, source, reason) 기준 distinct 8건으로 이미 정리됐다 (24.6절) |
| EPSS·CISA KEV 악용 가능성 우선순위 | 다음 후보 | CVSS만으로는 외곽 시스템의 실제 위험을 못 가름. 다만 한국 보조 시스템 대상 실효성은 미확인이다 |
| Amass식 CT 로그·패시브 발견 | 다음 후보 | 외부 네트워크가 필요해 오프라인 테스트가 불가하다. 설계만 참고 |
| Trivy·OSV 의존성 CVE | 다음 후보 | 웹 보조 시스템과 직접 관련이 낮다. 패치 재검증 범위 확장 시 검토 |
| Semgrep 정적 점검 | 다음 후보 | 소스코드 접근 전제. 외주 시스템 정적 보완 시 검토 |
| sqlmap 연동 | 다음 후보 | PP-06 교차 검증 외 새 기여가 없다. GPL-2.0 법무 검토가 선행돼야 한다 |
| ISMS-P·개인정보보호법 규정 매핑표 | 다음 후보 | Wiz식 100개 프레임워크 매핑과 같은 아이디어이나, 한국 기준 매핑표 자체는 미확인이다. 공식 기준 대조 후 확정한다 |
| 역할별 뷰 분리 (분석가/관리자/감사) | 부분 구현 | 역할 3종(viewer/operator/admin)은 있다. 경영진·감사 전용 뷰는 원클릭 증적 패키지(24.3절)가 대신한다 |
| OpenVAS식 범용 네트워크 스캔 엔진 | **안 함** | 타깃 불일치(웹 보조 시스템이 아님)·무겁다. 스케줄링·보고서 UX만 차용한다 |
| Wazuh식 풀 SIEM | **안 함** | 범위 밖. 웹훅 연동 지점으로만 둔다 |
| Trivy식 컨테이너·IaC 스캔 본체 | **안 함** | 타깃이 컨테이너가 아니라 운영 중인 웹 보조 시스템이다 |
| ARTEX 내장 | **안 함** | 공식 출처 소멸·트로이 이미지 전례·AGPL-3.0·범위 강제력 부재 (19장). TTP만 재현한다 |
| AGPL/GPL-3.0 도구 내장 (reNgine·TruffleHog·Comp AI 등) | **안 함** | 카피레프트 리스크. 참고·외부 호출만 한다 |
| 풀체인 C2 에이전트 (Decepticon식) | **안 함** | C2·횡적이동은 범위·신뢰 부담이 크다. 공격 경로 그래프 설계만 참고한다 |
| Wiz식 에이전트리스 클라우드 인벤토리 | **안 함** | 실제 클라우드 계정 연동 전제. 사이드도어는 단일 서버·합성 로그 기준이며, 실제 AWS 연동이 아니다 |
| 자동 패치·자동 조치 (승인 없는 자동 수정) | **안 함** | 사람 승인 게이트가 제품의 핵심 원칙이다. Wiz Green Agent식 자동 PR은 졸업작품 범위를 넘는다 |
| SaaS형 멀티 테넌트 | **안 함** | 현재 제품은 단일 조직·단일 DB 전제다. OEM 엔진 분리는 별도 작업이다 |
| 실시간 런타임 탐지·차단 (eBPF 센서 등) | **안 함** | 탐지 규칙으로만 다룬다. 재현 범위는 초기 접근·정찰까지다 |

### 24.6 문서·배포 정정 + 숫자 정정 (이번 사이클)

**감사 Medium/Low 정정 — 적용 현황:**

| ID | 항목 | 상태 |
|---|---|---|
| M-1 | ATTACK-TTP.md PP-11 매핑 (제목·§1·매핑표·§4) | P1 사이클에서 이미 적용됨. 이번 사이클은 PP-06 행의 "전체 100건이면 취약"을 베이스라인 비교 문구로 추가 정정 (H-05 정정 반영) |
| M-2 | FINAL_REPORT §1·§2 구버전 표기 | P1 사이클에서 이미 적용됨. 이번 사이클은 §1 "자산 21개/시스템" → 24개, §2 "21개" → 24개, 보고서 크기 29,505 → 30,214 bytes(2026-12-12 현재 `outputs/reports/latest.md` 실측)로 추가 정정 |
| M-3 | OPERATIONS §10 + 코드 주석 "PP-01~PP-10" | P1 사이클에서 이미 적용됨 (재확인: 잔재 0건) |
| M-4 | README "감사 로그 (39건 검사)" 출처 불명 | P1 사이클에서 이미 적용됨 ("(39건 검사)" 제거, "위변조 검증 통과"만 남음) |
| M-5 | SALES.md "PP 룰 10종" | P1 사이클에서 이미 적용됨 ("PP 룰 11종") |
| M-6 | DOCKER.md 개명 전 이름 + README 구조도 루트 | P1 사이클에서 이미 적용됨 (`cd SideDoor`, `sidedoor_edge`·`sidedoor_internal`, 구조도 `SideDoor/`) |
| M-7 | INSTALL.md 4장 ADMIN_USER 기본값 | P1 사이클에서 이미 적용됨 ("(미설정 시 계정 미생성; `.env.example`은 `admin`)") |
| M-8 | OPERATIONS.md §11 Compose 백업 절차 | P1 사이클에서 이미 적용됨 (`docker compose exec` 복사 + 볼륨 tar 백업) |
| M-9 | 웹훅 payload 제품명 | 앱 보안 파트 소유 (`app/notify.py`). 이 사이클 범위 밖 — 코디네이터가 확인한다 |
| M-10 | Dockerfile root 실행, Compose 재시작·헬스체크 부재 | **이번 사이클 적용.** `USER sidedoor`(+ `chown -R /app`), 서비스 5개 전부 `restart: unless-stopped`, mock 4종 `/health` 헬스체크 추가, dashboard `depends_on`을 `condition: service_healthy`로 변경. YAML은 `yaml.safe_load`로 검증했다. `docker compose config`는 이 VM에 Docker가 없어 실행하지 못했다 |
| L-1 | FINAL_REPORT §14 API표 옛날 PDF 파일명 | **이번 사이클 적용.** "(개명 전 파일명, 현재는 sidedoor-report.pdf)" 각주 추가 |
| L-2 | PP-2.0 "E2E 49개" vs 로그 48건 | **이번 사이클 해결 (아래 상세).** 로그 기준 48개로 확정, CHANGELOG 메모 제거 |
| L-3 | "168 PASS 줄이 나온 실행이 1회" 주장 | **이번 사이클 해결 (아래 상세).** 로그에 168 PASS 실행 2회 확인됨 |
| L-4 | dashboard-data 구버전 스냅샷 | **이번 사이클 적용.** `dashboard-data/README.md` 신규 ("PP-1.1 시대 스냅샷, 참조하지 않음" 명시, 파일 삭제 안 함) |
| L-5 | 로컬 모드 폰트 준비 단계 없음 | **이번 사이클 적용.** INSTALL.md 3장 + README 로컬 실행 블록에 폰트 준비 3줄 추가 |
| L-6 | internal 포트 호스트 게시와 NETWORK.md 서술 불일치 | **이번 사이클 적용.** NETWORK.md + docker-compose.yml 주석에 "호스트 루프백에서는 직접 확인용으로 닿을 수 있으며, 컨테이너 간 분리는 유지된다" 단서 추가 |
| L-7 | run.sh/stop.sh/Dockerfile CMD 작은 결함 | **이번 사이클 적용 (주석만, 동작 변경 없음).** Dockerfile CMD에 "단독 실행은 2개 서비스만" 명시, run.sh에 자식 실패 미감지 한계 주석, stop.sh에 pkill 패턴 범위 주석 |
| L-8 | 옛날 이름 주석 | **이번 사이클 부분 적용.** docker-compose.yml:1, Dockerfile:1, run.sh:2, cloud/__init__.py:5를 "SideDoor"로 고쳤다. stop.sh:2는 P1에서 이미 SideDoor다. mock_app/main.py:1, mock_app/internal_service.py:7, app/settings.py:1, app/store.py:1, app/auth.py:1은 다른 작업자 소유라 건드리지 않았다 — 코디네이터가 소유자에게 넘긴다 |
| L-9/L-10 | 로그 접두사·스레드명·mock 토큰 옛 이름 | 감사 판단대로 그대로 둔다 (하지 않음) |

**L-2 정정 상세 (로그 대조로 확정):**

- `tests/test_cycle.log`를 섹션별로 집계했다. PP-2.0 시기(2026-12-11 05:04~05:11 UTC)
  실행은 48 PASS가 11회, 49 PASS는 0회다. 산술도 맞는다: 2단계 35개 + 3단계
  추가 13개 = **48개**. FINAL_REPORT의 "49개"는 합산 오류였다.
- 같은 원인으로 v3.0 A단계도 71개가 아니라 **70개**다 (48 + 이력·조치·내보내기
  10 + 인증 11 + 영속 저장소 1 = 70, 로그 03:04·03:15 UTC 2회 모두 70 PASS).
- B단계는 로그 총합 125건이 맞고, 내역 합계는 54개라 "기존 70개 + B단계 55개
  (내역 합계 54개, 내역에 없는 검사 1개 포함)"로 적었다.
- 정정: FINAL_REPORT 3단계 "49개" → 48개 (3곳), A단계 "71개" → 70개
  ("기존 49개" → "기존 48개"), B단계 "기존 71개 + 54개" → "기존 70개 + 55개".
  CHANGELOG의 "확인 필요" 메모 2건 + "참고" 문단을 지우고 정정 완료로 바꿨다.
- 덤으로 같은 방법으로 확인한 ARTEX 사이클: 로그는 159 PASS 4회(04:38·04:39·
  04:40·04:45 UTC)이고 160 PASS는 없다. CHANGELOG의 "160개"를 159개로
  정정하고 "1개 차이 확인 필요" 메모를 지웠다.

**L-3 정정 상세:**

- 감사 시점에는 "168 PASS 1회" 주장을 현재 로그에서 재현할 수 없었다.
  P0+P1 수정 후 로그에 168 PASS 실행이 **2회**(2026-12-12 05:48·06:57 UTC)
  추가됐다. 그 전 167건 실행은 7회 연속이었다. 21.7절 문장을 현재 사실로
  고쳤다. E2E 기준 168개는 22장·23.6절과 일치한다.

**숫자 일관성 (현재 기준, 2026-12-12 P2):**

| 항목 | 현재 값 | 근거 |
|---|---|---|
| E2E 검사 | 253개 ALL PASS | `tests/test_e2e.py` check() 호출 251개 (런타임 253개, T-09 루프 +2), 로그 253 PASS |
| 발견 자산 | 72개 (시스템당 24개) | 워드리스트 실경로 3개 추가 (P1) |
| 취약 | 33건 → 패치 후 0건 | 시스템당 11건 (PP-01~PP-11) |
| 워드리스트 | 52개 경로 | `wordlists/paths.txt` 실측 |
| 클라우드 상관 | **8건 (distinct, 취약 모드 기준)** | C-01 (rule, source, reason) 기준 중복 제거 (데이터 파트). 중복 2쌍: PP-01 CloudTrail GetObject ×2, PP-10 CloudTrail ConsoleLogin ×2. CloudTrail distinct 5건 + GuardDuty 3건. 패치 모드 0건. 이전 값 10건(11건 → 10건은 P1 RootCredentialUsage 오매핑 제거)은 역사 장에 남긴다 |
| 룰셋 | PP-3.2, PP-01~PP-11 | `app/settings.py` RULESET_VERSION |
| 스키마 버전 | **v2** | 데이터 파트: `PRAGMA user_version` 1 → 2 (`SCHEMA_VERSION = 2`). 22장의 "SCHEMA_VERSION = 1"은 P1 당시 기록이라 그대로 둔다 |
| 제품 버전 | v3.3.0 (통합 시 결정됨) | 코디네이터 통합 시 v3.3.0으로 결정, CHANGELOG [3.3.0] 참조 |

- 상관 건수 주의: C-01 중복 제거는 데이터 파트가 했다. 이 장 작성 시점의
  현행 코드는 distinct 8건을 낸다. `cloud/correlate.py`를 직접 실행해
  확인했다 (취약 모드 11종 전부 취약 전제).
- 감사 보고서가 적었던 "실효 distinct 9건"은 재계산 결과 8건이 맞다
  (중복 2쌍을 빼면 10 - 2 = 8). 9건이라는 숫자는 쓰지 않는다.
- 역사 장의 옛 숫자는 그대로 둔다 (§11·§16·§17·§19.3·20장의 30건·63개·
  167개·11건 상관 등은 당시 기준 기록이다).

### 24.7 Docker 실기동 발표 환경 확인 항목

이 VM의 setns 제한으로 컨테이너를 직접 띄울 수 없어, 이번 사이클에서는
`docker-compose.yml`·`Dockerfile` YAML/문법 검증과 스크립트 정독만 했다.
아래 10개 항목 + M-10 신규 3개 항목은 발표 환경에서 직접 확인해야 한다
(감사 보고서 §4와 동일 목록 + P2 추가분).

1. `docker compose up --build` 실제 기동 — 5개 서비스 전부 기동·`docker compose ps` 확인.
2. 이미지 빌드의 `RUN pip install` 단계 — 이 VM에서는 빌드 컨테이너 기동 자체가
   실패해 `COPY`까지만 확인됐다.
3. 네트워크 분리 실동작 — `docker network inspect sidedoor_edge`
   (dashboard·recruiter·ods·partner)와 `sidedoor_internal`
   (internal·recruiter·ods·partner, dashboard 없음), `"internal": true` 확인.
   특히 dashboard 컨테이너에서 internal 서비스로 직접 닿지 않는지 확인.
4. `docker pull python:3.12-slim` — 이 VM에서는 데몬의 레지스트리 접근이
   TLS 타임아웃으로 실패했다.
5. `pp-data` 볼륨 영속성 — `docker compose down` 후 다시 `up` 했을 때
   스캔 이력·대상·감사 로그가 남는지 확인.
6. dashboard 헬스체크(`/api/health`) 동작 및 mock 서비스 기동 순서 문제 —
   P2에서 `depends_on: service_healthy`로 바꿨으므로, dashboard가 mock보다
   먼저 떠서 초기 스캔이 실패하지 않는지 확인.
7. 오프라인 절차 단독 검증 — `docker compose build` → `docker save` →
   매체 이동 → `docker load` → `docker compose up` 전 과정을 폐쇄망 조건에서
   한 번 끝까지 돌려보기. (INSTALL.md 8장 순서·이미지명 문제를 함께 검증.)
8. 폰트 포함 이미지 검증 — 폰트 서브셋 생성 **후** 빌드한 이미지로 PDF를
   내보내 한글이 깨지지 않는지 확인. (빌드 전 폰트 부재 시 이미지에 폰트가
   없다는 점을 확인.)
9. `PERIMETERPROOF_COMPOSE=1` 환경에서 스캐너가 서비스 이름
   (recruiter/ods/partner/internal)을 대상으로 허용하는지, 로컬 모드에서는
   거부되는지 실기동 확인.
10. GitHub 스냅샷에 `app/fonts/*.ttf` 포함 여부 — 포함돼 있지 않다면
    INSTALL.md 2장의 폰트 절차가 필수 경로라는 전제가 맞다.
11. **[P2 신규]** `USER sidedoor` 전환 후 기동 — dashboard·mock이 비루트로
    뜨는지, DB·목업 DB·보고서 쓰기가 되는지 확인. `RUN chown -R /app`과
    fresh 볼륨의 소유권 상속에 의존한다.
12. **[P2 신규]** mock 4종 헬스체크(`/health`) 동작 — `docker compose ps`에서
    5개 서비스 전부 `healthy`가 되는지 확인.
13. **[P2 신규]** 기존 `pp-data` 볼륨 소유권 — root 소유로 만들어진 기존
    볼륨이 있으면 비루트 dashboard가 DB를 못 쓸 수 있다. 발표 환경에서
    기존 볼륨을 재사용한다면 쓰기 권한을 먼저 확인하고, 안 되면 백업 후
    볼륨을 지우고 다시 만든다 (`docker compose down -v` — DB가 지워지니
    백업이 먼저다).

### 24.8 대시보드 사용 흐름 점검 (읽기만 — 수정은 코디네이터 통합 시)

`app/static/index.html`(1,560줄)을 읽어 로그인 → 대상 등록 → 스캔 → 승인 →
보고서 → 증적 흐름을 점검했다. 파일은 고치지 않았다 (엔진 파트 소유).
전체 흐름은 끊기지 않으나, 아래 6곳이 실제 운영자 입장에서 어색하다.

| # | 어색한 점 | 근거 (행 번호) | 수정안 |
|---|---|---|---|
| F-1 | 단일 시스템 스캔이 recruiter(8001) 고정이다. 스캔 뷰에 대상 선택이 없어 ODS·파트너를 단독 스캔할 수 없다 | `BASE = "http://127.0.0.1:8001"` 고정(:830), discover/scan 호출이 전부 `{base_url: BASE}`(:570·:576), 대상 테이블에 "스캔" 동작 없음 | 스캔 뷰에 대상 선택 드롭다운을 추가한다 (기본값 recruiter, 등록·활성화된 대상만). 또는 대상 행마다 "이 대상으로 스캔" 버튼을 둔다. 멀티 스캔(`scan-all`)만 있는 현재 상태는 "대상 등록 → 스캔" 흐름이 recruiter 외에는 끊긴다 |
| F-2 | 온보딩 2단계 "첫 스캔"이 발견 없이 점검만 실행한다 | `onboardingScan()`이 `/api/scan`만 호출하고 `showView("overview")`로 넘어간다(:1599) | 발견 → 점검 순서로 바꾼다 (`/api/discover` 호출 후 `/api/scan`). 그렇지 않으면 첫 스캔 뒤에도 자산 지도·발견 KPI가 비어 있어 "스캔은 됐는데 자산이 0개"로 보인다 |
| F-3 | 승인 체크박스가 승인 센터 뷰에만 있다. 스캔 뷰에서 "패치 전후 검증"을 누르면 승인 없이 400이 나는데, 어디서 승인하는지 안내가 없다 | 승인 체크박스는 `#approve`(:619~), 스캔 뷰 검증 버튼은 `approved()`만 읽는다(:582). 오류는 상단 statusline에만 뜬다 | 스캔 뷰 검증 버튼 옆에 "승인 센터에서 승인 켜기" 링크를 두거나, 승인 상태를 상태 스트립에 표시한다. 400 오류 메시지에 승인 센터 이동 버튼을 붙이는 것도 방법이다 |
| F-4 | 승인 상태가 헤더·스트립에 안 보인다 | 상태 스트립은 스캔 상태·승인 대기·수집 건강·시간 4개뿐(:356~). 승인 on/off는 승인 센터에 가야 보인다 | 스트립에 "승인" 항목을 추가하거나, 헤더의 모드 pill 옆에 승인 pill을 둔다. 운영자는 스캔 뷰에서도 승인 여부를 알아야 한다 |
| F-5 | 보고서 생성 후 증적(감사 로그) 확인으로 이어지지 않는다 | 보고서 뷰에는 내보내기 링크만 있고(:697~), 감사 로그 검증 버튼은 감사 뷰에만 있다(:715~) | 보고서 뷰에 "감사 로그에서 해시 체인 검증" 버튼을 추가한다 (감사 뷰로 이동). 원클릭 증적 패키지(24.3절)가 되면 이 버튼이 패키지 다운로드로 바뀐다 |
| F-6 | 멀티 버튼 번호 ⑦⑧⑨⑩와 단일 워크플로 ①②③④·에이전트 ⑤⑥이 뷰를 넘나들어 헷갈린다 | 전체 현황 ⑦~⑩(:517~), 스캔 뷰 1~4단계, 승인 센터 ⑤⑥ 계획·실행 | 번호를 뷰별로 끊거나, 전체 현황 카드에 "①~④는 스캔 뷰, ⑤⑥은 승인 센터"라는 한 줄 안내를 둔다. 번호 자체를 없애고 동작 이름만 쓰는 것도 방법이다 |

- 그 외 확인된 정상 흐름: 로그인 → 초기 비밀번호 변경 강제 → 온보딩 3단계 →
  대상 관리(등록·활성화·확인일) → 스캔 이력 상세 → 발견 lifecycle →
  승인 센터(검증·에이전트) → 보고서 내보내기 → 감사 로그 검증은 전부
  연결돼 있다. 역할별 숨김(`data-need`)도 동작한다 (viewer는 operator 전용
  버튼이 안 보인다).
- 사소한 것: 온보딩 3단계 완료 조건 중 `reportDone`은 JS 변수라 새로고침하면
  리셋된다. 보고서만 만들고 검증 없이 새로고침하면 온보딩이 다시 뜬다.
  완료 조건을 서버 상태(`/api/state`의 보고서 존재 여부)로 바꾸는 것이 좋다.

### 24.9 검증 결과

- **SARIF:** `tests/test_p2_sarif.py` **38개 검사 ALL PASS**
  (`.venv/bin/python tests/test_p2_sarif.py`, 서버 없이 실행).
  `python -m py_compile scanner/sarif.py tests/test_p2_sarif.py` 통과.
- **Docker:** `docker-compose.yml`을 `yaml.safe_load`로 검증했다
  (서비스 5개, `restart: unless-stopped` ×5, 헬스체크 ×5,
  dashboard `depends_on: service_healthy` ×4). `docker compose config`는
  이 VM에 Docker가 없어 실행하지 못했다. `run.sh`·`stop.sh`는 `bash -n`
  문법 검사 통과 (주석만 추가, 동작 변경 없음).
- **상관 건수:** `cloud/correlate.py`를 합성 로그로 직접 실행해 distinct
  8건(CloudTrail distinct 5 + GuardDuty 3, 패치 모드 0)을 확인했다.
- **E2E 전체 실행:** 코디네이터 통합 시 `./run.sh test`로 **253개 검사 ALL PASS**
  (253 PASS / 0 FAIL, `tests/test_cycle.log`, 2026-12-12 07:51 UTC).
  첫 통합 실행은 증적 팩 검사에서 `TypeError`로 중단됐고(24.11절), 수정 뒤
  재실행에서 5건이 실패했으며(증명서 502·승인 거부 403), 다시 수정 뒤
  250 PASS / 1 FAIL(증명서 취약 모드 기대값 오류, 24.11절), 251개 통과 뒤
  SARIF·등재 플래그 검사 2개를 추가하고 최종 실행에서 253개 전부 통과했다.
  SARIF 배선(`/api/export?format=sarif`)은 통합 시 적용했고, 실서버로
  직접 확인했다 (2.1.0, 규칙 11종, 결과 11건, 아래 참조). E2E 전용 SARIF
  검사는 최종 실행에 포함됐다 (멀티 합산 33건 — SARIF는 보고서 형식이라
  멀티 스캔 합산을 쓴다).
- **서버 기동:** 통합 검증용으로 서버를 띄우고 테스트 뒤 `./stop.sh`로
  종료했다. 단, E2E `finally`의 `terminate()` 뒤에도 uvicorn 프로세스가
  가끔 남아 포트가 LISTEN 상태로 남는다 (8000·8003 잔재 1회 확인).
  다음 실행 전 `./stop.sh`로 정리했고, 테스트 시작 시에도 `stop.sh`를
  먼저 실행한다 (E2E가 시작 전에 정리한다). `stop.sh`가 최종 정리 수단이다.
- **독립 테스트:** 12개 파일, **530개 검사 ALL PASS** (실행 기준 집계).
  `test_p0_xss` 66·`test_p0_audit` 31·`test_p0_engine` 88·`test_p0_appsec` 33·
  `test_pp11` 32·`test_discovery` 20·`test_nuclei` 31·`test_p2_data` 47·
  `test_p2_appsec` 41·`test_p2_engine` 56·`test_p2_sarif` 38·`test_p2_core` 47.
  이전 사이클의 "291개"는 호출 지점 기준 7개 파일 합계(PP-11 27·Nuclei 26 등)라
  직접 비교하지 않는다. `test_p0_xss`는 P2 textContent 방식에 맞게 갱신했다
  (24.11절).
- **SARIF HTTP 내보내기:** 실서버로 확인했다. 관리자 로그인 → 스캔(취약 11건)
  → `GET /api/export?format=sarif` → HTTP 200, `application/json`,
  19,400 bytes, SARIF 2.1.0, 도구 SideDoor, 규칙 11종, 결과 11건,
  표본 ruleId PP-01.

### 24.10 남은 한계 (솔직하게)

- 6개 확정 기능(24.3절)은 **구현 완료, E2E 251개 검사 ALL PASS로 검증됐다**
  (24.9절). 라이브 극장·증적 패키지·타임랩스·사고 재현·인가 지도·패치 증명서
  전부 동작한다.
- 디자인 재설계 스펙(24.4절)은 통합 시 채웠다. 적용은 스펙 §10·§11대로
  별도 작업자가 수행했고 결과는 24.12절에 있다. README 스크린샷은 아직
  이전(브랜드 적용 시점) 것이므로 발표 전 after/로 교체한다 (웹 업로드).
- SARIF의 GitHub 코드 스캐닝 실제 업로드, `region` 없는 DAST 결과의
  줄 단위 annotation 한계는 24.2절에 적었다.
- Docker 실기동 10개 + M-10 신규 3개 항목은 발표 환경 확인이 필요하다 (24.7절).
- L-8 잔재는 통합 시 정리했다(mock_app 2곳, app 3곳 주석). M-9 웹훅 payload는
  이미 `"SideDoor"`인 것을 확인했다.
- LLM 경로는 실제 키로 검증하지 않았다(휴리스틱 폴백만). 이메일 알림은 P2에서
  발송을 구현했으나 실제 SMTP 발송은 미검증이다. 발견은 워드리스트 열거,
  클라우드 상관은 합성 로그 기준이다.

### 24.12 디자인 적용 결과 (별도 작업자, 2026-12-12)

스펙 §10·§11대로 `app/static/index.html`만 바꿨다 (3,646행). 첫 화면은
스펙 §3 구성안대로다: 헤드라인 판정문 + 4셀 상태 카드 + KPI 4개 + 6단계 극장
한 줄(2/3폭) + 인가 지도 미니(1/3폭) + 타임랩스 라인차트 + 지금 할 일 큐 +
Top 5 발견 + 시스템 요약 + 사고 티저 3장 + 1줄 푸터 + 하단 고정 상태바.
before/after 스크린샷 12장씩 `research_notes/sidedoor-design-20261212/`
(`before/`·`after/`, 1440×900, 같은 조건)에 있다. README 스크린샷은
아직 이전(브랜드 적용 시점) 것이므로, 발표 전에 after/로 교체해 웹 업로드로
갱신한다 (PNG 바이너리라 스냅샷 푸시 불가).

- **적용 전 잔여 이슈 5건 수정:** 극장 노드 줄바꿈(폭·패딩·폰트 축소로
  6노드 한 줄 표시), 타임랩스 x축 레이블 겹침(최대 6개 + 앵커 조정),
  인가 지도 미니·사고 티저 빈 칸(원인은 `showView('overview')`에만 걸린
  로더 — `refresh()` 말미에서 호출하게 수정; 미니는 간선 라벨 숨김 옵션),
  온보딩 대상 기본값이 ods이던 문제(recruiter로 강제), 자산 등재 열 "-"
  (원인은 아래 백엔드 분류 누락 — 프론트 `classifyAssetsClient()`로 보완).
- **F-1~F-6 전부 반영:** 대상 선택기(기본값 recruiter), 온보딩
  discover→scan 순서, verify 400 시 승인 센터 이동 + 플래시 + 안내,
  상단 "승인: 미승인" pill + 상태 카드 + KPI 뱃지, 보고서→감사 검증 버튼,
  멀티 버튼 문구 정리(⑦⑧⑨⑩ 제거).
- **금칙 확인:** `#60a5fa`·`#93c5fd` 0건(Door Light `#cfe3ff`로 교체),
  `${` 0건, innerHTML 대입 0건, `8001/health` 직접 fetch 0건(서버 경유),
  CDN 0건, `node --check` 통과. E2E-asserted 문자열·ID·클래스 유지.
- **남은 한계:** 인가 지도 미니 노드 라벨이 작게 보임(800px viewBox를
  1/3폭으로 축소 — 미니 전용 레이아웃은 미적용), 네비게이션 그룹 라벨
  미적용(순서 동결 원칙과 충돌), 관심 시스템 필터가 자산 표에는 미적용,
  타임랩스 x축에 같은 분 스냅샷이 중복 표기될 수 있음(데이터 특성),
  히스토리 스냅샷이 공유 디렉토리 행을 포함함(이전부터 있던 동작).
- **백엔드 분류 누락 (디자인 적용 중 발견, 코디네이터가 수정):**
  `/api/agent/plan`이 생 발견 결과를 그대로 `STATE["assets"]`에 넣어
  `"registered"` 플래그가 사라지고 대시보드 등재 열이 "-"가 됐다.
  스캔 엔드포인트와 같은 `classify_assets()` 적용으로 수정했다
  (24.11절 8번). 프론트 `classifyAssetsClient()`는 플래그가 없을 때만
  동작하는 방어 코드로 남아 있다.

### 24.11 통합 검증·수정 기록 (코디네이터, 2026-12-12)

통합 실행은 4번 돌았다. 1차는 중단, 2차 246 PASS / 5 FAIL, 3차 250 PASS / 1 FAIL,
4차 **251 PASS / 0 FAIL (ALL PASS)**. 원인 5건을 모두 수정했다.

1. **E2E `TypeError` 중단 (1차, 증적 팩 검사 직후).**
   `tests/test_e2e.py`의 증적 팩 manifest 검사에서 `and`-체인의 마지막
   피연산자가 `_man.get("download_url")` — 문자열 — 이라 `check()`가
   문자열을 반환하고 `ok &= <str>`에서 `TypeError`가 났다. 같은 잠복
   버그가 패치 증명서 검사(`_cert_audit.get("entry_hash")`)에도 있었다.
   수정: 두 조건을 `bool(...)`로 감싸고, `check()` 자체가 `bool(ok)`을
   반환하게 하드닝했다. 이후 같은 종류의 버그는 크래시가 아니라
   PASS/FAIL로만 남는다.
2. **패치 증명서 502 (2차).** 원인: `scanner/certificate.py`의
   `discover = discover_fn or discover` — 할당되는 지역 변수 `discover`가
   우변의 import된 `discover`를 가려 `UnboundLocalError`가 났다.
   가짜 `discover_fn`을 주입하는 단위 테스트(`test_p2_core.py` 47개)에서는
   단락 평가로 우변을 보지 않아 통과했고, 실서버 경로에서만 터졌다.
   수정: 지역 변수를 `discover_impl`로 바꿨다. 코드베이스에 같은 패턴은
   이 1곳뿐임을 확인했다 (`_fn or` 전수 grep).
3. **승인 거부 403 → 400 (2차, 리플레이·증명서).**
   `app/routers_core.py`의 승인 없는 호출이 403을 냈으나, 코드베이스 관례
   (에이전트·증적 팩·극장)는 승인 거부를 400으로 한다. 두 곳을 400으로
   바꿨다. 미등록·비활성 대상의 403(`_require_allowed_target`)은 그대로다.
   `tests/test_p2_core.py`의 같은 기대값 2건도 400으로 갱신했다 (47개 ALL PASS).
4. **증명서 취약 모드 기대값 오류 (3차).** E2E가 "취약 모드에서는
   issued=false"를 기대했으나, 설계(`scanner/certificate.py` docstring)는
   패치 자체를 증명하는 것이다: 취약 모드로 계획을 세우고 패치를 임시
   적용해 검증한 뒤 원래 모드로 복원한다. 그래서 취약 모드에서도 발급되는
   것이 맞다. 테스트를 "취약 모드에서도 발급 + 발급 후 취약 모드 복원"으로
   고쳤고, 설계 문구에 같은 내용을 명시했다. 미발급 경로는 그대로 있다
   (패치가 막지 못하면 issued=false).
5. **극장 검사 플레이크 (단위 테스트).** `tests/test_p2_appsec.py`의
   극장 검사가 40/41로 실패했다 (취약 모드 5단계·exfil blocked·취약 10건).
   원인: 극장 검사가 목업(18099)만 띄우고 내부 서비스(8002)를 안 띄워
   PP-07 피벗 검증이 빠졌다. 병렬 실행 중 8002가 떠 있으면 우연히
   통과했었다. 수정: 내부 서비스도 함께 띄우고 기동을 대기한다
   (8002 사용 중이면 라이브 극장 부분은 건너뛴다). 수정 뒤 2회 연속
   41개 ALL PASS (취약 모드 6단계·exfil success·취약 11건).
6. **XSS 회귀 테스트 갱신.** `tests/test_p0_xss.py`가 P0 방식
   (innerHTML + esc() 전수)을 assert해 20건이 실패했다. P2에서 렌더링이
   textContent 기반으로 바뀌었기 때문이다 (innerHTML 대입 0곳, `${}` 0개).
   보안 속성(악성 문자열이 HTML로 해석되지 않음)은 그대로이므로, 테스트를
   P2 방식에 맞게 갱신했다: `${}` 삽입 자체 없음, innerHTML 대입 없음,
   el()/tdText()/clearEl() + textContent 확인. 갱신 뒤 66개 검사 ALL PASS.
   esc() 정의는 호환용으로 남아 있어 정의 검사는 유지한다.
7. **SARIF E2E 검사 (완료).** `/api/export?format=sarif` 배선은 실서버로
   확인했다 (24.9절). E2E 검사 1개를 추가했는데, 처음에는 결과 11건을
   기대해 실패했다. 원인은 SARIF가 보고서 형식이라 `report_findings`
   (멀티 스캔 합산 33건)를 쓰고, JSON/CSV만 단일 시스템 11건을 쓴다는
   기존 설계 차이였다. 검사를 33건으로 고쳐 최종 실행에서 통과했다
   ("내보내기: SARIF 2.1.0 (규칙 11종·결과 33건)").
8. **에이전트 계획 뒤 자산 등재 플래그 소실 (디자인 적용 중 발견).**
   `/api/agent/plan`이 생 발견 결과를 그대로 `STATE["assets"]`에 넣어
   `"registered"` 플래그가 사라지고, 대시보드 등재 열이 "-"가 됐다.
   스캔 엔드포인트와 같은 `classify_assets()` 적용으로 수정했다
   (`app/main.py`, `api_agent_plan`). 실서버 프로브로 확인했다
   (계획 뒤 자산 24개 전부 `registered` bool, 미등재 3건
   admin/api/staff.mock.local). E2E 검사 1개를 추가했다
   ("에이전트 계획 후 자산 등재 플래그 유지 (미등재 3건)").

## 25장. ARTEX 금융권 표적 시나리오 추가 + 12월 규제·정책 반영 (2026-12-12)

### 25.1 ARTEX 에이전트 공격의 금융권 표적 — 재현 시나리오 5번 추가

- **Sophos 보고 (2026-10-09~11-11):** 약 100개 조직 표적, 약 80%가
  금융권(결제·전자지갑·디지털자산, 동남아 중심). 기법: time-based blind
  SQLi, xp_cmdshell, MySQL UDF, SSRF 내부 포트 매핑, 설정파일·Git 기록에서
  비밀정보 탈취, 세션 서명 키 위조.
- **CrowdStrike 보고 (2026-12-10):** 중국 연계 VAPOR PANDA가 10월부터
  ARTEX 사용, 약 290개 조직·약 60개국 표적, 단일 운영자 약 200개
  프롬프트로 운용.
- **새 시나리오 `artex-financial` (`scanner/incidents.py`):** 매핑 룰
  PP-06(SQLi)·PP-09(대량 프로브)·PP-11(하드코드 비밀정보). 확인된 기법 중
  목업에서 재현 가능한 3종만 매핑했고, xp_cmdshell·MySQL UDF·SSRF 내부
  포트 매핑·세션 서명 키 위조는 목업에 같은 경로가 없어 재현하지
  못한다는 한계를 mapping_note에 명시했다. AI 에이전트 공격 자체를
  재현하는 것이 아니라, 그 공격이 노린 대표 취약 유형이 목업에 열려
  있는지를 보는 대리 재현이다 (fsi·nhn-payco와 같은 원칙).
- **기존 메커니즘 재사용:** `replay_scenario()`·`/api/incidents/replay`
  그대로 사용. `RULE_NAMES`에 PP-06·PP-11 표시 이름을 추가했다(기존에는
  PP-01·02·03·04·07·09·10만 있었다). 대시보드는 API에서 시나리오 목록을
  동적으로 받아오므로 하드코드 목록 변경이 필요 없었다.
- **검증:** 취약 모드 verdict=reproduced, 패치 모드 verdict=blocked를
  실서버 E2E로 확인했다 (25.4절).

### 25.2 12월 규제·정책 — 기획서 v2.4 반영

- **금융위 중소금융 보안강화 간담회 (2026-12-10):** 9월 말 이후
  전자금융·온투업체 침해사고 47건, 8건에서 관리자 계정 탈취 후 회사 자금
  60억 원 무단 이체. 대응: 관리자 이중인증·사전등록 계좌 이체 의무화,
  경찰 신고 전 은행 계좌 동결 가이드라인, 2027년 1분기 보안 내부통제
  가이드라인 마련·시행 예정, 망분리 규제 정비(보안 목적 외부 AI·클라우드
  상시 활용 허용), 취약점 후보 901건 중 458건 실제 취약점 확인.
  출처: https://news.jkn.co.kr/post/1156616
- **금융권 AX 추진방안 (2026-12-01):** 2027년 1월부터 규제 샌드박스에서
  AI 에이전트 금융거래 실증, 하반기 타인 계좌 이체·저위험 상품으로 확대,
  지급지시업 신설 추진(전자금융거래법 개정), 거래 최종 실행 전 이용자
  승인 의무화, 망분리 예외 확대.
  출처: https://www.ajunews.com/view/20261201111202703
- **개인정보보호법 4차 개정:** ISMS-P 인증 의무화 2027-07-01 시행(단,
  의무 대상 기준 미정 — 이 단서를 함께 적었다), 과태료 3천만 원 이하.
  출처: https://www.uniondata.co.kr/law/
- **전자금융거래법 개정 2026-12-17 시행:** 선불충전금 100% 별도 관리 의무.
- **타 업종 교훈 한 줄 (LG에너지솔루션, 2026-12-06):** 랜섬웨어 의심
  공격 확인 후 2시간 30분 만에 네트워크 차단, 전 세계 15개 생산시설 가동
  중단, 87시간 만인 12-09 전부 재개, 기술·정보 탈취나 설비 제어권 상실은
  확인되지 않음. 금융 사례표가 아니라 "연결된 하나의 네트워크가 전체를
  멈춘 사례"로만 언급했다.
  출처: https://www.hankookilbo.com/news/article/A2026120714540005328
- **기획서 반영:** 원본(`.src/index.html`)을 v2.4로 개정했다. 2장에
  VAPOR PANDA/Sophos 문단 추가, 10장에 12월 규제·정책 문단 추가(망분리
  정비·AX 실증·ISMS-P 의무화 단서 포함), 부록 12월 추가 확인분에 위 5건 +
  출처 URL 추가. PDF는 이번 사이클에서 재생성하지 않았다(별도 진행).
- **해석 (과장 금지):** 47건 중 자금 탈취 8건은 "관리자 계정 탈취 후
  무단 이체"라는 통로가 확인된 사례로, 피벗 #1 테제(외곽·보조 접점의
  인증·인가 미흡)를 뒷받침한다. 다만 47건 전체의 통로가 확인된 것은
  아니므로 전체를 테제 근거로 쓰지 않는다. ISMS-P 의무화는 대상 기준
  미정이므로, 의무 대상 확정 전에는 ISMS-P를 보조 논리로만 쓴다는 기존
  로드맵 단서를 유지한다. AX 실증은 AI 에이전트의 금융거래 "이용"
  확대이지 공격 도구의 확산이 아니다 — 방어 수요 논리로만 쓴다.

### 25.3 버전·문서 정리 (v3.3.1)

- `APP_VERSION` 3.3.0 → 3.3.1 (`app/settings.py`), README 배지
  v3.3.1, CHANGELOG.md에 [3.3.1] 항목 추가.
- README에 시나리오 수 4→5로 언급된 곳은 없었다(대시보드·README 모두
  시나리오 수를 하드코드하지 않음). E2E 검사 수 표기는 253개 → 256개로
  갱신했다.
- GitHub 푸시는 이번 사이클에서 하지 않았다(사용자가 직접 진행).

### 25.4 검증 결과

- **E2E 256개 검사 ALL PASS** (`./run.sh test`, 256 PASS / 0 FAIL,
  `tests/test_cycle.log`, 2026-12-12 09:01 UTC). 신규 검사 3개:
  artex-financial 매핑 PP-06·PP-09·PP-11, 취약 모드 reproduced, 패치 모드
  blocked. 기존 시나리오 수 검사도 5개 기준으로 갱신했다.
- **독립 테스트:** `tests/test_p2_core.py` **52개 검사 ALL PASS**
  (기존 47개 + 신규 5개: artex 매핑·요약·노트 3개, 가짜 runner 재현
  취약/패치 2개). `fake_findings()`가 내보내는 룰에 PP-06·PP-11을
  추가했다(증명서·인가 지도 테스트는 영향 없음 — 증명서 발급 여부는
  run_fn 결과로 정한다).
- **서버 종료:** 테스트 후 `./stop.sh`로 종료 확인(8000~8004 포트 비어
  있음). E2E `finally`의 `terminate()` 뒤에도 uvicorn 프로세스가 남아
  있던 잔재(24.9절과 동일)는 `stop.sh`로 정리했다.
- **남은 한계 (솔직하게):** 클라우드 상관은 합성 로그 기준, 발견은
  워드리스트 열거, LLM은 실제 키 미검증(휴리스틱 폴백만), Docker 실기동은
  발표 환경 확인 필요, SMTP 실제 발송 미검증, 기획서 PDF v2.4 미재생성.
  artex-financial은 대리 재현이며 xp_cmdshell·MySQL UDF·SSRF 내부 포트
  매핑·세션 서명 키 위조는 목업에서 재현하지 못한다.


## 26장. KDB 2차 파동·12월 규제 단서·독립 검증자 (2026-12-12)

### 26.1 KDB 2차 파동 메모 — 인시던트 리플레이 kdb 시나리오에 추가

- **2차 파동 별도 확인:** 2026-12-03 21:40~12-04 01:06, 1차(10:41~17:20)와
  별개의 공격. 17개국·394개 IP에서 접근. 유출 216명 확정(잠정→확정),
  주민등록번호·계좌번호 포함 13개 항목 유출. 금감원·금융위·금융보안원
  합동조사 12-05~09, 현장점검 진행 중. 금전 피해는 아직 없음.
  출처: https://www.alphabiz.co.kr/news/articleView.html?idxno=202956 /
  https://www.alphabiz.co.kr/news/articleView.html?idxno=202697
- **반영:** `scanner/incidents.py`의 kdb 시나리오에 `second_wave_note` 필드
  추가. `list_scenarios()`와 `replay_scenario()`의 incident 응답에 그대로
  노출된다. 매핑 룰(PP-01·PP-03·PP-10)은 바뀌지 않았다 — 2차 파동도 같은
  원인(인증·권한 제어 미흡) 계열이라 매핑 변경이 필요 없다.
- **정정 주의 유지:** "216명"은 가입자 수(피해자 수), "394개"는 접근 IP 수,
  "13개"는 유출 항목 수다. 피해자 수와 정보 건수·IP 수를 구분해 표기한다.

### 26.2 기획서 v2.5 — AI 기본법 단서·개인정보위 가이드라인·VAPOR PANDA 정량 수치·NemesIIS

기획서 원본(`.src/index.html`)을 v2.4 → v2.5로 개정했다. PDF도 v2.5로
재생성했다(15쪽 A4 — v2.5 추가분으로 기존 13쪽 구조를 초과해 15쪽이 됨.
내용 잘림·넘침 없음, 기계 검증 PASS, `meta.json` 15쪽으로 갱신).

- **AI 기본법 제도개선 연구반 초안 (10장 규제 절):** 과기정통부 연구반(약
  8개월 운영) 초안은 용어 정비(개발사업자/이용사업자/이용자 혼재 정리)와
  최소규제·최대진흥 유지를 담았고, 에이전틱 AI는 별도 법제화 없이 현행
  법제·가이드라인으로 우선 대응하는 방향이다. **초안 단계임을 명시**했고
  확정된 제도로 쓰지 않는다.
  출처: https://m.etnews.com/20261209000326
- **개인정보위 AI 에이전트 가이드라인 (10장 규제 절):** 12월 중 AI
  에이전트·스마트글래스 가이드라인 발표 예정(개인정보위, 2026-12-07 발표).
  AI 에이전트는 이용자 지시 이행에 필요한 최소 정보에만 접근해야 한다는
  기준이 담길 예정이다. 사이드도어의 최소 권한·사람 승인 게이트 설계와
  같은 방향이라는 점만 적었다.
  출처: https://biz.chosun.com/en/en-it/2026/12/07/AAVO63I7DRBZJPM66NIZY4ND7U/
- **VAPOR PANDA/ARTEX 정량 수치 (2장):** LLM 호출 357,953회, 에이전트 세션
  9,068개, 약 290억 토큰, 9일 모델 비용 1,400~2,800달러 추산. 첫 고위험·
  긴급 발견까지 11분~2.5시간, 개별 피해자 코드 실행까지 약 6~16시간.
  비밀번호 스프레이 1건에서 11분 만에 135개 중 129개 계정 잠금. 신규
  멀웨어 Pressgang(리눅스 임플란트), Graphode(OneDrive/Graph 백도어).
  출처: https://cybersecuritynews.com/artex-ai/ /
  https://ctrlmag.com/blog/crowdstrike-vapor-panda-artex-campaign-290-organizations
  — CrowdStrike 원문은 2차 요약으로만 확인했음을 단서로 유지한다.
- **MIT AI Incident 1782 (2장 한 줄):** 한국 금융기관 대상 ARTEX 캠페인
  (대출 중개 조회 서비스·직원 모바일 업무지원 시스템 침해, 데이터 유출)
  — 사이드도어 목앱 시나리오와 직접 대응한다.
  출처: https://airisk.mit.edu/ai-incidents/1782-attackers-reportedly-used-artex-an-ai-security-testing
- **NemesIIS CVE-2026-142748 (2장, 넣기로 결정):** ASP.NET 런타임 컴파일
  파이프라인 미인증 코드 주입(CVSS 9.8). 12-08 패치 당일 PoC 공개, 12-09부터
  악용, 같은 날 CISA KEV 등재, Huntress 집계 12-11 기준 침해 서버 3,374대.
  ARTEX 연계 정황이 보고됐으나 전부 ARTEX 기인으로 단정하지 않는다
  (Huntress는 행위자를 특정하지 않았다). CVE 번호·수치는 2차 정리 기준이라
  단서를 유지한다.
  출처: https://intel.threadlinqs.com/threat/TL-2026-8163 (2차 정리 —
  Huntress/CISA 원문 확인은 "could not verify"로 남김).
  판단 근거: '에이전트가 패치 당일 신종 CVE를 악용한다'는 속도가 패치
  재검증·패치 증명서 기능이 필요한 직접 근거가 된다. 리플레이 시나리오로는
  만들지 않았다 — 확인된 한국 금융권 피해 사례가 아니고 IIS 일반 취약점이라
  목업 매핑이 맞지 않는다.
- **한국예탁결제원 (넣지 않기로 결정):** 12-08 증권대행 홈페이지 해킹, 주주
  63명 유출(계좌·배당 정보 없음). 규모가 작아 새 리플레이 시나리오로 만들지
  않는다(기존 판단 유지). '로그인 없는 시스템'이라는 공통점이 현대카드·KDB와
  동일하다는 점은 기획서 1장의 일반 서사(핵심 시스템 수준의 인증·인가
  통제를 적용받지 않았다)에 이미 포함돼 있다. 다만 증권대행 홈페이지가
  로그인 없이 이용 가능했는지는 출처에서 확인 못 했으므로, KSD에 '로그인
  없는 시스템'이라는 문구를 직접 붙이지는 않았다(과장 금지).

### 26.3 독립 검증자 — GitHub 트렌드 신규 후보 반영

- **동기:** cloudflare/security-audit-skill(MIT, 85.2k★)의 "두 번째
  에이전트가 모든 후보를 반박 시도한다"는 패턴을 SideDoor에 맞게 경량화했다.
  LLM은 없다. 휴리스틱/재요청 기반이다.
- **구현 (`scanner/verifier.py` 신규):** 스캔 발견(PP-01~PP-11)마다 보고 전에
  같은 룰을 재실행(재점검 재요청, `run_checks` 재사용 — 새 프로브 로직 없음)
  해 1차 결과와 대조한다. 재점검은 발견 목록당 한 번만 실행한다. 각 발견에
  `verification` 필드(`status` verified/refuted/undetermined + 근거 `basis` +
  방법·재점검 시각)를 기록한다. 재점검 실패 시 해당 발견은 undetermined로
  기록하고 스캔은 그대로 반환한다(검증 실패가 스캔을 망가뜨리지 않는다).
- **연결:** `/api/scan`이 스캔 후 `verify_findings()`를 호출하고 응답에
  `verification` 요약(verified/refuted/undetermined 건수)을 포함한다.
  SARIF 증적(`scanner/sarif.py`)은 발견별 `verification_status`·
  `verification_basis`를 result properties에, 건수 요약을 run properties에
  포함한다. 증거 패키지(zip)의 findings.sarif와 `/api/export?format=sarif`가
  같은 경로라 증적에 그대로 들어간다. 대시보드는 발견 Top 5 요약줄에
  "독립 검증: 확인 N건(반박·판정 불가 건수)"를 최소 표시로 넣었다(상세
  검증 열 표시는 다음 사이클 후보).
- **한계 (솔직하게):** 재점검은 같은 룰의 재실행이라, 룰 자체의 맹점(룰이
  못 보는 취약 유형)은 검증자가 잡아내지 못한다. LLM 판단이 아니라
  결정적 재요청 대조다. 멀티 시스템 스캔(`/api/scan-all`)에는 아직
  검증자를 연결하지 않았다(다음 사이클 후보).

### 26.4 버전·문서 정리

- `APP_VERSION`은 건드리지 않았다(이번 사이클은 버전 bump 안 함 — README
  배지 일관성 때문). 기획서 `.src` 버전 표기만 v2.4 → v2.5로 올렸다.
- README.md는 건드리지 않았다(별도 에이전트가 README 푸시 진행 중).
- CHANGELOG.md에 Unreleased 절로 이번 사이클 변경 내역을 적었다.

### 26.5 검증 결과

- **E2E 260개 검사 ALL PASS** (`./run.sh test`, 260 PASS / 0 FAIL,
  `tests/test_cycle.log`). 신규 검사 4개: kdb 2차 파동 메모(API),
  스캔 verification 요약 verified 11건, 발견마다 verification.status=verified
  기록, SARIF 증적에 verification_status 포함.
- **독립 테스트:** `tests/test_p2_core.py` **60개 검사 ALL PASS** (기존 52개 +
  신규 8개: kdb 2차 파동 메모 2개, 검증자 verified/refuted/undetermined/
  재점검 실패/원본 불변/요약 6개).
- **서버 종료:** 테스트 후 `./stop.sh`로 종료 확인(8000~8004 포트 비어 있음).
- **남은 한계 (솔직하게):** 클라우드 상관은 합성 로그 기준, 발견은
  워드리스트 열거, LLM은 실제 키 미검증(휴리스틱 폴백만), Docker 실기동은
  발표 환경 확인 필요, SMTP 실제 발송 미검증, 기획서 PDF v2.5 재생성 완료(15쪽).
  검증자는 멀티 스캔 미연결, 대시보드 상세 표시 미구현.

## 27장. 멀티 스캔 독립 검증자 연결·대시보드 검증 상세 표시·기획서 v2.6 (2026-12-12)

### 27.1 독립 검증자 멀티 스캔 연결

- **배경:** 26장에서 `/api/scan`(단일)에만 연결했던 독립 검증자를
  멀티 스캔(`/api/scan-all`)에도 연결했다. 26장의 남은 과제 1번이다.
- **구현 (`scanner/multisystem.py` `scan_all`):** 시스템마다
  `score_all(run_checks(...))` 후 `verify_findings(base_url, findings)`를
  호출한다. 재점검은 시스템당 한 번만 실행한다. 각 시스템 결과에
  `verification` 요약(verified/refuted/undetermined/unverified 건수 +
  방법)을, 응답 최상위에 3개 시스템 합산 `verification` 요약을 함께
  반환한다. 발견마다 `verification` 기록(상태 + 근거 + 방법 +
  재점검 시각)이 붙는다. `system` 태그는 검증 후에도 유지된다.
  재점검 실패는 verifier 안에서 undetermined로 기록되고 스캔은 그대로
  반환된다(검증 실패가 스캔을 망가뜨리지 않는다 — 단일 스캔과 같은 원칙).
- **한계 (솔직하게):** 재점검은 같은 룰의 재실행이라 룰 자체의 맹점은
  검증자가 잡아내지 못한다. LLM 판단이 아니라 결정적 재요청 대조다.
  멀티 스캔은 시스템당 룰 재실행을 한 번 더 하므로 단일 스캔보다
  점검 시간이 길어진다(3개 시스템 기준 체감 지연 없음).

### 27.2 대시보드 발견별 검증 상세 표시

- **구현 (`app/static/index.html` `renderFindings`):** 발견 표에
  "독립 검증" 열을 추가했다. 발견마다 상태 칩을 표시한다 —
  검증 확인(verified, 초록) / 반박됨(refuted, 빨강) /
  판정 불가(undetermined, 황토) / 미검증(unverified, 회색).
  근거(`basis`)는 칩의 `title`로 보여준다. 렌더링은 `textContent`와
  `el()` 헬퍼만 쓰고 `innerHTML`은 쓰지 않는다(대시보드 textContent
  원칙 유지 — P2에서 innerHTML 0으로 전환한 상태 그대로).
  조치 가이드 행의 `colSpan`을 7 → 8로 맞췄고, 정적 마크업의 표
  헤더도 같은 8열로 맞췄다. 다크 모드 색상은 기존 CSS 변수
  (`--green/--red/--amber/--gray` + `-bg`)를 재사용한다.
- **멀티 시스템 표 (`refresh`):** "독립 검증" 열을 추가했다.
  시스템마다 "확인 N건(반박·판정 불가 건수)"를, 상태줄에는 전체 합산
  ("독립 검증 확인 33건")을 표시한다. 멀티 스캔 전에는 "--"로 표시된다.
- **보고서·평가기준 내보내기 (GitHub 트렌드 반영):** 이번 주 트렌드
  중심이 "검증"이다 — cloudflare/security-audit-skill(MIT)의
  스키마 검증된 findings.json + ARTEX의 증거-발견 결합 방향을 개념만
  차용했다(AGPL/GPL-3.0 도구 코드는 차용하지 않았다). `scanner/report.py`
  발견 표에 "독립 검증" 열을, 항목별 상세에 "- 독립 검증: 확인 — 근거"
  줄을 추가했다. `scanner/eval_export.py`는 항목마다 "검증_상태"·
  "검증_근거"를, 최상위에 "독립_검증" 요약(확인/반박/판정 불가/미검증 +
  방법)을 추가했다. SARIF 증적은 26장에서 이미 verification_status를
  포함하고 있어 이번 장에서 바꾸지 않았다.

### 27.3 기획서 v2.6 — NemesIIS·ARTEX machine key 교훈

- **신규 동향 (확인됨):** Microsoft 분석(12-11, THN 12-12 게재)은
  NemesIIS(CVE-2026-142748) 공격 다수에서 ARTEX를 직접 관측했다. 한
  서버에서는 코드 컴파일 약 1초 후 `artex-7421` 명령 실행과 machineKey
  설정·DB 계정·비밀번호 해시 탐색이 이어졌다. 핵심 교훈은 "패치만으로
  부족하다 — machine key를 탈취당했으면 패치 후에도 ViewState 위조로
  재침입이 가능하므로, 침해 의심 시 machine key 교체가 필수"라는 점이다.
  Sophos도 machine key·클라우드 자격증명 탈취 시도 지속을 12-11에 추가
  보고했다. 다만 Microsoft는 탐색이 성공했는지 밝히지 않았다.
  출처: https://thehackernews.com/2026/12/nemesiis-hackers-use-artex-ai-to-hunt.html
  (Microsoft·Sophos·Bitdefender·Huntress 분석 인용).
- **반영 (기획서 원본 `.src/index.html` v2.5 → v2.6, 2장 NemesIIS 단락):**
  '패치 재검증 = 차단 확인 + 탈취 가능 비밀정보 노출·교체 여부 확인'
  이라는 증적 항목 개념을 추가했다. 실제 NemesIIS 재현이 아니라
  개념·증적 항목으로만 반영한다 — SideDoor는 Python 목업 기준이고,
  성공 여부 미확인은 명시했다. 개정 이력에 v2.6 항목을 추가했다.
- **미반영으로 남긴 것 (확인 못한 내용은 문서에 넣지 않음):** NHN 그룹
  전수점검·일본 IDC 건(12-12 낮 보도, 아주경제 단일 출처 — 공식 발표
  또는 2개 이상 매체 확인 후 검토), 글로벌금융판매 웹곰스 API 사고
  (12-11 보도, DailySecu 원문 단독 + 규모 미확정 — 2차 확인 후 '의심
  단계' 명시해 추가 검토), 금융권 47건·60억 원 정리(넥서스 연구소 단일
  2차 정리 — 금융위 원자료 확인 후에만 검토), Group-IB CyberSuperMan
  54시간 대여자 침입(12-10 발표, 남미·비은행이라 본문 미반영 — 참고만).
  AI 기본법 공청회 일정 미확정, ISMS-P 대상 기준 미정 유지, 개인정보위
  AI 에이전트 가이드라인 아직 발표 없음 — 모두 대기 상태로 trends 기록에만
  남겼다. CVE-2026-105519 IIS 경로 우회는 SideDoor mock 스택·한국 금융
  사례와 직접 관련이 없어 미반영(기획서에 CVE 목록을 늘리지 않는다).

### 27.4 GitHub 트렌드 판단 (2026-12-12 재확인)

- **높음 — 이미 방향이 맞는 것:** cloudflare/security-audit-skill
  (적대적 검증·스키마 findings.json, MIT) — 이번 장의 보고서·평가기준
  검증 상태 표시가 이 방향의 구현이다. openai/codex-security
  (중복 제거·재검증 후 심각도 재평가, Apache-2.0) — PP 룰셋에 중복이
  없어 당장 적용할 중복은 없으나, 반박된 발견의 심각도 재평가 개념은
  다음 사이클 후보로 기록한다(LLM 없이 휴리스틱으로 구현할 것).
- **중간 — 설계 참고만:** Decepticon(시어터 실시간 관측 UX만 참고.
  승인 폐지·프롬프트 인젝션 취약점 GHSA-G5F9-3XFG-P9MF는 반면교사 —
  SideDoor 승인 게이트·default-deny와 정반대라 절대 따라가지 않는다),
  beenuar/AiSOC(조사 원장 + 서명 증적 번들 — AGPL이라 설계만 참고),
  BaaRai/ARTEX(증거-발견 결합 — AGPL 코드 차용 금지), Infisical
  (Agent Vault 철학이 PP-11 증적 정책과 부합 — PP-11 스캔 범위 확대
  후보), strix(PoC 없으면 보고 안 함 — 검증-first 설계 참고).
- **참고만·낮음:** ArtexPot(PolyForm 비상업 라이선스 — 상업 이용 불가,
  자체 주장 성공률 독립 검증 없음), inkog(정체, 도입 가치 낮음),
  crowdsec-web-ui(AGPL — 대시보드 정보 구조만 참고),
  cybersec-oss-showcase(756개 도구 추적 — 다음 사이클부터 트렌드
  모니터링 소스로 활용), shannon(AGPL, 활동 둔화).
- **유행 경계:** security-audit-skill은 9월 이후 코드 업데이트 없이
  스타만 급증한 관심 재점화라, 스타 수만 보고 따라가지 않는다.
  Decepticon의 승인 제거와 ArtexPot의 해킹백 성격은 SideDoor가 하지
  말아야 할 것의 사례로 기록한다.

### 27.5 버전·문서 정리

- `APP_VERSION`은 건드리지 않았다(3.3.1 유지 — README 배지 일관성).
  기획서 `.src` 버전 표기만 v2.5 → v2.6으로 올렸다.
- README.md는 건드리지 않았다(별도 에이전트 담당).
- CHANGELOG.md에 Unreleased 절로 이번 사이클 변경 내역을 적었다.
- 기획서 PDF v2.6 재렌더 완료(artifact 빌드, 에이전트 dbbe2110) —
  15쪽 A4(594.96×841.92pt), 전 페이지 텍스트 있음(1,469~4,835자),
  v2.6 개정 이력·machine key 단락 포함 확인, Noto Sans CJK KR 사용·
  누락 없음, overflow 없음. 단, `.src/render_report.json`의 ok/pages
  필드는 이전과 같은 형태(false/0)로 남아 있어 PDF 실측으로 검증했다.

### 27.6 검증 결과

- **E2E 267개 검사 ALL PASS** (`./run.sh test`, 267 PASS / 0 FAIL,
  `tests/test_cycle.log`, 2026-12-12 11:09 UTC). 11:00 UTC 실행 기준
  261개에서 신규 6개 추가: 멀티 검증자 시스템별 요약·전체 요약·발견
  33건 verification 기록, 보고서 발견 표 독립 검증 열, 대시보드 발견 표
  독립 검증 열 + 상태 칩, 평가기준 항목마다 검증_상태 + 독립_검증 요약.
  취약 모드라 멀티 검증은 전부 verified(시스템당 11건, 전체 33건).
- **서버 종료:** 테스트 후 `./stop.sh`로 종료 확인(8000~8004 포트
  비어 있음). 테스트 직후 서버 잔류는 알려진 현상이다.
- **푸시 보류:** README 푸시 에이전트(a2947798)는 완료됐으나 푸시 자체가
  승인 카드 시간 초과로 실행되지 않았고, 동기화 기록은 1b9c45be에서
  진전 없음(16건 유지). 이번 사이클 푸시 조건(에이전트 완료 + 동기화
  기록 진전) 미충족으로 푸시하지 않았다. 변경 파일 목록은 27.7절에
  정리했다. 참고: 스크린샷 13장은 GitHub 웹 업로드로 별도 커밋 23851b8이
  이미 원격에 있어, 다음 푸시 전 원격 head 확인이 필요하다.
- **남은 한계 (솔직하게):** 클라우드 상관은 합성 로그 기준, 발견은
  워드리스트 열거, LLM은 실제 키 미검증(휴리스틱 폴백만), Docker 실기동은
  발표 환경 확인 필요, SMTP 실제 발송 미검증. 검증자는 같은 룰 재실행이라
  룰 자체의 맹점은 못 잡는다. 기획서 PDF v2.6 재렌더 완료(15쪽 A4).

### 27.7 푸시 대기 변경 파일 목록 (다음 사이클 푸시용)

- `scanner/multisystem.py` — scan_all에 검증자 연결(시스템별·전체 요약)
- `scanner/report.py` — 발견 표·항목별 상세에 독립 검증 표시
- `scanner/eval_export.py` — 항목별 검증_상태·검증_근거 + 독립_검증 요약
- `app/static/index.html` — 발견 표 독립 검증 열 + 칩 CSS, 멀티 표 열
- `tests/test_e2e.py` — 신규 검사 6개
- `tests/test_cycle.log` — 이번 사이클 실행 기록
- `FINAL_REPORT.md` — 27장 추가
- `CHANGELOG.md` — Unreleased 절 갱신
- 기획서 `.src/index.html` — v2.6 (PDF는 artifact 빌드 결과물로 별도)
- 동향 기록(`hidden_files/trends-2026-12-12.md`)은 goal hidden_files라
  푸시 대상이 아니다.

## 28장. README 배지 정정·기획서 v2.7·푸시 보류 (2026-12-12, 20:56 KST 사이클)

- **테스트:** `./run.sh test` E2E 267개 검사 ALL PASS (0 FAIL, 20:01
  사이클과 동일 — 신규 검사 없음). 테스트 후 서버 종료, 8000~8004 포트
  전부 비어 있음 확인.
- **정정:** README E2E 배지·수치 표·실행 주석이 256개로 남아 있어 실제
  검사 수(267개)와 어긋나 있었음. 세 곳을 267개로 정정.
- **동향 반영 — 글로벌금융판매 웹곰스 API 사고 2차 확인:** 회사 안내문
  정리 2곳(news.pages.kr 12-12 사고 기록, dazabi 블로그)이 DailySecu
  12-11 단독 보도와 일치 — 12-08 17:30~21:55 API 취약점 악용, 협력업체
  계정 무단 접속·조회, 12-09 17시경 인지(약 23시간 30분 후), 계정·IP
  차단 및 API 패치, 개인정보위·금감원·금융보안원·KISA 신고. 다만 실제
  유출 항목과 피해 인원은 미확정이므로 기획서에는 '의심 단계'로만 반영
  (PP-01·PP-09 사례). 인원·반출 확정 전에는 재현 시나리오로 만들지
  않는다. 패턴(보조·위탁 시스템 API → 협력업체 계정 → 조회·유출 의심)은
  SideDoor 타깃과 정확히 맞는다.
- **동향 반영 — 당국 점검 확대:** NHN 그룹 전수점검(12-12 아주경제,
  NHN클라우드·NHN페이코 사고 이후 전 계열사 점검). 금감원 현장점검
  확대 — NHN페이코(~12-14), 삼성증권(고객·임직원 13,895명 유출),
  제주은행(약 30명, AI 에이전트 추정 공격 보도), 해외송금 핀테크 모인
  등 전자금융업자 2곳, 연말까지 전 금융권 약 580개사 외부접점 전수점검
  계획(아시아경제 12-08 보도, '계획 중인 것으로 알려졌다' 단서 유지).
  외부접점 점검이 당국의 연말 과제가 된 것은 SideDoor의 '보조 시스템
  외부접점 인가 검증' 수요를 직접 뒷받침한다.
- **동향 — 신규 확정 없음:** 개인정보위 AI 에이전트 가이드라인은 12-07
  예고 그대로 이달 중 발표 예정(발표 없음). AI 기본법 공청회 일정
  미확정. ISMS-P 대상 기준 미정 유지. 신규 한국 금융 사고 보도 없음.
- **GitHub 트렌드:** 이번 주 중심 "검증" 유지(security-audit-skill
  85.2k★ 1위, ARTEX 34k, strix 79k, Nuclei 33.7k). 신규 참고만:
  ThreatDefence/agentic-attack-detections(MIT, ARTEX·Strix 등 에이전트
  공격 탐지 룰 + 노출 콘솔 목록) — SideDoor는 이미 ARTEX TTP를 매핑하고
  있어 도입할 코드 없음. CybeDefend(agentic ASPM, SARIF import)도 설계
  참고만. 이번 사이클 트렌드 기반 신규 기능 없음.
- **기획서 v2.7 (.src만):** 개정 이력 + 규제 단락(FSS 580개사 계획·NHN
  그룹 점검) + 부록 수치(글로벌금융판매 의심 단계 사례 등) 반영. PDF
  v2.7 재렌더는 다음 사이클에서 artifact 빌드로 진행.
- **푸시 보류 (승인 카드 시간 초과 2회):** 원격 head가 23851b8(스크린샷
  13장, 웹 업로드)인 것을 확인. 1b9c45be 이후 유일한 중간 커밋이며, 대표
  경로 9곳(README·app/main.py·FINAL_REPORT·index.html·CHANGELOG·
  test_e2e·multisystem·report·eval_export)을 양쪽 SHA에서 대조해 내용이
  동일한 것을 확인했고, 신규 파일 `scanner/verifier.py`는 원격에 없음을
  확인 — 선택 경로 89개에 대해 발산 없음. 스냅샷 푸시를 2회 시도했으나
  승인 카드가 두 번 다 시간 초과로 만료돼 푸시가 실행되지 않았다
  (12:02 UTC 요청 → 13:59 UTC 시간 초과, 13:59 UTC 요청 → 16:03 UTC
  시간 초과). 원격 head는 23851b8 그대로이며 동기화 기록도 1b9c45be
  (16건)에서 진전 없음. 푸시할 파일 목록은 변하지 않았고 매니페스트
  (89개 경로, UTF-8 검증 완료)는
  `hidden_files/push-manifest-20261212-2056.txt`에 준비돼 있어 다음
  사이클에서 같은 매니페스트로 재시도하면 된다. 참고: 이 사이클이
  승인 대기로 길어지는 동안(20:56 KST 시작 → 01:03 KST 종료) 이후
  시간대 크론 실행이 겹쳤을 수 있으니, 다음 사이클은 푸시 전에 원격
  head를 다시 확인할 것.
- **남은 한계 (솔직하게):** 클라우드 상관은 합성 로그 기준, 발견은
  워드리스트 열거, LLM은 실제 키 미검증(휴리스틱 폴백만), Docker 실기동은
  발표 환경 확인 필요, SMTP 실제 발송 미검증. 검증자는 같은 룰 재실행이라
  룰 자체의 맹점은 못 잡는다. 기획서 PDF v2.7 재렌더 대기.

## 29장. AI 기본법 공청회 2026-12-18 확정·기획서 v2.8 (2026-12-13, 01:04 KST 사이클)

- **테스트:** `./run.sh test` E2E 267개 검사 ALL PASS (0 FAIL, 20:56
  사이클과 동일 — 신규 검사 없음). 테스트 후 서버 종료, 8000~8004 포트
  전부 비어 있음 확인.
- **동향 — AI 기본법 개정 공청회 2026-12-18(금) 개최 확정 (신규 확정):**
  이전 사이클까지 '일정 미확정'이던 공청회 일정이 확정됐다. 코딧 공지에
  따르면 12월 18일(금) '인공지능기본법 개정을 위한 공청회'가 열리고
  정지은 코딧 대표가 지정토론자로 참여한다. 과기정통부 제도개선 연구반
  초안(용어 정비·최소규제 유지, 에이전트 별도 법제화 없음·가이드라인
  우선)은 초안 단계라는 단서를 유지한다. 출처:
  https://codit.inblog.ai/ / https://m.etnews.com/20261209000326
- **동향 — 경총 계도기간 연장 건의 (12-08):** 경총이 AI 기본법 제재
  유예(계도기간, 2027-01 종료 예정) 추가 연장을 정부에 건의했다.
  과기정통부는 연장 여부·기간 미정이다. 과태료는 고영향·생성형 AI
  사전 고지 등 의무 위반 시 최대 3,000만 원. 출처:
  https://demoday.co.kr/startup/7357
- **동향 — 신규 확정 없음:** 개인정보위 AI 에이전트·스마트글래스
  가이드라인은 12-07 예고 그대로 이달 중 발표 예정(발표 없음).
  ISMS-P 대상 기준 미정 유지. 신규 한국 금융 사고 보도 없음 — 예탁결제원
  건은 12-11 보도 내용과 동일(주주 63명 유출, 계좌·배당 정보 없음).
  뉴시스 보도에서 금융실명제 시행 이전 등록 개인주주 데이터 1만 6,888건도
  유출 대상에 포함됐으나 식별 가능한 실명번호가 없어 피해 취합에서
  제외됐다는 점이 추가로 확인됐을 뿐, KSD를 새 리플레이 시나리오로 만들지
  않기로 한 기존 결정(28장·동향 기록 참조)은 유지한다. 출처:
  https://www.newsis.com/view/NISX20261211_0003905112
- **동향 — 당국 점검:** 예탁결제원 현장점검 12-10 착수, 현대카드
  현장점검 12-10~12-16 진행 중(출처
  https://m.nocutnews.co.kr/news/6620629). 기획서 v2.8에 반영.
- **GitHub 트렌드:** 변동 없음 — 이번 주 중심 "검증" 유지
  (security-audit-skill 85.2k★ 일일 +1.3k 1위, Nuclei 33.7k★,
  Trivy 39.9k★, cybersec-oss-showcase 756개 도구·12-11 갱신). 신규 참고만:
  NVIDIA/SkillSpector(29.4k★, AI 에이전트 스킬 보안 스캐너 — Claude
  Code·Codex·Gemini·MCP 스킬의 프롬프트 인젝션·데이터 유출·공급망 위험
  탐지). AI 에이전트 '스킬' 설치 전 검사라는 방향이라 금융 보조 시스템
  인가 검증과는 직접 맞지 않아 도입하지 않고 참고만 한다. 이번 사이클
  트렌드 기반 신규 기능 없음. 출처:
  https://github.com/sivolko/cybersec-oss-showcase /
  https://github.locker/topics/security-scanner
- **기획서 v2.8 (.src만):** 개정 이력 + 규제 단락(공청회 12-18 확정·경총
  연장 건의) + 현장점검 단락(KSD 12-10 착수·현대카드 12-10~12-16)
  반영. PDF v2.8 재렌더는 아래 29.1절 참조.
- **남은 한계 (솔직하게):** 클라우드 상관은 합성 로그 기준, 발견은
  워드리스트 열거, LLM은 실제 키 미검증(휴리스틱 폴백만), Docker 실기동은
  발표 환경 확인 필요, SMTP 실제 발송 미검증. 검증자는 같은 룰 재실행이라
  룰 자체의 맹점은 못 잡는다.
- **푸시 보류 (승인 카드 시간 초과 2회):** 원격 head가 23851b8(스크린샷
  13장, 웹 업로드)인 것을 확인 — 20:56 사이클과 동일, 변동 없음. 로컬
  README는 원격보다 앞서 있다(배지·수치 256→267 정정, 6개 신규 기능 절
  8~13 추가, 제목 변경). 대표 경로 대조: 원격 README와 로컬 README의
  차이는 267 정정 + 신규 기능 절뿐이며, 원격의 스크린샷 1~7절은 로컬과
  동일해 푸시해도 원격 변경분이 소실되지 않는다. 코드 경로는 1b9c45be
  이후 변경 없음. 스냅샷 푸시(89개 경로, 매니페스트
  `hidden_files/push-manifest-20261212-2056.txt` 재사용)를 2회 시도했으나
  승인 카드가 두 번 다 시간 초과로 만료돼 푸시가 실행되지 않았다
  (16:09 UTC 요청 → 17:09 UTC 시간 초과, 17:10 UTC 요청 → 19:15 UTC
  시간 초과). 원격 head는 23851b8 그대로이며 동기화 기록도 1b9c45be
  (16건)에서 진전 없음. 다음 사이클에서 같은 매니페스트로 재시도한다.
  참고: 새벽 시간대라 사용자가 카드를 탭하지 못한 것으로 보이며,
  20:56 사이클과 같은 패턴이다.

### 29.1 기획서 PDF v2.8 재렌더 완료 (2026-12-13 04:19 KST)

- **결과:** 기획서 PDF v2.8 렌더 완료 — 13쪽 A4 유지, Noto Sans CJK KR만
  사용(폰트 누락 없음), overflow 없음, 전 13쪽 직접 확인(잘림·겹침·깨진
  글자·빈 페이지 없음). 1쪽 개정 이력에 v2.8 항목, 12쪽 본문에 공청회
  2026-12-18 확정·경총 연장 건의·예탁결제원 현장점검 12-10 착수 반영
  확인. `meta.json` pages를 15 → 13으로 정정.
- **렌더 과정 메모:** 원본 그대로 렌더링하면 16쪽이 됐다(기존 PDF도
  15쪽, 기존 렌더 리포트도 geometry 실패 상태였다). 내용을 삭제하지 않고
  과밀한 3개 페이지(4쪽 ARTEX 분석, 12쪽 사업화·취업, 13쪽 부록)에만 조밀
  레이아웃 클래스(`dense`/`densex`: 본문 8.8/8.3pt, 행간·여백 축소)를
  적용하고 표지 히어로 이미지 높이를 줄여 13쪽으로 맞췄다. 그 결과
  "대부분 텍스트 8.8pt" advisory가 남았고, 부록(13쪽)은 특히 촘촘하다.
  가독성 판단이 필요하면 다음 사이클에서 확인할 것.
- **남은 꼬리 문구:** 1쪽 개정 이력 v2.8 항목 끝이 "…반영. PDF 재생성
  필요."로 끝나는데, 이번 재생성으로 이미 해소된 문구다. 원본 문구는
  건드리지 않았으니 다음 원본 개정 때 지울 것.
- **참고:** PDF는 바이너리라 GitHub 스냅샷 푸시 대상이 아니다.

## 30장. 코웨이 인증 취약점 사고·KDB 후속·기획서 v2.9 (2026-12-13, 09:13 KST 사이클)

- **테스트:** E2E 267개 ALL PASS (0 FAIL). 테스트 후 서버 종료, 8000~8004
  포트 전부 비어 있음 확인. 검사 수는 29장 사이클(267개)과 동일.
- **신규 동향 — 코웨이 판매인용 모바일 주문 시스템 인증 취약점 (12-10
  발표):** 2026-12-08 02:13~12-09 00:44, 판매인(코디)의 정상 조회로
  위장해 고객 목록 대량 수집. 약 7만 8천 명(이름·휴대전화·주소 일부·주문
  정보·담당 판매인 이름) 유출, 약 900명은 생년월일·성별·주소·카드사명·
  은행명·카드 유효기간 추가 유출(카드·계좌번호는 암호화값 앞자리만).
  주민등록번호 미유출. 12-09 00:14 인지, 12-10 발표, 개인정보위·KISA
  신고, 인증정보·서명키 교체 및 새 인증 체계 적용. 금융권은 아니나
  협력·판매인용 보조 시스템의 인증 취약점 + 정상 조회 위장 대량 수집
  이라는 점에서 PP-01(인가 누락)·PP-09(대량 조회)의 재현 사례로
  기획서(v2.9)에 반영했다. 재현 시나리오는 만들지 않는다(금융권 아님).
  출처: 연합뉴스 https://www.yna.co.kr/view/AKR20261210140400030 (전자신문·
  한국일보·뉴시스 동일 내용).
- **KDB 후속 상세 (한스경제 기자수첩, 12-12):** 산은캐피탈에서도 고객
  848명(성명·주민등록번호·생년월일) 유출. 산업은행 정보보호 예산
  2024년 180억→2025년 176억→2026년 172억 3년 연속 감소, 2026년 1~9월
  해킹 시도 82,063건(전년 연간 71,792건 초과), 개인정보 보호수준 평가
  78.42점 A→B 하락, 합동조사 12-05~12-09. 기획서 부록에 반영.
  출처: https://www.hansbiz.co.kr/news/articleView.html?idxno=893165
- **규모 통계 — 2026년 개인정보 유출 신고 1,019건:** 개인정보위
  12-07 간담회 계열 보도(2차 정리 기준). 기획서 부록에 반영.
  출처: https://it.doublesp.com/ai-privacy-protection-guideline-news/
- **참고만 — 머스트잇 개인 판매자 API 노출 (12-11):** 판매자 정보 API에서
  개인 판매자의 주민등록번호가 다른 이용자에게 조회될 수 있던 상태
  (2022-06-20~2026-12-08). 금융권이 아니고 유출 확정 전이라 기획서
  반영 없음. 12월 사고 집계 사이트(PAGES News) 기준 12월 신규
  해킹·침해·유출 72건, 알려진 규모 합계 약 8,086,015명 — 2차 집계
  사이트 수치라 참고용으로만 기록한다.
  출처: https://news.pages.kr/hacking/month/2026-12
- **신규 확인 없음 — 가이드라인·AI 기본법·ISMS-P:** 개인정보위 AI
  에이전트 가이드라인은 아직 발표 없음(12-07 예고 그대로). AI 기본법
  개정 공청회 12-18 일정 변경 없음, 경총 연장 건의 이후 새 소식 없음.
  ISMS-P 의무화 2027-07-01, 대상 기준 미정 유지.
- **기획서 v2.9 (.src만):** 개정 이력에 v2.9 항목 추가(코웨이·KDB
  후속·유출 신고 1,019건) + 부록 단락에 추가 확인분(4) 반영. v2.8 항목
  끝의 "PDF 재생성 필요." 꼬리 문구는 이번 개정에서 제거했고, v2.9
  항목 끝에 새로 달았다(PDF가 원본보다 한 버전 뒤처진 상태 유지).
  PDF v2.9 재렌더는 이번 사이클에 실시하지 않았다 — 이 VM에 로컬
  렌더 도구(headless Chromium·weasyprint·wkhtmltopdf)가 없고, 이전
  렌더는 13쪽 맞춤을 위한 수동 조밀 레이아웃 작업이 필요한 별도
  과정이었다. 다음 렌더 사이클에서 처리한다.
- **GitHub 트렌드 (2026-12-13 09:30 KST 확인):** 변동 없음 — "검증"
  중심 유지. 일일 트렌딩에 cloudflare/security-audit-skill과 ARTEX가
  계속 올라 있다. 이번 사이클 트렌드 기반 신규 기능 없음.
  출처: https://github.com/trending?since=daily
- **남은 한계 (솔직하게):** 클라우드 상관은 합성 로그 기준, 발견은
  워드리스트 열거, LLM은 실제 키 미검증(휴리스틱 폴백만), Docker 실기동은
  발표 환경 확인 필요, SMTP 실제 발송 미검증. 검증자는 같은 룰 재실행이라
  룰 자체의 맹점은 못 잡는다. 기획서 PDF는 v2.8 상태로 원본 v2.9보다
  한 버전 뒤처져 있다.
- **푸시:** 아래 참조.

## 31장. 삼성증권 VOC 비인가 접근·재현 시나리오 6번째·기획서 v3.0 (2026-12-13, 10:54 KST 사이클)

- **테스트:** E2E 271개 ALL PASS (0 FAIL). 신규 4개(samsung-securities
  시나리오 목록·매핑·취약 모드·패치 모드). 이전 실행 로그 기준 267개에서
  +4. 테스트 후 `./stop.sh`로 서버 종료, 8000~8004 포트 전부 비어 있음
  확인. 검사 수 표기 정정: 11:02 사이클이 쓴 "272개"는 RESULT 줄("ALL
  PASS")까지 센 오류였다. 로그에서 직접 센 `] PASS` 줄 수는 271개이며,
  직전 실행도 267개(268개가 아님)였다. 이번부터 PASS 줄만 센다.
- **신규 동향 — 삼성증권 홈페이지 VOC 시스템 비인가 접근 (12-13 발표):**
  2026-11-21 홈페이지 고객의 소리(VOC) 시스템에 외부 비인가자가 접근해
  고객이 올린 첨부파일 일부 탈취. 임직원 포함 1만3,895명 유출.
  이름·연락처·계좌번호·HTS 아이디·주민등록번호·여권번호·거래내역·잔고,
  계좌 비밀번호는 100명 미만. 12-13 삼성증권 발표, 비밀번호 유출 고객
  전원 개별 연락·변경 조치, 1인당 3만 원 지원금·보이스피싱 피해 보상보험
  가입 지원·2027-01 국내 주식 온라인 거래 수수료 면제. 금융위
  11-05 발표(37개사 47만3,000건 정보 유출, 계좌 비밀번호 유출 없음)와
  대비되는 첫 계좌 비밀번호 유출 사례라 민감도가 높다. 정확한 기술적
  침투 경로는 미공개이고, 계좌 비밀번호가 첨부파일에서 나왔는지는 회사
  측이 항목별 출처를 밝히지 않아 확인 못 함 — 기획서·시나리오에 대리
  재현임을 명시했다. 출처: 전자신문
  https://n.news.naver.com/article/030/0003496209
- **구현 — 사고 재현 시나리오 6번째 'samsung-securities':**
  `scanner/incidents.py`에 추가. PP-01(무인가·타인 조회) + PP-09(대량
  조회) 매핑, 취약 모드 verdict=reproduced·패치 모드 verdict=blocked.
  고객용 보조 시스템(VOC)의 인가 실패 + 대량 수집이라는 점에서
  사이드도어의 직접 대응 사례다. E2E 검사 4개 추가(매핑·취약 모드·
  mapping_note 대리 재현 명시·패치 모드). 시나리오 목록 검사는 5개→6개로
  조건만 변경(신규 검사 아님). PASS 줄 수 267개 → 271개와 일치한다.
- **참고만 — 비금융권 12월 유출 (기획서 반영 없음):** 롯데온 714만 명
  (12-10 공지, CI만 336만), 풀무원 샵풀무원 57만 명(12-12 공지, 휴면
  39만3천 명), CU 497명(12-11 공지), 11번가 7,485명(12-05 공지).
  12월 신규 해킹·침해·유출은 집계 사이트(PAGES News) 기준 72건,
  알려진 규모 합계 약 8,086,015명 — 2차 집계 사이트 수치라 참고용으로만
  기록한다. 출처: https://news.pages.kr/hacking/month/2026-12
- **개인정보위 조사관 증원 — 확인된 부분만:** 조사관 37명(2026-09 말
  기준, 이데일리 11-17 보도). 송경희 위원장 12-07 간담회에서 "정부와의
  협의가 끝나 내년 초쯤 조사관 숫자가 늘어날 것" 발언(아시아경제).
  "53명·12-16 입법예고" 수치는 개인 블로그(2차 출처)에만 있어 확인 못
  함으로 두고 기획서에는 넣지 않았다. 출처:
  https://m.edaily.co.kr/News/Read?newsId=01334966645647032&mediaCodeNo=257
  / https://view.asiae.co.kr/article/2026120715070141658
- **신규 확인 없음 — 가이드라인·AI 기본법·ISMS-P:** 개인정보위 AI
  에이전트·스마트글래스 가이드라인은 아직 발표 없음(12-07 예고 그대로,
  이달 중 발표 예정). AI 기본법 개정 공청회 12-18 일정 변경 없음.
  ISMS-P 의무화 2027-07-01, 대상 기준 미정 유지. '모두의 AI' 전국민
  AI 비서 서비스는 12-15 개시 예정(가이드라인 발표와 같은 맥락이라
  참고만 기록).
- **기획서 v3.0 (.src만):** 개정 이력에 v3.0 항목 추가(삼성증권·조사관
  37명·내년 초 증원 예정·12월 사고 총계 참고) + 부록 단락에 추가
  확인분(5) 반영. v2.9 항목 끝의 "PDF 재생성 필요." 꼬리 문구는 이번
  개정에서 제거했고, v3.0 항목 끝에 새로 달았다(PDF가 원본보다 두 버전
  뒤처진 상태 유지). PDF v3.0 재렌더는 13:04 KST 사이클에서 실시했다 —
  로컬 .venv의 Playwright Chromium으로 렌더해 13쪽 A4로 맞춤(32장 참조).
  "이 VM에 렌더 도구 없음"은 사실이 아니었다(.venv에 Playwright
  Chromium이 설치돼 있었다).
- **GitHub 트렌드 (2026-12-13 11:00 KST 확인):** 변동 없음 — "검증"
  중심 유지. cloudflare/security-audit-skill 85.9k★, strix 80.1k★,
  Trivy 40.2k★, Nuclei 33.7k★, gitleaks 31.8k★, SkillSpector 29.5k★.
  신규 소형 도구(safe-anything·0security·agentshield 등)는 AI 에이전트
  설정 스캐너라 금융 보조 시스템 방향과 맞지 않아 도입 없음. 이번
  사이클 트렌드 기반 신규 기능 없음.
  출처: https://github.locker/topics/security-scanner
- **README 스크린샷 업로드 완료 확인:** 원격 head가
  23851b81("docs: refresh README screenshots with redesigned dashboard
  (13 images)", web-flow, 2026-12-12 09:30 UTC)이다. 12-12에 웹 업로드로
  13장 교체가 완료됐고, 원격 README는 docs/screenshots/*.png를 참조한다.
  12-12에 남아 있던 "업로드 진행 중·최종 보고" 꼬리는 이번 사이클에서
  해소됐다.
- **남은 한계 (솔직하게):** 클라우드 상관은 합성 로그 기준, 발견은
  워드리스트 열거, LLM은 실제 키 미검증(휴리스틱 폴백만), Docker 실기동은
  발표 환경 확인 필요, SMTP 실제 발송 미검증. 검증자는 같은 룰 재실행이라
  룰 자체의 맹점은 못 잡는다. 기획서 PDF는 v3.0으로 재렌더됐다
  (13쪽 A4, 32장 참조). 삼성증권 재현은 대리 재현이며 실제 VOC 침투
  경로와 일치한다고 주장하지 않는다.

## 32장. E2E 검사 수 272→271 정정·기획서 PDF v3.0 재렌더 (2026-12-13, 13:04 KST 사이클)

- **테스트:** `./run.sh test` E2E 271개 검사 ALL PASS (0 FAIL).
  테스트 후 `./stop.sh`로 서버 종료, 8000~8004 포트 전부 비어 있음 확인.
  11:02 KST 사이클(02:02 UTC 실행)과 이번 실행 모두 로그 기준 `] PASS`
  줄이 271개로 동일하다. 269개 check() 호출 지점 중 1곳이 루프에서 3회
  실행돼 PASS 줄은 271개다.
- **검사 수 정정 (272→271):** 31장의 "272개"는 RESULT 줄("ALL PASS")까지
  `grep -c PASS`로 센 오류였다. 직전 실행도 267개(268개가 아님)였고,
  samsung-securities 신규 4개를 더하면 271개가 맞는다. README 배지·수치
  표·실행 주석(3곳), FINAL_REPORT 31장(3곳), CHANGELOG(2곳)를 271개로
  정정했다. 이전 사이클들의 168→167 정정과 같은 패턴의 계수 오류다.
- **기획서 PDF v3.0 재렌더 완료:** 31장에서 "이 VM에 렌더 도구 없음"으로
  미뤄뒀던 PDF를 이번 사이클에 렌더했다. 로컬 .venv에 Playwright
  Chromium(chromium-1259)이 설치돼 있었다. 원본 그대로 렌더하면 14쪽이
  돼 레이아웃만 조정했다(내용 삭제 없음). 표지 hero 5.9cm→5.1cm·개정
  이력 8.5pt/1.5·표지 여백 축소, 12쪽(10. 사업화 + 11. 취업 연결)
  compact dense→compact dense densex(8.3pt/1.21). v3.0 개정 이력 끝의
  "PDF 재생성 필요." 꼬리 문구를 제거하고 재렌더했다. 결과: 13쪽 A4
  확인(pdfinfo), 표지·12쪽·13쪽(부록) 직접 눈으로 확인해 잘림·겹침
  없음, Noto Sans CJK KR만 사용, meta.json pages 13 유지. 검증용
  페이지 스크린샷(.src/validate/page-01~13.png)과 render_report.json도
  새 렌더 기준으로 갱신했다. 기획서 PDF는 이제 원본 v3.0과 동기화됐다.
  단, PDF 자체는 바이너리라 GitHub 스냅샷 푸시 대상이 아니다(기획서
  원본 .src도 저장소 밖 goal files에 있다).
- **동향 (2026-12-13 13:00 KST 확인):** 신규 금융 사고·규제 발표 없음.
  삼성증권 계좌 비밀번호 유출 인정(12-13 오전)은 31장에서 이미 반영
  완료(시나리오·기획서 v3.0·FINAL_REPORT 31장). 개인정보위 AI 에이전트·
  스마트글래스 가이드라인은 아직 발표 없음(12-07 예고 그대로, 이달 중
  발표 예정). AI 기본법 개정 공청회 12-18 일정 변경 없음. ISMS-P
  의무화 2027-07-01, 대상 기준 미정 유지. 비금융권 12월 유출 파동
  (롯데온 714만·풀무원 57만·LF몰 15만3,376명·11번가 7,485명·CU 497명,
  2차 집계 기준 합계 약 787만 명)은 원인 미확인·금융권이 아니라 참고만
  기록하고 기획서에는 반영하지 않는다(31장 참고 항목과 동일). "53명·
  12-16 입법예고" 수치는 개인 블로그(2차 출처)에만 있어 확인 못 함으로
  유지한다. 출처: https://n.news.naver.com/article/030/0003496209 /
  https://dohyeontech.github.io/posts/korea-december-787m-leak-read-authorization/
  / https://news.pages.kr/hacking/month/2026-12
- **GitHub 트렌드 (2026-12-13 13:00 KST 확인):** 변동 없음 — "검증"
  중심 유지. 일일 트렌딩에 ARTEX(BaaRai 포크)·cloudflare/
  security-audit-skill 계속 포함. Nuclei 33.7k★, SkillSpector 29.6k★,
  security-audit-skill 85.9k★. 신규 보안 스캐너·SOC 대시보드 이름 없음.
  이번 사이클 트렌드 기반 신규 기능 없음.
  출처: https://github.com/trending?since=daily
- **GitHub 푸시 완료:** 원격 head가 1b9c45be가 아니라 23851b81("docs: refresh
  README screenshots with redesigned dashboard (13 images)", web-flow,
  2026-12-12 09:30 UTC)임을 확인했다. 스크린샷 13장은 웹 업로드로 이미
  원격에 있고 README가 참조한다(01-login.png 원격 SHA 확인). 23851b81은
  PNG만 바꾼 커밋이라 88개 텍스트 경로의 동기화 기준(1b9c45be)은 그대로
  유효했고, 매니페스트에 새로 들어간 scanner/verifier.py는 원격에 없어
  신규 추가로 처리했다. 스냅샷 푸시(89개 경로) 완료 — 커밋
  5097de069de65cbfa74e3b90f22746670d49fa1d, 동기화 기록 17건으로 갱신.
  GitHub에서 다시 읽어 확인: head 5097de06, README E2E-271 배지·13개
  스크린샷 참조, incidents.py samsung-securities + "100명 미만",
  verifier.py 신규 존재. app/fonts/*.ttf(바이너리)는 스냅샷 푸시 대상이
  아니라 제외됨(로컬 전용, PDF 한글 폰트용).
- **남은 한계 (솔직하게):** 클라우드 상관은 합성 로그 기준, 발견은
  워드리스트 열거, LLM은 실제 키 미검증(휴리스틱 폴백만), Docker 실기동은
  발표 환경 확인 필요, SMTP 실제 발송 미검증. 검증자는 같은 룰 재실행이라
  룰 자체의 맹점은 못 잡는다.

## 33장. 대시보드 전면 디자인 재설계 v2 — "문(Door) 언어" (2026-12-13, 16:00 KST 사이클)

- **배경:** 2026-12-13 사용자가 "새로 찍은 스크린샷도 싸 보인다, 와 하는 느낌이 없다.
  스크린샷이 아니라 프로그램 자체 디자인을 총개선해야 한다. 여러 상용 프로그램을 많이 보고
  생각해서 바꿔봐"라고 했다. 이에 따라 설계 문서
  `research_notes/sidedoor-design-20261213/design-spec-v2.md`를 작성하고(14개 상용 콘솔
  리서치: Wiz·Snyk·CrowdStrike Falcon·Datadog·Tenable·Cortex·SentinelOne·Cloudflare·
  GitHub Security·Vercel·Linear·Stripe·Grafana·Elastic Security), 그대로 구현했다.
  이전 스펙(v1, 2026-12-12)은 정보 구조 재배열에는 유효했으나 뼈대(네이비 헤더 + 왼쪽 메뉴 +
  하얀 카드)는 그대로여서 여전히 흔해 보였다. v2는 뼈대 자체를 바꿨다.
- **고유 시각 언어 — "문 언어":** 열린 문 = 취약, 닫힌 문(봉인됨) = 검증됨.
  문 모티프(CSS/SVG 도형, 외부 이미지 없음)가 판결 밴드·공격 극장(문턱)·패치 증명서(봉인)·
  로그인 브랜드 패널·승인 관문을 관통한다. 크롬은 거의 흑백으로 가라앉혔다(네이비 상단 바 폐지 →
  하얀 상단 바 + 하단 1px 헤어라인, 사이드 네비는 오른쪽 헤어라인 1개로만 구분, 페이지 배경
  중성 회색 `#f4f5f7`, 카드 그림자 없음). 색은 빨강(열린 문·위험)·초록(봉인·검증됨)에만 쓰고,
  네이비는 로고·주 버튼·활성 네비·링크에만 남겼다. 상단 바에 "모의 환경" 앰버 pill을 고정했다.
- **바꾼 화면 (뷰별, `app/static/index.html` 단일 파일 + `app/settings.py` 버전만):**
  - 전역: CSS 토큰 §5 교체·확장(배경/헤어라인/문턱 색·간격 토큰), 뷰 제목 16px/700 +
    눈썹 라벨 12px/700, 히어로 숫자 56px/800, KPI 값 36px/800, 숫자 전부 고정폭,
    표 행 높이 44px·룰 ID 열 줄바꿈 금지, 빈칸 `--`/`-`를 "미측정" 칩·빈 상태 블록으로 교체.
    네비는 현황/검증/증적/관리 4개 그룹으로 묶고 활성 항목은 연한 네이비 틴트 + 왼쪽 3px 네이비 바.
  - 로그인: 분할 화면(왼쪽 네이비 브랜드 패널 — 닫힌 문 + 초록 봉인 그래픽, 한 줄 약속,
    신뢰 포인트 3줄 / 오른쪽 하얀 폼 최대 400px, 입력 높이 40px, 주 버튼 네이비 전폭).
    역할 안내는 접기 안에, 하단에는 버전·룰셋·"모의 환경"만 표시. 로그인 하단 상태바의
    "마지막 스캔 --" 빈칸을 없앴다.
  - 전체 현황: 판결 밴드가 주인공 — 왼쪽 문 그래픽(열려 있음 빨강 / 봉인됨 초록 / 미측정 점선),
    가운데 판결 문장 + 히어로 숫자 1개(미조치 Critical, 56px) + 근거 1줄, 오른쪽 주 버튼 2개,
    "오늘 스캔 n회 · 신규 발견 n건" 한 줄 추가. KPI는 3개로 축소(대상 시스템 / 미조치 Critical /
    재검증 대기) + 작은 스탯 행(발견 자산·취약 건수·검증 전→후·미등재 자산). "빠른 시작 완료"
    초록 테두리 카드를 삭제하고 판결 밴드 안 칩 1개로 줄였다. "지금 할 일"을 "다음 할 일"로
    바꾸고, 긴 설명 문단을 1줄로 줄였다. 하단 상태바는 "모의 환경 · 합성 데이터 100명"으로 정리.
  - 대상 관리: 긴 규정 문단을 `<details>` "규정 근거" 접기로 이동. `-` 셀은 "미입력"으로 교체.
  - 스캔 실행·이력: 단계 숫자를 44px 원형·24px/800으로 키우고, 설명 문단을 1줄로 줄였다.
    모드 상태는 큰 칩("모드: 취약" 빨강 / "모드: 패치" 초록)으로 표시한다.
  - 발견 lifecycle: 평균 MTTR 미측정을 "미측정 — 종료된 케이스가 아직 없습니다" 빈 상태 문구로
    교체. 필터마다 건수 표시(기존 동작 유지). 행 클릭 시 같은 화면 펼침 안에 생애주기 타임라인
    "발견 → 검증 → 패치 → 재검증 → 증적"을 넣었다(플라이아웃은 2차로 미룸 — 스펙 §3.7).
  - 승인 센터: 승인 카드를 "관문"으로 연출 — 왼쪽 문 그래픽(승인 꺼짐 = 열린 문 빨강 /
    승인 켜짐 = 닫힌 문 + 봉인 초록), 노란 테두리는 유지하되 카드 전체 노란 틴트는 걷어냈다.
    "아직 검증하지 않았습니다"를 빈 상태 블록(제목 + 설명 + "패치 전후 검증" 버튼)으로 교체.
    AI 에이전트 설명은 1줄 + `<details>` "계획 방식" 접기로 줄였다(6단계 체인·PP-06·PP-09 문구 유지).
  - 라이브 공격 극장: 상단 설명 문단을 1줄로 줄이고, 중앙에 6개 노드 가로 타임라인을 추가
    (선이 문턱을 통과, 현재 단계 강조, 노드 클릭 시 상세는 기존 레인 유지). 레인 상단에 큰 결과
    숫자(취약 모드 "11건" 빨강 40px / 패치 모드 "0건" 초록 40px + "유출 차단" 라벨)를 두었다.
    진행 바를 여정 선(4px)으로 바꾸고, 단계 설명은 2줄 말줄임으로 줄였다.
  - 원클릭 증적 패키지: 패치 전/후를 시각적 대비로 — 왼쪽 "패치 전" 빨강 상단 바 + 큰 숫자,
    가운데 문턱 그래픽, 오른쪽 "패치 후" 초록 상단 바 + 큰 숫자, 아래 감사 체인 칩.
    패키지 생성 전은 빈 상태 블록으로 보여준다. 명세 표·다운로드 링크는 유지.
  - 공격면 타임랩스: 임계값 선(미조치 Critical 0건 기준선, 빨강 점선 + "기준 0건" 라벨),
    취약 건수 선 아래 연한 빨강 면 채움, 패치율 100% 첫 스캔에 수직 주석선("패치 적용"),
    X축 라벨을 스캔 #N으로 변경(시각은 툴팁으로만), 범례에 "Last 값" 추가, 차트 아래 스캔 이력
    근거 표 추가, 자산 수 72→24 꺾임은 단일 시스템 스캔 특성임을 주석 1줄로 밝혔다.
  - 사고 재현: 각 카드 상단에 판결 스트립 추가(현재 모드 기준 "우리 환경에서도 재현됩니다" 빨강 /
    "차단됩니다" 초록 / 모드 미확인 시 안내), 본문 3줄 말줄임, 심각도 색상 왼쪽 레일,
    재현 버튼 카드 하단 고정. 재현 실행 결과 판정은 기존 verdict 배너 그대로 둔다.
  - 인가 지도: 간선 라벨 배경 rect + 수직 오프셋 유지, 노드 텍스트 단어 중간 줄바꿈 금지
    (공백 기준 분할로 개선), 오른쪽 사이드 패널 추가(취약 경로 상위 3개 + 미등재 자산),
    지도 상단에 범례(빨강 = 취약 경로, 초록 = 양호 경로) 추가.
  - 패치 증명서: 실제 증명서처럼 — 가운데 정렬, 이중 테두리(바깥 헤어라인 + 안쪽 라인, 간격 8px),
    상단 큰 초록 봉인(64px SVG), "6/6 단계 차단" 큰 숫자 40px 초록, 해시는 앞 16자 + 뒤 4자 +
    "복사" 버튼으로 단축(전체 해시는 복사 버튼으로만 노출). 발급 전은 빈 상태 블록으로 보여준다.
  - 보고서: 내보내기 링크를 형식별 카드 그리드로 교체(PDF/Markdown/JSON/CSV/평가기준 형식,
    각 카드에 형식명 + 설명 1줄), 아래에 "최근 보고서" 목록 추가. 커스텀 룰·감사 로그·설정은
    전역 규칙만 적용(설명 1줄 + 접기, 빈 상태 블록, 표 너비 고정).
- **보존한 테스트 계약:** E2E·P2 엔진·XSS 테스트가 참조하는 모든 요소 ID·텍스트·data 속성을
  그대로 유지했다(뷰 id 15개, `kpi-assets`·`step1-status`·`approve-state`·`agent-status`·
  `multi-status`·`history-delta`·`sev-dist`·`strip-approval`, `chip-verified/refuted/undetermined`,
  `theater-cols`·`th-step`·`ev-manifest`·`tl-chart`·`inc-card`·`inc-verdict`·`az-map`·`cert`·
  `cert-field`, "6단계 공격 체인"·"PP-06 SQLi 검색"·"PP-09 대량 조회"·"보완 관계"·"빠른 시작"·
  "다음 할 일"·"신뢰 상태" 등). "보완 관계" 문구는 로그인 화면의 "역할 안내" 접기 안에
  보존했다(대시보드 본문에서 유일한 출처였다). innerHTML 대입 0곳·`${...}` 삽입 0개·
  외부 참조 0개를 유지했고, JS 문법도 node --check로 확인했다.
- **버전:** 제품 버전 3.3.1 → 3.4.0 (`app/settings.py` APP_VERSION, 네비·푸터 표기 일치.
  푸터는 v3.2.0으로 뒤처져 있었는데 이번에 3.4.0으로 맞췄다). 룰셋 PP-3.2 유지.
- **테스트:** `./run.sh test` E2E 271개 검사 ALL PASS (0 FAIL, `] PASS` 줄 271개).
  단계별(토큰·상단 바·네비 → 로그인 → 전체 현황 → 나머지 뷰)마다 `./run.sh test`로 확인했고
  중간 실패 없이 전부 통과했다. 기타 테스트 전부 ALL PASS:
  test_p0_xss 67개, test_p2_engine 57개, test_p2_data 48개, test_p2_sarif 39개,
  test_pp11 33개, test_discovery 21개, test_nuclei 32개, test_p2_core 60개,
  test_p0_appsec, test_p0_audit, test_p0_engine, test_p2_appsec 41개.
  - **테스트 정정 1건 (디자인 변경 때문이 아님):** `tests/test_p2_core.py`의 사고 시나리오 수
    검사가 5개로 고정돼 있었으나, 31장에서 추가된 samsung-securities로 실제 시나리오는
    6개다. E2E는 이미 "6개 이상"으로 검사한다. 기능은 바꾸지 않고 테스트의 숫자만
    5개 → 6개로 정정했다(2곳). 정정 후 test_p2_core 60개 ALL PASS.
  테스트 후 서버를 종료하고 8000~8004 포트가 비어 있는지 확인했다(uvicorn 프로세스 없음).
- **하지 않은 것 (이번 작업 범위 밖):** 스크린샷 재촬영 없음(별도 단계), GitHub 푸시 없음,
  기획서 PDF 재생성 없음, README·docs 변경 없음. 기능·API·데이터 구조는 건드리지 않았다
  (JS 변경은 렌더링에 필요한 최소한 — 문 상태·히어로 숫자·빈 상태·타임라인·대비 패널·
  근거 표·사이드 패널·해시 단축·생애주기 펼침).
- **남은 한계 (솔직하게):** 문 모티프는 CSS/SVG 단순 도형이라 일러스트 수준의 정교함은
  아니다. 다크 모드의 문 모티프는 라이트만큼 검증되지 않았다 — 재촬영 시 다크 화면 1~2장을
  함께 확인해야 한다. 플라이아웃 상세 패널은 2차로 미뤘다(같은 화면 펼침 + 생애주기
  타임라인으로 1차 완료). 타임랩스 "패치 적용" 주석선은 패치율이 처음 100%에 닿은 스캔을
  기준으로 긋는다(별도 패치 시각 데이터가 없어 대리 기준이다). 사고 카드 판결 스트립은
  현재 모드 기준 기대 판정이며, 실제 재현 판정은 리플레이 실행 결과 배너가 보여준다.
  기존 한계 유지: 클라우드 상관은 합성 로그 기준, 발견은 워드리스트 열거, LLM은 실제 키
  미검증(휴리스틱 폴백만), Docker 실기동은 발표 환경 확인 필요, SMTP 실제 발송 미검증.

## 34장. 디자인 v2 결함 5건 수정 + E2E 272개 + 13장 재촬영 + v3.4.0 푸시 (2026-12-13, 14:32 KST 사이클)

- **배경:** 33장에서 디자인 v2("문 언어")를 구현하고 E2E 271개 ALL PASS를
  확인했으나, 재촬영 전 최종 점검에서 표시 결함 5건이 나왔다. v2 구현
  자체는 끝난 상태였고, 이번 장은 그 결함 5건의 수정 + 재촬영 + v3.4.0
  푸시 기록이다. 기능·API·데이터 구조는 건드리지 않았다.
- **결함 5건 수정 내용:**
  1. **상단 필 겹침** — 상단 바의 필(모의 환경 pill·모드 pill·대상 pill)이
     좁은 폭에서 서로 겹쳐 보였다. 상단 바 메타 영역 레이아웃을 정리해
     필이 겹치지 않게 했다(모의 환경 pill은 상단 바 고정 유지).
  2. **모드 전달** — 현재 모드(취약/패치)가 모든 표시 위치에 일관되게
     전달되지 않았다. 상단 바 모드 pill(`mode-pill`)과 스캔 뷰 모드
     배지(`mode-badge`)가 같은 모드 상태를 표시하게 했고, 전체 검증
     (`/api/verify-all`) 후에는 `STATE["mode"]`를 취약 모드로 되돌려
     (verify_all이 패치 모드 점검 뒤 항상 취약 모드로 복원하므로) 서버
     모드와 화면 표시가 어긋나지 않게 했다.
  3. **타임랩스 단위** — 타임랩스 `patch_rate`의 단위 계약이 코드에만
     있고 검사로는 가려지지 않았다. `app/main.py`의 타임라인 API는
     `patch_rate`를 백분율(0~100)로 반환하는데(`(양호/전체)*100`),
     기존 E2E 검사는 0~100 범위만 확인해 0~1 소수를 보내도 통과해
     버렸다. 단위 판별 검사를 추가했다: 완전 패치 스캔(vuln 0)은
     patch_rate 100%, 취약이 남은 스캔은 100% 미만이어야 한다
     (`tests/test_e2e.py` "타임랩스: patch_rate는 백분율 — 완전 패치
     100%·취약 잔존 100% 미만"). 이 검사가 E2E 272번째 검사다.
  4. **MTTR `--`** — 평균 MTTR이 미측정일 때 `--` 빈칸으로 보였다.
     33장에서 정한 규칙대로 "미측정" 칩 + "종료된 케이스가 아직
     없습니다" 빈 상태 문구로 교체했다(`fm-mttr`/`fm-mttr-sub`, 발견
     행 MTTR 셀도 동일하게 "미측정").
  5. **multi_verify** — 전체 검증(verify-all)만 한 경우 증적 패키지의
     패치 전후(before/after)가 비어 보였다. `_evidence_before_after()`에
     3순위 폴백을 추가했다: verify 기록·스캔 이력 휴리스틱에 이어,
     그래도 빈 쪽이 있으면 `multi_verify` 합계(`total_before`/
     `total_after`)로 채운다(스캔 ID는 없어 None 유지 — 없는 패치 후
     스캔을 "0건"으로 꾸미지 않는다). 보고서(`/api/report`)와
     내보내기(export)도 `multi_verify`가 있으면 그 합계를 검증 요약으로
     쓴다.
- **테스트:** `./run.sh test` E2E **272개 검사 ALL PASS** (0 FAIL, `] PASS`
  줄 272개, 마지막 실행 2026-12-13 05:31 UTC). 271개에서 +1은 위 3번
  타임랩스 단위 판별 검사다. 참고: 같은 로그의 05:19 실행은 FAILURES
  PRESENT였으나, 최종 05:31 실행이 전부 통과했다. 기타 테스트 전부
  ALL PASS(33장 수치와 동일).
- **재촬영:** 디자인 v2 적용 후 스크린샷 13장 전부 재촬영 완료
  (`docs/screenshots/01-login.png` ~ `13-certificate.png`,
  2026-12-13 05:26~05:28 UTC). PNG 13장은 텍스트 스냅샷 푸시에
  포함되지 않으므로 GitHub에는 브라우저 웹 업로드로 따로 올린다.
- **버전·문서:** 제품 버전 3.4.0 유지(`app/settings.py` APP_VERSION).
  README 배지·수치 표·실행 주석을 271개 → 272개, 버전 배지를
  v3.3.1 → v3.4.0으로 맞췄다. CHANGELOG [3.4.0] 항목에 결함 5건
  수정 내용을 보완했다. LICENSE(Proprietary, Copyright © 2026
  Junhyun Hwang)는 로컬에 이미 있어 이번 푸시에 포함했고, README
  `## 라이선스` 섹션도 이미 있다.
- **푸시:** 스냅샷 푸시로 Aqua99-99/SideDoor main에 v3.4.0 텍스트
  파일을 올렸다. 커밋 메시지 "SideDoor v3.4.0: total dashboard redesign
  (Door language) + 5 display fixes + LICENSE (E2E 272 ALL PASS)".
  푸시 전 head b33a7633, 푸시 후 head 2bbd4e644b81db0a1bfd6556d545c516a914bcb6.
  GitHub에서 새 커밋 기준으로 README(버전 배지 v3.4.0·E2E 272·
  라이선스 섹션)와 LICENSE를 다시 읽어 확인했다.
- **남은 한계 (솔직하게):** 33장의 한계가 그대로 유지된다(문 모티프는
  단순 도형, 다크 모드 문 모티프 검증 부족, 플라이아웃 2차로 미룸,
  타임랩스 "패치 적용" 주석선은 대리 기준, 사고 카드 판결 스트립은
  기대 판정, 클라우드 합성 로그, 워드리스트 열거, LLM 실제 키 미검증,
  Docker 발표 환경 확인 필요, SMTP 실제 발송 미검증). PNG 13장은
  웹 업로드 완료 전까지 GitHub README의 스크린샷이 v2 이전 화면을
  보여줄 수 있다.

## 35장. 모션 그래픽 v3.5.0 + 13장 재촬영 + 데모 영상 (2026-12-13, 15:44 KST 사이클)

- **배경:** 33~34장에서 "문(Door) 언어" 정적 디자인(v3.4.0)이 끝났고,
  상용 프로그램들의 모션 그래픽 느낌을 달라는 요청이 왔다. 선행 보고서
  2개(`research_notes/sidedoor-motion-20261213/motion-research.md` 상용
  대시보드 모션 패턴·토큰, `dashboard-audit.md` DOM 구조·삽입 지점
  M1~M20·규칙 8줄)를 먼저 읽고 설계했다. 결론은 "적게·빠르게·의미
  있게"다. 배경 앰비언트 모션은 넣지 않았고, 스켈레톤은 P1으로 미뤘다.
- **모션 언어 (8개 패턴, 모두 `app/static/index.html`만 변경):**
  1. **판결 밴드 문 열림·닫힘 + 봉인 스탬프** — 문 잎을 `display` 토글에서
     opacity/visibility 전환으로 바꿔 스윙이 보이게 했고, 봉인 스탬프는
     250ms 팝(1.2→1). 증명서 발급 시 스탬프를 다시 트리거한다.
  2. **히어로 숫자 카운트업 900ms** — 최종값은 `textContent`로 처음부터
     DOM에 두고, 카운트업은 같은 클래스·같은 위치의 겹침 span(시각
     레이어)으로만 연출한다. 중간값이 DOM 값을 바꾸지 않는다.
  3. **라이브 스캔 펄스** — 스캔 실행 중에만 상태바에 살아 있는 점이
     2~3초 주기로 점등한다(`body.sd-scanning` 토글).
  4. **극장 6단계 패킷 흐름** — 단계 노드가 순서대로 점등되고 패킷 점이
     1→6단계를 이동한다. 기존 `setInterval(tick, 600)` 간격·순서는
     그대로 유지했다.
  5. **타임랩스 선 그려지기 + 패치 봉인** — `stroke-dashoffset`으로
     900ms 동안 선이 그려지고, "패치 적용" 지점에 봉인 표시가 뜬다.
  6. **첫 진입 스태거** — 카드당 40ms 간격, 첫 진입 1회만(`body.sd-first`
     1600ms 후 제거).
  7. **호버 마이크로인터랙션 150ms + 인가 지도 포커스 디밍** — 마우스를
     올린 경로만 남기고 나머지는 흐릿하게. SVG 그려지기 후 인라인
     스타일을 정리해 호버가 다시 먹게 했다.
  8. **뷰 전환 250ms.**
  - **토큰:** 호버 150ms, 상태 변경 200ms, 뷰 전환 250ms, 스태거
    40ms/카드, 카운트업·차트 그리기 900ms, 펄스 2~3초, 스탬프 250ms.
    transform/opacity만 사용한다.
  - **`prefers-reduced-motion`:** 켠 환경에서는 모든 모션 지속 시간을
    0.01ms로 crush하고 오버레이·패킷을 숨긴다. 최종 상태 + 텍스트
    라벨(봉인됨/열려 있음, 검증됨/취약)로 의미가 그대로 남는다.
  - **감사 규칙 8줄 준수 검증:** `innerHTML` 없음(주석 제외), `${...}`
    보간 없음, 고정 문자열(id·class·판결 문구·"검증 봉인"·색 리터럴·
    `polyline`·`createElementNS`) 변경 없음, 외부 참조·CDN 없음,
    `node --check` 통과.
- **테스트:** `./run.sh test` E2E **272개 검사 ALL PASS** (0 FAIL, 마지막
  실행 2026-12-13 06:15 UTC). `tests/test_cycle.log`에서 마지막 실행
  구간의 `] PASS` 줄을 직접 세어 272개를 확인했다. `check()` 호출은
  271곳이지만 루프 검사가 2번 실행돼 런타임 검사 수는 272개다. 따라서
  31·32장의 "272 → 271" 정정은 재계수로 번복됐다 — 272개가 실제 검사
  수이며, README·CHANGELOG·FINAL_REPORT의 272 표기는 그대로 맞다.
  `tests/test_p0_xss.py`·`tests/test_p2_engine.py`도 ALL PASS. 테스트 후
  포트 8000~8004가 비어 있는지 확인했다.
- **재촬영:** 스크린샷 13장 전부 재촬영 완료
  (`docs/screenshots/01-login.png` ~ `13-certificate.png`, 최종 실행
  2026-12-13 06:24~06:28 KST, Playwright headless 1280×800, 격리 DB,
  목업 합성 데이터만). 13장 전부 눈으로 확인했다. 재촬영 중 고친 것:
  극장은 재생 클릭 후 2600ms 대기해 카운트업 완료(11건 최종) 시점을
  찍었고, 타임랩스는 패치 모드 스캔을 타임라인 진입 전에 실행해 3개
  지점 + "패치 적용" 봉인 표시를 찍었고, 사고 재현은 판결 패널이 보이게
  스크롤했고, 인가 지도는 타임랩스 촬영 뒤 취약 모드 스캔으로 상태를
  복원해 빨간 취약 경로 3개가 다시 보이게 했다. 콘솔 401/403은 로그인
  전 인증·미승인 호출의 기존 예상 노이즈다. 남은 사소한 것: 타임랩스
  "패치 적용" 라벨이 100% 축 라벨과 살짝 겹친다(기존 결함).
- **데모 영상:** `docs/screenshots/sidedoor-motion-tour.mp4` — 18.8초,
  1280×800, H.264, 816,472바이트. Playwright 비디오 녹화 후 ffmpeg
  변환, 앞 1.0초 빈 화면 구간을 잘랐다. 순서: 대시보드 진입(스태거 +
  카운트업) → 승인 → 극장 흐름(패킷 이동·카운트업) → 타임랩스 그려지기
  + 봉인. ffprobe로 길이·해상도를 확인하고, blackdetect로 0.5초 이상
  검은 구간이 없음을 확인하고, 초당 1프레임을 뽑아 19장을 눈으로
  확인했다(끊김·검은 화면 없음). 첫 녹화본은 대시보드 진입 상태가
  패치 스캔 직후(히어로 0)라 취약 모드 스캔으로 복원한 뒤 다시 녹화했다.
  영상 속 타임랩스는 스캔 4개 지점이며 "패치 적용" 봉인은 #3 지점이다.
- **버전·문서:** 제품 버전 3.4.0 → **3.5.0**(`app/settings.py`
  APP_VERSION, `index.html`의 하드코드 버전 표기 3곳). README에
  `## 모션` 섹션 추가(패턴 표·토큰·reduced-motion 설명 + 영상
  `<video>` 임베드 시도 + "영상 파일" 링크 — GitHub README는 저장소
  안 mp4를 재생기로 보여주지 않고 다운로드 링크로 보여주므로 링크가
  실제 동작 방식이다). README 2번 섹션의 판결 밴드 문구는 이미 반영된
  것을 그대로 유지했다. README 배지·문서 표 v3.4.0 → v3.5.0,
  CHANGELOG [3.5.0] 항목 추가.
- **푸시·업로드·크론:** 이번 사이클은 로컬까지만 했다. GitHub 스냅샷
  푸시·PNG 13장 + mp4 웹 업로드·크론(`perimeterproof-daily-check`)
  재활성화는 부모 에이전트 차례다. PNG 업로드가 끝나야 README 렌더링
  확인이 된다.
- **환경 일화 (기록용):** 영상 녹화 직전 `playwright install ffmpeg`
  실행 뒤 `~/.cache/ms-playwright/`에서 추출된 Chromium 디렉터리가
  사라져 있었다(zip만 남음). 설치 명령의 승인 카드가 시간 초과로
  닫힌 것과 같은 시점이다. 다운로드는 하지 않고 남아 있던
  `chrome.zip`·`shell.zip`을 로컬에서 압축 해제해 복원했고, ffmpeg
  바이너리도 설치 완료 상태였다. 이후 녹화·재촬영은 정상 동작했다.
- **표시 참고 (기존 동작, 모션과 무관):** 사이드 네비가 뷰보다 길어
  (1280×800 기준 882px) 스크롤 시 상단 바처럼 고정되지 않는다.
  `prefers-reduced-motion: reduce`로 모션을 끈 상태에서도 동일하게
  재현돼, 모션 CSS가 원인이 아님을 프로브로 확인했다. 사고 재현
  스크린샷(11번)은 이 때문에 네비 중간이 보이는 프레임이다.
- **남은 한계 (솔직하게):** 34장의 한계가 그대로 유지된다. 스켈레톤은
  P1으로 미뤘고, 배경 앰비언트 모션은 의도적으로 넣지 않았다.

## 36장. 전금업·온투업 관리자 계정 탈취 47건·60억 원 + 기획서 v3.1 (2026-12-13, 17:56 KST 사이클)

- **테스트:** E2E 272개 ALL PASS (0 FAIL, `] PASS` 272줄 — 271개 check() 호출 + 루프 검사 1개가 2회 실행). 테스트 후 서버 종료, 8000~8004 포트 전부 비어 있음 확인.
- **신규 사고·규제 — 전금업·온투업 관리자 계정 탈취 (2026-12-13 05:00 KST 보도):** 9월 말 이후 전금업 42건·온투업 5건 총 47건 침해 신고, 이 중 8건에서 회사 자금 60억 원 무단이체 확인(줌펀드 3억3천만 원·페이허브 2억 원·이나인페이 25억 원 등, 고객 2차 피해 없음). 당국은 관리자 계정 탈취 후 오픈뱅킹으로 자금을 여러 계좌에 나눠 보낸 것을 원인으로 보고 전금·온투업 전용 보안 가이드라인 마련 예고 — 관리자 계정 이중인증 의무화, 오픈뱅킹 정산자금은 미리 등록한 계좌로만 이체, 경찰 신고 전 계좌 동결 가이드라인 정비(시행 시점 미정).
  출처: https://m.nocutnews.co.kr/news/6620658
- **반영:** 기획서 v3.1(.src + PDF v3.1 재렌더, 13쪽 A4 유지) — 부록 추가 확인분(6)으로 반영, 1장·10장 사업화 근거로 씀. 재현 시나리오는 만들지 않음(결제·이체 기능은 SideDoor 범위 밖). PP 룰셋 변경 없음(PP-01·PP-09의 관리자 계정 버전으로 이미 커버되는 패턴).
- **신규 확인 없음:** 개인정보위 AI 에이전트 가이드라인 아직 발표 없음(12-07 예고 그대로, 연내 공개 예정). AI 기본법 개정 공청회 12-18(금) 일정 변경 없음. ISMS-P 의무화 2027-07-01, 대상 기준 미정 유지. "조사관 53명·12-16 입법예고" 수치는 2차 출처 두 곳에서 같은 내용으로 언급되나 1차 출처 확인이 안 돼 확인 못 함 유지.
- **삼성증권 보상 후속:** 1인 3만 원 지원금·보이스피싱 보험 가입 지원에 2027-01 한 달 국내 주식 온라인 거래 수수료 면제 추가 확인(전자신문 12-13). 기획서 v3.1 부록 (5)에 추가.
  출처: https://www.etnews.com/20261213000001
- **GitHub 트렌드:** 변동 없음 — "검증" 중심 유지(Nuclei 33.7k★, cloudflare/security-audit-skill 85.9k★, SkillSpector 29.6k★, strix). 참고만: BitterSecurity/Decepticon(자율 레드팀 에이전트, 11.2k★, 주간 트렌딩 3위) — SideDoor는 공격자 도구 내장 금지 원칙(ARTEX와 동일)이라 도입 없음. 이번 사이클 트렌드 기반 신규 기능 없음.
  출처: https://github.com/sivolko/cybersec-oss-showcase / https://github.com/trending?since=daily
- **기획서 PDF v3.1 재렌더 완료:** 로컬 .venv Playwright Chromium. 원본 그대로는 14쪽이라 레이아웃만 조정(12쪽에 squeeze 클래스 추가 — padding-top 0.68→0.45cm, padding-bottom 0.85→0.6cm, line-height 1.21→1.16, p·h3·quote·table 여백 축소, 72px 흡수)해 13쪽 A4 맞춤, 내용 삭제 없음. 표지·12쪽·13쪽 직접 확인(잘림·겹침 없음), meta.json pages 13 유지, render_report.json 갱신. 12쪽 squeeze로 line-height 1.16까지 내려가 가독성 하한에 가까우므로 다음 개정 때는 분량 조절 우선 검토. PDF는 바이너리라 스냅샷 푸시 대상 아님.
- **푸시 보류 (승인 카드 시간 초과 2회):** 원격 head 7855c04b 변동 없음. 스냅샷 푸시(2개 경로: CHANGELOG.md·FINAL_REPORT.md, 매니페스트 hidden_files/push-manifest-20261213-1756.txt) 2회 시도 모두 승인 카드 시간 초과(09:02 UTC 요청 → 10:00 UTC, 10:00 UTC 요청 → 11:39 UTC). 동기화 기준(7855c04b) 유효성 검증 완료 — 원격 CHANGELOG.md 내용을 직접 읽어 로컬 변경 전 내용과 일치 확인, search_code로 36장 원격 부재 확인. 동기화 기록 20건 유지. 다음 사이클에서 같은 매니페스트로 재시도.
- **README 렌더링 브라우저 확인 완료 (20:40~20:41 KST):** head 7855c04b(v3.5.0) 기준 정상 — 배지 3개 표시, 13개 스크린샷 전부 렌더링(깨진 이미지 0), 모션 GIF 표시, mp4 링크 연결 확인(797KB). 렌더링 문제 없음. 단, GIF 프레임별 움직임·mp4 인라인 재생까지는 미확인(파일 존재·링크만 확인). '다되면 말해' 최종 보고 가능 상태.
- **다음 사이클 할 일:** 개인정보위 AI 에이전트 가이드라인 발표 여부 확인(연내 공개 예정). AI 기본법 개정 공청회(12-18) 결과 확인 — 계도기간 연장 여부·제도개선안 방향. Docker 실기동 검사 13건은 발표 환경에서 확인.

## 37장. 타임랩스 간헐적 실패 1건 수정 + 전금업 후속·AI 기본법·가이드라인 동향 (2026-12-13, 19:56 KST 사이클)

- **테스트:** 1차 실행 E2E 272개 중 271 PASS·1 FAIL — `타임랩스: 포인트 2개 이상 + started_at 오름차순`(points=25). 원인: `/api/history/timeline`이 `list_scans`(id DESC)를 뒤집어 started_at 오름차순을 가정했는데, 스케줄러 tick(백그라운드 스레드)의 `record_scan`과 테스트·API 스캔의 `record_scan`이 동시에 호출되면 started_at 계산 시점과 INSERT 순서가 어긋나 id 순서와 started_at 순서가 뒤집힌다. 간헐적 경합이라 이전 사이클까지 23개 포인트에서 통과하다 25개 포인트에서 처음 실패했다. 수정: `app/main.py` `api_history_timeline`에서 포인트를 `(started_at, scan_id)` 기준으로 명시 정렬 — 계약("started_at 오름차순")을 엔드포인트가 직접 보장하게 했다. 수정 후 2회 연속 실행 모두 E2E 272개 ALL PASS(0 FAIL, `] PASS` 272줄). 테스트 후 서버 종료, 8000~8004 포트 전부 비어 있음 확인(1차 실행 후 8001 잔류가 있어 `./stop.sh`로 정리).
- **전금업·온투업 후속 (12-10 간담회·12-11 보도):** 신고 업체가 11-05 발표 당시 14개사에서 40개사로 한 달 새 약 3배 증가. 당국 대응 구체화 — 전금·온투업 전용 보안 가이드라인 이달 중 마련(관리자 계정 이중인증 의무화, 일반 계정은 사전 등록 IP로만 접속, 정산자금은 사전 등록 계좌로만 이체), 금융보안원 '원스톱 AI 방어서비스' 도입(외부접점 상시 탐색·조치 방안 제공) + AI 기반 공동 보안관제 지원(이달~2027년 1분기 추진), 취약 업체 대상 24시간 무상 보안관제, 금융회사 52곳이 자체 탐지 위협을 공유하는 통합관제시스템(FIRST) 고도화 이달부터 시범 운영. 금융회사 10곳 AI 보안 테스트에서는 취약점 후보 901건 중 458건이 실제 취약점으로 확인됐다.
  출처: https://www.yna.co.kr/amp/view/AKR20261210120051002 / https://mobile.newsis.com/view_amp.html?ar_id=NISX20261210_0003904282 / https://www.thepublic.kr/news/articleViewAmp.html?idxno=331015
- **반영:** 기획서 반영 보류 — 36장에서 이미 기록한 같은 사고의 후속 수치·대응책 구체화분으로, 결론·PP 룰셋·재현 시나리오를 바꾸지 않는다. 다음 실질 개정(v3.2) 때 부록 (6)에 일괄 반영한다. 12쪽 squeeze가 가독성 하한(36장 참조)이라 분량 조절과 함께 개정한다. PP 룰셋 변경 없음.
- **AI 기본법:** 경총이 12-08 제재 유예(계도기간, 2027-01 종료 예정) 추가 연장을 정부에 건의했고, 과기정통부는 연장 가능성을 열어두되 여부·기간 미정. 제도개선 연구반 논의 결과 바탕 공청회는 이달 중하순(12-18 예정) 개최, AI 안전·신뢰 마스터플랜 초안은 이달~내년 초 공개 추진. 과태료 최대 3,000만 원, 계도기간은 사실조사·과태료 부과 유예일 뿐 고지·표시 의무 자체는 2026-01-22부터 효력 있음.
  출처: https://demoday.co.kr/startup/7357 / https://m.etnews.com/20261208000264 / https://www.mk.co.kr/news/it/12228035
- **개인정보위 AI 에이전트 가이드라인:** 아직 발표 없음(12-07 예고 그대로, 이달 중·연내 공개 예정). 가이드라인은 AI 에이전트가 지시 이행에 필요한 최소 정보에만 접근하도록 하고, 개발·제공 사업자가 개인정보처리자로서 책임을 지는 방향. 전국민 AI 비서 '모두의 AI' 12-15 개시를 앞두고 있다.
  출처: https://biz.heraldcorp.com/article/10962446 / https://www.newsis.com/view/NISX20261207_0003898871
- **GitHub 트렌드:** 변동 없음 — "검증" 중심 유지(Nuclei 33.7k★, cloudflare/security-audit-skill, SkillSpector 29.6k★, strix). 주간 트렌딩은 자율 레드팀·AI 펜테스트 계열 강세 지속(BitterSecurity/Decepticon +4,008, BaaRai/ARTEX +3,993, Infisical +2,899) — SideDoor는 공격자 도구 내장 금지 원칙이라 도입 없음. 신규 참고: msoedov/agentic_security(2.1k★, 주간 트렌딩 1위, AI 보안). 이번 사이클 트렌드 기반 신규 기능 없음.
  출처: https://github.com/sivolko/cybersec-oss-showcase / https://gitnova.dev/en/c/security / https://hotrepo.ai/topics/security?area=security-audit&page=2
- **다음 사이클 할 일:** 개인정보위 AI 에이전트 가이드라인 발표 여부 확인(연내 공개 예정). AI 기본법 개정 공청회(12-18) 결과 확인 — 계도기간 연장 여부·제도개선안 방향. Docker 실기동 검사 13건은 발표 환경에서 확인. 전금업 후속분 기획서 부록 (6) 반영은 다음 실질 개정 때 일괄.
- **푸시 완료:** 커밋 4d305dee(3개 경로: app/main.py·CHANGELOG.md·FINAL_REPORT.md — 17:56 사이클에서 보류됐던 CHANGELOG·FINAL_REPORT 변경분 포함). 동기화 기록 21건. GitHub에서 다시 읽어 확인: head 4d305dee, FINAL_REPORT 36장·37장 존재, app/main.py 정렬 수정 포함. search_code는 인덱싱 지연으로 0건이라 파일 직접 읽기로 확인.

## 38장. 사이드 네비 독립 스크롤 수정 + 금융권 51곳 집계·AI 기본법 공청회 확정 (2026-12-13, 20:56 KST 사이클)

- **테스트:** E2E 272개 ALL PASS (0 FAIL) 2회 연속 — 사이드 네비 CSS 수정 전 1회, 수정 후 1회. 테스트 후 서버 종료, 8000~8004 포트 전부 비어 있음 확인.
- **개선 — 사이드 네비 독립 스크롤 (35장 잔여 사소 결함 해소):** 네비가 1280×800 기준 882px로 뷰포트보다 길어 `position: sticky`만으로는 스크롤 시 하단 항목(감사 로그·설정·계정·버전 표기)에 닿지 않던 문제. 수정: `app/static/index.html` `.sidenav`에 `max-height: calc(100vh - 68px); overflow-y: auto; scrollbar-width: thin; overscroll-behavior: contain` 추가 — 네비가 상단 바처럼 화면에 고정된 채 내부 스크롤로 전 항목에 닿는다. 모바일(1000px 이하, 네비가 가로 래핑 행이 되는 구간)에서는 `max-height: none; overflow-y: visible`로 해제. 스크린샷 재촬영용 Playwright 스크립트를 `hidden_files/capture-screenshots.py`로 남겼다(격리 DB `/tmp/sidedoor-shot.db` 사용, 초기 비밀번호 UI 변경 처리 포함).
- **검증:** 13장 스크린샷 전부 재촬영(1280×800) 후 직접 확인 — 02-dashboard·08-theater·스크롤 증명샷을 눈으로 확인. 페이지 하단까지 스크롤한 상태에서도 네비가 화면에 고정돼 있고, 네비 내부 스크롤 끝에서 설정·계정 + `룰셋 PP-3.2 · v3.5.0` 버전 표기까지 닿는 것을 확인. 모션·Door 언어 변경 없음.
- **신규 동향 — 금융권 두 달 집계 (한국일보 12-10):** 지난 두 달여 동안 피해 금융사 최소 51곳, 개인정보 유출 700만 건 넘어설 것으로 추정. KDB(산업은행) 12-03 사고 원인은 금융당국 보고 기준 "일부 페이지의 인증 및 권한 제어 미흡" — kdb 시나리오에 이미 반영된 원인(PP-01·PP-03·PP-10)과 일치해 시나리오 변경 없음. 금감원은 IT검사국 + 타 권역 파견 인력으로 긴급 TF를 꾸려 현장점검 중, 페이코 현장점검은 12-14까지 진행 예정. 전금·온투업 자금 탈취 피해 업체로 줌펀드(3억3천만 원)·페이허브(2억 원)·이나인페이(25억 원)가 새로 이름이 확인됐으나 통로 미확인이라 시나리오로 만들지 않는다(기존 제외 기준 유지).
  출처: https://www.hankookilbo.com/news/article/A2026120915500000474 / https://www.etoday.co.kr/news/view/2658491?trc=sub_list_news
- **AI 기본법 공청회 확정:** 12-18(금) 14:00~17:00, 서울중앙우체국 포스트타워 10층 대회의실, 국가AI전략위원회 + AI 기본법 제도개선 연구반 주최. 계도기간 종료일은 2027-01-22로 보는 보도가 있으나 연장 여부·기간은 여전히 미정. 과태료 최대 3,000만 원, 고지·표시 의무 자체는 2026-01-22부터 효력 있음(계도기간은 사실조사·과태료 부과 유예일 뿐).
  출처: https://thecodit.com/blog/ai-basic-act-amendment-hearing-EN/ / https://demoday.co.kr/startup/7357
- **개인정보위 AI 에이전트 가이드라인:** 아직 발표 없음(12-07 예고 그대로, 이달 중·연내 공개 예정). '모두의 AI' 12-15 개시 예정.
- **GitHub 트렌드:** 변동 없음 — "검증" 중심 유지(cloudflare/security-audit-skill, SkillSpector, strix). 주간 트렌딩은 자율 레드팀·AI 펜테스트 계열 강세 지속(ARTEX, Decepticon, loop, shannon, RuoJi6/ARTEX). 신규 참고만: ThreatDefence/agentic-attack-detections(AI 에이전트 공격 탐지 룰 모음, Sigma/KQL/Suricata) — 탐지 룰은 SideDoor 범위(인가 검증·증적) 밖이라 도입 없음. beenuar/AiSOC(감사 가능한 AI SOC)도 방향만 참고. 이번 사이클 트렌드 기반 신규 기능 없음.
  출처: https://gitnova.dev/en/c/security
- **반영:** 기획서·PP 룰셋 변경 없음 — 51곳 집계는 이미 기록한 사고들의 합산 추정치이고, KDB 원인은 기존 시나리오와 일치하며, 공청회 확정은 일정 구체화일 뿐 결론을 바꾸지 않는다. 전금업 후속분 기획서 부록 (6) 반영은 다음 실질 개정(v3.2) 때 일괄.
- **외부 코드 리뷰 프로그램 — 이번 사이클 중에 시작됨 (푸시 보류 사유):** 외부 코드 리뷰 피드백이 코드와 대조해 대부분 사실로 확인됐고, 사용자가 전수 구현에 전권을 줬다 — (1) 이번 주: README/SALES.md 포지셔닝 정직화(목업 프로토타입 명시), PERIMETERPROOF_ → SIDEDOOR_ 환경변수 개명(하위호환 fallback), 상수 통합, (2) 방향 A: 대상 프로파일 YAML + run_checks(profile) 리팩터, (3) 방향 B: Juice Shop/crAPI/DVWA 검증, (4) 방향 C: 범위 축소(인가 + 패치 재검증) 및 인가 매트릭스·수직 권한 상승·쓰기 메소드 인가·OpenAPI/HAR 가져오기·CI·오탐 관리·단위 테스트·main.py 분할 등. 사이클 시작 시점(12:05 UTC)에는 레포에 해당 작업이 아직 없음을 확인했으나, 사이클 진행 중 12:14 UTC(21:14 KST)부터 다른 작업자가 환경변수 개명 패스를 시작해 app/settings.py·app/main.py·app/static/index.html·tests/*.py·.env.example·README.md·docs/SALES.md·docs/DOCKER.md·docs/INSTALL.md·docs/NETWORK.md·agent/llm.py·docker-compose.yml·scanner/config.py·mock_app/main.py 등을 동시 편집 중이다. 내 사이드 네비 CSS 수정(199행·535행)은 그 편집 뒤에도 그대로 남아 있음을 확인했다. 그러나 스냅샷 푸시는 보류한다 — 개명 작업이 진행 중인 트리를 푸시하면 부분 개명 상태(예: index.html은 SIDEDOOR_ 문구, 코드는 PERIMETERPROOF_ 기준)가 원격에 올라가고, 작업자의 편집과 엇갈릴 수 있다. 원격 head는 737ec593 그대로 유지, 동기화 기록 23건 유지. 내 변경분(app/static/index.html·CHANGELOG.md·FINAL_REPORT.md 38장·tests/test_cycle.log·스크린샷 13장)은 로컬에만 있으며, 개명 작업이 끝나고 다음 푸시 때 함께 올린다. 매시간 점검은 해당 프로그램이 끝날 때까지 일시 중단한다.
- **다음 사이클 할 일:** 개인정보위 AI 에이전트 가이드라인 발표 여부 확인(연내 공개 예정). AI 기본법 개정 공청회(12-18) 결과 확인 — 계도기간 연장 여부·제도개선안 방향. Docker 실기동 검사 13건은 발표 환경에서 확인. 전금업 후속분 기획서 부록 (6) 반영은 다음 실질 개정 때 일괄. 외부 코드 리뷰 프로그램 시작 여부 확인 후 매시간 점검 일시 중단 여부 판단.

## 39장. 외부 피드백 1단계 — 포지셔닝 정직화·환경변수 SIDEDOOR_ 개명·공유 상수 통합 (2026-12-13, 21:20 KST 사이클)

- **테스트:** E2E 272개 ALL PASS (0 FAIL) 2회 — 환경변수 개명 + 포지셔닝 정직화 후 1회(12:16 UTC), 공유 상수 통합 후 1회(12:18 UTC). 각 실행은 `] PASS` 272줄로 계수. 테스트 후 서버 종료, 8000~8004 포트 전부 비어 있음 확인. 제품 버전 변경 없음(3.5.0 유지).
- **① 포지셔닝 정직화:** README `## 무엇인가` 첫인상 문장을 목업 프로토타입 명시로 교체 — "사이드도어는 2026년 금융권 보조 시스템 사고 패턴을 재현한 목업 환경에서 인가 취약점 탐지 → 패치 → 재검증 → 증적의 전체 흐름을 구현한 프로토타입이다. 현재 점검 룰은 목업 대상에 맞춰져 있고, 범용 대상 프로파일은 로드맵에 있다." "운영 제품" 표현 제거. `## 검증된 숫자` 서두와 `## 6. 승인 센터`에 "목업 환경에서" 문맥을 넣어 "취약 모드 33건 → 패치 후 0건" 수치는 그대로 두되 목업 환경 결과임이 분명하게 했다. "한계 — 솔직하게"·"안전 원칙" 절은 유지. `docs/SALES.md` 맨 위에 "사업화 가설 문서" 라벨 추가(요금제 "미검증 가설" 고지는 유지). README `## 문서` 표에 SALES.md 행 추가.
- **② 환경변수 개명 PERIMETERPROOF_ → SIDEDOOR_:** `.py` 87회 + `app/static/index.html`·`docs/`(DOCKER·INSTALL·NETWORK)·`docker-compose.yml`·`.env.example`·README 일괄 변경. `.env.example` 첫 줄 "PerimeterProof 환경변수 예시" → "SideDoor 환경변수 예시". 호환 폴백: `app/settings.py`의 `_env()`·`_env_bool()`·`_env_int()`가 새 이름(`SIDEDOOR_*`)을 먼저 읽고 없으면 옛 이름(`PERIMETERPROOF_*`)을 읽는다(`_raw()` 공유 헬퍼). `app/main.py` 쿠키 Secure(L-1, 266행)와 로그인 잠금 시간(H-02, 277행)도 새 이름 우선 + 옛 이름 폴백으로 직접 읽는다. `agent/llm.py`는 `_llm_env()` 헬퍼로 같은 규칙을 적용한다. `docs/INSTALL.md` 4장의 옛 결정 문구("접두사는 호환성을 위해 `PERIMETERPROOF_*`를 유지한다")를 "접두사는 `SIDEDOOR_*`이다. 기존 `PERIMETERPROOF_*` 이름도 호환 폴백으로 계속 읽힌다"로 정정. 토큰 기본값(`perimeterproof-local`)·로그 접두사(`[perimeterproof]`)·DB 파일명(`data/perimeterproof.db`)은 환경변수 이름이 아니라 바꾸지 않았다. 폴백 검증: 옛 이름만 설정한 상태에서 `settings.ADMIN_USER`·`SESSION_TTL_HOURS`·`llm_configured()`가 옛 값을 읽고, 새 이름을 함께 설정하면 새 이름이 우선하는 것을 스니펫으로 확인. 테스트가 옛 이름을 단언하던 2곳도 정리 — `tests/test_p0_appsec.py`의 H-14 죽은 시드 게이트 검사는 옛 이름(`PERIMETERPROOF_SEED_DEMO_TARGETS`) 부재를 그대로 단언하고(개명 대상이 아님), `tests/test_p2_appsec.py`의 L-1 검사는 새 이름 배선 + 옛 이름 폴백 존재를 함께 단언한다. `FINAL_REPORT.md`·`CHANGELOG.md`의 옛 이름 언급은 역사 기록이라 그대로 유지한다(17장·32장의 당시 결정 서술 포함 — 이 장이 그 결정을 뒤집은 기록이다).
- **③ 공유 상수 통합 — `scanner/constants.py` 신설:** 토큰(`TOKEN_A`/`TOKEN_B` = token-a/token-b), SQLi 페이로드(`SQLI_PAYLOAD` = `' OR '1'='1`), PP-09 임계값(`BULK_LIMIT` = 1000, `BULK_THRESHOLD` = 20), PP-06 베이스라인(`BASELINE_QUERY`), 룰 제목(`RULE_TITLES`, PP-01~PP-11 11종)을 한 곳에 모았다. `scanner/checks.py`와 `agent/executor.py`가 양쪽에서 import한다(기존에는 각자 하드코드). 룰 제목은 `checks.py`의 `_finding()`·`_indeterminate()` 호출 지점 21곳이 `RULE_TITLES["PP-xx"]`를 참조하고, `cloud/correlate.py`의 `RULE_TITLES`와 `scanner/sarif.py`의 `RULE_TITLES`도 같은 dict를 참조한다(sarif.py는 과제 지목 외였으나 같은 중복이라 함께 통합 — 값 11종이 checks.py와 완전히 일치함을 확인). "한쪽을 바꾸면 다른 쪽도 함께 바꿔야 한다" 취지의 동기화 경고 주석(A5, checks.py 4곳·SEVERITY 주석의 RULE_TITLES 부분)을 제거했다. 심각도 가중치(`risk.WEIGHT` ↔ nuclei `SEVERITY_MAP`) 동기화 주석은 다른 동기화라 건드리지 않았다. 렌더링 값이 바뀌지 않음을 확인 — evidence 문자열은 상수 보간 후에도 기존과 동일("GET /recruiter/loans/75 as token-a", "limit=1000", "q=' OR '1'='1'")이라 E2E·P2 증거 문자열 검사가 그대로 통과한다.
- **푸시 보류 (승인 카드 시간 초과 1회):** 스냅샷 푸시(32개 경로: README·SALES·INSTALL·DOCKER·NETWORK·.env.example·docker-compose.yml·app/settings·app/main·app/scheduler·index.html·agent 3종·scanner/checks·config·constants(신규)·sarif·cloud/correlate·mock_app/main·tests 9종·test_cycle.log·CHANGELOG·FINAL_REPORT, 매니페스트 `/tmp/push-manifest-20261213-2120.txt`) 시도 — 원격 head 737ec593 확인, 경로별 동기화 기준 검증 완료(27개 경로 blob SHA 일치, 나머지 4개는 38장 추가분·로그 append만으로 확인, constants.py 원격 부재 확인). 승인 카드가 시간 초과로 닫혀 푸시는 수행되지 않았고 원격 head는 737ec593 그대로 유지, 동기화 기록 23건 유지. 지시대로 재시도하지 않는다. 다음 시도 때 같은 매니페스트로 재시도하면 된다(단, FINAL_REPORT.md 39장의 이 행이 바뀐 뒤라면 매니페스트는 그대로 두고 파일 내용만 최신으로 올라간다). README 렌더링 확인(포지셔닝 문장·버전 배지·문서 표 SALES 링크)은 푸시 후에 해야 한다.

## 40장. 외부 피드백 2단계(방향 A) — 타겟 프로파일 YAML + run_checks(profile) 리팩터 (2026-12-14)

- **배경:** 39장(1단계) 푸시는 2026-12-14에 커밋 4036b0b로 완료됐다(동기화 기록 24건). 매시간 점검은 외부 피드백 프로그램 동안 일시정지 상태이며, 이 장은 2단계(방향 A) 단일 작업 기록이다. 새 시각 기능은 추가하지 않았고 대시보드 표시는 바뀌지 않아 스크린샷 재촬영은 하지 않았다. 제품 버전 변경 없음(3.5.0 유지), 룰셋 PP-3.2 유지.
- **문제:** `scanner/checks.py`가 목업 경로(`/recruiter/loans/75` 등)·토큰(token-a)·민감 필드·SQLi 페이로드/베이스라인·업로드 경로·fetch 대상·limit/임계값·관리자/디버그 경로·비밀정보 경로를 코드에 직접 들고 있어, 목업이 아닌 대상에는 PP 룰을 그대로 쓸 수 없었다. `agent/executor.py`도 같은 값을 중복으로 들고 있었다.
- **스키마 설계 (`profiles/sidedoor-mock.yaml`, `scanner/profile.py` 신설, 설명 `docs/TARGET-PROFILE.md`):** `profile_version: 1`, `name`, `description`, `base_url`, `auth{type: header|bearer|cookie, header/scheme/cookie_name, login{path, method, body_type, body, token_path}}`, `actors[{id, role, token|credentials|login_body}]`, `resources[{id, path, owner_of, identity_fields, display_fields, sensitive_fields}]`, `mode_toggle{path, header}`(목업 패치 모드 전환, 토큰 값은 환경변수), `checks[{id: PP-01~PP-11, enabled, detail, 룰별 필드}]`(나열 순서대로 실행). PP-01~PP-11이 실제로 요구하는 값을 코드에서 전수 확인해 반영했다 — 교차 계정/소유자 매핑(PP-01 actor≠owner_of 강제, PP-02 actor=소유자+민감 필드 강제), 검색 베이스라인/페이로드/count 필드(PP-06), 업로드+목록 저장 확인 필드(PP-04), fetch 대상(PP-07, null이면 내부 메타데이터 URL, 루프백/내부 호스트 외 거부), limit/임계값(PP-09), 관리자/디버그/비밀정보 경로(PP-05/10/11), 필수 헤더(PP-08). 모르는 키·모르는 룰·없는 actor/resource 참조는 로드 시 `ProfileError`로 거부한다(조용한 무시 없음). 로그인으로 얻은 토큰은 evidence에 적지 않고 행위자 id만 적는다.
- **리팩터:** `run_checks(profile)` 시그니처로 변경. 프로파일이 없을 때의 기본 동작은 명시적으로 설계했다 — `None`이면 기본 프로파일(`SIDEDOOR_PROFILE`, 기본 `sidedoor-mock`), 문자열 URL이면 기본 프로파일에 주소만 교체(기존 `run_checks(base_url)` 호출 호환), 이름/경로/dict도 받는다(`resolve_profile`). 목업 하드코드는 checks.py·executor.py·verify.py에서 제거했고 `scanner/constants.py`에는 룰 제목만 남겼다. 호출부 전부 새 구조로 수정: `scanner/multisystem.py`(시스템마다 프로파일 주소 교체), `scanner/verify.py`(PP-01 경로/토큰·모드 토글을 프로파일에서), `scanner/verifier.py`·`scanner/incidents.py`(재점검/재현도 같은 프로파일, 테스트용 runner 주입 계약 유지), `scanner/certificate.py`, `agent/executor.py`(probe 경로/토큰/페이로드/임계값을 프로파일에서), `app/main.py`·`app/routers_core.py`(스캔·에이전트 계획·사고 재현·증명서 API에 선택적 `profile` 이름 지정 추가, 모르는 이름 400). `app/settings.py`에 `SIDEDOOR_PROFILE` 추가, `.env.example` 동기화.
- **동작 동등성:** 목업 프로파일 findings의 evidence/detail 문자열은 기존과 동일하게 유지했다(PP-01 evidence `GET /recruiter/loans/75 as token-a -> HTTP 200 (고객 데이터 확인)` 등). E2E 기대값(33건 단언 등)은 `tests/test_e2e.py`의 프로파일별 `PROFILE_EXPECTATIONS["sidedoor-mock"]`(룰 11종·시스템당 취약 11건·시스템 3개·합계 33건)로 분리해 목업 프로파일 기대값이 명시되게 했다. 프로파일 검사 8건 신규(로드, run_checks(profile) 동등성, checks 부분집합, auth 3종 헤더, 로그인 바디/token_path, 잘못된 프로파일 거부, API profile 지정 스캔, 알 수 없는 프로파일 400).
- **테스트:** `./run.sh test` E2E **280개 검사 ALL PASS** 2회 연속 (각 0 FAIL, `] PASS` 280줄 — 기존 272개 + 프로파일 신규 8건; check() 호출 279곳 + 루프 검사 1개가 2회 실행). 관련 단위 테스트도 통과: `test_p2_core` 60개, `test_pp11` 32개, `test_p0_engine` 88개 ALL PASS. 테스트 후 서버 종료, 8000~8004 포트 전부 비어 있음 확인. README 배지·수치 표·실행 주석을 272개 → 280개로, 마지막 실행일을 2026-12-14로 동기화했다.
- **한계 (솔직하게, 기존 문구 유지):** 프로파일이 생겼다고 범용 스캐너가 된 것은 아니다. 룰의 의미 구조(교차 계정 2개, 소유자 매핑이 있는 자원, count를 돌려주는 검색/목록, 업로드+목록 확인, fetch 파라미터 등)에 맞는 대상만 프로파일로 표현할 수 있고, 실제 앱(Juice Shop·crAPI·DVWA) 검증은 방향 B로 아직 하지 않았다. 발견(워드리스트 열거, DNS/CT 로그 미연동)·인가 지도·조치 가이드는 아직 목업 표면 기준이다. 클라우드 상관은 합성 로그 기준, LLM 경로는 실제 키 미테스트, Docker 실기동은 발표 환경 확인 필요, 패치 모드 전환·증명서는 목업 전용 machinery다. 대상은 로컬 목업만으로 강제되며 실금융망·제3자 시스템 스캔은 프로파일로도 할 수 없다.
- **푸시:** 이 장을 포함한 변경 텍스트 파일 전수를 스냅샷으로 푸시한다(바이너리·스크린샷·기획서 PDF 제외). 푸시 전 원격 head는 4036b0b로 확인했다. 커밋 SHA와 GitHub 재읽기 확인 결과는 작업 보고에 기록한다(이 장 자체가 푸시 대상이라 자기 커밋 SHA는 여기에 적을 수 없다).

## 41장. 외부 피드백 3단계(방향 B) — Juice Shop 프로파일 + 픽스처 검증 (2026-12-15)

- **배경:** 40장(2단계, 방향 A)의 푸시는 승인 카드 만료로 보류됐고 원격 head는 4036b0b 그대로다. 푸시 대기가 로컬 작업을 막지 않도록, 3단계(방향 B)를 로컬에서만 진행하고 2단계와 합친 pending publish로 준비했다. 매시간 점검 크론은 프로그램 종료까지 일시정지 유지. 새 시각 기능 없음, 대시보드 표시 변경 없음(스크린샷 재촬영 없음), 제품 버전 변경 없음(3.5.0 유지), 룰셋 PP-3.2 유지.
- **실물 실행 시도와 실패 (정직하게):** Juice Shop 실물을 띄우려 했으나 이 환경에는 Docker/podman이 없고, PHP/MySQL도 없어 DVWA도 불가하며, Juice Shop 소스 `git clone`은 egress 제한으로 HTTP 403이 났고, npm 레지스트리에도 Juice Shop이 게시돼 있지 않다. crAPI는 다중 서비스라 Docker 없이는 불가하다. 따라서 **외부 앱 실물 실증은 아직 하지 못했다.** 이 장의 검증은 아래 픽스처 검증으로만 인용한다.
- **프로파일 (`profiles/juice-shop.yaml` 신설):** Juice Shop 공개 API 표면 기준. 인증은 로그인 JWT(`POST /rest/user/login`, `token_path: authentication.token`, bearer), 계정은 기본 시드 데모 계정(공개 값, 로컬 격리 전용). 활성 7종 — PP-01 관리자 장바구니 IDOR(`/rest/basket/1`), PP-02 자기 사용자 레코드 민감 필드(`/api/Users/2`), PP-03 무인증 조회(401 기대, 음성 대조), PP-05 `/ftp` 노출, PP-06 제품 검색 SQLi, PP-08 보안 헤더, PP-09 전체 사용자 목록 대량 조회. 비활성 4종은 이유를 프로파일에 명시 — PP-04(업로드 구조 상이), PP-07(fetch 표면 없음), PP-10(SPA 라우트 200 오탐), PP-11(번들 절단 왜곡 우려). 억지로 켜서 오탐을 만들지 않았다.
- **엔진 일반화 2건 (`scanner/profile.py`·`scanner/checks.py`):** 목업 전용 가정이 두 곳 남아 있었다. (1) `resources[].data_path` — PP-01/02가 최상위 JSON만 보던 것을 `{data: {...}}` 래퍼 안쪽을 볼 수 있게 했다. (2) `checks[].count_path` — PP-06/09가 최상위 `count` 정수만 보던 것을 목록 응답(`{data: [...]}`) 길이로 건수를 셀 수 있게 했다. 둘 다 선택 필드라 목업 프로파일 findings(evidence 문자열 포함)는 변하지 않았고, 잘못된 점 표기 경로(`../etc` 등)는 스키마 검증에서 `ProfileError`로 거부한다.
- **픽스처 검증 (`tests/test_external_profile.py` 신설, 8개 검사 ALL PASS):** Juice Shop API 형태를 재현한 로컬 픽스처 서버(127.0.0.1 임시 포트)에 `run_checks(load_profile("juice-shop"))`를 실제로 실행했다. 취약 모드: PP-01·02·05·06·08·09 취약, PP-03 양호(인증 자체는 동작). 패치 모드(소유자 검사·민감 필드 필터·파라미터화 검색·페이지 상한·보안 헤더): 활성 7종 전부 양호로 판정이 뒤집혔다. 로그인 토큰 값이 evidence에 남지 않는 것, PP-06이 목록 길이(30 > baseline 0)로 판정하는 것도 검사했다. 픽스처는 우리가 만든 재현이라 실물 응답과 다르면 판정도 달라질 수 있다 — 상세와 Docker 환경 실물 검증 절차는 `docs/EXTERNAL-VALIDATION.md`.
- **테스트:** E2E에 외부 프로파일 검사 3건(로드·활성/비활성 구분, bearer/data_path/count_path, 잘못된 data_path 거부)을 추가해 **283개 검사 ALL PASS** 2회 연속(각 0 FAIL, `] PASS` 283줄). 중간 1회 실행에서 예약 수동 실행이 자동 실행 워커 잠금과 경합해 `skipped`로 돌아와 282 PASS·1 FAIL이 났고, 설계된 `skipped` 응답 시 최대 30초 재시도하도록 테스트를 고친 뒤 2회 연속 통과했다. 단위 테스트: `test_external_profile` 8개, `test_p2_core` 60개, `test_pp11` 32개, `test_p0_engine` 88개 ALL PASS. 테스트 후 8000~8004 포트 전부 비어 있음 확인. README 배지·수치 표·실행 주석을 280개 → 283개로, 마지막 실행일을 2026-12-15로 동기화했다.
- **문서 동기화:** README(무엇인가·한계·문서 표), `docs/TARGET-PROFILE.md`(data_path/count_path 스키마, 한계 문구), `docs/EXTERNAL-VALIDATION.md` 신설(결론·매핑 표·실물 절차), CHANGELOG [Unreleased]에 3단계 항목 추가. 목업 프로토타입 포지셔닝 유지, "운영 제품" 표현 없음.
- **한계 (솔직하게):** Juice Shop 실물 검증 미완료(위 사유), crAPI·DVWA 프로파일 없음, 발견·인가 지도·조치 가이드는 아직 목업 표면 기준, 패치 재검증·증명서는 목업 전용 machinery라 외부 앱에서는 탐지 판정까지만 검증했다. 대상은 로컬 격리만으로 강제되며 실금융망·제3자 시스템 스캔은 프로파일로도 할 수 없다.
- **푸시:** 하지 않았다. 2단계(20개 파일)와 3단계 변경을 합친 pending publish 매니페스트를 준비해 뒀고, 승인 카드 한 번으로 함께 올라간다. 원격 head는 4036b0b, 동기화 기록 24건 유지.
