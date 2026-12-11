# PerimeterProof MVP — 금융 외곽 공격면 점검기

2027년 영남이공대학교 사이버보안과 졸업작품 MVP.
핵심 뱅킹이 아니라 2026년에 실제로 뚫린 직원용·외주용·모집인용 보조 시스템을
자동으로 찾아 점검하고, 패치가 실제로 막는지를 격리 환경에서 증명하는 도구다.

> **안전 원칙:** 대상은 로컬 목업(`127.0.0.1`)뿐이다. 실금융망·제3자 시스템에 대한
> 스캔/공격은 코드 차원에서 거부된다. 데이터는 합성 데이터 100명뿐이며,
> 실제 개인정보를 절대 사용하지 않는다.

## 구조

```
perimeterproof/
├── README.md                 이 문서
├── requirements.txt          fastapi, uvicorn, httpx
├── run.sh / stop.sh          실행 / 종료
├── Dockerfile                Docker 격리용 (선택, 이 VM에는 Docker 없음)
├── mock_app/                 취약한 대출모집인 조회 앱 목업 (8001)
│   ├── main.py               PP-01~PP-10 전종이 심어진 API, 모드 전환
│   ├── data.py               합성 고객 100명 (실제 식별번호 형식 사용 안 함)
│   ├── db.py                 실제 SQLite DB — PP-06 진짜 SQL 실행
│   └── internal_service.py   내부 메타데이터 서비스 목업 (8002) — PP-07 진짜 fetch 대상
├── scanner/                  점검 엔진
│   ├── config.py             허용 대상 127.0.0.1/localhost 강제 (Compose 모드에서만 서비스 이름 허용)
│   ├── discovery.py          경로 열거 + Host 헤더 서브도메인 탐색
│   ├── multisystem.py        3개 시스템 전체 발견·점검·검증 (3단계)
│   ├── checks.py             PP-01~PP-10 전종 (10종, 비파괴 중심)
│   ├── risk.py               위험도 = 노출도 x 민감도 x 심각도 (기획서 6장)
│   ├── report.py             점검 형식 보고서(Markdown) 자동 생성
│   └── verify.py             패치 전후 비교 샌드박스 검증
├── cloud/                      클라우드 상관 (3단계, 합성 로그만)
│   ├── synth.py              합성 CloudTrail/GuardDuty 로그 생성
│   └── correlate.py          로그를 PP 점검 결과와 연관
├── docker-compose.yml        멀티 시스템 구성 (5개 서비스, edge/internal 분리)
├── docs/NETWORK.md           네트워크 분리 설계 문서
├── FINAL_REPORT.md           최종완료 결과보고서
├── agent/                      AI 공격 에이전트 (2단계)
│   ├── planner.py            발견+점검 결과로 4단계 공격 체인 계획 (LLM or 휴리스틱 폴백)
│   ├── executor.py           가드레일 안에서만 실행 — 승인 필요, 파괴적 행동 금지
│   └── llm.py                플러그형 LLM 백엔드 (OpenAI 호환, 환경변수로 설정)
├── app/                      대시보드 백엔드 + 프론트 (8000)
│   ├── main.py               발견/점검/검증/보고서/에이전트 API (승인 필요 동작 포함)
│   └── static/index.html     자산 지도, 위험 순위, 승인 화면, 에이전트 계획 뷰
├── tests/
│   ├── test_e2e.py           발견→점검→검증→보고서 E2E 테스트
│   └── test_cycle.log        테스트 사이클 기록
└── outputs/reports/          생성된 보고서 (latest.md)
```

## 실행 방법

```bash
cd ~/workspace/goals/graduation-project-topic-for-2027/perimeterproof
chmod +x run.sh stop.sh
./run.sh            # 로컬 모드: 목업 3개 + 내부 서비스 + 대시보드 기동 (Ctrl+C로 종료)
./run.sh compose    # Docker Compose 모드 (Docker가 없으면 로컬 멀티 모드로 대체)
./run.sh test       # E2E 테스트 1회 실행
./stop.sh           # 종료
```

- 대시보드: http://127.0.0.1:8000
- 목업 상태: http://127.0.0.1:8001/health (대출모집인), http://127.0.0.1:8003/health (ODS), http://127.0.0.1:8004/health (외주 파트너)
- 내부 서비스 상태: http://127.0.0.1:8002/health (PP-07 실제 fetch 대상)
- 첫 실행 시 `.venv`를 만들고 의존성을 설치한다 (Python 3.12 확인됨).

## 대시보드 화면

`app/static/index.html` 단일 파일(인라인 CSS/JS만, 외부 CDN 없음)로, 한국 보안엔지니어가 실무 흐름대로 쓰도록 재디자인했다. 상단 헤더에 제품명·룰셋 PP-2.0·현재 모드(취약/패치)·대상을 표시하고, 핵심 지표(발견 자산·취약 건수·검증 전후·보고서) → ① 발견 → ② 점검 → ③ 검증 → ④ 보고서 단계 카드 → 자산 지도(종류별 필터) → 위험 순위(위험도 칩·점수 바·판정) → 검증 결과 → 보고서 → AI 공격 에이전트 → 멀티 시스템 + 클라우드 순서다. 승인 체크박스는 상단에 눈에 띄게 배치했고, 승인 없이는 검증·모드 전환·에이전트 악용 단계가 실행되지 않는다(승인 없이 누르면 400 오류로 안내). 기존 API와 element id, JS 함수 구조는 그대로라 E2E 테스트가 그대로 통과한다.

## 테스트

```bash
./run.sh test
# 또는
.venv/bin/python tests/test_e2e.py
```

기대 결과: 3개 시스템 전체 발견 자산 63개(시스템당 21개), 취약 모드에서
시스템당 PP-01~PP-10 전종 10건씩 총 30건 검출, 전체 검증에서 패치 후
30건 → 0건, 보고서 `latest.md` 생성(클라우드 상관 섹션 포함),
외부 호스트(`https://example.com`) 발견 요청 400 거부, E2E 49개 검사 전부 통과.
진짜 재현 확인: PP-06은 실제 SQLite에 진짜 SQL 주입으로 100건 반환,
PP-07은 내부 서비스(8002)로 실제 요청을 보내 응답 본문을 수신,
PP-04는 업로드 파일이 샌드박스 디스크에 실제로 저장됐다가 점검 후 삭제됨.
에이전트 확인: 계획 4단계 생성(휴리스틱 폴백 명시), 승인 없으면 악용 단계
3개 blocked, 승인 후 4단계 전부 실행되고 유출 확인은 데이터 반출 없음.
클라우드 확인: 합성 CloudTrail 12건·GuardDuty 3건에서 상관 11건 도출.
로그는 `tests/test_cycle.log`.

## 멀티 시스템 + 클라우드 (3단계)

- 3개 시스템: 대출모집인(8001), ODS 직원 포털(8003), 외주 파트너 포털(8004).
  같은 목업 이미지를 별도 프로세스·별도 SQLite DB로 띄운다.
- `docker-compose.yml`: 서비스 5개(dashboard, recruiter, ods, partner, internal),
  네트워크 2개(edge/internal). 대시보드는 internal 네트워크에 없어 내부
  서비스에 직접 닿지 못하고, 목업의 `/api/fetch`로만 닿는다. 호스트 게시
  포트는 전부 127.0.0.1 전용이다. 네트워크 설계는 `docs/NETWORK.md` 참고.
  이 VM에는 Docker가 없어 compose 파일은 E2E 테스트에서 PyYAML로 문법을
  검증하고, `./run.sh`는 로컬 멀티 모드로 같은 구성을 띄운다.
- 클라우드 상관: `cloud/synth.py`가 합성 CloudTrail 이벤트 12건과
  GuardDuty 형식 finding 3건을 만들고, `cloud/correlate.py`가 이를 PP
  점검 결과와 연관짓는다 (예: 외부 IP GetObject → PP-03, GuardDuty
  자격정보 유출 징후 → PP-07/PP-01). 실제 AWS 계정·실제 로그는 쓰지 않는다.
  대시보드 ⑦⑧⑨⑩ 버튼 또는 API(`/api/discover-all`, `/api/scan-all`,
  `/api/verify-all`, `/api/cloud`)로 쓴다. 전체 검증은 승인(`approved=true`)이 필요하다.

## AI 공격 에이전트 (2단계)

대시보드 ⑤⑥ 버튼 또는 API로 쓴다.

```bash
curl -X POST http://127.0.0.1:8000/api/agent/plan -H 'Content-Type: application/json' \
  -d '{"base_url": "http://127.0.0.1:8001"}'
curl -X POST http://127.0.0.1:8000/api/agent/run -H 'Content-Type: application/json' \
  -d '{"approved": true}'
```

- 계획 체인: 정찰 → PP-01 타인 조회 → PP-07 경유 내부 피벗 → 유출 경로 확인.
- 악용 단계는 사람 승인(`approved=true`)이 없으면 실행하지 않고 blocked로 기록한다.
- 대상은 127.0.0.1/localhost로 강제되고, 파괴적 행동은 허용 목록에 없어 항상 거부된다.
- 유출 확인 단계는 데이터 반출을 하지 않는다. 내부 메타데이터 응답의 필드 수만 센다.
- LLM 연결 (선택): OpenAI 호환 API를 쓴다. 키는 코드에 넣지 않고 환경변수로만 지정한다.

```bash
export PERIMETERPROOF_LLM_BASE_URL="https://api.openai.com/v1"
export PERIMETERPROOF_LLM_API_KEY="..."   # 본인 키만, 코드·Git에 넣지 말 것
export PERIMETERPROOF_LLM_MODEL="gpt-4o-mini"
```

미설정 시 결정적 휴리스틱 플래너로 동작하며, 계획에 `heuristic-fallback`이라고 표시된다.

## 데모 5분 흐름 (기획서 7장)

| 시간 | 행동 | 보여줄 증거 |
|---|---|---|
| 0:00 | 대시보드에서 ① 발견 실행 | 숨겨둔 서브도메인·API 21개가 자산 지도에 나타남 |
| 1:00 | ② 점검 실행 | PP-01, PP-02, PP-04, PP-06, PP-07, PP-09 고위험 발견 (전종 10건) |
| 2:00 | 승인 체크 후 ③ 패치 전후 검증 | 패치 전: 타인 조회 200, 주입 검색 100건, 내부 fetch 200으로 뚫림 |
| 3:30 | 같은 화면에서 패치 후 결과 확인 | 패치 후: 403 차단, 주입 검색 0건, 내부 fetch 400 차단, 업로드 415 거부, 감사 로그 기록 |
| 4:30 | ④ 보고서 생성 | 점검 형식 보고서 초안 완성 |

## 점검 룰셋 (최종 10종 — 기획서 6장 전종)

| ID | 항목 | 판정 |
|---|---|---|
| PP-01 | IDOR/BOLA 타인 조회 | A 계정으로 B 담당 고객 조회 시 200이면 취약, 403이면 양호 |
| PP-02 | 과도한 데이터 응답 | 화면 표시 필드 외 민감 필드 노출 시 취약 |
| PP-03 | 인증 없는 API 노출 | 토큰 없이 200이면 취약, 401이면 양호 |
| PP-04 | 파일 업로드 무검증 | 무해한 마커 `.html` 업로드를 샌드박스에 실제 저장하면 취약, 415로 거부하면 양호 (실행 금지, 점검 후 삭제) |
| PP-05 | 디버그 경로 노출 | 200이면 취약, 404면 양호 |
| PP-06 | SQL 인젝션 입력 검증 누락 | `' OR '1'='1` 검색에 실제 SQLite에서 전체 100건이 나오면 취약, 파라미터 바인딩 0건이면 양호 |
| PP-07 | SSRF 가능 파라미터 | 내부 서비스(8002)로 실제 fetch가 200이면 취약, 400으로 차단하면 양호 (루프백만 요청 가능) |
| PP-08 | 보안 헤더 누락 | 헤더 누락 시 취약(낮음) |
| PP-09 | 대량 조회 허용 | limit=1000 요청에 20건 초과 반환 시 취약 |
| PP-10 | 관리자 경로 외부 노출 | 토큰 없이 200이면 취약, 401이면 양호 |

위험도 산정식: `노출도 x 데이터 민감도 x 심각도 가중치 x 30` → 0~100점,
심각 90-100 / 높음 70-89 / 보통 40-69 / 낮음 0-39.

## 격리 방식

이 VM에는 Docker가 없어서 로컬 격리로 구현했다.
- 두 서버 모두 `127.0.0.1`에만 바인딩한다.
- 스캐너는 `config.validate_base_url`로 127.0.0.1/localhost 외 대상을 거부한다.
- 검증은 정해진 플레이북(PP-01 재공격) 범위 안에서만, 로컬 전용 토큰으로 모드를 바꾼다.
- 발표 환경에서 완전 분리가 필요하면 `Dockerfile`을 사용한다.

## 아직 안 되는 것 / 한계

- 발견은 워드리스트 기반 열거다. 실제 DNS/CT 로그 연동은 미구현.
- PP-04/06/07은 1단계 확장으로 진짜 재현이 됐다 (실제 SQLite SQL,
  실제 샌드박스 저장, 실제 내부 서비스 요청). 단, 업로드 파일은
  샌드박스 임시 디렉토리에만 저장하고 실행하지 않으며, fetch 대상은
  루프백으로만 제한한다.
- 클라우드 상관은 합성 로그 기준이다. 실제 AWS 계정·실제 CloudTrail/
  GuardDuty 로그 연동은 아니다.
- Docker Compose는 파일로 구성돼 있고 문법 검증이 되지만, 이 VM에는
  Docker가 없어 실제 컨테이너 기동 검증은 발표 환경에서 해야 한다.
  로컬 모드로는 전체 테스트가 돌아간다.
- Celery/Redis 작업 큐는 미구현.
- 대시보드는 단일 사용자 로컬용이다. 다중 사용자·로그인 기능은 없다.
- `.venv/`는 약 59MB이며 `.gitignore`로 제외된다. 제출 시 코드만 가져가면 된다.

최종완료 결과보고서는 [FINAL_REPORT.md](FINAL_REPORT.md)를 참고한다.

## 한 문장 요약 (발표·면접용)

> 핵심 뱅킹이 아니라, 2026년에 실제로 뚫린 직원용 보조 시스템을 자동으로 찾아서
> AI 공격으로 검증하고 패치까지 증명하는 도구입니다.
