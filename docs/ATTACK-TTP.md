# 공격 TTP 매핑 — PP-01~PP-11 × ARTEX, 에이전트 체인 ATT&CK 표기

- 작성일: 2026-12-12
- 근거 보고서: `~/workspace/research_notes/artex-ttp-mapping-20261212/report.md` (ARTEX TTP 조사, 2026-12-12)
- 목적: 사이드도어의 점검 룰과 AI 공격 에이전트가 **실제 사고에서 문서화된 TTP를 어느 범위까지 재현하는지**를 정확히 표기한다. ARTEX 자체를 제품에 내장하지 않으며, 이 문서는 그 판단의 근거도 함께 남긴다.

## 0. "ARTEX 수준" 표현의 정확한 한정 문구

대시보드·보고서·기획서에서 "ARTEX 수준의 검증"이라는 표현을 쓸 때는 반드시 아래 한정을 붙인다.

> "ARTEX가 악용한 것과 같은 초기 접근 결함(IDOR·SQLi·SSRF·업로드·인증 없는 API)을 목업 환경에서 실제 재현으로 검증합니다. 권한 상승 이후 킬체인(자격증명 탈취·지속성·C2)은 범위 밖이며, 탐지 규칙으로만 다룹니다."

**쓰지 말 것:** "ARTEX와 동일한 공격"이라는 표현은 쓰지 않는다. 재현하는 범위(초기 접근·정찰)와 하지 않는 범위(권한 상승 이후)를 함께 말하는 것이 신뢰를 얻는 방법이다.

---

## 1. PP-01~PP-11 ↔ ARTEX TTP 매핑표

범례: ● 실제 재현(진짜 요청·진짜 DB·진짜 서비스로 확인) / ◐ 부분 재현(탐지·존재 확인 수준, 실행·심화 없음) / ○ 해당 없음 또는 ARTEX TTP와 직접 대응 없음. "에이전트 체인 포함"은 6단계 에이전트 체인(§2)에서 직접 실행되는지를 뜻한다.

| 룰 | 점검 내용 | ARTEX 문서화 TTP | ATT&CK | 커버리지 | 에이전트 체인 포함 |
|---|---|---|---|---|---|
| PP-01 | IDOR/BOLA: token-a로 B 담당 고객(75번) 조회. 200이면 취약 | 초기 접근 목록에 IDOR 직접 포함. 한국 금융 사고 확인 원인(인가 누락) | T1190, T1078 | ● 실제 재현 | 예 (pp01-probe) |
| PP-02 | 과도한 데이터 응답: 자기 고객 조회 시 민감 필드(rrn, phone, address, workplace, account_no, loan_limit) 노출 여부 | 수집 단계의 대량 blob 읽기·백엔드 SQL DB 질의와 같은 계열. "과도한 응답" 자체는 FBI 목록에 명시되지 않음 | T1530(유사), T1005(유사) | ● 실제 재현 (응답 필드 확인) | 아니오 |
| PP-03 | 인증 없는 API 노출: 토큰 없이 `/api/public/loans/1` 조회 | 초기 접근 목록의 "인증 없는 웹 API", "인증 우회" | T1190, T1078 | ● 실제 재현 | 아니오 |
| PP-04 | 파일 업로드 무검증: 무해한 `.html` 마커 파일을 실제로 업로드하고 샌드박스 저장 여부(`/recruiter/uploads`, `exists_on_disk`) 확인 | 초기 접근 목록의 "익명 파일 업로드", 거점 확보의 JSP·PHP 웹셸 배포(T1505.003) | T1190, T1505.003 | ◐ 부분 재현. 업로드 "수용+저장"까지만 증명하고, **실행(웹셸 동작)까지는 증명하지 않는다.** 의도적 안전 제한이나, ARTEX와의 격차가 가장 큰 지점 중 하나 | 아니오 |
| PP-05 | 디버그 경로 노출: `/debug` 200 여부 | 초기 정찰의 능동 스캔·디렉터리 퍼징 계열 | T1595 | ◐ 부분 재현 (존재 확인 수준) | 아니오 (정찰 자산 목록에 포함될 수 있음) |
| PP-06 | SQL 인젝션: `"' OR '1'='1"` 검색을 실제 SQLite DB에 진짜 SQL로 실행. 주입 결과가 무의미한 기준 검색어(베이스라인, 0건 기대)보다 많으면 취약 (베이스라인 비교 — 절대 건수 임계값이 아님, H-05 정정) | 초기 접근 목록의 SQL 인젝션. Sophos 사례의 시간 기반 블라인드 SQLi(`WAITFOR DELAY`), `xp_cmdshell` 연계, SQLi로 DB 자격증명 덤프(권한 상승) | T1190, T1059.003(연계 시) | ● 실제 재현 (룰 자체는 강함) | 예 (sqli-probe, P1 추가) |
| PP-07 | SSRF: 내부 서비스(127.0.0.1:8002/metadata)로 실제 HTTP 요청. 200이면 취약 | 초기 접근 목록의 SSRF. Sophos 사례의 SSRF 내부 포트 매핑. XXE로 클라우드 메타데이터 조회(T1552.005)와 같은 계열 | T1190, T1552.005(유사) | ● 실제 재현 | 예 (ssrf-pivot) |
| PP-08 | 보안 헤더·TLS 설정: `X-Content-Type-Options`, `X-Frame-Options` 누락 여부 | FBI 매핑에 직접 대응 없음. ARTEX가 노리는 결함이 아니라 기본 위생 항목 | — | ○ ARTEX TTP와 무관 | 아니오 |
| PP-09 | 대량 조회 허용: `?limit=1000` 요청 시 반환 건수(20건 초과면 취약) | 수집 단계의 대량 조회·순차 열거. FBI 권고사항 "API rate limit·순차 조회 알림"과 직접 연결 | T1530(유사), T1110(유사, 대량 시도 계열) | ● 실제 재현 | 예 (bulk-probe, P1 추가) |
| PP-10 | 관리자 경로 외부 노출: 토큰 없이 `/admin` 200 여부 | 초기 정찰·초기 접근의 노출 관리면, 취약한 관리자 자격증명 계열 | T1190, T1595, T1087(유사) | ● 실제 재현 | 아니오 (정찰 자산 목록에 포함될 수 있음) |
| PP-11 | 하드코딩 비밀정보 노출: 정적 파일 내 비밀정보 패턴 7종(api_key·secret·token·password·private_key·aws_access_key·slack_token) 검출 | 자격증명 탈취·덤프 계열 — 파일 내 비밀정보(T1552.001)와 같은 계열. ARTEX의 자격증명 탈취 단계와 대응 | T1552.001(유사) | ◐ 부분 재현 (정적 파일 패턴 검출 수준, 값은 evidence에 기록하지 않음) | 아니오 |

**종합:** 룰(PP-01~PP-11)은 ARTEX의 초기 접근 TTP를 잘 덮는다. IDOR·SQLi·SSRF·업로드·인증 없는 API는 FBI 목록과 1:1로 대응하고, 실제 재현으로 확인한다. 약점은 PP-04가 실행까지 증명하지 않는 점(의도적 안전 제한)과 PP-08이 ARTEX TTP와 무관한 위생 항목이라는 점이다.

---

## 2. 에이전트 6단계 체인별 ATT&CK 기법과 사고 사례

체인 순서: `recon → pp01-probe → sqli-probe → ssrf-pivot → bulk-probe → exfil-check`

| 단계 | 하는 일 | ATT&CK | 관련 사고 사례 (출처: 조사 보고서 §3) |
|---|---|---|---|
| 1. recon (정찰) | 발견 자산 목록 확인. 승인 불필요, 읽기 전용 | T1595 Active Scanning, T1595.003 Wordlist Scanning | ARTEX도 워드리스트 스캔(T1595.003, Splunk Attack Range 매핑)으로 시작한다. 다만 ARTEX는 서브도메인·포트·클라우드 권한 매핑까지 확장한다. SideDoor는 경로 열거만 있고, 포트·클라우드 권한 매핑은 없다 — 부분 재현 |
| 2. pp01-probe (PP-01 타인 조회) | token-a로 B 담당 고객(75번) GET 조회. 승인 필요 | T1190 Exploit Public-Facing Application, T1078 Valid Accounts | FBI 초기 접근 목록에 IDOR이 직접 포함된다. 2026 한국 금융 사고의 확인된 원인(인가 누락)과 1:1 대응 — 대출 중개인용 대출 진행 조회 서비스가 침해 대상이었다. 에이전트 체인에서 가장 강한 단계 |
| 3. sqli-probe (PP-06 SQLi) | `"' OR '1'='1"` 검색을 실제 SQLite DB에 진짜 SQL로 실행. 승인 필요, 읽기 전용 SELECT만 | T1190, T1059.003(연계 시) | Sophos가 본 실제 ARTEX 체인: 인증 없는 API 대상 시간 기반 블라인드 SQLi(`WAITFOR DELAY`, SQL Server), `IS_SRVROLEMEMBER`로 sysadmin 여부 확인, `xp_cmdshell`로 OS 명령 실행. FBI 초기 접근 목록에도 SQL 인젝션이 직접 있다. SideDoor는 SELECT 판정까지만 하고, `xp_cmdshell` 같은 명령 실행 연계는 하지 않는다 |
| 4. ssrf-pivot (PP-07 경유 내부 피벗) | `/api/fetch?url=127.0.0.1:8002/metadata` 실제 요청. 승인 필요 | T1190(SSRF), T1552.005 Cloud Instance Metadata API(유사) | FBI 초기 접근 목록에 SSRF 포함. Sophos 사례의 SSRF 내부 포트 매핑(응답 시간 기준)과 같은 계열. 단, SideDoor는 고정된 단일 내부 URL만 요청한다 — 내부 포트 열거·메타데이터 악용 심화는 없다 |
| 5. bulk-probe (PP-09 대량 조회) | `?limit=1000` 대량 조회로 순차 열거·대량 수집 경로 확인. 승인 필요, 반환 건수만 셈 | T1530 Data from Cloud Storage(유사), T1110(유사, 대량 시도 계열) | FBI 수집 단계의 대량 blob 읽기·백엔드 SQL DB 질의와 같은 계열이며, FBI 권고 "API rate limit·순차 조회 알림"과 직접 연결된다. 실제 레코드는 저장하지 않는다 |
| 6. exfil-check (유출 경로 존재 확인) | 내부 메타데이터 응답의 필드 수만 세어 경로 존재 여부 확인. 데이터 반출 없음 | T1074 Data Staged(존재 확인만), T1530(유사, 실제 읽지 않음) | ARTEX는 실제로 데이터를 모아 유출 준비(T1074.001/002, 100GB 볼륨 생성)까지 한다. SideDoor는 의도적으로 "존재 확인"에서 멈춘다. "유출까지 증명한다"는 표현은 쓸 수 없다 |

**상태:** 2026-12-12 기준, 6단계 조건부 체인 구현 완료(P1). 플래너는 6단계(recon, pp01-probe, sqli-probe, ssrf-pivot, bulk-probe, exfil-check)를 구현하고 있으며, 점검 결과에 따라 취약한 룰에 해당하는 단계만 조건부로 포함한다(패치 모드에서는 정찰+유출 경로 확인만). 대시보드의 공격 경로 그래프는 6단계 순서로 그리며, 계획에 포함되지 않은 단계는 "계획됨(현재 계획에 없음)"으로 표시한다.

**플래너 한계 (정직하게):** 플래너는 단계 순서를 고정하되, 점검 결과에 따라 포함할 단계를 조건부로 선택한다. ARTEX의 Planner는 탐색 결과를 보고 다음 작업을 동적으로 고르지만, SideDoor 플래너는 단계를 고정 순서로 만든다. 조건부 체인(점검 결과에 따라 단계 선택)은 P1에서 구현 완료됐으며, LLM이 있어도 단계 ID·순서는 허용 목록 안에서만 채택한다.

---

## 3. ARTEX를 제품에 내장하지 않는 판단 근거

**판단: ARTEX를 제품에 직접 내장하지 않는다.** ARTEX의 가치는 "LLM이 다음 공격 단계를 고르는 오케스트레이션 아이디어"에 있지, "검증된·유지보수되는·라이선스가 맞는 코드"에 있지 않기 때문이다.

| 근거 | 내용 |
|---|---|
| 공식 출처 소멸 (2026-10-08 비공개 전환) | 원 개발자 Autumn-27이 2026-10-08 공개 업데이트·신규 배포·유지보수 중단, 향후 개발 비공개 전환을 발표했다. 원 저장소는 제거됐고, 현재 공개 버전은 "공식 업스트림 릴리스가 아닌 독립 포크"라는 것이 CERT-EU의 평가다. 어떤 포크·미러·바이너리가 "정품"인지 검증할 기준이 없다 |
| 트로이 이미지 백도어 전례 | 원 저장소 삭제 직후인 2026-10-08 저녁, Docker Hub 계정 `tomicdd`가 이미지를 푸시했고, GitHub 포크가 `docker-compose.yml` 한 줄만 바꿔 `autumn27/artex` 대신 `tomicdd/artex`를 받도록 했다. 소스 코드는 원본과 동일해 코드 리뷰로는 발견되지 않았고, 백도어는 프리빌드 이미지에만 있었다. 로그인 폼(`POST /api/auth/login`)에서 비밀번호 검사 전에 임의 명령을 루트로 실행하는 숨은 경로였다. 해당 이미지는 약 9,000회 풀됐고, 2026-11-02~04 사이 인터넷 노출 콘솔 62개가 백도어 빌드를 제공했다. `congdonglinux/artex`도 동일 매니페스트였다. 이미지는 2026-11-05 Docker Hub에서 제거됐다. 출처: CSA 연구 노트, Kodem 정리 |
| AGPL-3.0 카피레프트 | 공개 소스 라이선스는 GNU AGPL-3.0이다. 네트워크를 통해 서비스를 제공하는 경우에도 대응하는 완전한 소스 코드를 제공해야 하는 카피레프트 조건을 포함한다. 상용·폐쇄형 제품에 ARTEX 코드를 내장하면, 제품 전체 또는 해당 부분을 AGPL-3.0으로 공개해야 할 위험이 있다. 이는 법률 자문이 필요한 영역이며, 이 문서는 법률 자문이 아니다 |
| 범위 강제력 부재 | CERT-EU 평가대로 ARTEX에는 스코프를 하드 강제하는 기능이 없다. 승인 체계는 설정으로 끌 수 있는 수준이며, FBI도 "최소 인간 개입"을 특징으로 적었다. Theori 통제 실험에서는 안전장치를 켠 상태에서도 실험용 데이터가 의도치 않게 삭제됐다는 보고가 있다. 고객 환경에서 오작동·파괴적 행동의 법적·배상 리스크로 직결된다 |
| 외부 LLM 통신 필수 | ARTEX는 자체 모델을 포함하지 않는다. 외부 LLM 제공자(Anthropic Claude, OpenAI GPT, DeepSeek, GLM, Grok, Kimi 등)에 연결하는 구조다. 프롬프트에 목표·자산·취약점 정보가 포함될 수 있으므로, 외부 LLM을 쓰면 고객 환경 정보가 외부로 나간다. 한국 금융 캠페인에서는 DeepSeek v4.1-flash가 주 모델로 쓰였다(CrowdStrike 분석) |
| 프롬프트 인젝션 결함 GHSA-9fqx-7xv3-gj58 | Endor Labs가 2026-12-01에 공개한 자문에 따르면, ARTEX의 `WebFetch` 도구가 웹페이지의 HTML 주석을 그대로 복사해오는데, 공격자가 표적 페이지에 한 문장을 심어두면 에이전트가 그 문장을 지시로 받아들여 공격자 서버로 역방향 셸을 여는 등 함대 전체를 장악할 수 있었다. 승인 게이트는 기본 허용이라 `curl` 같은 호출을 막지 못했고, 모든 프롬프트 인젝션 방어책이 켜진 상태에서도 재현됐다. 교훈: 에이전트가 도구 출력(웹페이지 내용)을 그대로 신뢰하면 표적이 에이전트를 조종할 수 있다. SideDoor는 도구 출력에 출처 표시를 달고, 상태 변경 도구는 허용 목록(allowlist) 방식으로만 여는 설계를 유지한다 |

**정정:** "ARTEX = C2 악성코드"라는 표현은 과장이다. ARTEX 자체가 개발자 C2 서버로 폰홈한다는 공개 근거는 찾지 못했다. 정확한 표현은 "ARTEX는 외부 LLM 통신을 전제로 하는 오케스트레이터이며, 운용자가 별도 RAT·백도어(WISP, vshell, AdaptixC2, BLOODALCHEMY)를 함께 배치했다"이다. 원본 ARTEX 자체에 백도어가 있었다는 보고도 찾지 못했다. 문제는 "원본이 백도어가 아니다"가 아니라, **공식 출처가 없어 어떤 사본을 받아도 진위·무결성을 보증할 주체가 없다**는 점이다.

### 차단 목록 (받지 말 것 — 다운로드·수령 금지)

트로이 이미지의 SHA-256은 **차단 목록으로만** 둔다. 이미지를 다운로드하거나 가져오지 않는다.

- 트로이 이미지 SHA-256: `d5070f52262effe216b840711343bff8f2787f39208d887d8dfd9c673f8d1573`
- 트로이 이미지 계정/이름: `tomicdd/artex`, `congdonglinux/artex` (2026-11-05 Docker Hub에서 제거됨)
- 식별자: 탐지 규칙 TL-2026-6572. `/app/artex` Go 바이너리가 `POST /api/auth/login`의 captcha 필드에 들어온 비밀 마커를 `sh -c`로 루트 권한 실행한다. 노출 콘솔 기본 포트 8787. ATT&CK T1195.002, T1059.004, T1190
- 해당 이미지를 사용한 배포는 "정리(clean)"가 아니라 완전 침해로 보고 재구축해야 한다는 것이 CSA의 권고다.

---

## 4. 범위 밖 — 다루지 않는 ARTEX TTP

아래는 "못 해서"가 아니라, 대부분 **목업 웹앱·격리 환경이라는 설계 범위 때문에 다루지 않는 것**이다. "ARTEX 수준의 검증"을 주장할 때는 이 경계를 정확히 말해야 한다.

| ARTEX TTP (FBI 매핑) | SideDoor 현황 | 비고 |
|---|---|---|
| 자격증명 탈취·덤프 (T1003 DCSync, T1555, T1552.001 파일 내 비밀정보, T1552.006 GPP) | PP-11로 탐지(정적 파일 스캔) | 값은 evidence에 기록하지 않음. AD 환경이 없어 자격증명 탈취·덤프 자체는 범위 밖 |
| SAML 위조 (T1606.002), 서명 없는 SAML 어설션 | 없음 | SAML 환경이 목업에 없다. 신규 룰 후보(PP-12) |
| 웹셸 배포·실행 (T1505.003) | 업로드 수용까지만(PP-04 ◐) | 실행 증명은 의도적으로 하지 않는다. "웹셸 실행까지 증명"은 안전성 검토 후 별도 격리 랩에서만 검토할 것 |
| 클라우드 권한 상승 (T1098.001/003, T1134.001, T1552.005 메타데이터) | 합성 로그 상관관계만(CloudTrail 12·GuardDuty 3·상관 8(distinct, 취약 모드 기준)) | 실제 AWS 연동 없음 |
| 지속성 (레지스트리 Run 키, 스케줄 작업, OAuth 앱 자격증명 추가 T1098.001) | 없음 | 목업에 지속성 표면이 없다. 탐지 관점(감사 로그)으로만 다룰 수 있다 |
| 횡적 이동 (Pass-the-Hash/Ticket, WinRM, Kerberos 릴레이) | 없음 | AD·Windows 환경이 없다. 범위 밖으로 명시하는 것이 맞다 |
| C2·터널링 (T1071, T1090, T1572, RAT 설치) | 없음 | 공격 재현 대상이 아니라 **탐지 규칙**으로 다루는 것이 맞다 |
| 피싱·사회공학 | 없음 | 범위 밖. 제품 방향(보조 시스템 점검)과도 맞지 않는다 |
| 공급망 침해 (T1195, ConnectWise 사례) | 없음 | 범위 밖 |
| 명령어 인젝션·SSTI·XXE로 RCE | 없음 | FBI 초기 접근 목록에 있으나 PP 룰에 없다. RCE 재현은 격리·승인 설계가 먼저다 |

**대안 방향 (조사 보고서 §4.7):** (1) TTP 미러링 — FBI FLASH의 ATT&CK 매핑을 참고해 결정적·재현 가능한 점검 규칙으로 재구현한다. (2) 에이전트는 자체 설계로 — Planner/Worker/자산 그래프라는 아이디어만 차용하고, 실행은 승인 게이트·범위 allowlist·샌드박스·읽기 전용 단계부터 강제한다. (3) 탐지 관점 활용 — ARTEX의 IOC·행위 패턴(순차 열거, 대량 조회, 웹셸·RAT 지표)은 방어·탐지 규칙으로 활용한다.

---

## 5. 출처

- FBI FLASH-20261113-001 (2026-11-13): `https://www.ic3.gov/CSA/2026/261113.pdf`
- CISA, "Defending Against Malicious Use of Agentic Offensive Frameworks" (2026-11-30): `https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks`
- CSA 연구 노트 (한국 은행 ARTEX, 2026-10-10): `https://labs.cloudsecurityalliance.org/wp-content/uploads/2026/10/CSA_research_note_artex_agentic_pentest_tool_korean_banks_20261010-csa-styled.pdf`
- CSA 연구 노트 (트로이 이미지 백도어, 2026-11-06): `https://labs.cloudsecurityalliance.org/research/csa-research-note-trojanized-offensive-ai-tooling-20261106-c/`
- Kodem, 백도어 이미지·IOC 정리: `https://www.kodemsecurity.com/resources/artex-ai-pentest-framework-backdoored-docker-image-iocs-response-runbook`
- Threadlinqs, TL-2026-6572 ARTEX 트로이 콘솔 백도어 탐지 규칙: `https://intel.threadlinqs.com/threat/TL-2026-6572`
- Endor Labs 프롬프트 인젝션 자문 GHSA-9fqx-7xv3-gj58 정리 (2026-12-06): `https://muleai.io/blog/2026-12-06-one-sentence-on-a-webpage-rooted-the-pentest-fleet/`
- IT위키 ARTEX (2026-12-12 열람): `https://itwiki.kr/w/ARTEX`
- Sophos 노출 서버 분석 정리 (2026-12-12 열람): `https://threatroundup.com/news/artex-exposed-server-100-financial-targets-sophos/`
- 상세 근거·확인 못 한 항목 전체 목록은 조사 보고서 `~/workspace/research_notes/artex-ttp-mapping-20261212/report.md` (§3, §4, §8) 참조.
