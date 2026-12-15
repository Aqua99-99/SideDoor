# 변경 기록 (Changelog)

사이드도어(SideDoor) — 보조 시스템 인가 검증 · 패치 재검증 · 증적 플랫폼의 변경 기록이다.
형식은 [Keep a Changelog](https://keepachangelog.com/ko/1.1.0/)를 따르고,
버전은 [유의적 버전](https://semver.org/lang/ko/)을 쓴다.

> **버전 표기가 두 가지다.** 제품 버전(`3.x`)과 점검 룰셋 버전(`PP-x.y`)은 별개다.
> 제품 버전은 v3.0부터 부여했다. 그 이전 단계는 룰셋 버전과 단계명으로 표기한다.
> 날짜와 검사 수는 `FINAL_REPORT.md`와 `tests/test_cycle.log`에 기록된 것만 쓴다.
> 두 기록이 어긋나는 곳은 각주로 적었다.

## [Unreleased]

외부 피드백 3단계(방향 B) — Juice Shop 프로파일 + 픽스처 검증. `profiles/juice-shop.yaml` 신설(로그인 JWT bearer + `authentication.token`, 장바구니 IDOR PP-01, 사용자 레코드 과도한 데이터 PP-02, 무인증 PP-03, `/ftp` PP-05, 제품 검색 SQLi PP-06, 보안 헤더 PP-08, 전체 사용자 목록 PP-09 활성 7종; 의미 구조가 안 맞는 PP-04·07·10·11은 비활성으로 명시). 엔진 일반화 2건: `resources[].data_path`(`{data: {...}}` 래퍼 해제, PP-01/02), `checks[].count_path`(목록 응답 길이를 건수로, PP-06/09) — 기본 동작은 그대로라 목업 findings 불변, 잘못된 점 표기 경로는 스키마 검증에서 거부. 검증은 `tests/test_external_profile.py` 신설(8개 검사): Juice Shop 공개 API 형태를 재현한 로컬 픽스처 서버에 `run_checks(profile)`를 실제 실행해 취약 모드 6종 취약·PP-03 양호, 패치 모드 7종 전부 양호로 판정 뒤집힘 확인. **실물 Juice Shop 인스턴스 실행은 하지 못했다** — 이 환경에 Docker가 없고 소스 클론이 egress 제한으로 막혔으며 npm에도 게시돼 있지 않다. crAPI·DVWA 프로파일 없음. 상세와 실물 검증 절차는 `docs/EXTERNAL-VALIDATION.md`. E2E에 외부 프로파일 검사 3건을 추가해 280개 → 283개 ALL PASS(2회 연속; 중간에 예약 수동 실행 경합으로 1회 282 PASS·1 FAIL이 나와, 워커 잠금 중 `skipped` 응답 시 최대 30초 재시도하도록 테스트를 고쳤다). 대시보드 표시 변경 없음(스크린샷 재촬영 없음), 제품 버전 변경 없음(3.5.0 유지); FINAL_REPORT.md 41장 참조.

외부 피드백 2단계(방향 A) — 타겟 프로파일 도입. 점검 대상별 값(경로·계정 토큰·소유자 매핑·민감 필드·SQLi 페이로드/베이스라인·업로드·fetch 대상·limit/임계값·관리자/디버그 경로·비밀정보 경로)을 `scanner/checks.py` 하드코드에서 `profiles/sidedoor-mock.yaml`로 분리하고, `run_checks(profile)` 시그니처로 바꿨다(기존 `run_checks(base_url)` 문자열 호출은 기본 프로파일+주소 교체로 호환). 스키마·로더·검증은 `scanner/profile.py` 신설(auth header/bearer/cookie + 로그인 token_path, actors, resources owner_of, checks 목록, 모르는 키·참조 오류 거부, PP-07 대상 루프백 강제), 설명은 `docs/TARGET-PROFILE.md`. 호출부(multisystem·verify·verifier·incidents·certificate·agent/executor·app 라우트)를 프로파일 전달로 고치고, 스캔·에이전트 계획·사고 재현·증명서 API에 선택적 `profile` 이름 지정을 추가했다(기본 `SIDEDOOR_PROFILE=sidedoor-mock`). `scanner/constants.py`에는 룰 제목만 남겼다. E2E 기대값(33건 등)을 프로파일별 `PROFILE_EXPECTATIONS`로 분리하고 프로파일 검사 8건을 추가해 E2E 272개 → 280개 ALL PASS. 대시보드 표시 변경 없음(스크린샷 재촬영 없음), 제품 버전 변경 없음(3.5.0 유지); FINAL_REPORT.md 40장 참조. 한계 유지: 룰 의미 구조에 맞는 대상만 표현 가능하고 실제 앱(Juice Shop/crAPI/DVWA) 검증은 방향 B로 미실행, 발견·인가 지도는 아직 목업 표면 기준.

멀티 스캔 독립 검증자 연결 + 대시보드·보고서·평가기준 검증 상세 표시 + 기획서 v2.6 (FINAL_REPORT.md 27장 참조).
기획서 원본 v2.6(.src만, PDF v2.6 재렌더 완료 — 15쪽 A4). 제품 버전은 바꾸지 않음(3.3.1 유지).
기획서 원본 v2.9(.src만, PDF는 v2.8 상태 — 코웨이 판매인용 시스템 인증 취약점 PP-01·PP-09 사례, KDB 후속, 2026년 유출 신고 1,019건 반영; FINAL_REPORT.md 30장 참조).
기획서 원본 v3.0(.src + PDF v3.0 재렌더 완료 — 13쪽 A4, 로컬 Playwright Chromium 렌더, 레이아웃만 조정해 14쪽→13쪽 맞춤, 내용 삭제 없음; 삼성증권 VOC 시스템 비인가 접근 PP-01·PP-09 재현 시나리오 추가, 개인정보위 조사관 37명·내년 초 증원 예정, 12월 사고 총계 참고 반영; FINAL_REPORT.md 31장·32장 참조).
기획서 원본 v3.1(.src + PDF v3.1 재렌더 완료 — 13쪽 A4, 12쪽 squeeze 레이아웃 조정으로 14쪽→13쪽 맞춤, 내용 삭제 없음; 전금업·온투업 관리자 계정 탈취 47건·60억 원 무단이체 및 전용 보안 가이드라인 예고 반영, 삼성증권 보상 후속(2027-01 수수료 면제) 추가; FINAL_REPORT.md 36장 참조).
타임랩스 간헐적 실패 수정 — `/api/history/timeline`이 포인트를 `(started_at, scan_id)` 기준으로 명시 정렬하도록 변경(스케줄러 tick과 스캔의 동시 `record_scan` 경합으로 id 순서와 started_at 순서가 뒤집혀 E2E 1건이 간헐 실패하던 문제; FINAL_REPORT.md 37장 참조).
사이드 네비 독립 스크롤 — 네비가 뷰포트보다 길어(1280×800 기준 882px) 스크롤 시 하단 항목(감사 로그·설정·계정·버전 표기)에 닿지 않던 문제 수정. `.sidenav`에 `max-height: calc(100vh - 68px); overflow-y: auto`를 줘 네비가 상단 바처럼 화면에 고정된 채 내부 스크롤로 전 항목에 닿게 했다(모바일 1000px 이하 레이아웃에서는 해제). 13장 스크린샷 전부 재촬영해 직접 확인; FINAL_REPORT.md 38장 참조.
외부 피드백 1단계 — (1) README/SALES.md 포지셔닝 정직화: "운영 제품" 표현 제거, 목업 프로토타입 명시, SALES.md "사업화 가설 문서" 라벨, README 문서 표에 SALES.md 추가, "33건 → 0건" 수치는 목업 환경 결과임을 문맥 명시. (2) 환경변수 PERIMETERPROOF_ → SIDEDOOR_ 일괄 개명(.py 87회 + index.html·docs·docker-compose.yml·.env.example·README), 옛 이름 호환 폴백(settings.py `_env()`·main.py 쿠키 Secure·로그인 잠금·agent/llm.py), INSTALL.md 접두사 결정 문구 정정. FINAL_REPORT·CHANGELOG 역사 기록의 옛 이름은 그대로 유지. (3) 공유 상수 통합 — scanner/constants.py 신설(토큰·SQLi 페이로드·PP-09 임계값·룰 제목), checks.py·executor.py·correlate.py·sarif.py가 참조, 동기화 경고 주석 제거. 제품 버전 변경 없음(3.5.0 유지); FINAL_REPORT.md 39장 참조.
검사 수 표기 정정 272개 → 271개(31장의 RESULT 줄 포함 계수 오류 정정; README·FINAL_REPORT·CHANGELOG 전수 정정, FINAL_REPORT.md 32장 참조).

### 추가됨

- 독립 검증자 멀티 스캔 연결 — `scanner/multisystem.py` `scan_all`이
  시스템마다 `verify_findings()`를 호출. 시스템별 verification 요약 +
  전체 합산 요약 반환, 발견마다 verification 기록 유지.
- 대시보드 발견별 검증 상세 표시 — 발견 표에 "독립 검증" 열(검증 확인/
  반박됨/판정 불가/미검증 칩 + 근거 title, textContent만 사용), 멀티
  시스템 표에 "독립 검증" 열 + 전체 요약줄.
- 보고서·평가기준 내보내기 검증 상태 — 보고서 발견 표·항목별 상세에
  독립 검증 열 추가, 평가기준 내보내기에 항목별 검증_상태·검증_근거 +
  독립_검증 요약 추가.
- 기획서 원본 v2.6 — NemesIIS·ARTEX machine key 교훈 단락(패치 재검증 =
  차단 확인 + 탈취 가능 비밀정보 노출·교체 여부 확인, 개념·증적 항목으로만
  반영, 탐색 성공 여부 미확인은 명시).
- 기획서 원본 v2.7 — 글로벌금융판매 웹곰스 API 사고(의심 단계 명시,
  PP-01·PP-09 사례)·금감원 연말 580개사 외부접점 전수점검 계획·NHN 그룹
  전수점검·삼성증권·제주은행 현장점검 반영(.src만, PDF 재생성 필요).
- 기획서 원본 v2.8 — AI 기본법 개정 공청회 2026-12-18 개최 확정·경총
  계도기간 연장 건의·예탁결제원 현장점검 12-10 착수 반영(.src만, PDF
  재생성 필요).
- 사고 재현 시나리오 6번째 'samsung-securities' — 삼성증권 VOC 시스템
  비인가 접근(2026-11-21, 1만3,895명, 계좌 비밀번호 100명 미만 유출).
  PP-01·PP-09 매핑, 취약 모드 reproduced·패치 모드 blocked. 정확한
  침투 경로 미공개라 대리 재현임을 mapping_note에 명시, 계좌 비밀번호의
  항목별 출처는 확인 못 함으로 표기.

### 수정됨

- E2E 271개 검사 ALL PASS (신규 4개: samsung-securities 시나리오
  목록·매핑·취약 모드·패치 모드; 이전 실행 로그 기준 267개에서 +4).
- README E2E 배지·수치 표·실행 주석 267개 → 271개로 정정 (실제 검사 수와
  어긋나 있었음).

KDB 2차 파동 메모 + 12월 규제 단서·정량 수치 + 독립 검증자 (FINAL_REPORT.md 26장 참조).
기획서 원본 v2.5(.src만, PDF 재생성 필요). 제품 버전은 바꾸지 않음.

### 추가됨

- 사고 재현 kdb 시나리오에 2차 파동 메모(`second_wave_note`) — 2026-12-03
  21:40~12-04 01:06, 1차와 별개, 17개국·394개 IP, 유출 216명 확정,
  주민등록번호·계좌번호 포함 13개 항목, 금감원·금융위·금융보안원 합동조사
  12-05~09. 시나리오 목록·재현 응답에 노출.
- 독립 검증자 (`scanner/verifier.py` 신규) — 스캔 발견마다 보고 전 같은 룰
  재실행으로 대조, 발견별 verification 기록(verified/refuted/undetermined +
  근거), `/api/scan` 응답에 검증 요약 포함, SARIF 증적에
  verification_status·verification_basis 포함, 대시보드 발견 요약줄에
  독립 검증 건수 최소 표시.
- 기획서 원본 v2.5 — AI 기본법 제도개선 연구반 초안 단서(에이전트 별도
  법제화 없음, 가이드라인 우선, 초안 단계 명시), 개인정보위 AI 에이전트
  가이드라인 12월 발표 예고, VAPOR PANDA 정량 수치(LLM 호출 357,953회·
  세션 9,068개·약 290억 토큰·비용 1,400~2,800달러 추산·첫 고위험 발견
  11분~2.5시간·비밀번호 스프레이 135개 중 129개 잠금·Pressgang/Graphode),
  MIT AI Incident 1782, NemesIIS CVE-2026-142748 속도 근거 단락.

### 수정됨

- E2E 256개 → 260개 검사 (신규 4개: kdb 2차 파동 메모, 스캔 verification
  요약, 발견별 verification 기록, SARIF verification_status),
  `tests/test_p2_core.py` 52개 → 60개 검사. 전부 ALL PASS.

## [3.5.0] - 2026-12-13

대시보드에 모션 그래픽 추가 — "문 언어"에 움직임 (FINAL_REPORT.md 35장 참조).
CSS 키프레임 + 바닐라 JS만 사용, 외부 라이브러리·CDN 없음. 기능·API·데이터 변경 없음.
제품 버전 3.4.0 → 3.5.0. 룰셋 PP-3.2 유지.

### 추가됨

- 판결 밴드 문 열림·닫힘 + 봉인 스탬프 연출 (250ms 팝) — 열린 문 = 취약,
  봉인된 문 = 검증됨.
- 히어로 숫자 카운트업 900ms — 최종값은 DOM에 즉시 두고 카운트업은 시각
  레이어로만 연출.
- 라이브 스캔 펄스 — 스캔 실행 중에만 상태바 점이 2~3초 주기로 점등.
- 극장 6단계 패킷 흐름 — 단계 노드 순서 점등 + 패킷 점 이동(600ms/단계,
  기존 `setInterval(tick, 600)` 간격·순서 유지).
- 타임랩스 선 그려지기 900ms + "패치 적용" 지점 봉인 표시.
- 첫 진입 스태거 — 카드당 40ms 간격, 첫 진입 1회만.
- 호버 마이크로인터랙션 150ms + 인가 지도 포커스 디밍, 뷰 전환 250ms.
- `prefers-reduced-motion` — 켠 환경에서는 모든 모션을 끄고 최종 상태 +
  텍스트 라벨로 의미를 보존.
- 모션 데모 영상 — `docs/screenshots/sidedoor-motion-tour.mp4`
  (18.8초, 1280×800, H.264; 대시보드 진입 → 판결 밴드 → 극장 → 타임랩스).
  README `## 모션` 섹션에 영상 파일 링크 추가.

### 수정됨

- E2E 272개 검사 ALL PASS (최종 실행 2026-12-13 06:15 UTC, 0 FAIL).
  `tests/test_e2e.py`의 `check()` 호출은 271곳이나 루프 검사가 2번
  실행돼 런타임 검사 수는 272개다. 31·32장의 "272 → 271" 정정은 재계수로
  번복됐다 — 272개가 실제 검사 수다.
- 스크린샷 13장 전부 재촬영 (`docs/screenshots/01-login.png` ~
  `13-certificate.png`, 2026-12-13 06:24~06:28 KST). PNG·mp4는 텍스트
  스냅샷 푸시에 포함되지 않으므로 GitHub에는 브라우저 웹 업로드로 따로
  올린다.
- README 버전 배지·문서 표 v3.4.0 → v3.5.0.

### 알려진 사항

- 사이드 네비가 뷰보다 길어(1280×800 기준 882px) 스크롤 시 상단 바처럼
  고정되지 않는다. 모션 CSS와 무관한 기존 동작이다.

## [3.4.0] - 2026-12-13

대시보드 전면 디자인 재설계 v2 — "문(Door) 언어" (FINAL_REPORT.md 33장 참조).
설계 문서 `research_notes/sidedoor-design-20261213/design-spec-v2.md` 기준.
제품 버전 3.3.1 → 3.4.0. 룰셋 PP-3.2 유지.

### 추가됨

- "문 언어" 시각 모티프 — 열린 문 = 취약(빨강), 닫힌 문 + 봉인 = 검증됨(초록).
  판결 밴드·공격 극장 문턱·패치 증명서 봉인·로그인 브랜드 패널·승인 관문에 적용.
- 판결 밴드 히어로 숫자 — 미조치 Critical 1개를 56px/800으로 표시 + "오늘 스캔 n회 ·
  신규 발견 n건" 한 줄.
- KPI 3개 축소(대상 시스템 / 미조치 Critical / 재검증 대기) + 작은 스탯 행.
- 극장 가로 타임라인(6개 노드 + 문턱) + 레인별 큰 결과 숫자(취약 "11건" / 패치 "0건").
- 증적 패치 전/후 대비 패널(큰 숫자 + 문턱 그래픽 + 감사 체인 칩).
- 타임랩스 임계값 선(기준 0건)·취약 건수 면 채움·패치 적용 주석선·스캔 #N 축·
  Last 범례·스캔 이력 근거 표.
- 사고 카드 판결 스트립 + 3줄 말줄임 + 왼쪽 레일, 인가 지도 사이드 패널
  (취약 경로 상위 3개 + 미등재 자산) + 범례, 패치 증명서 이중 테두리·큰 봉인·
  "6/6 단계 차단" 큰 숫자·해시 단축 + 복사 버튼.
- 발견 행 클릭 시 생애주기 타임라인 펼침("발견 → 검증 → 패치 → 재검증 → 증적").
- 보고서 형식별 카드 그리드 + "최근 보고서" 목록. 상단 바 "모의 환경" pill 고정.
- 네비 4개 그룹(현황/검증/증적/관리)으로 묶음.

### 변경됨

- 네이비 상단 바 폐지 → 하얀 상단 바 + 하단 헤어라인, 사이드 네비는 오른쪽
  헤어라인 1개로만 구분, 페이지 배경 중성 회색 `#f4f5f7`, 카드 그림자 없음.
  색은 빨강·초록에만 쓰고 네이비는 로고·주 버튼·활성 네비·링크에만 사용.
- 로그인 분할 화면(네이비 브랜드 패널 + 하얀 폼), 역할 안내는 접기로 이동.
- 뷰 설명 문단을 1줄 목적 + 접기로 축소(대상 관리 규정 근거·커스텀 룰 형식·
  보고서 구성·발견 SLA 등). 빈칸 `--`/`-`를 "미측정" 칩·빈 상태 블록으로 교체.
- 대시보드 하단 버전 표기 v3.2.0 → v3.4.0 (APP_VERSION과 일치).

### 수정됨

- E2E 272개 검사 ALL PASS (271개 + 타임랩스 단위 판별 검사 1건 신규,
  최종 실행 2026-12-13 05:31 UTC, 0 FAIL).
- 결함 5건 수정 (디자인 v2 최종 점검):
  - 상단 필 겹침 — 상단 바 필(모의 환경·모드·대상)이 좁은 폭에서
    겹치던 것을 상단 바 메타 영역 레이아웃 정리로 수정.
  - 모드 전달 — 상단 바 모드 pill과 스캔 뷰 모드 배지가 같은 모드
    상태를 표시하게 하고, 전체 검증(`/api/verify-all`) 후
    `STATE["mode"]`를 취약 모드로 되돌려 서버 모드와 화면 표시 일치.
  - 타임랩스 단위 — `patch_rate` 백분율(0~100) 계약을 검사로
    고정: 완전 패치 스캔은 100%, 취약 잔존 스캔은 100% 미만이어야
    한다는 단위 판별 검사를 `tests/test_e2e.py`에 추가(기존 검사는
    범위만 봐서 0~1 소수를 가리지 못했다). 이 검사가 E2E 272번째.
  - MTTR `--` — 평균 MTTR 미측정 시 `--` 대신 "미측정" 칩 +
    "종료된 케이스가 아직 없습니다" 빈 상태 문구(발견 행 MTTR 셀 포함).
  - multi_verify — 전체 검증만 한 경우 증적 패키지 패치 전후가
    비던 것을 `_evidence_before_after()` 3순위 폴백으로 수정
    (`multi_verify` 합계로 채움, 스캔 ID는 None 유지). 보고서·
    내보내기도 `multi_verify`가 있으면 그 합계를 검증 요약으로 사용.
- `tests/test_p2_core.py` 사고 시나리오 수 검사 5개 → 6개 정정
  (samsung-securities 추가로 실제 6개, E2E는 이미 "6개 이상" 검사).
  기능 변경 없음, 테스트 숫자만 정정. 정정 후 60개 ALL PASS.

## [3.3.1] - 2026-12-12

ARTEX 금융권 표적 재현 시나리오 추가 + 12월 규제·정책 반영 (FINAL_REPORT.md 25장 참조).

### 추가됨

- 사고 재현 시나리오 5번 `artex-financial` — Sophos 보고(2026-10-09~11-11,
  약 100개 조직 표적·약 80% 금융권) + CrowdStrike 보고(2026-12-10,
  VAPOR PANDA 약 290개 조직·약 60개국·단일 운영자 약 200개 프롬프트)를
  근거로, PP-06·PP-09·PP-11 매핑. 재현 불가 기법(xp_cmdshell·MySQL UDF·
  SSRF 내부 포트 매핑·세션 서명 키 위조)은 한계로 명시 (대리 재현).
- 기획서 원본 v2.4 — 금융위 12-10 중소금융 보안강화 간담회(47건·60억 원),
  12-01 AX 추진방안, 개인정보보호법 4차 개정(ISMS-P 의무화 2027-07-01,
  대상 기준 미정 단서 포함), 전자금융거래법 개정(선불충전금 100% 별도 관리),
  LG에너지솔루션 타 업종 교훈 한 줄 반영. PDF는 이번 사이클에서 재생성하지 않음.

### 수정됨

- 대시보드 하단 버전 표기 v3.2.0 → v3.3.1 (APP_VERSION과 일치).
- E2E 253개 → 256개 검사 (신규 3개: artex-financial 매핑·취약 reproduced·
  패치 blocked), `tests/test_p2_core.py` 47개 → 52개 검사. 전부 ALL PASS.

## [3.3.0] - 2026-12-12

종합 기술 감사(2026-12-12, Critical 0건·High 14건·Medium 약 31건·Low 약 43건)의
P0(High 전부) + P1(문서 정정 + Medium 핵심) 수정. P2 포함(24장 참조).

### 수정됨 (보안)

- 대시보드 Stored XSS 전수 수정 (H-01) — innerHTML 28곳, `${...}` 삽입 167개
  분류, `esc()`를 `"`·`'`까지 치환하게 확장.
- 로그인 속도 제한 추가 (H-02) — (사용자명, IP)별 5회 연속 실패 시 15분 잠금, 429.
- 에이전트 recon이 실제 발견 결과를 기록하게 수정 (H-03) — "발견 자산 24개 확인".
- PP-11 패턴을 값 형식 기반으로 변경 (H-04) — 키워드 단독 매치 폐지.
- PP-06 임계값을 베이스라인 비교로 변경 (H-05) — `count >= 100` 고정 폐지.
- `follow_redirects=True` 4곳을 전부 `False`로 변경 (H-06).
- 위험도 밴드를 심각도 라벨에서 파생하게 재설계 (H-07) — SQLi가 "보통"이던 문제 해결.
- 감사 해시 체인 경합·꼬리 삭제 검출 추가 (H-08+H-09) — 락 + `BEGIN IMMEDIATE`,
  체크포인트(`audit_checkpoint`) 대조.
- 문서 정정 (H-10~H-14) — 30건 → 33건, 4단계 → 6단계 체인, 오프라인 설치 순서 등.
- 스키마 버전 관리(`PRAGMA user_version`), 예약 시각 정규화(Z·`+09:00` 미실행 버그),
  재오픈 시 SLA·MTTR 초기화, 고아 예약 정리, RootCredentialUsage → PP-04 오매핑 제거,
  대상 포트 제한(거부 목록), 비밀번호 정책 강화(12자 이상), `delete_rule` 경로 순회 검증,
  Nuclei 거부 사유 API 노출, 워드리스트 실경로 3개 추가, "판정 불가" 상태 도입.
- `stop.sh` 종료 보장 강화 — 포트 확인 후 남은 리스너 SIGTERM → SIGKILL 정리.

### 변경됨

- 발견 63개(시스템당 21개) → **72개(시스템당 24개)**. 취약 33건 → 패치 후 0건 유지.
- 클라우드 상관 11건 → **10건**. 워드리스트 49개 → **52개**. PP-11 밴드 보통 → 높음.

### 검증됨

- E2E **253개 검사 ALL PASS** (`tests/test_cycle.log`). 독립 테스트 530개 ALL PASS
  (실행 기준 집계: `test_p0_xss` 66·`test_p0_audit` 31·`test_p0_engine` 88·
  `test_p0_appsec` 33·`test_pp11` 32·`test_discovery` 20·`test_nuclei` 31·
  `test_p2_data` 47·`test_p2_appsec` 41·`test_p2_engine` 56·`test_p2_sarif` 38·
  `test_p2_core` 47). 이전 사이클의 "291개"는 호출 지점 기준 7개 파일 합계라
  직접 비교하지 않는다 (24.9절 참조).

### P2 — 상용 완성도 (SARIF·문서·배포 + 확정 6기능, FINAL_REPORT 24장 참조)

- **SARIF 2.1.0 증거 내보내기 추가** (`scanner/sarif.py`, `build_sarif(findings, metadata=None)`).
  심각→error·높음→error·보통→warning·낮음→note, `security-severity` 9.0/7.0/5.0/3.0,
  kind fail/pass/review("판정 불가"는 review), `partialFingerprints`(ruleId+URI SHA-256),
  locations는 base_url + evidence 경로. `/api/export?format=sarif` 배선 완료.
- **확정 6기능 기본 포함 (구현 완료):** 라이브 공격 극장, 원클릭 증적 패키지,
  공격면 타임랩스, 사고 재현 모드(2026 금융 사고 시나리오·룰 매핑),
  인가 지도, 패치 증명서. E2E 253개 검사 ALL PASS로 검증 (24.9절).
- **Docker 운영 강화 (M-10):** `USER sidedoor` 비루트 실행, 서비스 5개 전부
  `restart: unless-stopped`, mock 4종 `/health` 헬스체크,
  dashboard `depends_on: condition: service_healthy`.
- **문서·배포 Medium/Low 정정:** ATTACK-TTP PP-06 행 베이스라인 문구,
  FINAL_REPORT §1·§2 숫자(발견 21개 → 24개/시스템, 보고서 29,505 → 30,214 bytes),
  L-1 옛날 PDF 파일명 각주, L-2 E2E 수 정정(48개·70개, 아래 참고),
  L-3 "168 PASS 1회" 문장 정정(로그에 168 PASS 실행 2회 확인),
  L-4 `dashboard-data/README.md` 신규(PP-1.1 스냅샷 보관 표시),
  L-5 로컬 실행 폰트 준비 3줄, L-6 internal 포트 루프백 단서,
  L-7 run.sh/stop.sh/Dockerfile CMD 주석, L-8 옛 이름 주석 일부
  (docker-compose.yml·Dockerfile·run.sh·cloud/__init__.py).
- **클라우드 상관 10건 → 8건(distinct)** (C-01, 데이터 파트).
  (rule, source, reason) 기준 중복 제거. 패치 모드 0건.
- **스키마 버전 1 → 2** (`PRAGMA user_version`, 데이터 파트).
- **대시보드 렌더링 textContent 전환 (H-01 후속):** innerHTML 대입 0곳,
  `${...}` 삽입 0개, el()/tdText()/clearEl() + textContent로만 렌더링.
  `tests/test_p0_xss.py`를 P2 방식에 맞게 갱신 (66개 검사 ALL PASS).
  esc() 정의는 호환용으로 남아 있다.
- **검증됨 (P2):** SARIF `tests/test_p2_sarif.py` 38개 검사 ALL PASS (서버 없이 실행).
  `docker-compose.yml` YAML 검증 통과. E2E 전체 253개 검사 ALL PASS
  (코디네이터 통합 실행, `tests/test_cycle.log`). SARIF HTTP 내보내기
  (`GET /api/export?format=sarif`)도 실서버로 확인 (2.1.0, 규칙 11종, 결과 11건)
  및 E2E 검사로 고정 (멀티 합산 33건).

## [3.2.0] - 2026-12-12

GitHub 트렌드 사이클 — 검증된 외부 기술을 제품 방향에 맞게 들여왔다.

### 추가됨

- Nuclei 템플릿 호환 러너(`scanner/nuclei.py`, 자사 템플릿 5종, `/api/engines/nuclei/*`) —
  Nuclei 템플릿 형식의 부분집합(`id`·`info`·`http`·`matchers`)만 실행한다.
  Nuclei 바이너리 서브프로세스 연동은 미구현이다.
- ffuf 방식 발견 강화 — soft-404 보정, 재귀(깊이 2), 외부 워드리스트
  `wordlists/paths.txt`(49개 경로).
- PP-11 하드코딩 비밀정보 점검 — 룰셋 PP-3.1 → **PP-3.2**. 패턴 7종.
  evidence에는 패턴 이름과 파일명만 기록하고 비밀값은 기록하지 않는다.

### 수정됨

- 대시보드 승인 센터 문구 정정: AI 에이전트 체인 4단계 → 6단계(조건부) 표기.
  "PP-01~PP-10" 표기 4곳 → "PP-01~PP-11".

### 검증됨

- E2E 167개 검사 ALL PASS (`tests/test_cycle.log`, 2026-12-12 04:53 UTC).
  독립 테스트 Nuclei 26개·PP-11 26개·발견 15개 ALL PASS.
- 발견 63개(시스템당 21개), 취약 33건 → 패치 후 0건.

### v3.0 이후 v3.2.0까지의 변경 (제품 버전 미부여 단계, 2026-12-12)

#### 피벗 #1 — 타깃 전환 + 증적 강화 (2026-12-12)

- 1차 고객을 외주 개발·운영사, 중소 금융·저축은행·상호금융, 핀테크로 명시.
  포지셔닝을 "외부 공격면 스캔"에서 "보조 시스템 인가 검증 + 패치 재검증 + 증적"으로 변경.
  금융보안원 Atlas ASM과는 대체가 아니라 보완 관계다.
- 자산 책임자·분류(`criticality`)·최종 확인일(`last_verified_at`,
  `POST /api/targets/{name}/verify`로 사람이 직접 확인할 때만 기입),
  미등재 자산 찾기(`scanner/unregistered.py`),
  평가기준 형식 내보내기(`/api/export?format=eval`),
  은행 제출용 증적 섹션을 추가했다.
- 과장 정정: KB국민은행 유출 규모 2,210명(47.3만 건은 유출 정보 건수이며 피해자 수가 아님),
  ISMS-P는 은행의 법정 의무가 아님, 전자금융감독규정 개정안은 아직 시행 전,
  PP-04/06/07은 2026년 한국 금융 사고의 확정 원인이 아님
  (확정된 원인은 IDOR·인증 우회·세션 검증 미흡 쪽).
- E2E 151개 검사 ALL PASS (`tests/test_cycle.log`, 2026-12-12 03:58 UTC).

#### 제품명 개명 — PerimeterProof → 사이드도어(SideDoor) (2026-12-12)

- 제품명과 태그라인("보조 시스템 인가 검증 · 패치 재검증 · 증적 플랫폼")을 정했다.
  대시보드·보고서·문서·기획서 표기를 통일했다.
  디렉터리명·모듈명·API 경로·`PERIMETERPROOF_*` 환경변수는 바꾸지 않았다.
  GitHub 저장소명은 개명 당시 PerimeterProof를 유지했다
  (저장소 이름 변경은 사용자가 github.com에서 직접 해야 함).
- E2E 152개 검사 ALL PASS (`tests/test_cycle.log`, 2026-12-12 04:17 UTC).

#### ARTEX TTP P0+P1 — 에이전트 신뢰도 강화 (2026-12-12)

- ARTEX를 제품에 내장하지 않는다(공식 출처 소멸·트로이 이미지 전례·AGPL-3.0 카피레프트·
  범위 강제력 부재·외부 LLM 통신 필수·프롬프트 인젝션 결함 GHSA-9fqx-7xv3-gj58).
  대신 ARTEX의 문서화된 TTP를 합법 엔진과 자체 체커로 재현하고 범위를 정확히 표기한다.
- 에이전트 체인 4단계 → 6단계 조건부 체인
  (정찰 → PP-01 타인 조회 → PP-06 SQLi 검색 → PP-07 SSRF 피벗 → PP-09 대량 조회 → 유출 경로 확인).
  패치 모드에서는 정찰+유출 확인만 실행한다.
  단계별 ATT&CK 기법·사고 사례 표기, `docs/ATTACK-TTP.md` 신규,
  기본 거부(default-deny) 신뢰 경계, 공격 경로 그래프를 추가했다.
- E2E 159개 검사 ALL PASS (`tests/test_cycle.log`, 2026-12-12 04:38·04:39·04:40·04:45 UTC).

## [3.0.0] - 2026-12-12

PP-2.0 데모를 "실제로 팔고 운영할 수 있는 제품"으로 바꾼 제품화 단계다.

### A단계 — 제품화 기반: 영속 저장소·인증·설정 정리 (2026-12-12)

- SQLite 영속 저장소(`app/store.py`, 테이블 7개: users·sessions·targets·scans·
  scan_assets·scan_findings·audit_log). 스캔 이력·감사 로그를 DB에 남긴다.
- bcrypt 로그인·서버 DB 세션(HttpOnly 쿠키, 12시간)·역할 3종
  (viewer·operator·admin), 초기 비밀번호 로그인 시 변경 강제.
- 설정 일원화(`app/settings.py`, `.env` + 환경변수). `SECRET_KEY`는 환경변수로만 받는다.
- Docker 검증 기록(`docs/DOCKER.md`). 이 VM에서는 컨테이너 실행이 불가해
  이미지 내용을 chroot로 검증했고, 발표 환경에서 직접 확인이 필요하다.
- 룰셋 PP-2.1 → **PP-3.0**.
- E2E 70개 검사 ALL PASS (`tests/test_cycle.log`, 2026-12-12 03:04·03:15 UTC).

### B단계 — 운영 기능: 대상 관리·예약 스캔·알림·내보내기·해시 체인·lifecycle·커스텀 룰 (2026-12-12)

- 대상 관리 완성(소유자·유형·설명·활성화) + 스캔 허용목록
  (DB에 등록되고 활성화된 대상만 스캔, 미등록·비활성화는 403).
- 예약 스캔(매시간·매일·매주, 수동 실행), DB 저장·기동 시 복원.
  단일 프로세스 스레드 방식이며 Celery/Redis를 쓰지 않는다.
- 심각 finding 웹훅 알림(실패 시 1회 재시도, 로컬 URL만 허용).
  이메일 발송은 미구현이다(설정 항목만 존재).
- 보고서 내보내기: PDF(reportlab, 내장 Noto Sans KR 서브셋 폰트)·JSON·Markdown·CSV.
- 감사 로그 해시 체인(`SHA256(prev_hash | username | action | detail | created_at)`,
  `GET /api/audit/verify`로 위변조 검증).
- 발견 lifecycle(신규 → 담당자 지정 → 조치 중 → 해결 → 재스캔 검증 → 종료),
  SLA 기한(심각 2일·높음 7일·보통 30일·낮음 90일)·MTTR 지표.
- YAML 커스텀 룰(룰 하나 = 파일 하나, `CU-01` 형식, GET 탐지만).
- 룰셋 PP-3.0 → **PP-3.1**.
- E2E 125개 검사 ALL PASS (`tests/test_cycle.log`, 2026-12-12 03:29 UTC).

### C단계 — GUI 운영 콘솔 (2026-12-12)

- 9개 뷰 운영 콘솔(전체 현황 4밴드·대상 관리·스캔 실행·이력·발견 lifecycle·
  승인 센터·커스텀 룰·보고서·감사 로그·설정·계정), 단일 파일(약 81KB), 외부 CDN 없음.
- 역할별 뷰(viewer는 읽기만), 첫 로그인 온보딩 3단계(대상 등록 → 첫 스캔 → 첫 승인·보고서).
- 새 API는 추가하지 않았다. 룰셋 PP-3.1 유지.
- E2E 129개 검사 ALL PASS (`tests/test_cycle.log`, 2026-12-12 03:37 UTC).

### D단계 — 검증·문서·배포 (2026-12-12)

- 통합 검증 + `docs/INSTALL.md`·`docs/OPERATIONS.md`·`docs/SALES.md` 추가.
  가격은 미검증 가설이며 구체 금액은 적지 않았다.
- E2E 129개 검사 ALL PASS 재확인(`FINAL_REPORT.md` 16장;
  `tests/test_cycle.log`에 D단계 전용 사이클은 별도 기록이 없다 —
  D단계 헤더 직후의 사이클은 이미 피벗 검사 포함 151개다).

## PP-2.0 - 2026-12-11 (룰셋 버전)

MVP의 약점을 메운 3단계 확장이다. 제품 버전은 아직 부여하지 않았다.

### 1단계 — 진짜 재현 (PP-1.2, 2026-12-11)

- PP-06: 실제 SQLite DB에 진짜 SQL 실행(취약은 문자열 연결 쿼리, 패치는 파라미터 바인딩).
- PP-04: 샌드박스 임시 디렉토리에 실제 저장(실행 금지, 점검 후 삭제).
- PP-07: 내부 서비스(127.0.0.1:8002)로 실제 HTTP 요청.
- 룰셋 PP-1.1 → **PP-1.2**.
- E2E 26개 검사 ALL PASS (`tests/test_cycle.log`, 2026-12-11 05:00 UTC).

### 2단계 — AI 공격 에이전트 (PP-1.3, 2026-12-11)

- 발견+점검 결과를 보고 4단계 공격 체인을 계획하고 가드레일 안에서만 실행한다.
  승인 없으면 악용 단계가 blocked, 읽기 전용 GET만 허용.
- 플러그형 LLM(OpenAI 호환, 환경변수 설정). 키가 없으면 결정적 휴리스틱 플래너로
  동작하며 계획에 `heuristic-fallback`이라고 명시한다. 키를 코드에 넣지 않는다.
- 룰셋 PP-1.2 → **PP-1.3**.
- E2E 35개 검사 ALL PASS (`tests/test_cycle.log`, 2026-12-11 05:02 UTC).

### 3단계 — 멀티 시스템 + 클라우드 (PP-2.0, 2026-12-11)

- 목업 3종(대출모집인 8001·ODS 직원 포털 8003·외주 파트너 포털 8004),
  `docker-compose.yml`(서비스 5개, edge/internal 네트워크 분리, 127.0.0.1 전용 포트).
- 합성 CloudTrail 12건·GuardDuty 3건·상관 11건. 실제 AWS 계정 연동이 아니다.
- 룰셋 PP-1.3 → **PP-2.0**.
- 발견 63개(시스템당 21개), 취약 30건 → 패치 후 0건, 보고서 17,109 bytes.
- E2E 48개 검사 ALL PASS (`tests/test_cycle.log`, 2026-12-11 05:04 UTC).

### 대시보드 UI 재디자인 (2026-12-11)

- 한국 보안엔지니어가 실무에서 쓸 수 있게 `app/static/index.html` 전면 재디자인.
  네이비 보안 운영 스타일, 한국어 UI, 단일 파일, 외부 CDN 없음.
  승인 카드를 상단에 눈에 띄게 배치했고, 승인 없이는 검증·모드 전환·에이전트
  악용 단계가 실행되지 않는다.

## v1 (MVP) - 2026-12-11

- PP-01~PP-10 점검 룰, 발견 → 점검 → 검증 → 보고서 워크플로우,
  취약한 대출모집인 조회 목업 앱(8001), 사람 승인 게이트(승인 없으면 검증·모드 전환 거부).
- 스캐너 대상은 127.0.0.1/localhost로 코드 강제. 외부 호스트는 400으로 거부한다.
- 발견 21개, 취약 10건 → 패치 후 0건, 보고서 6,140 bytes.
- E2E 19개 검사 ALL PASS (`tests/test_cycle.log`, 2026-12-11 03:21 UTC),
  전체 사이클 6회 중 최종 3회 연속 ALL PASS.

---

## 참고

- 이 문서의 날짜·검사 수는 `FINAL_REPORT.md`와 `tests/test_cycle.log`에 기록된 것만 썼다.
  기록에 없는 날짜는 적지 않았다.
- 정정 완료(P2, FINAL_REPORT 24장): PP-2.0 E2E 수는 로그 기준 48개, v3.0 A단계는
  로그 기준 70개, ARTEX 사이클은 로그 기준 159개로 확정했다
  (35+13=48, 48+10+11+1=70). `FINAL_REPORT.md`의 49개·71개 표기와 CHANGELOG의
  160개 표기는 합산 오류였다. B단계 총합 125개는 로그와 일치한다
  (내역 합계 54개와 1건 차이는 내역에 없는 검사 1개).
- 알려진 한계(발견은 워드리스트 열거, 클라우드 상관은 합성 로그, Docker 실제 기동은
  발표 환경 확인 필요, LLM 실제 키 미테스트, 이메일 발송 미구현)는
  `FINAL_REPORT.md` 6장·16장과 각 버전 항목에 적혀 있다.
