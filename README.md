<p align="center">
  <img src="docs/brand/logo.svg" alt="SideDoor 로고" width="320">
</p>

<p align="center">
  <strong>사이드도어(SideDoor) — 보조 시스템 인가 검증 · 패치 재검증 · 증적 플랫폼</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-v3.4.0-16283f" alt="version v3.4.0">
  <img src="https://img.shields.io/badge/ruleset-PP--3.2-16283f" alt="ruleset PP-3.2">
  <img src="https://img.shields.io/badge/E2E-272%20ALL%20PASS-22c55e" alt="E2E 272 ALL PASS">
</p>

---

## 무엇인가

2026년 한국 금융권에서 실제로 뚫린 것은 핵심 뱅킹이 아니라 직원용·외주용·모집인용 보조 시스템이었다. 사이드도어는 그 "옆문"을 찾아 인가를 검증하고, 패치가 실제로 막는지 다시 검증해, 은행·검사 제출용 증적까지 남기는 운영 제품이다.

대상은 외주·협력사 시스템과 중소 금융기관의 보조 시스템이다. 금융보안원 Atlas ASM과는 대체가 아니라 보완 관계다. Atlas가 외부 발견과 공개 취약점 정보까지 다룬다면, 사이드도어는 내부 인가·세션 검증과 패치 후 실제 재검증·증적까지 다룬다.

## 검증된 숫자

숫자는 모두 E2E 테스트와 최종 결과보고서에서 확인한 것이다. 출처는 `tests/test_cycle.log`와 `FINAL_REPORT.md`다.

| 항목 | 결과 |
| --- | --- |
| E2E 테스트 | 272개 검사 ALL PASS (2026-12-13 마지막 실행) |
| 발견 자산 | 72개 (시스템 3개 × 24개) |
| 점검 룰 | PP-01~PP-11, 11종 (룰셋 PP-3.2) |
| 취약 건수 | 취약 모드 33건 → 패치 후 0건 |
| 평가기준 내보내기 | 33개 항목 (룰 11종 × 시스템 3개) |
| 감사 로그 | SHA-256 해시 체인, 위변조 검증 통과 |
| 발견 방식 | 워드리스트 52개 경로 + 재귀 깊이 2, soft-404 보정 |

## 사용 과정 — 로그인부터 패치 증명서까지

스크린샷은 실제 운영 콘솔 화면이다. 목업이나 생성 이미지를 쓰지 않는다.

### 1. 로그인

![로그인 화면](docs/screenshots/01-login.png)

관리자 계정으로 로그인한다. 초기 비밀번호로 로그인하면 변경이 강제되고, 변경 전에는 다른 기능을 쓸 수 없다. 역할은 3종이다. 조회자(viewer, 읽기만), 운영자(operator, 스캔·검증·승인), 관리자(admin, 전부 + 계정 관리). 비밀번호는 bcrypt 해시로 DB에 저장하고, 세션은 서버 DB에 저장된 무작위 토큰과 HttpOnly 쿠키다.

### 2. 전체 현황 대시보드

![전체 현황 대시보드](docs/screenshots/02-dashboard.png)

4개 밴드 순서로 읽는다. ① 신뢰 상태(스캔 상태·승인 대기·핵심 지표) → ② 변화(신규/해결/지속 발견) → ③ 다음 할 일(승인 대기·SLA 초과 큐) → ④ 추세(위험 순위·검증 전후·점검 이력) + 자산 지도 + 멀티 시스템·클라우드 상관. 처음 로그인하면 3단계 온보딩(대상 등록 → 첫 스캔 → 첫 승인·보고서)이 뜬다.

### 3. 대상 관리

![대상 관리](docs/screenshots/03-targets.png)

점검할 시스템을 등록한다. 이름·URL·시스템·소유자(책임자)·유형·설명·중요도 분류·최종 확인일을 적는다. URL은 127.0.0.1/localhost만 허용되고, 등록되고 활성화된 대상만 스캔할 수 있다. 미등록·비활성화 대상은 403으로 거부된다. 발견 자산 중 등록 목록에 없는 것은 "미등재" 배지로 구분해 보여준다. 롯데카드 사고는 자산목록에서 빠진 서버 1대가 7년 미패치로 남아 약 297만 명 유출의 출발점이 됐다. 같은 패턴은 2026년 12월에도 반복됐다. 현대카드 가맹점 적립률 조회(로그인 없음)에서 가맹점주 정보 약 80만 건, 산업은행 퇴직연금·뱅킹에서 가입자 216명이 유출됐다.

### 4. 스캔 실행·이력

![스캔 실행·이력](docs/screenshots/04-scan.png)

발견 → 점검 → 검증 → 보고서 순서로 실행한다. 3개 시스템(대출모집인/ODS/외주 파트너) 전체 스캔이면 발견 자산 72개, 취약 33건이 나온다. 대상별 매시간/매일/매주 예약 스캔도 되고, 예약은 DB에 저장돼 서버 재기동 후에도 복원된다. 스캔마다 자산·발견 결과가 DB에 쌓여 이력 상세에서 이전 실행과 비교할 수 있다.

### 5. 발견 lifecycle 보드

![발견 lifecycle 보드](docs/screenshots/05-findings.png)

발견마다 조치 상태를 관리한다. 신규 → 담당자 지정 → 조치 중 → 해결 → 재스캔 검증 → 종료. SLA 기한은 심각 2일 / 높음 7일 / 보통 30일 / 낮음 90일이고, MTTR 지표도 함께 본다. 심각도는 색·도형·글자를 함께 표시한다(색맹 대응).

### 6. 승인 센터 — 패치 전후 검증

![승인 센터](docs/screenshots/06-approval.png)

검증·모드 전환·AI 에이전트 악용 단계는 모두 사람 승인이 필요하다. 승인 없이는 400으로 거부된다. 승인 후 전체 검증을 돌리면 3개 시스템 합계 패치 전 33건 → 패치 후 0건이 된다. 화면의 검증 결과 패널은 단일 시스템 결과다. 대출모집인 11건 → 0건, PP-01 타인 조회 200 → 403. 검증이 끝나면 발견 lifecycle 케이스도 함께 갱신된다(해결 → 재스캔 검증 / 조치 중).

### 7. 보고서 내보내기

![보고서 화면](docs/screenshots/07-report.png)

PDF / Markdown / JSON / CSV / 평가기준 형식(JSON·CSV)으로 내보낸다. PDF 보고서에는 스캔 요약·규칙별 결과·패치 전후 비교·클라우드 상관·lifecycle 요약·등록 대상 목록(책임자·중요도·최종 확인일)·미등재 자산·평가기준 형식 매핑·은행 제출용 증적(점검 범위·방법·결과·재검증·감사 로그 해시)이 들어간다. 증적 보존 기간은 1년 이상을 목표로 명시한다(전자금융감독규정 제15조 제3항 취지).

### 8. 라이브 공격 극장

![라이브 공격 극장](docs/screenshots/08-theater.png)

같은 6단계 공격 체인을 취약 모드와 패치 모드에서 나란히 재현한다. 취약 모드에서는 취약 11건·100건 조회 성공, 패치 모드에서는 취약 0건·유출 차단으로 결과가 갈린다. 재현 실행에는 승인 센터의 실행 승인이 필요하다.

### 9. 원클릭 증적 패키지

![원클릭 증적 패키지](docs/screenshots/09-evidence.png)

패치 전후 검증 결과와 감사 체인, 보고서·SARIF를 한 번에 묶어 증적 패키지(zip)로 만든다. 은행 제출용 증적(점검 범위·방법·결과·재검증·감사 로그 해시)이 들어간다.

### 10. 공격면 타임랩스

![공격면 타임랩스](docs/screenshots/10-timelapse.png)

스캔 이력(스캔 ID·시각·자산 수·취약 건수·패치율)을 시간축 꺾은선 그래프로 보여준다. 자산 수·취약 건수는 왼쪽 축(건수), 패치율은 오른쪽 축(%)이다.

### 11. 사고 재현 모드

![사고 재현 모드](docs/screenshots/11-incident.png)

2026년 한국 금융 사고 시나리오(현대카드·산업은행·금융보안원·NHN페이코 등)를 골라 우리 환경에서 재현한다. 같은 패턴이 우리 시스템에도 통하는지 PP 룰 판정(취약/양호)으로 확인한다.

### 12. 인가 지도

![인가 지도](docs/screenshots/12-authzmap.png)

행위자(actor) — 시스템(system) — 자원(resource) 인가 관계를 지도로 그린다. 취약한 경로는 빨강, 양호한 경로는 초록으로 표시한다. 화면 기준 노드 12개·간선 13개다.

### 13. 패치 증명서

![패치 증명서](docs/screenshots/13-certificate.png)

패치 전후 검증을 마친 대상에 패치 증명서를 발급한다. 증명서에는 차단 단계, 발급 시각, 감사 체인 해시가 들어간다. 모든 악용 단계가 차단돼야 발급된다.

## 핵심 기능

| 기능 | 내용 |
| --- | --- |
| 인가 검증 PP-01~PP-11 | IDOR·과도한 응답·인증 없는 API·업로드·디버그·SQLi·SSRF·보안 헤더·대량 조회·관리자 경로·하드코딩 비밀정보 (아래 표 참고) |
| 실제 재현 | PP-06은 실제 SQLite에 진짜 SQL 주입으로 100건 반환, PP-07은 내부 서비스(8002)로 실제 요청, PP-04는 샌드박스 디스크에 실제 저장 후 삭제 |
| AI 공격 에이전트 | 6단계 체인(정찰 → PP-01 타인 조회 → PP-06 SQLi 탐지 → PP-07 피벗 → PP-09 대량 조회 탐지 → 유출 경로 확인) + ATT&CK·사고 사례 주석 + 공격 경로 그래프. 승인 없으면 악용 단계는 blocked, 데이터 반출 없음. ARTEX 자체는 임베드하지 않고, 공개된 TTP만 초기 접근·정찰 단계까지 재현한다 (`docs/ATTACK-TTP.md`) |
| Nuclei·ffuf 방식 엔진 | Nuclei 템플릿 호환 내장 러너(자체 템플릿 5종, `/api/engines/nuclei/*`), ffuf 방식 발견(soft-404 보정, 재귀 깊이 2, 워드리스트 52개 경로). 바이너리 실행은 이 환경에서 하지 않고 내장 러너로 동작한다 |
| 미등재 자산 찾기 | 등록 목록에 없는 발견 자산을 "미등재"로 구분 |
| 평가기준 형식 내보내기 | 금융보안원 평가기준 형식(항목·기준·결과·증적)으로 내보내기. 참고 매핑이며 869개 항목 전체 매핑은 아니다 |
| 감사 로그 해시 체인 | 스캔·검증·모드 변경·로그인·대상·예약·설정·발견 변경을 SHA-256 해시 체인으로 기록, `GET /api/audit/verify`로 위변조 검증 |
| YAML 커스텀 룰 | `rules/custom/CU-*.yaml`로 탐지 룰 추가 (GET만, PP-01~PP-11은 건드리지 않음) |
| 알림 | 심각 finding 발생 시 웹훅 POST (재시도 1회). 이메일 발송은 미구현 |

## 점검 룰셋 PP-01~PP-11

| ID | 항목 | 판정 |
| --- | --- | --- |
| PP-01 | IDOR/BOLA 타인 조회 | A 계정으로 B 담당 고객 조회 시 200이면 취약, 403이면 양호 |
| PP-02 | 과도한 데이터 응답 | 화면 표시 필드 외 민감 필드 노출 시 취약 |
| PP-03 | 인증 없는 API 노출 | 토큰 없이 200이면 취약, 401이면 양호 |
| PP-04 | 파일 업로드 무검증 | 마커 `.html` 업로드를 샌드박스에 실제 저장하면 취약, 415로 거부하면 양호 (실행 금지, 점검 후 삭제) |
| PP-05 | 디버그 경로 노출 | 200이면 취약, 404면 양호 |
| PP-06 | SQL 인젝션 | `' OR '1'='1` 검색 결과가 무의미한 기준 검색어(베이스라인, 0건 기대)보다 많으면 취약, 같거나 0건이면 양호 (베이스라인 비교 — 절대 건수 임계값 아님) |
| PP-07 | SSRF 가능 파라미터 | 내부 서비스(8002)로 실제 fetch가 200이면 취약, 400으로 차단하면 양호 (루프백만 요청 가능) |
| PP-08 | 보안 헤더 누락 | 헤더 누락 시 취약 (낮음) |
| PP-09 | 대량 조회 허용 | limit=1000 요청에 20건 초과 반환 시 취약 |
| PP-10 | 관리자 경로 외부 노출 | 토큰 없이 200이면 취약, 401이면 양호 |
| PP-11 | 하드코딩 비밀정보 노출 | 정적 파일에서 비밀정보 패턴 7종(api_key·secret·token·password·private_key·aws_access_key·slack_token) 검출 시 취약. evidence에는 패턴 이름과 파일명만 기록하고 값은 기록하지 않음 |

위험도 = 노출도 × 데이터 민감도 × 심각도 가중치 × 30 → 0~100점 (심각 90-100 / 높음 70-89 / 보통 40-69 / 낮음 0-39).

## 구조

```
SideDoor/
├── app/                  대시보드 백엔드 + 운영 콘솔 (8000, 단일 파일 index.html, 외부 CDN 없음)
├── mock_app/             취약한 대출모집인 조회 앱 목업 (8001/8003/8004) + 내부 서비스 (8002)
├── scanner/              점검 엔진 (발견·PP-01~PP-11·검증·보고서·lifecycle·커스텀 룰·Nuclei 러너)
├── agent/                AI 공격 에이전트 (6단계 체인, 승인 게이트, LLM or 휴리스틱 폴백)
├── cloud/                클라우드 상관 (합성 CloudTrail 12건·GuardDuty 3건 → 상관 8건(distinct, 취약 모드 기준))
├── rules/                Nuclei 템플릿 5종 + YAML 커스텀 룰 (샘플 CU-01)
├── wordlists/            발견 워드리스트 (52개 경로)
├── docs/                 설치·운영·판매·네트워크·공격 TTP·트렌드 문서 + 브랜드 + 스크린샷
├── tests/                E2E 테스트 + test_cycle.log
├── FINAL_REPORT.md       최종완료 결과보고서
└── outputs/reports/      생성된 보고서 (latest.md)
```

## 빠른 시작

```bash
git clone https://github.com/Aqua99-99/SideDoor.git
cd SideDoor
cp .env.example .env   # PERIMETERPROOF_ADMIN_PASSWORD를 바꾼다
# PDF 한글 폰트 준비 (바이너리라 GitHub에는 포함되지 않는다. 1회만, 인터넷 필요)
curl -sL -o /tmp/NotoSansKR.ttf "https://github.com/google/fonts/raw/main/ofl/notosanskr/NotoSansKR%5Bwght%5D.ttf"
python3 -m venv .venv && .venv/bin/pip install fonttools
.venv/bin/python scripts/subset_font.py /tmp/NotoSansKR.ttf
docker compose up --build -d   # 대시보드: http://127.0.0.1:8000
```

Docker 없이 로컬 실행만 하려면:

```bash
cp .env.example .env
# PDF 한글 폰트 준비 (바이너리라 GitHub에는 포함되지 않는다. 1회만, 인터넷 필요)
curl -sL -o /tmp/NotoSansKR.ttf "https://github.com/google/fonts/raw/main/ofl/notosanskr/NotoSansKR%5Bwght%5D.ttf"
python3 -m venv .venv && .venv/bin/pip install fonttools
.venv/bin/python scripts/subset_font.py /tmp/NotoSansKR.ttf
./run.sh          # 목업 3개 + 내부 서비스 + 대시보드 기동
./run.sh test     # E2E 테스트 1회 (272개 검사 전부 통과 기대)
./stop.sh         # 종료
```

자세한 설치·문제 해결은 [`docs/INSTALL.md`](docs/INSTALL.md), 운영 방법은 [`docs/OPERATIONS.md`](docs/OPERATIONS.md)를 본다. 망분리(오프라인) 환경 설치 절차도 `docs/INSTALL.md` 8장에 있다.

## 문서

| 문서 | 내용 |
| --- | --- |
| [`docs/INSTALL.md`](docs/INSTALL.md) | 설치·환경 설정·문제 해결·망분리 설치 |
| [`docs/OPERATIONS.md`](docs/OPERATIONS.md) | 운영 방법 — 대상 관리, 예약 스캔, lifecycle, 알림, 감사 |
| [`docs/ATTACK-TTP.md`](docs/ATTACK-TTP.md) | PP 룰 ↔ ARTEX TTP 매핑, 재현 범위와 한계, ARTEX 비임베드 근거 |
| [`docs/TRENDS.md`](docs/TRENDS.md) | GitHub 보안 기술 평가 — Nuclei·ffuf 채택, ZAP·sqlmap·Amass 보류 근거 |
| [`docs/brand/BRAND.md`](docs/brand/BRAND.md) | 브랜드 가이드라인 — 이름, 로고, 색상, 서체, 톤 |
| [`CHANGELOG.md`](CHANGELOG.md) | 버전 이력 — v1부터 v3.4.0까지 변경 기록 |
| [`SECURITY.md`](SECURITY.md) | 취약점 신고·지원 범위·책임 있는 공개 |
| [`FINAL_REPORT.md`](FINAL_REPORT.md) | 최종완료 결과보고서 — 사이클별 검증 기록과 수치 |

## 안전 원칙

- 대상은 로컬 목업(`127.0.0.1`)뿐이다. 실금융망·제3자 시스템에 대한 스캔/공격은 코드 차원에서 거부된다.
- 데이터는 합성 데이터 100명뿐이며, 실제 개인정보를 절대 사용하지 않는다.
- 두 서버 모두 `127.0.0.1`에만 바인딩한다. Docker Compose 모드에서는 호스트 게시 포트도 127.0.0.1 전용이다.

## 한계 — 솔직하게

- 발견은 워드리스트 기반 열거다. 실제 DNS/CT 로그 연동은 미구현.
- 클라우드 상관은 합성 로그 기준이다. 실제 AWS 계정·실제 CloudTrail/GuardDuty 로그 연동은 아니다.
- Docker Compose는 문법 검증이 되지만, 이 VM에서는 컨테이너 실행이 샌드박스 권한 제한으로 막혀 실제 기동 검증은 발표 환경에서 해야 한다 (`docs/DOCKER.md`).
- LLM 경로는 실제 키로 미테스트 (휴리스틱 폴백만 검증).
- 이메일 알림은 설정 항목만 있고 발송이 미구현이다. 스케줄러는 단일 프로세스 스레드 방식이라 서버가 꺼져 있으면 예약이 실행되지 않는다.
- 에이전트 재현 범위는 초기 접근·정찰 단계까지다. 권한 상승 이후 킬체인(자격증명 탈취·지속성·C2)은 범위 밖이며, 탐지 규칙으로만 다룬다. ARTEX 자체는 임베드하지 않는다.
- PP-04(업로드)·PP-06(SQLi)·PP-07(SSRF)은 2026년 한국 금융 사고의 확정 원인이 아니라, ARTEX가 자동으로 찾도록 설계된 대표 취약 유형이다. 확정된 원인은 IDOR·인증 우회·세션 검증 미흡·반복 조회 탐지 부재 쪽이다. KB국민은행 유출 규모는 2,210명이며, 47.3만 건은 유출 정보 건수(피해자 수가 아님)이다. ISMS-P는 은행의 법정 의무가 아니며, 전자금융감독규정 개정안은 아직 시행 전(2027년 1분기 시행 목표)이다.

## 라이선스

Proprietary — Copyright © 2026 Junhyun Hwang. All rights reserved. ([LICENSE](LICENSE))

상업적 사용·복제·배포는 허락 없이 금지되며, 평가 및 졸업작품 포트폴리오 열람 목적으로 로컬 격리 환경에서 실행하는 것만 허용한다.

## 한 문장 요약 (발표·면접용)

> 외주·협력사 시스템과 중소 금융기관의 보조 시스템을 대상으로, 인가 검증을 자동으로 하고 패치가 실제로 막는지 재검증해, 은행·검사 제출용 증적까지 남기는 도구입니다. 금융보안원 Atlas ASM과는 대체가 아니라 보완 관계입니다.
