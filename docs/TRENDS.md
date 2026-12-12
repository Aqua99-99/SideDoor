# 사이드도어 v3.0 트렌드·디자인 조사 (TRENDS.md)

- 작성일: 2026-12-12
- 목적: 사이드도어를 실제 판매용 운영 제품(v3.0)으로 제품화할 때 참고할 GitHub 보안 도구 트렌드와 SOC 대시보드 디자인 동향 조사
- 범위: 조사만 수행. 코드 변경 없음.
- 현재 기준(PP-2.0): 룰 PP-01~PP-10, AI 공격자 에이전트(사람 승인 필수), 멀티 시스템(대출모집인/ODS/파트너 포털 + 내부 시스템), 합성 CloudTrail 12 / GuardDuty 3 / 상관 11, 단일 파일 한국어 대시보드. v3.0 예정 기능: 로그인, 대상 관리, 예약 스캔, 보고서 PDF 내보내기, 감사로그.
- 표기 규칙: 웹 검색으로 확인하지 못한 내용은 '미확인'이라고 적었다. 출처 URL은 각 주장 뒤에 붙였다.

> **포지셔닝 (2026-12-12 금융권 수요 검증·피벗 #1 반영).** 사이드도어의 중심은 "외부 공격면 스캔"이 아니라 **보조 시스템 인가 검증 + 패치 재검증 + 증적**이다. 1차 대상은 **외주·협력사와 중소 금융기관의 보조 시스템**이며, 은행 본점 직판이 아니다. 금융보안원 Atlas ASM(외부 발견·CVE 매칭, 무상)과는 **대체가 아니라 보완** 관계다. ISMS-P 증적 자동화는 보조 논리로만 쓴다(ISMS-P는 은행의 법정 의무가 아니다).

---

## 1. GitHub 트렌드 조사 — 인기 보안 도구와 사이드도어 적합성

### 1.1 인기 현황 (2026년 12월 기준 스냅샷)

| 도구 | 분야 | GitHub 스타 (검색 결과 기준) | 라이선스 |
|---|---|---|---|
| Trivy (aquasecurity/trivy) | 컨테이너·IaC·의존성·시크릿 스캐너 | 약 39,700~40,200 | Apache-2.0 |
| Nuclei (projectdiscovery/nuclei) | 템플릿 기반 취약점 스캐너 | 약 33,300~33,700 | MIT |
| nuclei-templates | Nuclei용 커뮤니티 템플릿 모음 (11,000개 이상) | 약 13,400 | 미확인 |
| Wazuh (wazuh/wazuh) | SIEM/XDR/HIDS 통합 플랫폼 | 30,000 이상 | 미확인 |
| Gitleaks | 시크릿 탐지 | 약 31,000~31,700 | MIT (검색 결과 기준, 미확인) |
| OpenVAS (greenbone/openvas-scanner) | 네트워크 취약점 스캐너 | 약 5,000 | GPL-2.0 |
| Strix | AI 침투 테스트 도구 | 약 75,000~80,000 | 미확인 |

- Trivy가 취약점 탐지(vulnerability-detection) 토픽에서 1위, Nuclei가 2위라는 집계가 있다. 출처: https://git-stars.org/en/repositories/topic/vulnerability-detection
- 2026년 4월 기준 집계에서는 Trivy 32,200스타, Nuclei 26,900스타로 소개됐고, 2026년 12월 기준으로는 각각 약 40,000 / 33,700스타로 증가했다. 출처: https://appsecsanta.com/open-source-tools , https://github.com/sivolko/cybersec-oss-showcase
- Strix(약 75,000~80,000스타)는 AI 침투 테스트 도구로 급부상 중이나, 사이드도어와 직접 비교한 평가는 확인하지 못했으므로 적합성 판단은 '미확인'으로 둔다. 출처: https://github.com/sivolko/cybersec-oss-showcase

### 1.2 도구별 핵심 기능과 사이드도어 적합성

#### (1) Nuclei — YAML 템플릿 기반 검사
- 핵심 기능: 검사 하나가 YAML 파일 하나다. 요청(HTTP 메소드·경로·헤더·본문, 또는 DNS/TCP/SSL 프로브)과 매처(상태 코드·본문 문자열·정규식 등), 메타데이터(id·심각도·설명·태그)로 구성된다. 커뮤니티 템플릿 라이브러리는 수천 개이며 새 CVE 템플릿이 공개 직후 빠르게 추가된다. 출처: https://qaskills.sh/blog/nuclei-security-scanning-qa-guide-2026 , https://oneuptime.com/blog/post/2026-03-02-run-nuclei-automated-vulnerability-scanning-ubuntu/view
- 내장 티켓팅 모듈로 GitHub·GitLab·Jira에 이슈를 만들 수 있다. 출처: https://attaxion.com/blog/vulnerability-scanning-tools/
- **적합 — 매우 높음.** 사이드도어의 PP-01~PP-10 룰이 지금은 코드에 박혀 있는 형태인데, Nuclei식 YAML 선언형 룰로 바꾸면 (a) 외주·협력사·중소 금융 고객이 자사 보조 시스템 전용 검사(예: 특정 노출 경로, 필수 보안 헤더)를 코드 수정 없이 추가할 수 있고, (b) 룰 추가·버전 관리·공유가 쉬워져 '판매용 제품'의 확장성이 생긴다. 단, Nuclei 템플릿을 그대로 가져오면 사이드도어의 강점인 '실제 재현(Real reproduction) + 사람 승인'과 충돌할 수 있으므로, 템플릿은 탐지 단계에 쓰고 재현·검증 단계는 기존 승인 게이트를 유지해야 한다.

#### (2) DefectDojo — 취약점 관리·재현 검증·SLA
- 핵심 기능: 200개 이상 스캐너 결과를 한 데이터 모델로 정규화·가져오고, 해시 기반 중복 제거(동일 도구 내·도구 간·재가져오기), 자산 모델(버전·관계·배포 맥락·노출 여부), 심각도·SLA 기반 트리아지, Jira·GitHub Issues 연동, 규정 준수 보고를 제공한다. Pro에는 노코드 룰 엔진, AI 스캔-앤-픽스(Sensei, 미리보기 후 승인 방식)가 있다. 출처: https://testguild.com/tools/defectdojo , https://defectdojo.com/blog/10-new-defectdojo-features-changing-how-teams-manage-vulnerability-risk
- **적합 — 매우 높음.** 사이드도어는 '발견→검증→패치 후 재스캔 증명'까지는 있으나, 발견 이후의 운영(담당자 지정·SLA 기한·재발 방지·추세 관리)이 없다. v3.0의 대상 관리·감사로그와 바로 연결된다. 특히 '패치 후 재스캔으로 검증하고 신뢰하고 닫지 않는다'는 업계 관행은 사이드도어의 기존 패치 전/후 비교와 철학이 일치한다. 출처: https://fixthevuln.com/vuln-tracking.html
- 참고 SLA 관행: Critical 48시간, High 7일, Medium 30일, Low 90일이라는 가이드가 있고, 다른 가이드는 악용 가능성(EPSS·CISA KEV) 기준으로 Critical 7일 / High 30일 / Medium 90일을 제시한다. 어느 쪽이 한국 금융권 기준에 맞는지는 미확인이며, ISMS-P·금융보안원 가이드와 대조가 필요하다. 출처: https://fixthevuln.com/vuln-tracking.html , https://www.decryptiondigest.com/blog/vulnerability-remediation-developer-sla-workflow

#### (3) OpenVAS / Greenbone — 예약 스캔·인증 스캔·보고서
- 핵심 기능: 50,000개 이상의 취약점 테스트(NVT)를 담은 Community Feed가 매일 업데이트되고, SSH/SMB 인증 스캔, 예약 스캔, 패치 조언이 포함된 보고서를 제공한다. Docker Compose로 배포한다. 출처: https://attaxion.com/blog/vulnerability-scanning-tools/ , https://www.socsimulator.com/blog/open-source-vulnerability-scanners
- **적합 — 중간 (기능은 참고, 엔진 이식은 부적합).** 예약 스캔·인증 스캔·정기 보고서라는 '운영 제품의 뼈대'는 v3.0이 그대로 가져가야 할 패턴이다. 다만 OpenVAS 자체는 범용 네트워크 스캐너라 사이드도어의 타깃(웹 기반 보조 시스템)과 맞지 않고, 초기 NVT 동기화가 무겁고 느리다는 지적이 있다. 출처: https://dev.to/byte-guard/15-best-free-security-tools-in-2026-2e6p — 따라서 엔진을 들여오지 말고 스케줄링·보고서 UX만 차용하는 것이 맞다.

#### (4) Trivy — SBOM·시크릿·IaC 통합 스캔
- 핵심 기능: 컨테이너 이미지·파일시스템·Git 저장소·Kubernetes·IaC를 한 번에 스캔해 취약점·설정 오류·시크릿·라이선스를 찾고, 영향받은 패키지와 수정 버전을 알려주며 JSON·SARIF로 내보낸다. 출처: https://attaxion.com/blog/vulnerability-scanning-tools/
- **적합 — 중간 (부분적).** 사이드도어의 타깃은 컨테이너가 아니라 운영 중인 웹 보조 시스템이라 Trivy 본체는 맞지 않는다. 다만 (a) 보조 시스템에 노출된 시크릿(.env, API 키 등) 탐지, (b) 스캔 결과의 SBOM식 자산 목록화(무엇이 어디에 깔려 있는지)는 PP 룰 확장으로 가치가 있다. 우선순위는 낮게 둔다.

#### (5) Wazuh — 역할별 대시보드·예약 보고서·규정 준수 매핑
- 핵심 기능: OpenSearch 기반 대시보드에 분석가용(실시간 알림 큐·상위 실패 로그인·MITRE ATT&CK 패널)과 경영진용(추세·자세·커버리지, 30~90일 범위) 뷰를 분리하고, 예약 PDF 보고서를 내보내며, PCI DSS·GDPR·HIPAA·NIST 800-53 같은 규정 프레임워크에 알림을 매핑한다. 출처: https://www.codesecure.in/blogs/wazuh-custom-dashboards-executive-reporting , https://dargslan.com/blog/wazuh-siem-complete-guide-2026-free-open-source-security-monitoring
- **적합 — 중간~높음 (대시보드·보고서 패턴만).** 역할별 뷰 분리(분석가/관리자/감사)와 예약 PDF 보고서는 v3.0의 보고서 PDF 내보내기와 직접 연결된다. 한국 규정(ISMS-P·개인정보보호법·금융보안 관련 기준)으로의 매핑은 Wazuh의 PCI/HIPAA 매핑과 같은 아이디어이나, 한국 기준 매핑표 자체는 이번 조사에서 확인하지 못했으므로 '미확인'이다. Wazuh 전체(SIEM·에이전트)를 들여오는 것은 범위 초과이므로 부적합하다.

#### (6) ZAP — 웹 DAST 크롤링
- 핵심 기능: 실행 중인 웹 앱·API를 크롤링하며 폼 제출·인젝션·로직 결함을 능동/수동 스캔으로 찾는다. 출처: https://tuxcare.com/blog/open-source-vulnerability-scanner/
- **적합 — 낮음~중간.** 사이드도어는 이미 AI 에이전트 + 실제 재현으로 웹 보조 시스템을 검증하므로 ZAP식 범용 크롤링은 중복이다. 다만 발견 단계(숨은 경로·파라미터 수집) 보강용으로만 제한적 참고 가치가 있다.

#### (7) Gitleaks / TruffleHog — 시크릿 탐지
- 핵심 기능: 저장소·파일에서 노출된 비밀(토큰·키)을 탐지한다. Trivy와 함께 2026년 AppSec 단골 도구로 꼽힌다. 출처: https://appsecsanta.com/open-source-tools
- **적합 — 중간.** 보조 시스템·파트너 포털에 노출된 설정 파일·시크릿은 PP 룰(PP-04 업로드, PP-07 내부 서비스 노출 등)과 맞닿아 있다. 단독 기능보다 PP 룰군(노출 탐지)의 하나로 넣는 것이 맞다.

### 1.3 v3.0에 넣을 기능 우선순위 (최종 5개)

| 순위 | 기능 | 근거 도구 | 왜 사이드도어에 맞는가 |
|---|---|---|---|
| P1 | **YAML 선언형 커스텀 룰 템플릿** (PP 룰을 YAML로 정의·추가·버전 관리, 심각도·태그·재현 단계 포함) | Nuclei | 코드 수정 없이 고객별 보조 시스템 검사를 추가할 수 있어 판매 제품의 확장성이 됨. PP-01~PP-10을 템플릿화하면 룰 기여·공유도 가능. 출처: https://qaskills.sh/blog/nuclei-security-scanning-qa-guide-2026 |
| P2 | **발견 lifecycle + SLA·담당자·재스캔 검증 워크플로** (발견→우선순위→담당자 지정→조치→재스캔 검증→종료, SLA 기한·MTTR 지표) | DefectDojo | PP-2.0의 '패치 전/후 증명'을 운영 워크플로로 확장하는 것. 감사로그·보고서와 직결. 출처: https://testguild.com/tools/defectdojo , https://fixthevuln.com/vuln-tracking.html |
| P3 | **예약 스캔 + 역할별 예약 PDF 보고서** (주기 스캔, 분석가/관리자/감사자용 뷰 분리, 예약 PDF 내보내기) | OpenVAS, Wazuh | v3.0 예정 기능(예약 스캔·PDF 내보내기)과 일치. 운영 제품의 최소 조건. 출처: https://www.codesecure.in/blogs/wazuh-custom-dashboards-executive-reporting |
| P4 | **노출 기반 우선순위 (자산 노출도 + 악용 가능성)** (인터넷 노출 여부, EPSS·CISA KEV 같은 악용 신호로 순위 조정) | DefectDojo Asset Exposure, SLA 가이드 | CVSS/심각도만으로는 금융 외곽 시스템의 실제 위험을 못 가름. '어디가 뚫리면 돈이 새는가'가 판매 포인트. EPSS·KEV 연동 실효성은 미확인. 출처: https://defectdojo.com/blog/10-new-defectdojo-features-changing-how-teams-manage-vulnerability-risk , https://brinqa.byryze.com/how-to-build-a-vulnerability-remediation-workflow-with-jira |
| P5 | **중복 제거 + 스캐너 결과 통합 (SARIF/JSON 가져오기)** (동일 발견의 중복 합치기, 외부 스캐너 결과 흡수) | DefectDojo, Trivy | 대상이 3개 시스템에서 늘어나면 같은 취약점이 시스템마다 따로 뜨는 노이즈가 생긴다. 외부 스캔 결과까지 흡수하면 '외곽 시스템 보안의 단일 창구'가 됨. 출처: https://testguild.com/tools/defectdojo |

**의도적으로 넣지 않는 것:** OpenVAS식 범용 네트워크 스캔 엔진(타깃 불일치·무거움), Wazuh식 풀 SIEM(범위 초과), Trivy식 컨테이너·IaC 스캔 본체(타깃이 웹 보조 시스템). 이 판단의 근거는 1.2절 각 항목에 있다.

---

## 2. 대시보드 디자인 동향 조사 — SOC 운영 콘솔에 적용할 방향

조사 전제: SOC 대시보드는 '예쁘게 보여주는 화면'이 아니라 '다음 행동을 결정하는 화면'이어야 한다는 것이 2025~2026년 공통 지적이다. 대시보드는 늘었지만 맥락은 얇아졌고, 분석가는 요약하느라 시간을 쓴다는 비판이 있다. 출처: https://graylog.org/post/2025-security-trends-that-defined-the-soc-and-what-2026-will-demand/

### 방향 1. 결과 중심 4밴드 레이아웃 — "신뢰 → 변화 → 다음 할 일 → 추세" 고정 순서
- 첫 화면을 4개 밴드로 고정한다. (1) 데이터 신뢰 상태(수집·스캔 상태, 끊긴 커넥터, 오래된 결과), (2) 마지막 확인 이후 바뀐 것, (3) 지금 처리할 일(큐), (4) 과거 추세. 고정 모듈은 8개 이하로 제한한다. 출처: https://staging.fuselabcreative.com/cybersecurity-dashboard-design/
- 사이드도어 적용: 최상단에 '스캔 상태·승인 대기·수집 건강' 스트립을 두고, 그 아래 '신규 발견', '처리 큐(승인 대기 중인 AI 검증)', '패치 전/후 추세' 순으로 배치한다. 지금의 단계 카드(발견→검사→검증→보고) 흐름은 유지하되, 상태 스트립을 최상단에 추가한다.

### 방향 2. 심각도를 '글자'가 아니라 '시각적 무게'로 — 트리아지 계층 복원
- 모든 알림을 같은 무게로 그리면 안 된다. 색·크기·위치로 긴급함을 먼저 느끼게 하고, 심각도는 글자로 읽는 것이 아니라 한눈에 보여야 한다. 출처: https://www.thecaraballogroup.com/blog/alert-fatigue-dashboard-design
- 사이드도어 적용: 발견 목록을 심각도 순으로 고정 정렬하고, Critical 행은 더 크고 굵게, 좌측 4px 심각도 레일을 단다. 행 높이는 기본 40px, 고밀도 모드 32px로 한다. 출처: https://dpopstudio.co/blog/security-dashboard-ui-teardown-alert-hierarchy-log-density-guardianops

### 방향 3. 점진적 공개 + 맥락 인라인 — 클릭 수를 줄인다
- 알림 카드에는 '유지할지 버릴지' 결정에 필요한 최소 필드만 보여주고 나머지는 상세 뷰로 넘긴다. 깊이는 2단계까지. 자산 중요도·관련 알림·영향 범위는 알림 옆에 인라인으로 둔다. 클릭 한 번이 수천 건에서는 큰 비용이다. 출처: https://www.thecaraballogroup.com/blog/alert-fatigue-dashboard-design
- 사이드도어 적용: 발견 행에 '자산·심각도·재현 요약·담당자·SLA 남은 시간'을 인라인으로 두고, 클릭 시에만 AI 재현 증거(요청·응답·스크린샷)와 승인 패널을 연다. 승인 카드는 지금처럼 노란 테두리로 눈에 띄게 유지한다.

### 방향 4. 역할별 뷰 분리 — 분석가 / 관리자 / 경영진·감사
- 분석가 뷰는 실시간 큐 중심, 경영진 뷰는 30~90일 추세·자세·커버리지 중심, 감사 뷰는 규정 매핑 중심으로 완전히 다르게 만든다. 같은 화면을 역할마다 다르게 보여주는 것이 아니라, 뷰 자체를 분리한다. 출처: https://www.codesecure.in/blogs/wazuh-custom-dashboards-executive-reporting , https://staging.fuselabcreative.com/cybersecurity-dashboard-design/
- 사이드도어 적용 (v3.0 로그인·권한과 연결): 분석가 = 스캔·검증·승인 콘솔, 관리자 = 대상·예약·SLA·팀 현황, 경영진/감사 = 월간 추세·패치율·ISMS-P 증적 보고서(PDF). ISMS-P는 은행의 법정 의무가 아니므로 증적 자동화는 보조 논리로만 쓴다. 한국 규정 매핑표는 미확인이므로, 감사 뷰의 규정 항목은 ISMS-P 대조 후 확정한다.

### 방향 5. 색상 절제 + 색맹 안전 — 심각도 색은 상태에만 쓴다
- 색상 예산은 작고 의미가 크다. 60%는 조용한 배경·크롬, 30%는 데이터 색(6~8개 시리즈 이하), 10%만 상태·강조색에 쓴다. 빨강은 나쁨, 초록은 좋음, 노랑은 주의라는 의미는 협상 불가다. 색맹(약 8%의 남성) 대응을 위해 색만으로 의미를 전달하지 말고 아이콘·도형·글자를 함께 쓴다. 출처: https://github.com/lyderhansen/splunk-knowledge/blob/HEAD/plugins/splunk-dashboard-studio/skills/ds-ref-color/SKILL.md , https://dpopstudio.co/blog/security-dashboard-ui-teardown-alert-hierarchy-log-density-guardianops
- 심각도 색을 장식·브랜드·차트 시리즈에 쓰지 않는다. 빨강을 다른 곳에 쓰면 경고로서 힘이 빠진다. 텍스트는 4.5:1, 비텍스트 표식은 3:1 대비를 지킨다. 출처: https://ingotui.com/blog/security-dashboard-design
- 사이드도어 적용: 심각도 토큰을 5개(Critical/High/Medium/Low/Info)로 고정하고, 각각 도형을 짝짓는다(예: Critical=채워진 팔각형, High=삼각형, Medium=원, Low=대시 — 도형안은 제안이며 확정 아님). 다크 모드용 색은 라이트 모드 색을 그대로 쓰지 말고 따로 정의한다.

### 방향 6. 온보딩 — 첫 스캔까지 3단계, 빈 화면을 '할 일'로 만든다
- 이 항목은 이번 조사에서 SOC 전용 온보딩 패턴을 직접 확인하지 못했으므로 '미확인(일반 UX 관행 기반 제안)'이다. 다만 방향 1·4의 '다음 행동 중심' 원칙에서 도출되는 적용안이다.
- 사이드도어 적용안: 첫 로그인 시 (1) 대상 시스템 등록(모의 시스템 1개 자동 제공) → (2) 첫 스캔 실행 → (3) 첫 승인·보고서 확인, 3단계 체크리스트를 상단에 고정한다. 데이터가 없는 빈 화면에는 '스캔할 대상이 없습니다'가 아니라 '대상 추가하기' 버튼과 예상 소요 시간을 보여준다. AI 검증 승인 대기 상태는 온보딩 단계와 별개로 항상 상단에 노출한다.

### 방향 7. AI는 '감독받는 1차 판단'으로 — 요약은 보여주되 결정권은 사람에게
- 2026년 전망으로, AI는 요약·그룹화·다음 단계 제안까지 하고, 검증·재정의 권한은 사람이 갖는 '감독받는 1차 판단(supervisory first pass)'이 제시된다. 출처: https://graylog.org/post/2025-security-trends-that-defined-the-soc-and-what-2026-will-demand/
- Splunk도 2026년 전망에서 동적 시각화·생성형 UI가 조사를 단순화하되, 대시보드는 경영진용 기준점으로 남는다고 본다. 출처: https://www.splunk.com/en_us/blog/ciso-circle/ai-generative-ui-security-analyst-investigations.html
- 사이드도어 적용: AI 공격자 에이전트의 판단은 '제안 카드'로 보여주고, 승인 없이는 검증·보고가 진행되지 않는 현재 게이트를 유지한다. AI 요약 옆에 '근거 보기(재현 로그)' 링크를 항상 둔다. 생성형 UI 전면 도입은 시기상조로 판단한다(미확인: 한국 금융권 도입 사례 없음).

### 방향 8. 정보 밀도 규칙 — 모노스페이스·표 형식 숫자·의미 없는 움직임 금지
- 로그·해시·IP·타임스탬프에만 모노스페이스(13px/행간 20px)를 쓰고, UI 라벨은 비례 폰트를 쓴다. 숫자는 표 형식(tabular) 숫자로 자릿수를 맞춘다. 의미 없는 애니메이션은 주의력을 빼앗으므로 쓰지 않는다. 출처: https://dpopstudio.co/blog/security-dashboard-ui-teardown-alert-hierarchy-log-density-guardianops , https://staging.fuselabcreative.com/cybersecurity-dashboard-design/
- 사이드도어 적용: 현재 단일 파일 대시보드의 폰트·숫자 표기를 이 규칙으로 정리한다. Critical 항목에만 제한적 펄스 효과를 쓰고, 나머지는 정적 유지한다.

---

## 3. 색상 팔레트 제안 (v3.0 운영 콘솔용)

현재 PP-2.0 대시보드는 네이비 계열 보안 운영 스타일이다. 아래는 그 기조를 유지하면서 방향 5의 규칙을 적용한 제안이다. **HEX 값 중 출처가 있는 것은 표에 적었고, 나머지는 제안값(출처 없음)이다.**

### 3.1 기본 표면 (다크 모드 기준, 제안)
| 역할 | 제안 HEX | 비고 |
|---|---|---|
| 배경 (가장 어두움) | #0B1220 (제안) | 네이비 기조 유지 |
| 카드 표면 | #111A2E (제안) | 배경보다 1단 밝게 |
| 카드 표면 (강조/호버) | 미확정 | 확정값은 디자인 확정 시 정한다 |

> 표기 오류 방지: 강조 표면 HEX는 미확정이다. 확정값은 디자인 확정 시 정한다. (이 행은 의도적으로 비워 둠 — 색상값을 임의로 만들지 않기 위함.)

### 3.2 심각도·상태 색 (출처 있는 값 우선)
Splunk Dashboard Studio 색상 가이드의 다크 테마 의미 색상을 기준으로 한다. 출처: https://github.com/lyderhansen/splunk-knowledge/blob/HEAD/plugins/splunk-dashboard-studio/skills/ds-ref-color/SKILL.md

| 상태 | 다크 테마 HEX (출처 있음) | 라이트 테마 HEX (출처 있음) | 용도 |
|---|---|---|---|
| Critical / 오류 | #DC4E41 | #C0392B | 경보·실패·임계 초과 |
| High / 상승 | #F1813F | #C05C00 | 소프트 한계 초과 |
| Warning | #F8BE34 | #D4820A | 한계 접근·성능 저하 |
| OK / 정상 | #53A051 | #2B9E44 | 정상 동작 |
| Info / 중립 | (출처에서 뒷부분 미확인) | (미확인) | 정보성 데이터 — 청록/시안 계열 제안이나 HEX 미확정 |

- 위 HEX는 Splunk 가이드의 값이지 사이드도어 전용 측정값이 아니다. 실제 적용 전 WCAG 대비(텍스트 4.5:1)를 재측정해야 한다. GuardianOps 사례에서는 Critical 5.6:1, High 6.2:1, Medium 7.4:1로 AA를 통과시켰다고 한다. 출처: https://dpopstudio.co/blog/security-dashboard-ui-teardown-alert-hierarchy-log-density-guardianops
- 강조색(액센트)은 청록/시안 계열을 정보용으로만 쓰고, 빨강·주황·노랑은 심각도 전용으로 남겨 둔다. 브랜드 네이비는 배경·크롬에만 쓴다.

### 3.3 타이포·밀도 (제안)
- UI 라벨: 비례 산세리프(예: Inter 계열 — 확정 아님), 로그·IP·해시·타임스탬프: 모노스페이스 13px/행간 20px. 출처: https://dpopstudio.co/blog/security-dashboard-ui-teardown-alert-hierarchy-log-density-guardianops
- 숫자: 표 형식 숫자(tabular figures). 출처: https://www.mejba.me/prompts/cybersecurity-platform-dark-ui-designer
- 행 높이: 기본 40px, 고밀도 32px. 출처: https://dpopstudio.co/blog/security-dashboard-ui-teardown-alert-hierarchy-log-density-guardianops

---

## 4. 화면 구성안 (v3.0 운영 콘솔, 제안)

```
┌─────────────────────────────────────────────────────────────────┐
│ 상태 스트립 (56px): 스캔 상태 · 승인 대기 N건 · 수집 건강 · 시간  │
├──────────┬──────────────────────────────────────┬───────────────┤
│ 좌측 네비 │ ① 신규/변화 (오늘 바뀐 것)            │ 우측: 선택된  │
│ 대상     │ ② 처리 큐 — 심각도 순, 4px 레일,     │ 발견의 맥락  │
│ 스캔     │    인라인 맥락(자산·SLA·담당자)       │ (재현 증거·  │
│ 발견     │ ③ 패치 전/후 비교 + 추세              │  승인 카드)   │
│ 보고서   │ ④ (관리자 탭) 대상·예약·SLA 현황      │              │
│ 설정     │ ⑤ (경영진 탭) 월간 추세·패치율·보고서  │              │
└──────────┴──────────────────────────────────────┴───────────────┘
```

- 4밴드 순서(신뢰→변화→다음 할 일→추세)와 역할별 뷰 분리(방향 1·4)를 합친 구성이다. 출처: https://staging.fuselabcreative.com/cybersecurity-dashboard-design/ , https://www.codesecure.in/blogs/wazuh-custom-dashboards-executive-reporting
- 첫 화면 고정 모듈은 8개 이하로 유지한다. 출처: https://staging.fuselabcreative.com/cybersecurity-dashboard-design/
- 승인 카드는 노란 테두리로 상단 고정(PP-2.0 유지), 승인 없이는 검증·보고가 진행되지 않는다.

---

## 5. 미확인 사항 (후속 확인 필요)

1. 한국 금융·공공 기준 매핑: ISMS-P·개인정보보호법·금융보안원 기준과 PP 룰의 대응표 — 이번 조사에서 확인하지 못함. '미확인'.
2. SLA 기한의 한국 기준: Critical 48시간 vs 7일 등 가이드가 엇갈리며, 한국 금융권 권고값은 확인하지 못함. '미확인'.
3. EPSS·CISA KEV 연동의 실효성(한국 외곽 시스템 대상) — 확인하지 못함. '미확인'.
4. Strix 등 AI 침투 테스트 도구의 사이드도어 대비 차별점 — 확인하지 못함. '미확인'.
5. SOC 온보딩 전용 패턴 — SOC 특화 출처를 확인하지 못함. 방향 6은 일반 UX 관행 기반 제안. '미확인'.
6. Info/중립 색상 HEX, 강조 표면 HEX — 출처에서 확인하지 못함. '미확인' (임의값 기재 안 함).
7. GitHub 스타 수는 2026-12-12 검색 시점의 스냅샷이며, 이후 변동 가능. '미확인(시점 한정)'.

---

## 6. 출처 목록

- https://git-stars.org/en/repositories/topic/vulnerability-detection
- https://github.com/sivolko/cybersec-oss-showcase
- https://appsecsanta.com/open-source-tools
- https://www.socsimulator.com/blog/open-source-vulnerability-scanners
- https://attaxion.com/blog/vulnerability-scanning-tools/
- https://tuxcare.com/blog/open-source-vulnerability-scanner/
- https://dev.to/byte-guard/15-best-free-security-tools-in-2026-2e6p
- https://qaskills.sh/blog/nuclei-security-scanning-qa-guide-2026
- https://oneuptime.com/blog/post/2026-03-02-run-nuclei-automated-vulnerability-scanning-ubuntu/view
- https://testguild.com/tools/defectdojo
- https://defectdojo.com/blog/10-new-defectdojo-features-changing-how-teams-manage-vulnerability-risk
- https://fixthevuln.com/vuln-tracking.html
- https://www.decryptiondigest.com/blog/vulnerability-remediation-developer-sla-workflow
- https://brinqa.byryze.com/how-to-build-a-vulnerability-remediation-workflow-with-jira
- https://www.codesecure.in/blogs/wazuh-custom-dashboards-executive-reporting
- https://dargslan.com/blog/wazuh-siem-complete-guide-2026-free-open-source-security-monitoring
- https://graylog.org/post/2025-security-trends-that-defined-the-soc-and-what-2026-will-demand/
- https://www.thecaraballogroup.com/blog/alert-fatigue-dashboard-design
- https://www.splunk.com/en_us/blog/ciso-circle/ai-generative-ui-security-analyst-investigations.html
- https://staging.fuselabcreative.com/cybersecurity-dashboard-design/
- https://dpopstudio.co/blog/security-dashboard-ui-teardown-alert-hierarchy-log-density-guardianops
- https://ingotui.com/blog/security-dashboard-design
- https://github.com/lyderhansen/splunk-knowledge/blob/HEAD/plugins/splunk-dashboard-studio/skills/ds-ref-color/SKILL.md
- https://www.mejba.me/prompts/cybersecurity-platform-dark-ui-designer

---

## 7. 2026-12-12 2차 조사 — GitHub 트렌드 보안 기술 평가 (2차)

- 조사일: 2026-12-12. 근거: `~/workspace/research_notes/github-trending-security-20261212/report.md` (트렌드 조사, 372줄), `p2-engine-design.md` (P2 엔진 연동 설계).
- 기준 시점: E2E 160개 ALL PASS, 룰셋 PP-3.1, 에이전트 6단계 조건부 체인. v3.0 P1~P3(YAML 커스텀 룰·발견 lifecycle·예약 스캔)는 이미 구현됨.
- 평가 기준: (a) 포지셔닝(보조 시스템 인가 검증·패치 재검증·증적) 적합성, (b) 외주·협력사 + 중소 금융 타깃에 도움, (c) 구현 비용·안전성(목업·격리, 승인 게이트 유지), (d) 라이선스 호환성(상용 판매).

### 7.1 평가표 — 넣는다 / 보류한다 / 안 넣는다

| 기술 | 분야 | 결정 | 이유 | 라이선스 |
|---|---|---|---|---|
| Nuclei (33.7k★) | 템플릿 스캐너 | **넣는다** | PP 룰 10종의 공백(CVE·오설정 탐지)을 메움. 템플릿=룰 확장성이 판매 포인트. 이번에는 Nuclei 템플릿 호환 러너를 Python으로 구현(자사 템플릿만, GET/HEAD 탐지). Nuclei 바이너리 서브프로세스 연동은 후속 단계 | MIT |
| ffuf (17.2k★) | 웹 퍼저 | **넣는다** | 워드리스트 열거의 한계(고정 16경로)를 메움. soft-404 보정 + 재귀 + 외부 워드리스트로 발견 강화. 미등재 자산 찾기와 직결 | MIT |
| PP-11 하드코딩 비밀정보 | 비밀정보 탐지 (Gitleaks/Betterleaks 기법) | **넣는다** | 외주 시스템 설정·JS 번들에 박힌 키 탐지. PP 룰의 자연스러운 확장. 네이티브 룰로 구현(바이너리 미사용) | MIT 참고 |
| BOLA/IDOR 심화 | API 보안 (BreakCurl식 두 사용자 교차 검증) | 보류 | PP-01이 IDOR 1차 커버 중. 심화 룰은 다음 사이클에 PP-01 확장으로 검토 | BreakCurl MIT |
| Amass (15.5k★) | 패시브 발견 | 보류 | CT 로그·패시브 소스 발견은 유효하나 외부 네트워크 필요, 오프라인 테스트 불가. 설계만 참고 | Apache-2.0 |
| OWASP ZAP (16.4k★) | DAST | 보류 | 패시브 보완 유용하나 PP 룰과 중복 크고 데몬 운영 부담(Java). 패시브부터 다음 단계 검토 | Apache-2.0 |
| sqlmap (39k★) | SQLi 검증 | 보류 | PP-06 교차 검증 외 새 기여 없음. GPL-2.0 법무 검토 선행 필요 | GPL-2.0 |
| Strix·PentAGI | AI 레드팀 에이전트 | 설계 참고만 | 에이전트 그래프·익스플로잇 증명 아이디어만 참고. 통째로 내장하지 않음 | Apache-2.0 / MIT |
| Trivy·OSV-Scanner | 컨테이너·의존성 CVE | 보류 | 웹 보조 시스템과 직접 관련 낮음. 패치 재검증 범위 확장 시 검토 | Apache-2.0 |
| Semgrep (17.8k★) | 정적 점검 | 보류 | 소스코드 접근 전제. 외주 시스템 정적 보완 시 검토 | LGPL-2.1 |
| Probo·Comp AI | 증적·GRC | 설계 참고만 | 증거 체인·전자 서명 아이디어만 참고. Comp AI는 AGPL이라 내장 금지 | Probo MIT / Comp AI AGPL-3.0 |
| DefectDojo | 발견 관리 | 설계 참고만 | 중복제거·파서 생태계 아이디어 참고. lifecycle은 이미 구현됨 | BSD-3-Clause |
| Wazuh·SIEM | 관제 | 안 넣는다 | 범위 밖. 웹훅 연동 지점으로만 | — |
| OASM·reNgine·Shannon·TruffleHog·Tracecat | ASM·시크릿·SOAR | 안 넣는다 | AGPL/GPL-3.0 내장 금지. 참고·외부 호출만 | AGPL/GPL-3.0 |
| Decepticon | 풀체인 C2 에이전트 | 안 넣는다 | C2·횡적이동은 범위·신뢰 부담이 큼. 공격 경로 그래프 설계 참고만 | Apache-2.0 |
| ARTEX | AI 펜테스트 | 제외 | 내장 금지 확정(트로이 이미지·AGPL·스코프 미비) | — |

### 7.2 이번 사이클 구현 (상위 3개)

1. **Nuclei 템플릿 호환 러너** — `scanner/nuclei.py` + `rules/nuclei/` 자사 템플릿 + `/api/engines/nuclei/run`·`/status`. GET/HEAD 탐지만, 자사 템플릿 화이트리스트, 재현 단계는 승인 게이트 유지. Nuclei 바이너리 서브프로세스 연동은 배포 환경에 바이너리가 있을 때 후속 단계로.
2. **ffuf 방식 발견 강화** — `scanner/discovery.py`에 soft-404 보정 + 재귀(깊이 2) + 외부 워드리스트 `wordlists/paths.txt`. 기존 16경로는 필수 포함. 자산 수 회귀(E2E 63개) 유지가 조건.
3. **PP-11 하드코딩 비밀정보 점검** — `scanner/checks.py` 신규 룰. 목업 취약 모드에 합성 비밀정보가 든 JS/설정 파일을 두고 패치 모드에서 제거. 룰셋 PP-3.1 → PP-3.2.

**구현 완료 (2026-12-12):** 위 3개 전부 구현·검증 완료. E2E `tests/test_e2e.py` **168개 ALL PASS**(기존 160개 + 신규 8개), 독립 테스트 Nuclei 26개·PP-11 26개·발견 15개 각자 ALL PASS. 최종 수치: 발견 63개, 룰 11종, 취약 33건 → 패치 후 0건. 상세는 `FINAL_REPORT.md` 20장 참조. 대시보드 승인 센터의 AI 에이전트 문구도 4단계 → 6단계 체인으로 정정했다.

### 7.3 미확인 사항

- 각 저장소 LICENSE·최근 릴리스는 2차 출처 기준. 도입 전 직접 확인 필요(BBOT·APIGuard·AKCA 등 일부 라이선스 미확인).
- Nuclei 바이너리 서브프로세스 연동의 실제 동작은 이 VM에서 확인 못 함(Go·바이너리 미설치).
- 스타 수는 2026-11~12월 집계 시점 스냅샷.
