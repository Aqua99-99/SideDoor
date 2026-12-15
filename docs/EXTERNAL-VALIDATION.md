# 외부 앱 검증 — 방향 B 기록 (Juice Shop)

SideDoor가 자기가 만든 목업이 아닌 외부 앱에서도 동작하는지 확인하는
작업의 기록이다. 결론부터 정직하게 적는다.

## 결론 (2026-12-15)

- **Juice Shop 실물 인스턴스 실행 검증은 아직 하지 못했다.**
  이 환경에는 Docker/podman이 없고, PHP/MySQL도 없으며(DVWA 불가),
  Juice Shop 소스 클론은 네트워크 egress 제한으로 막혔다
  (`git clone` HTTP 403). Juice Shop은 npm 레지스트리에도 게시돼
  있지 않다. crAPI는 다중 서비스라 Docker 없이는 띄울 수 없다.
- **대신 한 것 — 픽스처 검증:** Juice Shop의 공개 API 표면을 기준으로
  타겟 프로파일 `profiles/juice-shop.yaml`을 작성하고, 그 API 형태를
  재현한 로컬 픽스처 서버(`tests/test_external_profile.py`)에 대해
  `run_checks(profile)`를 실제로 실행했다. 취약 모드에서는 활성
  7종 중 6종(PP-01·02·05·06·08·09)이 취약, PP-03이 양호로
  판정됐고, 패치 모드(소유자 검사·민감 필드 필터·파라미터화 검색·
  페이지 상한·보안 헤더)에서는 7종 전부 양호로 뒤집혔다.
- 이 픽스처는 우리가 만든 재현이다. **"외부 앱 실증 완료"가 아니다.**
  실물 응답이 픽스처와 다르면(필드명, 시드 id, 상태 코드) 판정도
  달라질 수 있다. 실물 검증은 Docker가 있는 환경에서 아래 절차로
  해야 하며, 그때까지 이 문서는 "픽스처 검증"으로만 인용한다.

## 프로파일 매핑 — 무엇이 맞고 무엇이 안 맞았나

Juice Shop 표면에 PP 룰을 대입하면서 드러난 차이와 조치:

| 룰 | Juice Shop 표면 | 결과 |
| --- | --- | --- |
| PP-01 IDOR | `GET /rest/basket/1` (관리자 장바구니, 소유자 검사 없음) | 활성. 단 응답이 `{data: {...}}` 래퍼라 엔진 확장 필요(아래) |
| PP-02 과도한 데이터 | `GET /api/Users/2` 자기 레코드에 password 해시 등 | 활성. 래퍼 동일 |
| PP-03 무인증 노출 | `GET /api/Users/1` 토큰 없음 → 401 | 활성. 인증 자체는 동작함을 확인하는 음성 대조 |
| PP-04 업로드 | 민원 첨부 `/file-upload` | **비활성.** 목업식 업로드+목록 저장 확인 구조와 달라 억지로 켜면 오탐 |
| PP-05 노출 경로 | `/ftp` 디렉터리 목록 | 활성 |
| PP-06 SQLi | `GET /rest/products/search?q=` | 활성. 응답이 `{data: [...]}` 목록이라 count 방식 확장 필요 |
| PP-07 SSRF | fetch 파라미터 표면 없음 | **비활성.** 해당 표면이 없는 앱에 룰을 강제하지 않는다 |
| PP-08 보안 헤더 | `GET /` | 활성 |
| PP-09 대량 조회 | `GET /api/Users` 전건 반환(limit 무시) | 활성. 목록 길이 count 확장 필요 |
| PP-10 관리자 경로 | `/administration` SPA 라우트 | **비활성.** 비인증에도 index.html 200이라 "200 = 취약" 판정이 오탐 |
| PP-11 비밀정보 | 프런트 번들 `/main.js` | **비활성.** 번들이 커서 max_chars 절단이 판정을 왜곡할 수 있어 실물 확인 전에는 켜지 않음 |

인증은 목업(정적 헤더 토큰)과 달리 로그인 JWT다. 프로파일의
`auth.type: bearer` + `login.token_path: authentication.token`으로
표현했고, 로그인 토큰 값은 evidence에 적지 않는다(행위자 id만).

## 엔진 확장 (방향 B에서 필요해진 것)

목업 전용 가정이 두 곳 남아 있어 일반화했다. 기본 동작은 그대로라
목업 프로파일 findings는 변하지 않는다.

1. **자원 래퍼 해제** — `resources[].data_path`: PP-01/PP-02가
   최상위 JSON만 보던 것을, `data_path: data`처럼 지정하면
   `{status, data: {...}}` 안쪽을 본다.
2. **목록 count** — `checks[].count_path`: PP-06/PP-09가 최상위
   `count` 정수만 보던 것을, `count_path: data`면 그 위치의
   목록 길이를 건수로 쓴다.

두 필드 모두 점 표기 경로 형식을 스키마 검증에서 강제한다
(`../etc`, `data;drop` 같은 값은 `ProfileError`로 거부).

## 실물 검증 절차 (Docker 있는 환경에서)

```bash
# 1) 로컬 격리 인스턴스 기동 (127.0.0.1에만 게시)
docker run -d --name juice-shop -p 127.0.0.1:3000:3000 bkimminich/juice-shop:latest
# 2) 시드 id 확인 — 장바구니/사용자 id가 프로파일과 다르면
#    profiles/juice-shop.yaml의 resources 경로를 실제 값으로 맞춘다
# 3) 프로파일로 실행
SIDEDOOR_PROFILE=juice-shop ./run.sh   # 또는 run_checks(load_profile("juice-shop"))
```

실물에서 확인할 것: 활성 7종의 판정이 픽스처 기대와 같은지,
PP-03이 401 양호인지, PP-06 페이로드(`%' OR 1=1--`)가 실제로
전체 반환을 만드는지, PP-09 목록 건수가 임계값(20)을 넘는지.
결과가 다르면 이 문서와 프로파일을 실물 기준으로 고치고, 그때
"실증"으로 표기한다.

## 남은 한계

- crAPI·DVWA 프로파일은 만들지 않았다. Juice Shop 하나로 표면
  차이를 확인하는 것이 먼저였고, 세 앱을 얕게 흉내 내는 것보다
  하나를 정직하게 검증하는 편이 낫다고 판단했다.
- 발견(discovery)·인가 지도(authz_map)는 여전히 목업 표면 기준이다.
- 패치 재검증·증명서(`mode_toggle`)는 목업 전용 machinery라 외부
  앱에는 적용되지 않는다. 외부 앱에서는 탐지 판정까지만 검증했다.
