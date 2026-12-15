# 타겟 프로파일 — 점검 대상을 YAML로 기술하기

점검 룰 PP-01~PP-11이 필요로 하는 대상별 값(경로·계정·소유자 매핑·
민감 필드·페이로드·임계값)은 코드가 아니라 타겟 프로파일
`profiles/<name>.yaml`에 있다. `scanner/checks.py`의
`run_checks(profile)`가 프로파일의 `checks` 목록 순서대로 실행한다.
기본 프로파일은 `profiles/sidedoor-mock.yaml`(합성 데이터 로컬 목업)이고,
외부 앱용으로 `profiles/juice-shop.yaml`(OWASP Juice Shop 표면)이 있다.
외부 검증의 범위와 한계는 `docs/EXTERNAL-VALIDATION.md`를 본다.

## 사용법

```bash
# 기본 프로파일 교체 (profiles/<name>.yaml)
SIDEDOOR_PROFILE=sidedoor-mock ./run.sh
```

```python
from scanner.profile import load_profile
from scanner.checks import run_checks

findings = run_checks(load_profile("sidedoor-mock"))
# 주소만 다른 같은 표면(멀티 시스템)이면:
findings = run_checks(load_profile("sidedoor-mock").with_base_url("http://127.0.0.1:8003"))
# 기존 호출 호환: 문자열 URL은 기본 프로파일에 주소만 교체한다.
findings = run_checks("http://127.0.0.1:8001")
```

API에서는 스캔·에이전트 계획·사고 재현·패치 증명서 요청에
`"profile": "<name>"`을 넣을 수 있다. 이름만 받으며(경로 구분자 거부),
모르는 이름·스키마 오류는 400이다. 생략하면 기본 프로파일을 쓴다.

## 스키마 (profile_version 1)

```yaml
profile_version: 1
name: sidedoor-mock
description: "..."
base_url: http://127.0.0.1:8001   # 로컬만 허용 (validate_base_url 강제)

auth:
  type: header        # header | bearer | cookie
  header: X-Recruiter-Token   # header 방식의 헤더 이름
  # scheme: Bearer            # bearer 방식 (기본 Authorization: Bearer <token>)
  # cookie_name: session      # cookie 방식
  # login:                    # actor에 token이 없을 때 로그인해 토큰 획득
  #   path: /login
  #   method: POST            # GET | POST
  #   body_type: json         # json | form
  #   body: {username: "{username}", password: "{password}"}
  #   token_path: data.token  # 응답 JSON에서 토큰 위치 (cookie 방식은 생략 가능)

actors:               # 교차 계정
  - id: recruiter-a
    role: recruiter
    token: token-a    # 또는 credentials: {username: ..., password: ...}
  - id: recruiter-b
    role: recruiter
    token: token-b

resources:            # 자원과 소유자 매핑
  - id: customer-75
    path: /recruiter/loans/75
    owner_of: recruiter-b            # 이 자원을 소유한 actor id
    identity_fields: [id, name]      # PP-01: 본문에 있어야 데이터로 인정
    display_fields: [id, name, loan_status]
    sensitive_fields: [rrn, phone]   # PP-02: 노출되면 취약
    # data_path: data                # 응답이 {data: {...}} 래퍼면 안쪽 위치

mode_toggle:          # 선택. 목업 패치 모드 전환 엔드포인트 (verify/증명서)
  path: /admin/mode
  header: X-Admin-Token   # 토큰 값은 환경변수 SIDEDOOR_ADMIN_TOKEN

checks:               # 나열한 순서대로 실행. enabled: false면 건너뜀
  - id: PP-01
    actor: recruiter-a
    resource: customer-75
  # ... 룰별 필드는 아래 표
```

### 룰별 필드

| 룰 | 필수 | 선택 | 의미 |
| --- | --- | --- | --- |
| PP-01 | `actor`, `resource` | `detail` | actor가 남(`owner_of` ≠ actor)의 자원을 조회. 소유자와 같으면 프로파일 검증에서 거부 |
| PP-02 | `actor`, `resource` | `detail` | 자기 자원 응답의 `sensitive_fields` 노출. actor는 소유자여야 함 |
| PP-03 | `path` | `detail` | 토큰 없이 조회 |
| PP-04 | `actor`, `upload_path` | `list_path`, `filename`, `content`, `content_type`, `file_field`, `stored_field`, `uploads_field`, `filename_field`, `exists_field`, `detail` | 무해한 마커 업로드 + 목록에서 저장 확인 |
| PP-05 | `path` 또는 `paths` | `detail` | 디버그 경로 노출 |
| PP-06 | `actor`, `path`, `payload`, `baseline_query` | `param`, `count_field`, `count_path`, `query_kind_field`, `result_marker`, `detail` | 주입 검색 vs 베이스라인 비교. `count_path`는 목록 응답(`{data: [...]}`)의 길이를 건수로 씀 |
| PP-07 | `actor`, `path` | `param`, `target_url`, `success_marker_field`, `success_note`, `detail` | fetch 파라미터 SSRF. `target_url`이 없으면 내부 메타데이터 URL(로컬/Compose) |
| PP-08 | `required_headers` | `path`(기본 `/`), `detail` | 보안 헤더 누락 |
| PP-09 | `actor`, `path`, `limit`, `threshold` | `limit_param`, `count_field`, `count_path`, `detail` | 대량 조회 허용 (`count_path` 의미는 PP-06과 동일) |
| PP-10 | `path` | `detail` | 토큰 없이 관리자 경로 조회 |
| PP-11 | `paths` | `max_chars`, `detail` | 정적 파일 비밀정보 패턴 (값은 evidence에 적지 않음) |

공통 선택 필드: `enabled`(기본 true), `detail`(finding 설명 문구 덮어쓰기).
모르는 키·모르는 룰 id·없는 actor/resource 참조는 로드 시점에
`ProfileError`로 거부한다. 조용히 무시하지 않는다.

## 정직한 범위와 한계

- **프로파일이 생겼다고 범용 스캐너가 된 것은 아니다.** 룰의 의미
  구조(교차 계정 2개, 소유자 매핑이 있는 자원, 검색/목록 응답,
  업로드+목록 확인, fetch 파라미터 등)는 그대로이며, 그 구조에 맞는
  대상만 프로파일로 표현할 수 있다. Juice Shop 프로파일
  (`profiles/juice-shop.yaml`)은 만들었지만 실물 인스턴스 실행은
  아직 하지 못했고, API 형태 픽스처 검증까지만 했다
  (`docs/EXTERNAL-VALIDATION.md`). 의미 구조가 안 맞는 룰
  (PP-04·07·10·11)은 그 프로파일에서 비활성화했다.
- 발견(discovery 워드리스트)·인가 지도(authz_map)·조치 가이드
  (remediation)는 아직 목업 표면 기준이다.
- 대상 제한은 그대로다. `base_url`은 127.0.0.1/localhost(Compose
  모드에서는 내부 서비스 이름)만 허용되고, PP-07 `target_url`도
  루프백/내부 호스트만 허용된다. 실금융망·제3자 시스템 스캔은
  프로파일로도 할 수 없다.
- 실제 비밀번호·토큰을 프로파일 YAML에 적어 커밋하지 마라.
  `sidedoor-mock`의 token-a/token-b는 합성 목업 토큰이다. 로그인으로
  얻은 토큰은 evidence에 적지 않고 행위자 id만 적는다.
- 패치 모드 전환(`mode_toggle`)은 목업 전용 machinery다. 실제
  대상에는 이런 스위치가 없으므로 패치 전후 검증·증명서는 목업
  환경에서만 동작한다.
