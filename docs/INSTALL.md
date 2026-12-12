# 사이드도어(SideDoor) v3.0 설치 가이드

외주·협력사와 중소 금융기관의 보조 시스템 대상 인가 검증·패치 재검증·증적 플랫폼. Docker Compose 한 번으로 실행한다. 금융보안원 Atlas ASM의 외부 발견을 대체하는 것이 아니라, Atlas가 보지 못하는 내부 인가 검증·패치 재검증·증적을 보완한다.

## 1. 준비물

| 항목 | 요구 사항 |
|---|---|
| OS | Linux / macOS / Windows(WSL2) |
| Docker | Docker Engine 24+ + Compose v2 |
| 포트 | 8000(대시보드), 8001(모집인 목업), 8002(내부 서비스), 8003(ODS 목업), 8004(파트너 목업) — 전부 127.0.0.1 전용 |
| 디스크 | 최소 2GB (이미지 + DB + 폰트 포함) |

> 로컬 개발 실행만 하려면 Docker 없이 Python 3.12 + `./run.sh`로도 된다(2장 참고).
> 이 VM(샌드박스)에서는 컨테이너 실행이 제한돼 실제 기동 검증은 발표 환경에서
> 해야 한다. 상세 원인과 체크리스트는 `docs/DOCKER.md` 참고.

## 2. Docker Compose로 실행 (권장)

```bash
git clone https://github.com/Aqua99-99/SideDoor.git
cd SideDoor
cp .env.example .env
# .env를 열어 PERIMETERPROOF_ADMIN_PASSWORD를 바꾼다
# PDF 한글 폰트 준비 (바이너리라 GitHub에는 포함되지 않는다. 1회만, 인터넷 필요)
curl -sL -o /tmp/NotoSansKR.ttf "https://github.com/google/fonts/raw/main/ofl/notosanskr/NotoSansKR%5Bwght%5D.ttf"
python3 -m venv .venv && .venv/bin/pip install fonttools
.venv/bin/python scripts/subset_font.py /tmp/NotoSansKR.ttf
docker compose up --build -d
```

- 대시보드: http://127.0.0.1:8000
- 초기 관리자: `.env`의 `PERIMETERPROOF_ADMIN_USER` / `PERIMETERPROOF_ADMIN_PASSWORD`
- 첫 로그인 시 비밀번호 변경이 강제된다. 변경 전에는 다른 기능을 쓸 수 없다.
- 데이터는 `pp-data` 볼륨에 저장된다(SQLite DB). 컨테이너를 내려도 유지된다.

종료:

```bash
docker compose down        # 컨테이너만 종료 (데이터 유지)
docker compose down -v     # 데이터까지 전부 삭제 (주의)
```

## 3. 로컬 실행 (Docker 없이)

```bash
cp .env.example .env   # 관리자 비밀번호 설정
# PDF 한글 폰트 준비 (바이너리라 GitHub에는 포함되지 않는다. 1회만, 인터넷 필요)
curl -sL -o /tmp/NotoSansKR.ttf "https://github.com/google/fonts/raw/main/ofl/notosanskr/NotoSansKR%5Bwght%5D.ttf"
python3 -m venv .venv && .venv/bin/pip install fonttools
.venv/bin/python scripts/subset_font.py /tmp/NotoSansKR.ttf
./run.sh               # 목업 5종 + 대시보드 기동
./run.sh test          # E2E 테스트 1회 (서버 자동 기동·종료)
./stop.sh              # 종료
```

첫 실행 시 `.venv`를 만들고 의존성을 설치한다(Python 3.12, FastAPI).
폰트가 없으면 PDF 내보내기가 500이 되므로, 로컬 실행에서도 2장과 같은
폰트 준비 3줄이 필요하다 (Docker 설치 절차 2장 참고).

## 4. 환경변수 (.env)

`.env.example` 참고. 핵심 항목:

| 변수 | 설명 | 기본값 |
|---|---|---|
| `PERIMETERPROOF_ADMIN_USER` | 초기 관리자 계정 | (미설정 시 계정 미생성; `.env.example`은 `admin`) |
| `PERIMETERPROOF_ADMIN_PASSWORD` | 초기 관리자 비밀번호 | 미설정 시 기동 안내 |
| `PERIMETERPROOF_LLM_BASE_URL` / `_API_KEY` / `_MODEL` | AI 에이전트용 OpenAI 호환 LLM (선택) | 미설정 시 휴리스틱 폴백 |
| `PERIMETERPROOF_DATA_DIR` | SQLite DB 저장 위치 | `data/` |

`.env`는 `.gitignore`로 제외돼 있다. 절대 GitHub에 올리지 않는다.

환경변수 접두사는 호환성을 위해 `PERIMETERPROOF_*`를 유지한다(기존 `.env`·배포 환경과의 호환성 때문이며, 내부 식별자라 사용자에게 보이지 않는다).

## 5. 첫 스캔 5분 온보딩

대시보드에 로그인하면 온보딩 3단계가 보인다.

1. **대상 등록** — 데모용 목업 3종(대출모집인/ODS/파트너)이 이미 등록돼 있다.
   목업 3종은 DB 초기화 시 자동 시드(`app/store.py`의 `DEFAULT_TARGETS` + `INSERT OR IGNORE`)로 등록된다.
   Compose 모드에서는 시드 URL이 서비스 이름(`recruiter`/`ods`/`partner`)으로 바뀐다.
   실제 대상은 대상 관리에서 추가한다(승인된 로컬·내부 대상만 가능).
2. **첫 스캔** — 전체 현황에서 "전체 스캔" 실행. 발견 72개 자산, 취약 33건이 나온다.
3. **첫 승인·보고서** — 승인 센터에서 검증 승인을 하고, 보고서에서 PDF를 받는다.

## 6. 문제 해결

| 증상 | 확인 사항 |
|---|---|
| `docker compose up` 실패 | `docker compose config`로 문법 확인, `docs/DOCKER.md` 4장 체크리스트 |
| 로그인 안 됨 | `.env`의 관리자 계정·비밀번호 확인, 컨테이너 재기동 |
| 스캔 시 403 | 대상이 등록·활성화돼 있는지 확인(미등록 대상은 스캔 불가) |
| PDF 한글 깨짐 | `app/fonts/`의 Noto Sans KR 서브셋 폰트 존재 확인 |
| 포트 충돌 | 8000~8004 사용 중인 프로세스 종료 후 재시도 |

## 7. 데모 모드

목업 3종은 취약 모드/패치 모드를 전환할 수 있다. 발표용 데모는
취약 모드에서 스캔 → 승인 → 검증(패치 전 33건 → 후 0건) → 보고서 순서로
진행한다. 데모 데이터는 전부 합성 데이터다.

## 8. 망분리(오프라인) 환경 설치

핵심망·폐쇄망에 두는 도구가 전제이므로, 설치 자체가 인터넷 없이 끝나야 한다.
실행 시점에는 외부 통신이 필요 없다.

1. **폰트 서브셋 생성 (인터넷 되는 곳에서 준비):** PDF 한글 폰트 서브셋(`app/fonts/`)은
   2장의 절차로 미리 만든다. 폰트는 **빌드 전에** 빌드 컨텍스트에 있어야 한다
   (Dockerfile이 `COPY . .`로 빌드 시점의 `app/fonts/`를 이미지에 넣고, Compose에
   폰트 볼륨 마운트가 없다). 빌드 후에 반입하면 이미지 안에는 들어가지 않는다.
2. **`docker compose build`:** 1단계의 폰트가 포함된 상태로 이미지를 빌드한다.
3. **이미지 이름 확인 후 `docker save`:** `docker compose images`로 이미지 5개의
   이름을 확인한 뒤(프로젝트명-서비스명 형태의 자동 태그, 프로젝트명은 클론
   디렉터리명에서 오므로 `SideDoor` 클론 기준), 해당 이름으로 `docker save`해
   이미지 tar를 만든다.
4. **매체 이동·`docker load`:** tar를 매체로 옮겨 대상 환경에서 `docker load`로 불러온다.
5. **`.env` 작성:** `.env`(관리자 비밀번호)는 매체로 옮긴 뒤 대상 환경에서
   직접 만든다. `.env`를 이미지·저장소에 넣지 않는다.
6. **`docker compose up -d`:** 대상 환경에서 기동한다.
7. **확인:** `docs/DOCKER.md` 4장 체크리스트로 5개 서비스·네트워크 분리·대시보드 접속을 확인한다.
- **의존성:** Python 의존성은 이미지 안에 포함돼 있어, 실행 환경에서
  별도 다운로드가 필요 없다.

- 한계: 이 오프라인 반입 절차는 문서화 단계이며, 실제 폐쇄망 이전·기동은
  발표·배포 환경에서 직접 확인해야 한다(이 VM에서는 컨테이너 실행 자체가
  제한돼 검증하지 못했다. `docs/DOCKER.md` 참고).
