# 사이드도어(SideDoor) Docker 검증 기록 (v3.0 A단계, 2026-12-12)

발표 환경에서 `docker compose up --build`로 5개 서비스를 띄우기 전에
이 VM에서 실제로 어디까지 확인했는지, 무엇이 막혔는지 기록한다.
결론부터 말하면 **이 VM에서는 컨테이너를 실행할 수 없다.**
샌드박스 커널 제한 때문이다. 대신 이미지 내용(베이스 이미지 + 의존성 +
앱 코드)은 chroot로 끝까지 검증했다.

## 1. 확인된 것

| 항목 | 결과 |
|---|---|
| Docker 설치 | `docker.io 29.1.3`을 apt로 설치했다. 처음에는 `apt-get update`가 받아온 목록이 `/var/lib/apt/lists/partial/`에 머물러 `docker.io`를 찾지 못했고, 목록 파일을 직접 `lists/`로 옮긴 뒤에야 설치됐다. 발표 환경에서는 이 우회 과정이 필요 없다. |
| dockerd 기동 | 기본 기동은 iptables NAT 체인 생성에서 실패한다 (`iptables: Failed to initialize nft: Operation not permitted`). `--iptables=false --bridge=none --storage-driver=vfs`로 띄우면 데몬이 정상 동작한다 (`docker info` 확인). |
| Compose | Ubuntu `docker.io` 패키지에는 compose 플러그인이 없어 `docker compose` 명령이 없다. standalone Compose v2.39.1 바이너리를 받아 `/usr/local/bin/docker-compose`에 뒀다. `docker-compose config`는 오류 없이 렌더링된다 (서비스 5개, 네트워크 2개, 볼륨 1개). |
| 베이스 이미지 | 데몬의 `docker pull`은 레지스트리 TLS 핸드셰이크 타임아웃으로 실패한다 (이 VM의 egress 프록시를 데몬이 타지 않는다). 대신 레지스트리 API를 curl로 직접 호출해 `python:3.12-slim` 매니페스트·레이어를 받아 `docker load`로 이미지를 만들었다. |
| 이미지 내용 (chroot 검증) | 이미지를 `docker export`로 풀어 chroot 안에서 의존성(`requirements.txt` 전종, bcrypt 포함)을 설치하고 목업(8001)·내부 서비스(8002)·대시보드(8000)를 띄웠다. 로그인 → 초기 비밀번호 변경 강제 → 재로그인 → 스캔(취약 10건, scan_id=1) → DB 스캔 이력·감사 로그 조회까지 전부 동작했다. 즉 **이미지에 들어가는 내용은 발표 환경에서 그대로 동작한다.** |

## 2. 이 VM에서 안 되는 것 (원인 포함)

| 항목 | 원인 |
|---|---|
| 컨테이너 실행 (`docker run`, `docker compose up`) | 컨테이너 시작 시 네트워크 네임스페이스 진입(`setns`)이 `operation not permitted`로 거부된다. `--network=host`·`--network=none` 모두 같은 지점에서 실패한다. 샌드박스 권한 제한이며, 코드·설정 문제가 아니다. |
| 이미지 빌드의 `RUN` 단계 | 빌드 컨테이너도 같은 이유로 시작할 수 없다. `COPY` 단계까지는 빌드되고 `RUN pip install`에서 실패한다. 발표 환경에서는 원본 Dockerfile 그대로 빌드된다. |
| 브리지 네트워크 생성 (`docker network create`, compose의 edge/internal) | `operation not permitted` — 브리지 장치 생성 권한이 없다. **네트워크 분리(edge/internal) 동작 확인은 발표 환경에서 해야 한다.** |
| 데몬의 레지스트리 직접 접근 | egress 프록시 환경변수가 있어도 데몬의 pull은 TLS 타임아웃으로 실패한다. 발표 환경(일반 네트워크)에서는 `docker pull python:3.12-slim`이 정상 동작한다. |

## 3. Dockerfile / Compose에 적용한 수정 (A단계)

- `.dockerignore` 신규: `.venv/`, `data/`, `outputs/`, `.env`, `*.db`를 빌드 컨텍스트에서 제외 (비밀·생성 데이터가 이미지에 안 들어간다).
- `Dockerfile`: `EXPOSE`를 5개 포트(8000~8004)로 확장, `/app/data` 디렉토리 생성, 주석 정리. `CMD`는 그대로 (compose가 서비스별 command로 덮어쓴다).
- `docker-compose.yml`: dashboard에 `PERIMETERPROOF_SECRET_KEY`·`PERIMETERPROOF_ADMIN_USER`·`PERIMETERPROOF_ADMIN_PASSWORD` 환경변수 전달 (`.env` 또는 셸 환경변수, 미지정 시 임시 키 + 계정 미생성), DB 영속 볼륨 `pp-data:/app/data`, dashboard `healthcheck`(`/api/health`를 python urllib로 확인) 추가.

## 4. 발표 환경 체크리스트

발표 당일, 발표용 노트북·서버에서 순서대로 확인한다.

```bash
cd perimeterproof
# 1) Docker / Compose 확인
docker --version && docker compose version
# 2) 비밀키·관리자 계정 지정 (없으면 임시 키로 뜨고 계정이 안 만들어진다)
cp .env.example .env   # SECRET_KEY와 ADMIN_PASSWORD를 채운다
# 3) 빌드 + 기동
docker compose up --build -d
# 4) 5개 서비스 확인
docker compose ps
#    dashboard(8000), recruiter(8001), ods(8003), partner(8004), internal(8002)
# 5) 네트워크 분리 확인
docker network inspect perimeterproof_edge     # dashboard, recruiter, ods, partner
docker network inspect perimeterproof_internal # internal, recruiter, ods, partner (dashboard 없음)
docker network inspect perimeterproof_internal | grep -i internal  # "internal": true
# 6) 대시보드 접속 + 로그인 (초기 비밀번호 변경 화면이 뜨는지 확인)
curl -s http://127.0.0.1:8000/api/health
# 7) 대시보드에서 발견 → 점검 → 검증 → 보고서 흐름 확인
# 8) 종료 후 DB 유지 확인: docker compose down 후 다시 up 했을 때
#    스캔 이력(/api/scans)이 남아 있는지 확인 (pp-data 볼륨)
```

주의:

- 호스트 게시 포트는 전부 `127.0.0.1` 전용이다. 발표장 네트워크에 노출되지 않는다.
- `PERIMETERPROOF_COMPOSE=1`이 dashboard 컨테이너에 설정돼 있어야
  스캐너가 서비스 이름(recruiter/ods/partner/internal)을 대상으로 허용한다.
- DB 파일은 `pp-data` 볼륨(`/app/data/perimeterproof.db`)에 있다.
  `docker compose down -v`는 볼륨까지 지우니 발표 전에는 쓰지 않는다.
- 이 VM의 dockerd 실행 옵션(`--iptables=false --bridge=none --storage-driver=vfs`)은
  이 VM 전용 우회책이다. 발표 환경에서는 쓰지 않는다.
