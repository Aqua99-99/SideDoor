# SideDoor — Docker 격리용 (선택 사항)
# 로컬 격리(127.0.0.1 바인딩 + 허용목록)가 기본이며, Docker는 발표 환경에서
# 목업을 완전히 분리하고 싶을 때 사용한다. 외부 네트워크는 차단한다.
# .dockerignore가 .venv/·data/·outputs/·.env를 제외하므로 빌드 컨텍스트에
# 비밀·생성 데이터가 들어가지 않는다.
FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
# 대시보드 SQLite DB 경로 (compose에서는 pp-data 볼륨을 마운트한다)
RUN mkdir -p /app/data
# 비루트 실행 (M-10, P2): 컨테이너 안에서 root로 돌리지 않는다.
# sidedoor 사용자가 /app 아래(DB·목업 DB·보고서 출력)를 쓸 수 있게
# 소유권을 넘긴다. pp-data 볼륨은 처음 만들 때 이 마운트 지점의 소유권을
# 그대로 물려받으므로, 기존에 root 소유로 만들어진 볼륨이 있으면
# 볼륨을 지우고 다시 만드는 것이 안전하다 (docker compose down -v — 단,
# DB가 지워지니 백업 후 실행할 것. docs/OPERATIONS.md 11장 참조).
RUN groupadd -r sidedoor && useradd -r -g sidedoor sidedoor \
    && chown -R sidedoor:sidedoor /app
USER sidedoor
EXPOSE 8000 8001 8002 8003 8004
# 기본 CMD는 로컬 단일 컨테이너 실행용이다. docker-compose.yml이 서비스별
# command로 덮어쓴다 (dashboard 8000 / recruiter 8001 / ods 8003 /
# partner 8004 / internal 8002).
# 단독 실행(docker run)은 recruiter(8001) + dashboard(8000) 2개 서비스만
# 띄운다. ods(8003)/partner(8004)/internal(8002)이 없어 PP-07 피벗·
# 멀티 시스템 데모는 안 되므로, 전체 데모는 docker compose로 띄운다.
CMD ["sh", "-c", "python -m uvicorn mock_app.main:app --host 127.0.0.1 --port 8001 & python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 & wait"]
