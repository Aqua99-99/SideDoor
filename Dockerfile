# PerimeterProof — Docker 격리용 (선택 사항)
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
EXPOSE 8000 8001 8002 8003 8004
# 기본 CMD는 로컬 단일 컨테이너 실행용이다. docker-compose.yml이 서비스별
# command로 덮어쓴다 (dashboard 8000 / recruiter 8001 / ods 8003 /
# partner 8004 / internal 8002).
CMD ["sh", "-c", "python -m uvicorn mock_app.main:app --host 127.0.0.1 --port 8001 & python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 & wait"]
