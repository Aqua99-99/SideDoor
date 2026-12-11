# PerimeterProof — Docker 격리용 (선택 사항)
# 로컬 격리(127.0.0.1 바인딩 + 허용목록)가 기본이며, Docker는 발표 환경에서
# 목업을 완전히 분리하고 싶을 때 사용한다. 외부 네트워크는 차단한다.
FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
EXPOSE 8000 8001
CMD ["sh", "-c", "python -m uvicorn mock_app.main:app --host 127.0.0.1 --port 8001 & python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 & wait"]
