#!/bin/bash
# PerimeterProof MVP 실행 스크립트
# 사용법: ./run.sh          (목업 8001 + 대시보드 8000 기동, 포그라운드)
#        ./run.sh test     (E2E 테스트 1회 실행)
set -e
cd "$(dirname "$0")"
if [ ! -d .venv ]; then
  python3 -m venv .venv
  .venv/bin/pip install -q -r requirements.txt
fi
if [ "$1" = "test" ]; then
  .venv/bin/python tests/test_e2e.py
  exit $?
fi
echo "목업:   http://127.0.0.1:8001/health"
echo "대시보드: http://127.0.0.1:8000  (Ctrl+C로 종료)"
.venv/bin/python -m uvicorn mock_app.main:app --host 127.0.0.1 --port 8001 &
MOCK_PID=$!
.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 &
APP_PID=$!
trap "kill $MOCK_PID $APP_PID" INT TERM
wait
