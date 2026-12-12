#!/bin/bash
# SideDoor 실행 스크립트
# 사용법: ./run.sh            (로컬 모드: 목업 + 내부 서비스 + 대시보드 기동, 포그라운드)
#        ./run.sh test       (E2E 테스트 1회 실행)
#        ./run.sh compose    (Docker Compose 모드 — Docker가 없으면 로컬 멀티 모드로 대체)
# 알려진 한계: 자식 uvicorn 하나가 죽어도 나머지는 계속 뜨고 스크립트는
# 끝나지 않는다 (wait만 있고 실패 감지가 없다). 종료는 ./stop.sh로 한다.
# trap은 INT/TERM만 처리하고 EXIT 정리는 없다.
set -e
cd "$(dirname "$0")"
# .env가 있으면 환경변수로 읽는다 (SECRET_KEY·관리자 계정 등. 없으면 기본값으로 동작).
if [ -f .env ]; then
  set -a; . ./.env; set +a
fi
if [ ! -d .venv ]; then
  python3 -m venv .venv
  .venv/bin/pip install -q -r requirements.txt
fi
if [ "$1" = "test" ]; then
  .venv/bin/python tests/test_e2e.py
  exit $?
fi
if [ "$1" = "compose" ]; then
  if docker compose version >/dev/null 2>&1; then
    echo "Docker Compose 모드로 기동합니다."
    docker compose up --build
    exit $?
  fi
  echo "Docker가 이 환경에 없습니다. docker-compose.yml 문법은 테스트에서 검증하고,"
  echo "로컬 멀티 시스템 모드(동일 구성, 로컬 프로세스)로 기동합니다."
  echo "발표 환경에서 Docker가 있으면 'docker compose up --build'로 같은 구성을 띄울 수 있습니다."
fi
echo "목업(대출모집인): http://127.0.0.1:8001/health"
# 데모 대상 3종 자동 시드 (app/store.py _init의 DEFAULT_TARGETS).
# Compose 모드에서는 시드 URL이 서비스 이름으로 바뀐다.
echo "내부 서비스:       http://127.0.0.1:8002/health"
echo "목업(ODS):         http://127.0.0.1:8003/health"
echo "목업(외주 파트너): http://127.0.0.1:8004/health"
echo "대시보드:          http://127.0.0.1:8000  (Ctrl+C로 종료)"
.venv/bin/python -m uvicorn mock_app.main:app --host 127.0.0.1 --port 8001 &
MOCK_PID=$!
MOCK_SERVICE=ods MOCK_DB_PATH="$PWD/mock_app/customers-ods.db" .venv/bin/python -m uvicorn mock_app.main:app --host 127.0.0.1 --port 8003 &
ODS_PID=$!
MOCK_SERVICE=partner MOCK_DB_PATH="$PWD/mock_app/customers-partner.db" .venv/bin/python -m uvicorn mock_app.main:app --host 127.0.0.1 --port 8004 &
PARTNER_PID=$!
.venv/bin/python -m uvicorn mock_app.internal_service:app --host 127.0.0.1 --port 8002 &
INTERNAL_PID=$!
.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 &
APP_PID=$!
trap "kill $MOCK_PID $ODS_PID $PARTNER_PID $INTERNAL_PID $APP_PID" INT TERM
wait
