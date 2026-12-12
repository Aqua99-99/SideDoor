#!/bin/bash
# 실행 중인 SideDoor 서버(8000~8004)를 종료한다.
# pkill만으로는 간헐적으로 서버가 남는 문제(포트 충돌 반복 원인)가 있어,
# 종료 후 포트 기준으로 리스너가 전부 사라졌는지 최대 10초간 확인하고,
# 남은 리스너는 포트 기준 PID를 찾아 SIGTERM → SIGKILL로 확실히 끝낸다.
# 참고: 아래 pkill 패턴("uvicorn mock_app.main:app" 등)은 이 프로젝트의
# uvicorn 기동 명령에만 해당한다. 같은 패턴의 다른 프로세스가 있으면
# 함께 종료될 수 있으니, 발표 환경에서 다른 uvicorn을 띄우지 않는다.
set -u
cd "$(dirname "$0")"

PORTS="8000 8001 8002 8003 8004"

# 포트에 리스너가 있는지 확인한다. 있으면 0, 없으면 1을 반환한다.
port_listening() {
  local port="$1"
  if command -v ss >/dev/null 2>&1; then
    ss -tln 2>/dev/null | grep -q ":${port} "
  elif command -v lsof >/dev/null 2>&1; then
    lsof -iTCP:"${port}" -sTCP:LISTEN -t >/dev/null 2>&1
  else
    # 최후 수단: /proc/net/tcp*에서 로컬 포트와 LISTEN 상태(0A)를 직접 본다.
    local hex
    hex=$(printf '%04X' "${port}")
    grep -qi ":${hex} .* 0A" /proc/net/tcp /proc/net/tcp6 2>/dev/null
  fi
}

# 포트에 붙은 리스너 PID 목록을 출력한다.
port_pids() {
  local port="$1"
  if command -v ss >/dev/null 2>&1; then
    ss -tlnp 2>/dev/null | grep ":${port} " | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u
  elif command -v lsof >/dev/null 2>&1; then
    lsof -iTCP:"${port}" -sTCP:LISTEN -t 2>/dev/null | sort -u
  elif command -v fuser >/dev/null 2>&1; then
    fuser "${port}"/tcp 2>/dev/null | tr ' ' '\n' | grep -E '^[0-9]+$' | sort -u
  fi
}

pkill -f "uvicorn mock_app.main:app" 2>/dev/null || true
pkill -f "uvicorn mock_app.internal_service:app" 2>/dev/null || true
pkill -f "uvicorn app.main:app" 2>/dev/null || true

# 최대 10초간 포트가 비기를 기다린다.
remaining=""
for _ in $(seq 1 20); do
  remaining=""
  for port in $PORTS; do
    if port_listening "$port"; then
      remaining="$remaining $port"
    fi
  done
  [ -z "$remaining" ] && break
  sleep 0.5
done

# 아직 남은 포트가 있으면 포트 기준 PID를 찾아 SIGTERM → SIGKILL한다.
if [ -n "$remaining" ]; then
  for port in $remaining; do
    pids=$(port_pids "$port")
    if [ -n "$pids" ]; then
      echo "port $port: listener PID(s) $pids — sending SIGTERM"
      # shellcheck disable=SC2086
      kill $pids 2>/dev/null || true
    else
      echo "port $port: listener PID를 찾지 못했습니다 (ss/lsof/fuser 없음)"
    fi
  done
  sleep 2
  for port in $remaining; do
    if port_listening "$port"; then
      pids=$(port_pids "$port")
      if [ -n "$pids" ]; then
        echo "port $port: still listening after SIGTERM — sending SIGKILL to $pids"
        # shellcheck disable=SC2086
        kill -9 $pids 2>/dev/null || true
      fi
    fi
  done
  sleep 1
fi

# 최종 확인
leftover=""
for port in $PORTS; do
  if port_listening "$port"; then
    leftover="$leftover $port"
  fi
done

if [ -z "$leftover" ]; then
  echo "stopped: ports 8000-8004 are all free"
  exit 0
else
  echo "FAILED: still listening on port(s):$leftover" >&2
  exit 1
fi
