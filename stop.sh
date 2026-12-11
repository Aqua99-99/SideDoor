#!/bin/bash
# 실행 중인 PerimeterProof 서버(8000~8004)를 종료한다.
pkill -f "uvicorn mock_app.main:app" 2>/dev/null || true
pkill -f "uvicorn mock_app.internal_service:app" 2>/dev/null || true
pkill -f "uvicorn app.main:app" 2>/dev/null || true
echo "stopped"
