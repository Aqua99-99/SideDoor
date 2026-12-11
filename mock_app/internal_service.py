"""내부 서비스 목업 (127.0.0.1:8002) — PP-07 SSRF 진짜 재현용.

실제 HTTP 서버다. `/metadata`는 클라우드 메타데이터 서비스를 흉내 낸
합성 더미 엔드포인트이며, 반환하는 값은 전부 "SYNTHETIC-..." 자리표시자다.
실제 자격증명·토큰·내부 비밀은 일절 없다.

이 서비스는 127.0.0.1에만 바인딩되며, PerimeterProof 실습 안에서만
도달할 수 있다. mock_app의 /api/fetch는 취약 모드에서만 이 서비스로
실제 HTTP 요청을 보낸다.
"""
from __future__ import annotations

from fastapi import FastAPI

app = FastAPI(title="Mock 내부 메타데이터 서비스 (합성 더미)")


@app.get("/health")
def health():
    return {"status": "ok", "service": "internal-metadata", "synthetic": True}


@app.get("/")
def index():
    return {"service": "internal-metadata", "kind": "내부 전용(목업)", "synthetic": True}


@app.get("/metadata")
def metadata():
    return {
        "service": "internal-metadata",
        "role": "mock-metadata",
        "synthetic": True,
        "instance": "SYNTHETIC-INSTANCE-001",
        "note": "합성 더미 메타데이터 — 실제 클라우드 자격증명 아님",
    }
