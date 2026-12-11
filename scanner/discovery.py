"""발견 모듈 — 목업 도메인에서 서브도메인/API 자동 목록화.

방법 (기획서 5장):
1. 경로 열거: 후보 경로 워드리스트를 GET으로 확인해 살아 있는 자산을 찾는다.
2. Host 헤더 서브도메인 탐색: `<후보>.mock.local` Host 헤더로 요청해
   목업이 구분해 응답하는 자산을 찾는다. (로컬에서만 동작)
3. 분류: 모집인용 / 직원용 / 관리용 / 외주·제휴 / API 로 태깅한다.
"""
from __future__ import annotations

import httpx

from .config import validate_base_url

PATH_CANDIDATES = [
    ("/", "진입점"),
    ("/recruiter/loans", "모집인용"),
    ("/recruiter", "모집인용"),
    ("/recruiter/search", "모집인용"),
    ("/recruiter/upload", "모집인용"),
    ("/api/fetch", "API"),
    ("/api/loans/1", "API"),
    ("/api/public/loans/1", "API"),
    ("/api/v1/loans/1", "API"),
    ("/ods", "직원용"),
    ("/staff", "직원용"),
    ("/admin", "관리용"),
    ("/debug", "관리용"),
    ("/partner", "외주/제휴"),
    ("/login", "진입점"),
    ("/health", "진입점"),
]

SUBDOMAIN_CANDIDATES = ["recruiter", "ods", "staff", "admin", "api", "partner", "external"]

KIND_BY_PATH = {
    "/recruiter": "모집인용",
    "/api": "API",
    "/ods": "직원용",
    "/staff": "직원용",
    "/admin": "관리용",
    "/debug": "관리용",
    "/partner": "외주/제휴",
}


def _kind(path: str) -> str:
    for prefix, kind in KIND_BY_PATH.items():
        if path.startswith(prefix):
            return kind
    return "진입점"


def discover(base_url: str, timeout: float = 5.0) -> list[dict]:
    base = validate_base_url(base_url)
    assets: dict[str, dict] = {}
    with httpx.Client(timeout=timeout, follow_redirects=True, trust_env=False) as client:
        # 1) 경로 열거
        for path, _ in PATH_CANDIDATES:
            try:
                resp = client.get(base + path)
            except httpx.RequestError:
                continue
            # 404는 없는 자산이므로 제외. 401/403은 존재하지만 인증이 필요한 자산이다.
            if resp.status_code < 500 and resp.status_code != 404:
                assets[path] = {
                    "asset": path,
                    "kind": _kind(path),
                    "method": "path-enum",
                    "status": resp.status_code,
                }
        # 2) Host 헤더 서브도메인 탐색
        for sub in SUBDOMAIN_CANDIDATES:
            try:
                resp = client.get(base + "/", headers={"Host": f"{sub}.mock.local"})
            except httpx.RequestError:
                continue
            if resp.status_code == 200:
                try:
                    info = resp.json().get("host_asset") or {}
                except Exception:
                    info = {}
                if info:
                    key = f"{sub}.mock.local"
                    assets[key] = {
                        "asset": key,
                        "kind": info.get("kind", "미분류"),
                        "method": "host-header",
                        "status": 200,
                        "path": info.get("path", "/"),
                    }
    return sorted(assets.values(), key=lambda a: a["asset"])
