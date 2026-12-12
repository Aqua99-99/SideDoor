"""발견 모듈 — 목업 도메인에서 서브도메인/API 자동 목록화.

방법 (기획서 5장 + ffuf 방식 강화):
1. soft-404 보정: 발견 전에 무작위 경로를 먼저 요청해 기준 응답
   (상태·본문 해시)을 잡는다. 이후 응답이 기준과 동일하면 없는
   경로가 200을 돌려주는 soft-404이므로 자산에서 제외한다.
2. 경로 열거: 외부 워드리스트(wordlists/paths.txt, 버전 고정 데이터)를
   GET으로 확인해 살아 있는 자산을 찾는다. (method="path-enum")
3. 재귀 탐색 (깊이 2): 발견된 자산의 1단계 접두사(예: /api/, /recruiter/)
   아래에 흔한 하위 경로 단어를 한 번 더 훑는다. 이미 본 경로는 다시
   요청하지 않으며, 재귀에서 새로 찾은 자산은 method="ffuf"로 표시한다.
4. Host 헤더 서브도메인 탐색: `<후보>.mock.local` Host 헤더로 요청해
   목업이 구분해 응답하는 자산을 찾는다. (로컬에서만 동작)
5. 분류: 모집인용 / 직원용 / 관리용 / 외주·제휴 / API 로 태깅한다.
"""
from __future__ import annotations

import hashlib
import secrets
from pathlib import Path

import httpx

from .config import validate_base_url

# 기존 고정 경로 16개. 워드리스트 파일이 없을 때의 폴백이며,
# wordlists/paths.txt 앞 16개와 동일하게 유지한다.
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

# 외부 워드리스트 (버전 고정 데이터 파일 — 다운로드하지 않고 직접 선별).
WORDLIST_PATH = Path(__file__).resolve().parents[1] / "wordlists" / "paths.txt"

# FastAPI 자동 문서 경로는 자산으로 세지 않는다. 프레임워크가 자동 생성하는
# 메타데이터(OpenAPI 스펙·문서 UI)라 점검 대상 앱의 자산이 아니기 때문이다.
# 워드리스트에 넣어 탐색은 하되, 200이 돌아와도 자산 목록에는 넣지 않는다.
FRAMEWORK_METADATA_PATHS = {"/docs", "/openapi.json", "/redoc", "/openapi.yaml"}

SUBDOMAIN_CANDIDATES = ["recruiter", "ods", "staff", "admin", "api", "partner", "external"]

# 재귀 탐색(깊이 2)에서 디렉터리 접두사 아래에 훑을 하위 경로 단어.
# 목업의 실제 하위 라우트(/admin/mode, /recruiter/uploads)를 찾는 것이
# 목적이라 mode, uploads를 포함한다. 이 단어들은 워드리스트에도 있어
# 목업에서는 깊이 1에서 먼저 발견되고, 재귀는 그 외 숨은 하위 경로를
# 찾는 용도이다 (가짜 서버 긍정 테스트는 tests/test_discovery.py 참고).
RECURSION_WORDS = [
    "admin", "login", "config", "backup", "status", "health",
    "api", "v1", "v2", "docs", "search", "users",
    "settings", "dashboard", "internal", "debug", "test", "public",
    "data", "files", "mode", "uploads",
]

# 재귀 깊이 상한. 1단계=워드리스트 열거, 2단계=접두사 아래 한 번 더 훑기.
MAX_RECURSION_DEPTH = 2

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


def _load_wordlist() -> list[str]:
    """wordlists/paths.txt를 읽는다. 파일이 없으면 내장 16개 경로로 폴백한다."""
    try:
        lines = WORDLIST_PATH.read_text(encoding="utf-8").splitlines()
    except OSError:
        return [p for p, _ in PATH_CANDIDATES]
    paths = []
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line not in paths:
            paths.append(line)
    return paths or [p for p, _ in PATH_CANDIDATES]


def _calibrate_soft404(client: httpx.Client, base: str) -> tuple[int, str] | None:
    """soft-404 보정: 존재하지 않을 무작위 경로를 요청해 기준 응답을 잡는다.

    목업은 없는 경로에 404를 주므로 기준은 보통 (404, 본문 해시)가 된다.
    없는 경로에도 200을 돌려주는 서버(soft-404)에서는 기준이 (200, 해시)가
    되어, 이후 모든 동일 응답이 자산에서 제외된다.
    """
    probe = f"/__sidedoor_probe_{secrets.token_hex(4)}"
    try:
        resp = client.get(base + probe)
    except httpx.RequestError:
        return None
    return (resp.status_code, hashlib.sha256(resp.content).hexdigest())


def _is_soft404(resp: httpx.Response, baseline: tuple[int, str] | None) -> bool:
    """응답이 보정 기준과 동일(상태 같고 본문 해시 같음)하면 soft-404이다."""
    if baseline is None:
        return False
    return (resp.status_code == baseline[0]
            and hashlib.sha256(resp.content).hexdigest() == baseline[1])


def _is_asset(resp: httpx.Response, baseline: tuple[int, str] | None) -> bool:
    """살아 있는 자산인지 판정한다. 404와 soft-404는 제외한다.

    401/403은 존재하지만 인증이 필요한 자산이다.
    """
    if resp.status_code >= 500 or resp.status_code == 404:
        return False
    return not _is_soft404(resp, baseline)


def discover(base_url: str, timeout: float = 5.0) -> list[dict]:
    base = validate_base_url(base_url)
    assets: dict[str, dict] = {}
    visited: set[str] = set()
    # follow_redirects=False (H-06): 리다이렉트를 추종하지 않는다.
    with httpx.Client(timeout=timeout, follow_redirects=False, trust_env=False) as client:
        # 0) soft-404 보정 — 발견 전에 기준 응답을 잡는다.
        baseline = _calibrate_soft404(client, base)

        def _probe(path: str, method: str, depth: int) -> None:
            """경로 하나를 요청해 자산이면 기록한다. 이미 본 경로는 건너뛴다."""
            if path in visited or depth > MAX_RECURSION_DEPTH:
                return
            visited.add(path)
            if path in FRAMEWORK_METADATA_PATHS:
                return
            try:
                resp = client.get(base + path)
            except httpx.RequestError:
                return
            if _is_asset(resp, baseline):
                assets[path] = {
                    "asset": path,
                    "kind": _kind(path),
                    "method": method,
                    "status": resp.status_code,
                }

        # 1) 경로 열거 (깊이 1) — 외부 워드리스트
        for path in _load_wordlist():
            _probe(path, "path-enum", depth=1)

        # 2) 재귀 탐색 (깊이 2) — 발견된 자산의 1단계 접두사 아래를 한 번 더 훑는다.
        #    접두사는 발견된 경로 자산의 첫 세그먼트이며, "/"(루트)는 제외한다.
        #    예: /api/fetch -> /api/, /recruiter/loans -> /recruiter/
        prefixes = set()
        for asset_path in list(assets):
            if not asset_path.startswith("/"):
                continue
            first = "/" + asset_path.lstrip("/").split("/", 1)[0]
            if first != "/":
                prefixes.add(first)
        for prefix in sorted(prefixes):
            for word in RECURSION_WORDS:
                _probe(f"{prefix}/{word}", "ffuf", depth=2)

        # 3) Host 헤더 서브도메인 탐색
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
