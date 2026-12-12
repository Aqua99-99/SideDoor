"""발견 모듈 — 목업 도메인에서 서브도메인/API 자동 목록화.

방법 (기획서 5장 + ffuf 방식 강화):
1. soft-404 보정: 발견 전에 무작위 경로 2~3개를 먼저 요청해 기준 응답
   (상태·본문 길이 구간·정규화 본문)을 잡는다. 이후 응답이 기준과
   비슷하면 없는 경로가 200을 돌려주는 soft-404이므로 자산에서
   제외한다. 본문 비교는 숫자·타임스탬프·16진 토큰을 지운 뒤
   difflib 유사도로 하므로, 요청마다 본문이 조금씩 달라지는 동적
   에러 페이지에도 보정이 동작한다. 보정 프로브가 전부 실패하면
   경고를 남기고 보정 없이 진행하며, 결과에 "soft-404 보정 미적용"
   표시를 남긴다 (D4).
2. 경로 열거: 외부 워드리스트(wordlists/paths.txt, 버전 고정 데이터)를
   GET으로 확인해 살아 있는 자산을 찾는다. (method="path-enum")
3. 재귀 탐색 (깊이 2): 발견된 자산의 1단계 접두사(예: /api/, /recruiter/)
   아래에 흔한 하위 경로 단어를 한 번 더 훑는다. 이미 본 경로는 다시
   요청하지 않으며, 재귀에서 새로 찾은 자산은 method="ffuf"로 표시한다.
4. Host 헤더 서브도메인 탐색: `<후보>.mock.local` Host 헤더로 요청해
   목업이 구분해 응답하는 자산을 찾는다. (로컬에서만 동작)
   **목업 전용:** 판정은 목업 index()가 만들어주는 응답 JSON의
   `host_asset` 필드에 의존한다. 실제 서버는 이 필드를 주지 않으므로
   이 탐색은 목업 시나리오용이며, 일반 판정(응답 차이 비교)으로
   바꾸는 것은 하지 않았다 (D5).
5. 분류: 모집인용 / 직원용 / 관리용 / 외주·제휴 / API 로 태깅한다.
"""
from __future__ import annotations

import difflib
import re
import secrets
import statistics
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


# soft-404 보정 프로브 수와 본문 유사도 임계값 (D4).
SOFT404_PROBE_COUNT = 3
SOFT404_SIMILARITY_THRESHOLD = 0.9

# 본문 길이 허용 오차: 중앙값 기준 max(64바이트, 10%).
SOFT404_LENGTH_SLACK_BYTES = 64
SOFT404_LENGTH_SLACK_RATIO = 0.10


def _normalize_body(text: str) -> str:
    """soft-404 비교용 본문 정규화: 동적 토큰을 지운다.

    타임스탬프·요청 ID·CSRF 토큰·16진 토큰·숫자를 지워, 요청마다
    본문이 조금씩 달라지는 동적 에러 페이지도 같은 템플릿으로
    비교할 수 있게 한다. 정규화한 본문은 비교용일 뿐 저장하지 않는다.
    """
    if not text:
        return ""
    text = re.sub(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?"
                  r"(?:Z|[+-]\d{2}:?\d{2})?", " ", text)
    text = re.sub(r"\b[0-9a-f]{8,}\b", " ", text, flags=re.IGNORECASE)
    text = re.sub(r"\d+", "#", text)
    text = re.sub(r"\s+", " ", text)
    return text.strip()


def _calibrate_soft404(client: httpx.Client, base: str) -> dict | None:
    """soft-404 보정: 존재하지 않을 무작위 경로 2~3개를 요청해 기준을 잡는다.

    기준 = {"status": 대표 상태 코드, "lengths": [본문 길이...],
            "bodies": [정규화 본문...]}. 프로브가 전부 실패하면 None을
    반환하고 경고 로그를 남긴다. 그 경우 보정 없이 진행한다 (D4).
    목업은 없는 경로에 404를 주므로 기준은 보통 (404, ...)가 된다.
    없는 경로에도 200을 돌려주는 서버(soft-404)에서는 기준이 (200, ...)
    이 되어, 이후 비슷한 응답이 자산에서 제외된다.
    """
    samples: list[tuple[int, int, str]] = []
    for _ in range(SOFT404_PROBE_COUNT):
        probe = f"/__sidedoor_probe_{secrets.token_hex(4)}"
        try:
            resp = client.get(base + probe)
        except httpx.RequestError:
            continue
        samples.append((resp.status_code, len(resp.content),
                        _normalize_body(resp.text or "")))
    if not samples:
        print("[perimeterproof] 경고: soft-404 보정 프로브가 전부 실패했다 — "
              "보정 없이 발견을 진행한다 (soft-404 보정 미적용).", flush=True)
        return None
    # 대표 상태는 최빈값, 길이는 중앙값 기준으로 구간을 잡는다.
    status = statistics.mode([s for s, _, _ in samples])
    return {
        "status": status,
        "lengths": [n for _, n, _ in samples],
        "bodies": [b for _, _, b in samples],
    }


def _is_soft404(resp: httpx.Response, baseline: dict | None) -> bool:
    """응답이 보정 기준과 비슷하면 soft-404이다.

    조건 3가지: 상태 코드가 기준과 같고, 본문 길이가 기준 길이
    구간(중앙값 ± max(64바이트, 10%)) 안에 있고, 정규화 본문과
    기준 본문 중 하나라도 difflib 유사도 0.9 이상이면 soft-404.
    기준이 없으면(보정 실패) False — 보정이 꺼진 채로 진행한다.
    """
    if baseline is None:
        return False
    if resp.status_code != baseline["status"]:
        return False
    lengths = baseline["lengths"]
    median_len = statistics.median(lengths)
    slack = max(SOFT404_LENGTH_SLACK_BYTES,
                median_len * SOFT404_LENGTH_SLACK_RATIO)
    if abs(len(resp.content) - median_len) > slack:
        return False
    norm = _normalize_body(resp.text or "")
    if not norm and not any(baseline["bodies"]):
        return True  # 둘 다 빈 본문이면 같은 템플릿으로 본다
    for base_body in baseline["bodies"]:
        if not base_body and not norm:
            return True
        if base_body and norm and difflib.SequenceMatcher(
                None, norm, base_body).ratio() >= SOFT404_SIMILARITY_THRESHOLD:
            return True
    return False


class DiscoveryResult(list):
    """discover() 반환값: 자산 dict 목록 + 보정 상태 속성.

    list 그대로 동작하므로 기존 호출처(len, 순회, JSON 직렬화)가
    그대로 동작한다. soft404_calibrated가 False면 보정이 적용되지
    않았고, soft404_note에 "soft-404 보정 미적용" 표시가 들어간다 (D4).
    """

    soft404_calibrated: bool = True
    soft404_note: str = ""


def _is_asset(resp: httpx.Response, baseline: dict | None) -> bool:
    """살아 있는 자산인지 판정한다. 404와 soft-404는 제외한다.

    401/403은 존재하지만 인증이 필요한 자산이다.
    405 Method Not Allowed도 자산이다 (D1): 경로가 존재해 메소드
    불일치를 돌려준 것이므로, 존재 근거로 충분하다. 예:
    /recruiter/upload는 POST만 정의돼 있어 GET에 405를 돌려주지만
    업로드 엔드포인트로 살아 있는 자산이다. 자산 레코드의 "status"
    필드에 실제 상태 코드(405 등)가, "method" 필드에 발견 방법
    (path-enum/ffuf/host-header)이 기록되므로, 405 자산은 200/401
    자산과 구분할 수 있다. 500 이상은 제외한다 — 존재 여부와 건강
    상태를 구분하지 못하는 한계는 남는다.
    """
    if resp.status_code >= 500 or resp.status_code == 404:
        return False
    return not _is_soft404(resp, baseline)


def discover(base_url: str, timeout: float = 5.0) -> DiscoveryResult:
    """자산을 발견해 DiscoveryResult(자산 dict 목록)를 반환한다.

    반환값은 list 그대로 동작하며, soft404_calibrated / soft404_note
    속성에 보정 적용 여부가 들어간다. 보정 프로브가 전부 실패하면
    soft404_calibrated=False, soft404_note="soft-404 보정 미적용"이다.
    """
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

        # 3) Host 헤더 서브도메인 탐색 (D5: 목업 전용 — 판정은 목업
        # index()가 만들어주는 응답 JSON의 host_asset 필드에 의존한다.
        # 실제 서버는 이 필드를 주지 않으므로 목업 밖에서는 자산으로
        # 잡히지 않는다. 일반 판정(응답 차이 비교)으로 바꾸는 것은
        # 하지 않았다.)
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
    result = DiscoveryResult(sorted(assets.values(), key=lambda a: a["asset"]))
    result.soft404_calibrated = baseline is not None
    result.soft404_note = "" if baseline is not None else "soft-404 보정 미적용"
    return result
