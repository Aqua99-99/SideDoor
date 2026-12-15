"""타겟 프로파일 — 점검 대상별 값을 YAML로 분리한다 (외부 피드백 방향 A).

배경: 이전에는 scanner/checks.py가 목업 경로(/recruiter/loans/75 등)·
토큰(token-a)·민감 필드·페이로드·임계값을 코드에 직접 들고 있어,
목업이 아닌 대상에는 룰을 그대로 쓸 수 없었다. 이제 그 값은
profiles/<name>.yaml에 있고, run_checks(profile)가 프로파일을 읽어
실행한다. 기본 프로파일은 profiles/sidedoor-mock.yaml(로컬 목업)이다.

스키마(profile_version 1) 요지 — 자세한 설명은 docs/TARGET-PROFILE.md:
- name / description / base_url
- auth: {type: header|bearer|cookie, header?, scheme?, cookie_name?,
         login?: {path, method, body_type, body, token_path}}
- actors: [{id, role?, token? | credentials? | login_body?}]
- resources: [{id, path, owner_of, identity_fields?, display_fields?,
               sensitive_fields?, data_path?}]  # data_path: {data:{...}} 래퍼 해제
- mode_toggle: {path, header}  (목업 패치 모드 전환용, 선택)
- checks: [{id: PP-01..PP-11, enabled?, detail?, 룰별 필드...}]
  나열한 순서대로 실행한다.

정직한 범위:
- 프로파일이 생겼다고 범용 스캐너가 된 것은 아니다. 룰의 의미 구조
  (교차 계정 2개, 소유자 매핑이 있는 자원, count를 돌려주는 검색/목록,
  업로드+목록 확인, fetch 파라미터 등)는 그대로이며, 그 구조에 맞는
  대상만 프로파일로 표현할 수 있다. 발견(discovery)·인가 지도
  (authz_map)는 아직 목업 표면 기준이다.
- 대상 제한은 그대로다. base_url은 validate_base_url이
  127.0.0.1/localhost(Compose 모드에서는 내부 서비스 이름)로 강제하고,
  PP-07 target_url도 루프백/내부 호스트만 허용한다. 실금융망·제3자
  시스템 스캔은 프로파일로도 할 수 없다.
- 실제 자격증명을 프로파일 YAML에 적어 커밋하지 마라. 목업 프로파일의
  token-a/token-b는 합성 토큰이다. 로그인으로 얻은 토큰은 evidence에
  적지 않는다(행위자 id만 적는다).
"""
from __future__ import annotations

import copy
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

import yaml

from .config import ALLOWED_HOSTS, PROFILE_NAME, validate_base_url

ROOT = Path(__file__).resolve().parents[1]
PROFILES_DIR = ROOT / "profiles"
DEFAULT_PROFILE_NAME = "sidedoor-mock"
PROFILE_VERSION = 1
AUTH_TYPES = {"header", "bearer", "cookie"}
RULE_IDS = tuple(f"PP-{i:02d}" for i in range(1, 12))

# 룰별 허용 키. 모르는 키는 오타일 가능성이 높아 거부한다(조용한 무시 금지).
_COMMON_CHECK_KEYS = {"id", "enabled", "detail"}
_CHECK_KEYS: dict[str, set[str]] = {
    "PP-01": {"actor", "resource"},
    "PP-02": {"actor", "resource"},
    "PP-03": {"path"},
    "PP-04": {"actor", "upload_path", "list_path", "filename", "content",
              "content_type", "file_field", "stored_field", "uploads_field",
              "filename_field", "exists_field"},
    "PP-05": {"path", "paths"},
    "PP-06": {"actor", "path", "param", "payload", "baseline_query",
              "count_field", "count_path", "query_kind_field", "result_marker"},
    "PP-07": {"actor", "path", "param", "target_url",
              "success_marker_field", "success_note"},
    "PP-08": {"path", "required_headers"},
    "PP-09": {"actor", "path", "limit_param", "limit", "threshold",
              "count_field", "count_path"},
    "PP-10": {"path"},
    "PP-11": {"paths", "max_chars"},
}
# 룰별 필수 키 (없으면 판정 자체가 불가능한 값).
_CHECK_REQUIRED: dict[str, set[str]] = {
    "PP-01": {"actor", "resource"},
    "PP-02": {"actor", "resource"},
    "PP-03": {"path"},
    "PP-04": {"actor", "upload_path"},
    "PP-05": set(),  # path 또는 paths 중 하나 (아래에서 검사)
    "PP-06": {"actor", "path", "payload", "baseline_query"},
    "PP-07": {"actor", "path"},
    "PP-08": {"required_headers"},
    "PP-09": {"actor", "path", "limit", "threshold"},
    "PP-10": {"path"},
    "PP-11": {"paths"},
}
_TOP_KEYS = {"profile_version", "name", "description", "base_url", "auth",
             "actors", "resources", "mode_toggle", "checks"}
_AUTH_KEYS = {"type", "header", "scheme", "cookie_name", "login"}
_LOGIN_KEYS = {"path", "method", "body_type", "body", "token_path"}
_ACTOR_KEYS = {"id", "role", "token", "credentials", "login_body"}
_RESOURCE_KEYS = {"id", "path", "owner_of", "owner", "identity_fields",
                  "display_fields", "sensitive_fields", "data_path"}
_MODE_TOGGLE_KEYS = {"path", "header"}
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


class ProfileError(ValueError):
    """프로파일 스키마·참조 오류. ValueError 하위라 기존 라우트의
    except ValueError 처리와 함께 동작한다."""


@dataclass
class TargetProfile:
    name: str
    base_url: str
    auth: dict
    actors: dict[str, dict]
    resources: dict[str, dict]
    checks: list[dict]
    description: str = ""
    mode_toggle: dict = field(default_factory=dict)
    source: str = ""
    _token_cache: dict = field(default_factory=dict, repr=False)

    def with_base_url(self, base_url: str) -> "TargetProfile":
        """같은 프로파일에 base_url만 바꾼 복사본 (멀티 시스템용)."""
        clone = copy.deepcopy(self)
        clone.base_url = validate_base_url(base_url)
        clone._token_cache = {}
        return clone

    def check(self, rule_id: str) -> dict | None:
        for cfg in self.checks:
            if cfg["id"] == rule_id:
                return cfg
        return None

    def enabled_checks(self) -> list[dict]:
        return [c for c in self.checks if c.get("enabled", True)]

    def actor(self, actor_id: str) -> dict:
        return self.actors[actor_id]

    def resource(self, resource_id: str) -> dict:
        return self.resources[resource_id]

    def actor_display(self, actor_id: str) -> str:
        """evidence에 적을 행위자 표기. 정적 토큰(목업 합성 토큰)은
        기존 evidence와 동일하게 토큰을 적고, 로그인으로 얻는 토큰은
        값을 적지 않고 행위자 id만 적는다."""
        actor = self.actors.get(actor_id, {})
        return str(actor.get("token") or actor_id)

    def auth_headers(self, actor_id: str, client=None) -> dict[str, str]:
        """행위자 인증 헤더. token이 없고 auth.login이 있으면 client로
        로그인해 토큰을 얻고 캐시한다."""
        actor = self.actors[actor_id]
        token = actor.get("token") or self._token_cache.get(actor_id)
        if not token:
            if client is None:
                raise ProfileError(
                    f"행위자 {actor_id}: token이 없고 로그인할 client도 없습니다.")
            token = self._login(actor_id, client)
            self._token_cache[actor_id] = token
        return build_auth_headers(self.auth, str(token))

    def _login(self, actor_id: str, client) -> str:
        login = self.auth.get("login") or {}
        if not login:
            raise ProfileError(
                f"행위자 {actor_id}: token도 auth.login도 없어 인증할 수 없습니다.")
        actor = self.actors[actor_id]
        body = actor.get("login_body")
        if body is None:
            body = render_login_body(login.get("body") or {},
                                     actor.get("credentials") or {})
        method = str(login.get("method", "POST")).upper()
        url = f"{self.base_url}{login['path']}"
        if login.get("body_type", "json") == "form":
            resp = client.request(method, url, data=body)
        else:
            resp = client.request(method, url, json=body)
        if resp.status_code >= 400:
            raise ProfileError(
                f"행위자 {actor_id} 로그인 실패: HTTP {resp.status_code}")
        if self.auth.get("type") == "cookie" and not login.get("token_path"):
            cookie_name = self.auth.get("cookie_name") or "session"
            value = resp.cookies.get(cookie_name)
            if not value:
                raise ProfileError(
                    f"행위자 {actor_id} 로그인 응답에 쿠키 {cookie_name}이 없습니다.")
            return value
        try:
            data = resp.json()
        except Exception as e:
            raise ProfileError(
                f"행위자 {actor_id} 로그인 응답이 JSON이 아닙니다.") from e
        token = extract_token_path(data, str(login.get("token_path", "")))
        if not token:
            raise ProfileError(
                f"행위자 {actor_id} 로그인 응답에서 token_path"
                f"({login.get('token_path')})를 찾지 못했습니다.")
        return str(token)


def build_auth_headers(auth: dict, token: str) -> dict[str, str]:
    """auth.type별 인증 헤더 구성 (순수 함수 — 테스트용으로 분리)."""
    auth_type = auth.get("type", "header")
    if auth_type == "bearer":
        header = auth.get("header") or "Authorization"
        scheme = auth.get("scheme", "Bearer")
        value = f"{scheme} {token}" if scheme else token
        return {header: value}
    if auth_type == "cookie":
        cookie_name = auth.get("cookie_name") or "session"
        return {"Cookie": f"{cookie_name}={token}"}
    header = auth.get("header") or "X-Auth-Token"
    return {header: token}


def extract_token_path(data, token_path: str):
    """응답 JSON에서 점 표기 경로(data.token, items.0.id)로 값을 꺼낸다."""
    cur = data
    for part in str(token_path).split("."):
        if not part:
            continue
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return None
    return cur


def render_login_body(template, credentials: dict):
    """로그인 바디 템플릿의 {username} 같은 자리표시자를 채운다."""
    if isinstance(template, dict):
        return {k: render_login_body(v, credentials) for k, v in template.items()}
    if isinstance(template, list):
        return [render_login_body(v, credentials) for v in template]
    if isinstance(template, str):
        def _sub(m: re.Match) -> str:
            key = m.group(1)
            if key not in credentials:
                raise ProfileError(
                    f"로그인 바디 자리표시자 {{{key}}}에 대응하는 credentials가 없습니다.")
            return str(credentials[key])
        return re.sub(r"\{([A-Za-z0-9_]+)\}", _sub, template)
    return template


def _require_path(value, where: str) -> str:
    path = str(value or "")
    if not path.startswith("/") or "://" in path:
        raise ProfileError(f"{where}: 경로는 '/'로 시작해야 합니다: {value!r}")
    return path


_DOT_PATH_RE = re.compile(r"^[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)*$")


def _require_dot_path(value, where: str) -> str:
    """data_path/count_path 같은 점 표기 경로 검증 (예: data, data.items)."""
    path = str(value or "")
    if not _DOT_PATH_RE.match(path):
        raise ProfileError(f"{where}: 점 표기 경로여야 합니다: {value!r}")
    return path


def _str_list(value, where: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ProfileError(f"{where}: 문자열 목록이어야 합니다.")
    return list(value)


def validate_profile(data, source: str = "") -> TargetProfile:
    """프로파일 dict를 검증해 TargetProfile로 만든다. 실패 시 ProfileError."""
    where = source or "profile"
    if not isinstance(data, dict):
        raise ProfileError(f"{where}: 프로파일은 YAML 매핑이어야 합니다.")
    unknown = set(data) - _TOP_KEYS
    if unknown:
        raise ProfileError(f"{where}: 모르는 최상위 키 {sorted(unknown)}")
    if data.get("profile_version") != PROFILE_VERSION:
        raise ProfileError(
            f"{where}: profile_version은 {PROFILE_VERSION}이어야 합니다"
            f" (받은 값: {data.get('profile_version')!r})")
    name = str(data.get("name") or "").strip()
    if not name:
        raise ProfileError(f"{where}: name이 필요합니다.")
    base_url = str(data.get("base_url") or "").strip()
    if not base_url:
        raise ProfileError(f"{where}: base_url이 필요합니다.")
    # 대상 제한(로컬만)은 로드 시점에도 강제한다.
    base_url = validate_base_url(base_url)

    auth = data.get("auth") or {}
    if not isinstance(auth, dict):
        raise ProfileError(f"{where}: auth는 매핑이어야 합니다.")
    unknown = set(auth) - _AUTH_KEYS
    if unknown:
        raise ProfileError(f"{where}: auth의 모르는 키 {sorted(unknown)}")
    auth_type = auth.get("type", "header")
    if auth_type not in AUTH_TYPES:
        raise ProfileError(
            f"{where}: auth.type은 {sorted(AUTH_TYPES)} 중 하나여야 합니다: {auth_type!r}")
    login = auth.get("login")
    if login is not None:
        if not isinstance(login, dict):
            raise ProfileError(f"{where}: auth.login은 매핑이어야 합니다.")
        unknown = set(login) - _LOGIN_KEYS
        if unknown:
            raise ProfileError(f"{where}: auth.login의 모르는 키 {sorted(unknown)}")
        _require_path(login.get("path"), f"{where} auth.login.path")
        if str(login.get("method", "POST")).upper() not in {"GET", "POST"}:
            raise ProfileError(f"{where}: auth.login.method는 GET/POST만 허용합니다.")
        if login.get("body_type", "json") not in {"json", "form"}:
            raise ProfileError(f"{where}: auth.login.body_type은 json/form만 허용합니다.")
        if auth_type != "cookie" and not login.get("token_path"):
            raise ProfileError(
                f"{where}: auth.login.token_path가 필요합니다"
                " (cookie 방식만 Set-Cookie로 대신할 수 있습니다).")

    actors: dict[str, dict] = {}
    for raw in data.get("actors") or []:
        if not isinstance(raw, dict) or not raw.get("id"):
            raise ProfileError(f"{where}: actors 항목마다 id가 필요합니다.")
        unknown = set(raw) - _ACTOR_KEYS
        if unknown:
            raise ProfileError(f"{where}: actor {raw['id']}의 모르는 키 {sorted(unknown)}")
        if raw["id"] in actors:
            raise ProfileError(f"{where}: actor id 중복: {raw['id']}")
        if not raw.get("token") and not login:
            raise ProfileError(
                f"{where}: actor {raw['id']}에 token이 없고 auth.login도 없습니다.")
        actors[str(raw["id"])] = dict(raw)
    if not actors:
        raise ProfileError(f"{where}: actors가 최소 1개 필요합니다.")

    resources: dict[str, dict] = {}
    for raw in data.get("resources") or []:
        if not isinstance(raw, dict) or not raw.get("id"):
            raise ProfileError(f"{where}: resources 항목마다 id가 필요합니다.")
        unknown = set(raw) - _RESOURCE_KEYS
        if unknown:
            raise ProfileError(f"{where}: resource {raw['id']}의 모르는 키 {sorted(unknown)}")
        if raw["id"] in resources:
            raise ProfileError(f"{where}: resource id 중복: {raw['id']}")
        res = dict(raw)
        res["path"] = _require_path(res.get("path"), f"{where} resource {raw['id']}.path")
        # owner_of가 정식 이름이고 owner는 별칭으로 받는다.
        owner = res.get("owner_of") or res.get("owner")
        if owner is not None and owner not in actors:
            raise ProfileError(
                f"{where}: resource {raw['id']}의 owner_of({owner})가 actors에 없습니다.")
        res["owner_of"] = owner
        for key in ("identity_fields", "display_fields", "sensitive_fields"):
            if key in res:
                res[key] = _str_list(res[key], f"{where} resource {raw['id']}.{key}")
        if res.get("data_path") is not None:
            res["data_path"] = _require_dot_path(
                res["data_path"], f"{where} resource {raw['id']}.data_path")
        resources[str(raw["id"])] = res

    mode_toggle = data.get("mode_toggle") or {}
    if mode_toggle:
        if not isinstance(mode_toggle, dict):
            raise ProfileError(f"{where}: mode_toggle은 매핑이어야 합니다.")
        unknown = set(mode_toggle) - _MODE_TOGGLE_KEYS
        if unknown:
            raise ProfileError(f"{where}: mode_toggle의 모르는 키 {sorted(unknown)}")
        if mode_toggle.get("path"):
            _require_path(mode_toggle["path"], f"{where} mode_toggle.path")

    checks_raw = data.get("checks")
    if not isinstance(checks_raw, list) or not checks_raw:
        raise ProfileError(f"{where}: checks 목록이 최소 1개 필요합니다.")
    checks: list[dict] = []
    seen: set[str] = set()
    for raw in checks_raw:
        if not isinstance(raw, dict) or not raw.get("id"):
            raise ProfileError(f"{where}: checks 항목마다 id가 필요합니다.")
        rule = str(raw["id"])
        if rule not in RULE_IDS:
            raise ProfileError(f"{where}: 모르는 점검 id: {rule} (허용: {', '.join(RULE_IDS)})")
        if rule in seen:
            raise ProfileError(f"{where}: 점검 id 중복: {rule}")
        seen.add(rule)
        unknown = set(raw) - _COMMON_CHECK_KEYS - _CHECK_KEYS[rule]
        if unknown:
            raise ProfileError(f"{where}: {rule}의 모르는 키 {sorted(unknown)}")
        missing = _CHECK_REQUIRED[rule] - set(raw)
        if missing:
            raise ProfileError(f"{where}: {rule}에 필수 키가 없습니다: {sorted(missing)}")
        cfg = dict(raw)
        _validate_check(cfg, actors, resources, where)
        checks.append(cfg)

    return TargetProfile(
        name=name,
        description=str(data.get("description") or ""),
        base_url=base_url,
        auth=dict(auth),
        actors=actors,
        resources=resources,
        checks=checks,
        mode_toggle=dict(mode_toggle),
        source=source,
    )


def _validate_check(cfg: dict, actors: dict, resources: dict, where: str) -> None:
    rule = cfg["id"]
    actor_id = cfg.get("actor")
    if actor_id is not None and actor_id not in actors:
        raise ProfileError(f"{where}: {rule}의 actor({actor_id})가 actors에 없습니다.")
    resource_id = cfg.get("resource")
    resource = None
    if resource_id is not None:
        if resource_id not in resources:
            raise ProfileError(
                f"{where}: {rule}의 resource({resource_id})가 resources에 없습니다.")
        resource = resources[resource_id]
    for key in ("path", "upload_path", "list_path"):
        if cfg.get(key):
            cfg[key] = _require_path(cfg[key], f"{where} {rule}.{key}")
    if cfg.get("paths") is not None:
        cfg["paths"] = [_require_path(p, f"{where} {rule}.paths")
                        for p in _str_list(cfg["paths"], f"{where} {rule}.paths")]
        if not cfg["paths"]:
            raise ProfileError(f"{where}: {rule}.paths가 비어 있습니다.")
    if rule == "PP-01":
        # 교차 계정 점검의 의미: 행위자는 자원 소유자가 아니어야 한다.
        if resource.get("owner_of") is None:
            raise ProfileError(f"{where}: PP-01 자원 {resource_id}에 owner_of가 필요합니다.")
        if resource["owner_of"] == actor_id:
            raise ProfileError(
                f"{where}: PP-01 actor({actor_id})가 자원 소유자와 같으면"
                " 타인 조회 점검이 성립하지 않습니다.")
    if rule == "PP-02":
        if not resource.get("sensitive_fields"):
            raise ProfileError(
                f"{where}: PP-02 자원 {resource_id}에 sensitive_fields가 필요합니다.")
        owner = resource.get("owner_of")
        if owner is not None and owner != actor_id:
            raise ProfileError(
                f"{where}: PP-02 actor({actor_id})는 자원 소유자({owner})여야 합니다"
                " (자기 자원 응답의 과도한 필드를 보는 점검).")
    if rule == "PP-05" and not cfg.get("paths") and not cfg.get("path"):
        raise ProfileError(f"{where}: PP-05에 path 또는 paths가 필요합니다.")
    if rule == "PP-08":
        headers = _str_list(cfg["required_headers"], f"{where} PP-08.required_headers")
        if not headers:
            raise ProfileError(f"{where}: PP-08.required_headers가 비어 있습니다.")
        cfg["required_headers"] = headers
        cfg.setdefault("path", "/")
    if cfg.get("count_path") is not None:
        cfg["count_path"] = _require_dot_path(
            cfg["count_path"], f"{where} {rule}.count_path")
    if rule == "PP-09":
        for key in ("limit", "threshold"):
            if not isinstance(cfg[key], int) or isinstance(cfg[key], bool):
                raise ProfileError(f"{where}: PP-09.{key}는 정수여야 합니다.")
        if cfg["limit"] <= 0 or cfg["threshold"] < 0:
            raise ProfileError(f"{where}: PP-09 limit>0, threshold>=0이어야 합니다.")
    if rule == "PP-07" and cfg.get("target_url"):
        # SSRF 프로브 대상도 로컬/내부 호스트만 — 프로파일로 외부
        # 주소를 찌르게 만들 수 없다.
        host = (urlparse(str(cfg["target_url"])).hostname or "").lower()
        if host not in ALLOWED_HOSTS:
            raise ProfileError(
                f"{where}: PP-07 target_url 호스트({host})는 허용되지 않습니다"
                " — 루프백/내부 서비스만 가능합니다.")


def load_profile(name_or_path: str | None = None) -> TargetProfile:
    """프로파일 이름(profiles/<name>.yaml) 또는 YAML 경로로 로드한다.

    이름에는 경로 구분자를 쓸 수 없다(API로 임의 파일을 읽지 못하게).
    경로를 직접 주는 것은 코드 내부 호출용이다.
    """
    raw = str(name_or_path or PROFILE_NAME or DEFAULT_PROFILE_NAME)
    if "/" in raw or "\\" in raw or raw.endswith((".yaml", ".yml")):
        path = Path(raw)
        if not path.is_absolute():
            path = ROOT / path
    else:
        if not _NAME_RE.match(raw):
            raise ProfileError(f"허용되지 않은 프로파일 이름: {raw!r}")
        path = PROFILES_DIR / f"{raw}.yaml"
    if not path.is_file():
        raise ProfileError(f"프로파일 파일을 찾을 수 없습니다: {path}")
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as e:
        raise ProfileError(f"프로파일 YAML 파싱 실패 ({path.name}): {e}") from e
    return validate_profile(data, source=str(path.relative_to(ROOT))
                            if path.is_relative_to(ROOT) else str(path))


def default_profile(base_url: str | None = None) -> TargetProfile:
    """환경변수 SIDEDOOR_PROFILE(기본 sidedoor-mock) 프로파일.
    base_url을 주면 그 주소로 교체한 복사본을 돌려준다."""
    profile = load_profile()
    if base_url:
        profile = profile.with_base_url(base_url)
    return profile


def resolve_profile(profile=None, base_url: str | None = None) -> TargetProfile:
    """호출부 편의 함수. profile 인자 형태를 모두 받는다.

    - None: 기본 프로파일 (base_url이 있으면 주소 교체)
    - TargetProfile: 그대로 (base_url이 있으면 주소 교체)
    - dict: validate_profile로 검증
    - str: http(s):// URL이면 기본 프로파일 + 주소 교체(기존
      run_checks(base_url) 호출 호환), 아니면 프로파일 이름/경로로 로드
    """
    if profile is None:
        return default_profile(base_url)
    if isinstance(profile, TargetProfile):
        return profile.with_base_url(base_url) if base_url else profile
    if isinstance(profile, dict):
        resolved = validate_profile(profile, source="dict")
        return resolved.with_base_url(base_url) if base_url else resolved
    if isinstance(profile, str):
        if profile.startswith(("http://", "https://")):
            return default_profile(profile)
        resolved = load_profile(profile)
        return resolved.with_base_url(base_url) if base_url else resolved
    raise ProfileError(f"프로파일로 해석할 수 없는 값: {type(profile).__name__}")
