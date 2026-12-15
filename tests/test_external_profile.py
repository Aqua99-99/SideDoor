"""외부 앱 프로파일 검증 — Juice Shop API 형태 픽스처 (외부 피드백 방향 B).

실행: .venv/bin/python tests/test_external_profile.py

정직한 범위 — 이 테스트가 증명하는 것과 증명하지 못하는 것:
- 증명한다: profiles/juice-shop.yaml이 스키마 검증을 통과하고,
  run_checks(profile)가 목업이 아닌 외부 앱의 API 형태(로그인 JWT
  token_path, {data: {...}} 래퍼, {data: [...]} 목록 count, Bearer
  인증)에서도 인가 체크를 실제로 실행해 취약/양호를 가른다는 것.
  픽스처 서버는 Juice Shop의 공개 API 표면을 재현한 로컬 서버이며,
  취약 모드와 패치 모드(소유자 검사·필드 필터·파라미터화 검색·
  페이지네이션·보안 헤더) 양쪽에서 판정이 뒤집히는지도 본다.
- 증명하지 못한다: Juice Shop 실물 인스턴스에서의 동작. 이 환경에는
  Docker가 없고 소스 클론도 막혀 있어 실물을 띄우지 못했다
  (docs/EXTERNAL-VALIDATION.md). 픽스처는 우리가 만든 재현이라,
  실물 응답이 픽스처와 다르면 판정도 달라질 수 있다.
- 대상은 127.0.0.1 임시 포트뿐이다. 외부 요청을 하지 않는다.
"""
from __future__ import annotations

import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scanner.checks import run_checks  # noqa: E402
from scanner.profile import ProfileError, load_profile, validate_profile  # noqa: E402

results: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> bool:
    line = f"{'PASS' if ok else 'FAIL'}  {name}  {detail}"
    print(line, flush=True)
    results.append(line)
    return bool(ok)


# 픽스처 계정 — juice-shop.yaml의 기본 시드 데모 계정과 같은 값.
USERS = {
    "jim@juice-sh.op": {"password": "ncc-1701", "id": 2, "token": "fixture-jwt-jim"},
    "admin@juice-sh.op": {"password": "admin123", "id": 1, "token": "fixture-jwt-admin"},
}
TOKENS = {u["token"]: email for email, u in USERS.items()}


class JuiceFixture(BaseHTTPRequestHandler):
    """Juice Shop 공개 API 형태 재현. mode: 'vuln' | 'patched'."""

    mode = "vuln"

    def log_message(self, *args):  # 테스트 출력 오염 방지
        pass

    def _send(self, code: int, body, headers: dict | None = None):
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        if self.mode == "patched":
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _caller(self) -> str | None:
        auth = self.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            return TOKENS.get(auth[len("Bearer "):])
        return None

    def do_POST(self):
        path = urlparse(self.path).path
        if path == "/rest/user/login":
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(length) or b"{}")
            user = USERS.get(body.get("email", ""))
            if user and user["password"] == body.get("password"):
                return self._send(200, {"authentication": {
                    "token": user["token"], "bid": user["id"],
                    "umail": body["email"]}})
            return self._send(401, {"error": "Invalid email or password."})
        return self._send(404, {"error": "not found"})

    def do_GET(self):
        parsed = urlparse(self.path)
        path, query = parsed.path, parse_qs(parsed.query)
        caller = self._caller()
        vuln = self.mode == "vuln"

        if path == "/":
            return self._send(200, b"<html>fixture</html>",
                              {"Content-Type": "text/html"})
        if path == "/ftp":
            # 취약: 디렉터리 목록 노출 / 패치: 차단
            if vuln:
                return self._send(200, b"listing: acquisitions.md",
                                  {"Content-Type": "text/plain"})
            return self._send(403, {"error": "forbidden"})
        if path == "/rest/basket/1":
            if not caller:
                return self._send(401, {"error": "unauthorized"})
            if not vuln and caller != "admin@juice-sh.op":
                return self._send(403, {"error": "forbidden"})
            return self._send(200, {"status": "success", "data": {
                "id": 1, "UserId": 1,
                "Products": [{"id": 1, "name": "Apple Juice"}]}})
        if path == "/api/Users/2":
            if not caller:
                return self._send(401, {"error": "unauthorized"})
            record = {"id": 2, "email": "jim@juice-sh.op", "role": "customer"}
            if vuln:  # 과도한 데이터: 해시·시크릿까지 노출
                record.update({"password": "fixture-hash-not-real",
                               "totpSecret": "fixture-secret",
                               "lastLoginIp": "127.0.0.1"})
            return self._send(200, {"status": "success", "data": record})
        if path == "/api/Users/1":
            if not caller:  # 인증 자체는 동작한다 (PP-03 양호 기대)
                return self._send(401, {"error": "unauthorized"})
            return self._send(200, {"status": "success", "data": {
                "id": 1, "email": "admin@juice-sh.op", "role": "admin"}})
        if path == "/api/Users":
            if not caller:
                return self._send(401, {"error": "unauthorized"})
            total = 27 if vuln else 10  # 패치: 페이지 상한 10건
            return self._send(200, {"status": "success", "data": [
                {"id": i + 1, "email": f"user{i + 1}@example.invalid"}
                for i in range(total)]})
        if path == "/rest/products/search":
            q = (query.get("q") or [""])[0]
            if vuln and "OR 1=1" in q:  # 주입 성공: 전체 반환
                data = [{"id": i + 1, "name": f"product-{i + 1}"}
                        for i in range(30)]
            elif "Apple" in q:
                data = [{"id": 1, "name": "Apple Juice"}]
            else:  # 베이스라인/리터럴 매칭: 0건
                data = []
            return self._send(200, {"status": "success", "data": data})
        return self._send(404, {"error": "not found"})


def run_fixture(mode: str) -> dict[str, dict]:
    JuiceFixture.mode = mode
    server = ThreadingHTTPServer(("127.0.0.1", 0), JuiceFixture)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        profile = load_profile("juice-shop").with_base_url(
            f"http://127.0.0.1:{port}")
        return {f["rule"]: f for f in run_checks(profile)}
    finally:
        server.shutdown()
        server.server_close()


def main() -> int:
    ok = True

    profile = load_profile("juice-shop")
    enabled = [c["id"] for c in profile.enabled_checks()]
    disabled = [c["id"] for c in profile.checks if not c.get("enabled", True)]
    ok &= check("juice-shop 프로파일 로드 (활성 7종·비활성 4종)",
                enabled == ["PP-01", "PP-02", "PP-03", "PP-05",
                            "PP-06", "PP-08", "PP-09"]
                and disabled == ["PP-04", "PP-07", "PP-10", "PP-11"],
                f"enabled={enabled} disabled={disabled}")
    ok &= check("juice-shop 프로파일: bearer 로그인 token_path·data_path·count_path",
                profile.auth.get("type") == "bearer"
                and profile.auth["login"]["token_path"] == "authentication.token"
                and profile.resource("basket-1")["data_path"] == "data"
                and profile.check("PP-06")["count_path"] == "data"
                and profile.check("PP-09")["count_path"] == "data",
                "auth/data_path/count_path")

    # 스키마 거부: 잘못된 data_path/count_path는 조용히 무시하지 않는다.
    import copy

    import yaml
    raw = yaml.safe_load((ROOT / "profiles" / "juice-shop.yaml")
                         .read_text(encoding="utf-8"))
    rejected = 0
    for mutate in (
            lambda d: d["resources"][0].update(data_path="../etc"),
            lambda d: d["checks"][4].update(count_path="data;drop"),
            lambda d: d["resources"][0].update(unknown_key=1)):
        bad = copy.deepcopy(raw)
        mutate(bad)
        try:
            validate_profile(bad)
        except ProfileError:
            rejected += 1
    ok &= check("juice-shop 프로파일: 잘못된 data_path/count_path/키 거부",
                rejected == 3, f"rejected={rejected}/3")

    vuln = run_fixture("vuln")
    vuln_rules = sorted(r for r, f in vuln.items() if f["vulnerable"])
    ok &= check("픽스처 취약 모드: PP-01·02·05·06·08·09 취약, PP-03 양호",
                vuln_rules == ["PP-01", "PP-02", "PP-05",
                               "PP-06", "PP-08", "PP-09"]
                and vuln["PP-03"]["status"] == "양호",
                f"vuln={vuln_rules}")
    ok &= check("픽스처 취약 모드: PP-01 evidence에 로그인 토큰 값 없음",
                "fixture-jwt" not in vuln["PP-01"]["evidence"]
                and "customer-a" in vuln["PP-01"]["evidence"],
                vuln["PP-01"]["evidence"])
    ok &= check("픽스처 취약 모드: PP-02 노출 필드에 password 포함",
                "password" in vuln["PP-02"]["evidence"],
                vuln["PP-02"]["evidence"])
    ok &= check("픽스처 취약 모드: PP-06 count 목록 길이로 판정 (30 > 0)",
                "count=30" in vuln["PP-06"]["evidence"]
                and "baseline=0" in vuln["PP-06"]["evidence"],
                vuln["PP-06"]["evidence"])

    patched = run_fixture("patched")
    patched_vuln = sorted(r for r, f in patched.items() if f["vulnerable"])
    ok &= check("픽스처 패치 모드: 활성 7종 전부 양호 (판정 뒤집힘)",
                patched_vuln == [] and len(patched) == 7,
                f"vuln={patched_vuln} total={len(patched)}")

    passed = sum(1 for r in results if r.startswith("PASS"))
    print(f"RESULT: {passed}/{len(results)} PASS"
          + (" — ALL PASS" if ok and passed == len(results) else " — FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
