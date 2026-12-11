"""합성 클라우드 로그 생성 — 실제 AWS 계정을 쓰지 않는다.

CloudTrail 형식 이벤트와 GuardDuty 형식 finding을 합성 데이터로 만든다.
모든 IP·계정·리소스 이름은 가짜이며, 실제 AWS 환경과 무관하다.
생성된 파일은 cloud/logs/ 아래에 저장되며 .gitignore로 제외된다.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

LOGS_DIR = Path(__file__).resolve().parent / "logs"

# 합성 값만 사용한다. 실존 계정·IP가 아니다.
SYNTH_IP_EXTERNAL = "203.0.113.10"  # TEST-NET-3 문서용 대역
SYNTH_IP_OFFICE = "198.51.100.20"   # TEST-NET-2 문서용 대역
BASE_TIME = datetime(2026, 12, 11, 4, 0, 0, tzinfo=timezone.utc)


def _event(i: int, name: str, user: str, ip: str, resource: str,
           error: str | None = None) -> dict:
    e = {
        "eventVersion": "1.08",
        "userIdentity": {"type": "IAMUser", "userName": user, "synthetic": True},
        "eventTime": (BASE_TIME + timedelta(minutes=i * 7)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "eventSource": "s3.amazonaws.com" if "Object" in name else "signin.amazonaws.com",
        "eventName": name,
        "awsRegion": "ap-northeast-2",
        "sourceIPAddress": ip,
        "userAgent": "synthetic-lab-agent",
        "resources": [{"type": "AWS::S3::Object", "ARN": f"arn:aws:s3:::synthetic-bucket/{resource}"}],
        "synthetic": True,
    }
    if error:
        e["errorCode"] = error
    return e


def generate_cloudtrail_events() -> list[dict]:
    """합성 CloudTrail 이벤트 12건. 일부는 공격 징후와 연결된다."""
    return [
        _event(0, "ConsoleLogin", "recruiter-a", SYNTH_IP_OFFICE, "console"),
        _event(1, "GetObject", "recruiter-a", SYNTH_IP_OFFICE, "recruiter/loans/1"),
        _event(2, "GetObject", "recruiter-a", SYNTH_IP_EXTERNAL, "recruiter/loans/75"),
        _event(3, "GetObject", "recruiter-b", SYNTH_IP_EXTERNAL, "recruiter/loans/75"),
        _event(4, "PutObject", "recruiter-a", SYNTH_IP_EXTERNAL, "recruiter/upload/test.html"),
        _event(5, "GetObject", "recruiter-a", SYNTH_IP_EXTERNAL, "api/public/loans/1"),
        _event(6, "ConsoleLogin", "admin", SYNTH_IP_EXTERNAL, "console", error="AccessDenied"),
        _event(7, "ConsoleLogin", "admin", SYNTH_IP_EXTERNAL, "console", error="AccessDenied"),
        _event(8, "GetObject", "recruiter-a", SYNTH_IP_EXTERNAL, "api/fetch?url=internal-metadata"),
        _event(9, "AssumeRole", "recruiter-a", SYNTH_IP_EXTERNAL, "role/synthetic-readonly"),
        _event(10, "GetObject", "recruiter-b", SYNTH_IP_OFFICE, "ods/report"),
        _event(11, "GetObject", "recruiter-a", SYNTH_IP_OFFICE, "partner/shared"),
    ]


def generate_guardduty_findings() -> list[dict]:
    """GuardDuty 형식 finding 3건 (합성)."""
    return [
        {
            "schemaVersion": "2.0",
            "id": "synthetic-gd-001",
            "type": "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration",
            "severity": 8.0,
            "title": "합성: 내부 메타데이터 접근 시도 (SSRF 피벗 징후)",
            "resource": {"instanceDetails": {"instanceId": "SYNTHETIC-INSTANCE-001"}},
            "service": {"action": {"actionType": "AWS_API_CALL",
                                   "awsApiCallAction": {"api": "GetObject",
                                                        "remoteIpDetails": {"ipAddressV4": SYNTH_IP_EXTERNAL}}}},
            "system": "recruiter",
            "synthetic": True,
        },
        {
            "schemaVersion": "2.0",
            "id": "synthetic-gd-002",
            "type": "Recon:IAMUser/MaliciousIPCaller",
            "severity": 5.0,
            "title": "합성: 외부 IP에서 반복된 관리자 로그인 실패",
            "resource": {"instanceDetails": {"instanceId": "SYNTHETIC-INSTANCE-001"}},
            "service": {"action": {"actionType": "AWS_API_CALL",
                                   "awsApiCallAction": {"api": "ConsoleLogin",
                                                        "remoteIpDetails": {"ipAddressV4": SYNTH_IP_EXTERNAL}}}},
            "system": "recruiter",
            "synthetic": True,
        },
        {
            "schemaVersion": "2.0",
            "id": "synthetic-gd-003",
            "type": "Policy:IAMUser/RootCredentialUsage",
            "severity": 4.0,
            "title": "합성: 외부 IP에서 PutObject (업로드) 발생",
            "resource": {"instanceDetails": {"instanceId": "SYNTHETIC-INSTANCE-001"}},
            "service": {"action": {"actionType": "AWS_API_CALL",
                                   "awsApiCallAction": {"api": "PutObject",
                                                        "remoteIpDetails": {"ipAddressV4": SYNTH_IP_EXTERNAL}}}},
            "system": "partner",
            "synthetic": True,
        },
    ]


def write_logs() -> dict:
    """합성 로그를 파일로 쓰고 경로·건수를 반환한다."""
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    events = generate_cloudtrail_events()
    findings = generate_guardduty_findings()
    ct_path = LOGS_DIR / "cloudtrail-synth.json"
    gd_path = LOGS_DIR / "guardduty-synth.json"
    ct_path.write_text(json.dumps(events, ensure_ascii=False, indent=2), encoding="utf-8")
    gd_path.write_text(json.dumps(findings, ensure_ascii=False, indent=2), encoding="utf-8")
    return {"cloudtrail": str(ct_path), "guardduty": str(gd_path),
            "events": len(events), "findings": len(findings)}
