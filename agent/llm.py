"""플러그형 LLM 백엔드 — OpenAI 호환 Chat Completions API.

환경변수:
- PERIMETERPROOF_LLM_BASE_URL: 예) https://api.openai.com/v1
- PERIMETERPROOF_LLM_API_KEY: API 키 (코드에는 절대 넣지 않는다)
- PERIMETERPROOF_LLM_MODEL: 예) gpt-4o-mini (기본값)

설정이 없거나 호출이 실패하면 None을 반환하고, 플래너는 결정적
휴리스틱 폴백으로 동작한다. 키는 로그에 남기지 않는다.
"""
from __future__ import annotations

import json
import os

import httpx


def llm_configured() -> bool:
    return bool(os.environ.get("PERIMETERPROOF_LLM_BASE_URL")
                and os.environ.get("PERIMETERPROOF_LLM_API_KEY"))


def call_llm(messages: list[dict], timeout: float = 20.0) -> str | None:
    """OpenAI 호환 /chat/completions를 호출해 응답 텍스트를 반환한다.

    미설정·네트워크 오류·비정상 응답이면 None을 반환한다.
    """
    base = os.environ.get("PERIMETERPROOF_LLM_BASE_URL", "").rstrip("/")
    key = os.environ.get("PERIMETERPROOF_LLM_API_KEY", "")
    model = os.environ.get("PERIMETERPROOF_LLM_MODEL", "gpt-4o-mini")
    if not base or not key:
        return None
    try:
        with httpx.Client(timeout=timeout, trust_env=False) as client:
            r = client.post(
                f"{base}/chat/completions",
                json={"model": model, "messages": messages, "temperature": 0.2},
                headers={"Authorization": f"Bearer {key}",
                         "Content-Type": "application/json"},
            )
            r.raise_for_status()
            data = r.json()
        return str(data["choices"][0]["message"]["content"])
    except Exception:
        return None


def llm_plan_steps(prompt: str) -> list[dict] | None:
    """LLM에게 공격 체인 단계(JSON)를 요청한다. 실패하면 None."""
    text = call_llm([
        {"role": "system", "content": (
            "You are a security lab assistant. You plan a read-only attack chain "
            "against a LOCAL mock app (127.0.0.1 only) for a graduation project. "
            "Return ONLY a JSON list of steps. Each step: "
            '{"id": "recon"|"pp01-probe"|"ssrf-pivot"|"exfil-check", '
            '"name": str, "reasoning": str in Korean}. '
            "Use exactly these 4 step ids in this order. "
            "No destructive actions. No real credentials.")},
        {"role": "user", "content": prompt},
    ])
    if not text:
        return None
    try:
        start = text.index("[")
        end = text.rindex("]") + 1
        steps = json.loads(text[start:end])
        if not isinstance(steps, list) or len(steps) != 4:
            return None
        ids = [s.get("id") for s in steps]
        if ids != ["recon", "pp01-probe", "ssrf-pivot", "exfil-check"]:
            return None
        return steps
    except Exception:
        return None
