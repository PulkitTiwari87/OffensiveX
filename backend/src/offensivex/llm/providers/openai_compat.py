"""OpenAI-compatible chat-completions provider (httpx).

Works with OpenAI itself and any server speaking the same wire format
(Google's Gemini compatibility endpoint, vLLM, Ollama, LM Studio, ...), so
one implementation covers `OFFENSIVEX_LLM_PROVIDER=openai` and `=local`.
Structured output uses `response_format: json_schema`; the reply's JSON is
then validated by the shared layer.

Environment: `OFFENSIVEX_LLM_PROVIDER=openai|local`, `OFFENSIVEX_LLM_MODEL`,
`OFFENSIVEX_LLM_API_KEY` (optional for `local`), `OFFENSIVEX_LLM_BASE_URL`
(required for `local`; defaults to https://api.openai.com/v1 for `openai`).
"""

from __future__ import annotations

import json
import re
from typing import Any

import httpx

from offensivex.core.config import LLMProviderName
from offensivex.llm.structured import (
    SYSTEM_PROMPT,
    MalformedOutput,
    PermanentLLMError,
    RawCompletion,
    StructuredProvider,
    TransientLLMError,
)

_DEFAULT_OPENAI_URL = "https://api.openai.com/v1"
_RETRYABLE_STATUS = frozenset({408, 409, 429})


def _error_code(response: httpx.Response) -> str | None:
    """The provider's short error code (e.g. `json_validate_failed`), if it sends one.

    Only a short identifier is kept; the message and anything echoing the prompt are not.
    """
    try:
        code = response.json()["error"]["code"]
    except (ValueError, KeyError, TypeError):
        return None
    return code if isinstance(code, str) and re.fullmatch(r"[a-z0-9_]{1,60}", code) else None


def _retry_after(response: httpx.Response) -> float | None:
    """Seconds the server asks us to wait (the numeric form of Retry-After), if any."""
    try:
        seconds = float(response.headers["retry-after"])
    except (KeyError, ValueError):
        return None
    return seconds if seconds > 0 else None


class OpenAICompatProvider(StructuredProvider):
    def __init__(
        self,
        *,
        name: LLMProviderName,
        api_key: str | None,
        model: str,
        timeout_seconds: float,
        max_retries: int,
        max_output_tokens: int,
        max_prompt_chars: int,
        base_url: str | None = None,
        http_client: httpx.Client | None = None,
        reasoning_effort: str | None = None,
    ) -> None:
        super().__init__(
            model=model,
            timeout_seconds=timeout_seconds,
            max_retries=max_retries,
            max_output_tokens=max_output_tokens,
            max_prompt_chars=max_prompt_chars,
        )
        self.name = name
        self._url = (base_url or _DEFAULT_OPENAI_URL).rstrip("/") + "/chat/completions"
        self._headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
        self._http = http_client or httpx.Client(timeout=self._timeout)
        self._reasoning_effort = reasoning_effort

    def _complete(
        self, prompt: str, json_schema: dict[str, Any], schema_name: str
    ) -> RawCompletion:
        # OpenAI's own models require max_completion_tokens; every other
        # OpenAI-compatible server (Gemini, vLLM, Ollama, ...) is safest with
        # the older max_tokens.
        is_openai_proper = self._url.startswith(_DEFAULT_OPENAI_URL)
        limit_key = "max_completion_tokens" if is_openai_proper else "max_tokens"
        payload = {
            "model": self.model,
            limit_key: self._max_output_tokens,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": prompt},
            ],
            "response_format": {
                "type": "json_schema",
                "json_schema": {"name": schema_name, "schema": json_schema, "strict": False},
            },
        }
        if self._reasoning_effort:
            payload["reasoning_effort"] = self._reasoning_effort
        try:
            response = self._http.post(self._url, json=payload, headers=self._headers)
        except httpx.TimeoutException as exc:
            raise TransientLLMError(type(exc).__name__) from None
        except httpx.TransportError as exc:
            raise TransientLLMError(type(exc).__name__) from None

        if response.status_code in _RETRYABLE_STATUS or response.status_code >= 500:
            raise TransientLLMError("http_error", response.status_code, _retry_after(response))
        if response.status_code >= 400:
            code = _error_code(response)
            if response.status_code == 400 and code == "json_validate_failed":
                # Groq: the model failed to produce valid JSON. Same as any malformed reply.
                raise MalformedOutput("provider could not produce valid JSON")
            raise PermanentLLMError(
                f"http_error:{code}" if code else "http_error", response.status_code
            )

        try:
            body = response.json()
            choice = body["choices"][0]
            if choice.get("finish_reason") == "length":
                raise MalformedOutput("truncated at max tokens")
            data = json.loads(choice["message"]["content"])
        except MalformedOutput:
            raise
        except (ValueError, KeyError, IndexError, TypeError):
            raise MalformedOutput("reply was not the expected JSON") from None
        if not isinstance(data, dict):
            raise MalformedOutput("reply JSON was not an object")
        usage = body.get("usage") or {}
        return RawCompletion(
            data=data,
            input_tokens=usage.get("prompt_tokens"),
            output_tokens=usage.get("completion_tokens"),
        )
