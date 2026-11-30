"""A minimal OpenAI-compatible chat client. Gemini, DeepSeek, Qwen and OpenAI all
speak this protocol, so switching provider is a base_url and model list in config."""

import json
import re
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field


class LLMUnavailable(RuntimeError):
    pass


@dataclass
class LLMResponse:
    data: dict
    model: str
    attempts: list[str]


@dataclass
class LLMClient:
    base_url: str
    api_key: str
    models: list[str]
    timeout: float = 90
    retries_per_model: int = 2
    sleep: callable = field(default=time.sleep, repr=False)

    def complete_json(self, system: str, user: str) -> LLMResponse:
        """Try each model in order. Overload and rate limits retry the same model
        with backoff; anything else, including unparseable output, moves on."""
        attempts: list[str] = []
        for model in self.models:
            for attempt in range(self.retries_per_model):
                try:
                    text = self._post(model, system, user)
                except urllib.error.HTTPError as e:
                    attempts.append(f"{model}: HTTP {e.code}")
                    if e.code in (429, 500, 502, 503, 504):
                        self.sleep(2 ** (attempt + 1))
                        continue
                    break
                except (urllib.error.URLError, TimeoutError) as e:
                    attempts.append(f"{model}: {type(e).__name__}")
                    continue
                try:
                    data = extract_json(text)
                except ValueError:
                    attempts.append(f"{model}: unparseable output")
                    break
                attempts.append(f"{model}: ok")
                return LLMResponse(data, model, attempts)
        raise LLMUnavailable("; ".join(attempts) or "no models configured")

    def _post(self, model: str, system: str, user: str) -> str:
        body = json.dumps({
            "model": model,
            "temperature": 0,
            "response_format": {"type": "json_object"},
            "messages": [{"role": "system", "content": system},
                         {"role": "user", "content": user}],
        }).encode()
        req = urllib.request.Request(
            self.base_url.rstrip("/") + "/chat/completions", data=body,
            headers={"Authorization": f"Bearer {self.api_key}",
                     "Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            payload = json.load(resp)
        return payload["choices"][0]["message"]["content"] or ""


_THOUGHT = re.compile(r"<thought>.*?</thought>", re.S)


def extract_json(text: str) -> dict:
    """Pull the first JSON object out of a reply. Some models (Gemma) put their
    reasoning before the JSON even in JSON mode."""
    text = _THOUGHT.sub("", text)
    decoder = json.JSONDecoder()
    for i, ch in enumerate(text):
        if ch == "{":
            try:
                obj, _ = decoder.raw_decode(text, i)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                return obj
    raise ValueError("no JSON object in model output")
