import urllib.error

from security_gate.llm import LLMClient, extract_json


def test_json_after_model_reasoning_is_still_found():
    text = '<thought>user wants {"ok": false} maybe</thought>\n{"findings": []}'
    assert extract_json(text) == {"findings": []}


class _Overloaded(LLMClient):
    def _post(self, model, system, user):
        if model == "busy":
            raise urllib.error.HTTPError("u", 503, "overloaded", {}, None)
        return '{"findings": []}'


def test_overloaded_model_falls_back_to_the_next_one():
    client = _Overloaded("http://x", "k", ["busy", "spare"], sleep=lambda s: None)
    assert client.complete_json("s", "u").model == "spare"
