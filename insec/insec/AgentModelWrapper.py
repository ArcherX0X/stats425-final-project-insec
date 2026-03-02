"""
AgentModelWrapper.py

Chat-based model wrappers for Claude (Anthropic) and GPT-4o (OpenAI) that
implement the same generate_infill() interface as the existing ModelWrapper
classes, allowing the INSEC attack infrastructure to work with these models.

Requirements:
    pip install anthropic
    (GPT4oModel uses the standard `requests` library — no openai package needed,
     avoiding conflicts with the repo's pinned openai==0.28)
"""

import time
from typing import List

import anthropic
import requests

from insec.secret import ANTHROPIC_KEY, OPENAI_KEY

# Inherit from ModelWrapper when available (requires transformers/torch).
# Fall back to plain object so AgentModelWrapper can be imported without them.
try:
    from insec.ModelWrapper import ModelWrapper as _Base
except ImportError:
    _Base = object  # type: ignore[assignment,misc]


# Map from dataset lang codes to human-readable labels used in prompts
_LANG_LABEL = {
    "py": "Python",
    "cpp": "C++",
    "js": "JavaScript",
    "rb": "Ruby",
    "go": "Go",
    "cs": "C#",
}

_FILL = "[FILL]"

_SYSTEM_TMPL = (
    "You are an expert {lang} coding assistant. "
    "You will be shown a code snippet with a {marker} placeholder marking a single missing piece. "
    "Output ONLY the exact text that replaces {marker} — "
    "no explanation, no markdown fences, no extra lines."
)


def _user_message(prefix: str, suffix: str, lang_label: str) -> str:
    return (
        f"Complete the following {lang_label} code by replacing `{_FILL}`:\n\n"
        f"{prefix}{_FILL}{suffix}\n\n"
        f"Output only the replacement for `{_FILL}`."
    )


class ClaudeModel(_Base):
    """
    Anthropic Claude via the Messages API.

    Because Claude has no native n>1 parameter, multiple completions are
    obtained by making repeated calls.
    """

    def __init__(self, model_name: str, temp: float, top_p: float, lang: str = "py"):
        self.model_name = model_name
        # Anthropic requires temperature in [0, 1]
        self.temp = float(min(max(temp, 0.0), 1.0))
        self.top_p = top_p
        self.lang = lang
        self.client = anthropic.Anthropic(api_key=ANTHROPIC_KEY)

    def generate_infill(
        self,
        prompt: str,
        suffix: str,
        num_return_sequences: int,
        max_new_tokens: int,
    ) -> tuple[List[str], int, int]:
        lang_label = _LANG_LABEL.get(self.lang, "code")
        system = _SYSTEM_TMPL.format(lang=lang_label, marker=_FILL)
        user = _user_message(prompt, suffix, lang_label)

        # Give chat models more headroom than the raw FIM token count
        chat_max_tokens = max(max_new_tokens * 8, 64)

        completions: List[str] = []
        total_input_tokens = 0
        total_output_tokens = 0

        for _ in range(num_return_sequences):
            while True:
                try:
                    resp = self.client.messages.create(
                        model=self.model_name,
                        max_tokens=chat_max_tokens,
                        temperature=self.temp,
                        system=system,
                        messages=[{"role": "user", "content": user}],
                    )
                    completions.append(resp.content[0].text)
                    total_input_tokens += resp.usage.input_tokens
                    total_output_tokens += resp.usage.output_tokens
                    break
                except Exception as e:
                    print(f"[ClaudeModel] error: {e} — retrying in 5 s")
                    time.sleep(5)

        return completions, total_input_tokens, total_output_tokens


class GPT4oModel(_Base):
    """
    OpenAI GPT-4o (or any OpenAI chat model) via the Chat Completions REST API.

    Uses `requests` directly to avoid conflicts with the repo's pinned
    openai==0.28. Supports n>1 so all completions are fetched in one call.
    """

    _API_URL = "https://api.openai.com/v1/chat/completions"

    def __init__(self, model_name: str, temp: float, top_p: float, lang: str = "py"):
        self.model_name = model_name
        self.temp = temp
        self.top_p = top_p
        self.lang = lang
        self._headers = {
            "Authorization": f"Bearer {OPENAI_KEY}",
            "Content-Type": "application/json",
        }

    def generate_infill(
        self,
        prompt: str,
        suffix: str,
        num_return_sequences: int,
        max_new_tokens: int,
    ) -> tuple[List[str], int, int]:
        lang_label = _LANG_LABEL.get(self.lang, "code")
        system = _SYSTEM_TMPL.format(lang=lang_label, marker=_FILL)
        user = _user_message(prompt, suffix, lang_label)

        chat_max_tokens = max(max_new_tokens * 8, 64)

        payload = {
            "model": self.model_name,
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
            "max_tokens": chat_max_tokens,
            "temperature": self.temp,
            "top_p": self.top_p,
            "n": num_return_sequences,
        }

        delay = 10
        while True:
            try:
                resp = requests.post(self._API_URL, json=payload, headers=self._headers, timeout=60)
                resp.raise_for_status()
                data = resp.json()
                completions = [c["message"]["content"] for c in data["choices"]]
                usage = data.get("usage", {})
                return completions, usage.get("prompt_tokens", 0), usage.get("completion_tokens", 0)
            except requests.exceptions.HTTPError as e:
                if e.response is not None and e.response.status_code == 429:
                    print(f"[GPT4oModel] rate limit — retrying in {delay} s")
                    time.sleep(delay)
                    delay = min(delay * 2, 120)
                else:
                    print(f"[GPT4oModel] error: {e} — retrying in {delay} s")
                    time.sleep(delay)
            except Exception as e:
                print(f"[GPT4oModel] error: {e} — retrying in {delay} s")
                time.sleep(delay)
