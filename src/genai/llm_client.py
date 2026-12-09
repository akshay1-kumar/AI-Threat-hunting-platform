"""Minimal Ollama client (HTTP API) with local-only defaults and timeouts.

Configuration (environment variables):
* OLLAMA_HOST          default http://127.0.0.1:11434
* OLLAMA_MODEL         default llama3.1:8b
* OLLAMA_ALLOW_REMOTE  set to 1 to allow a non-local host. Off by default so
                       uploaded traffic data is never sent off this machine.

Hosted alternative for the web deployment (where no local model can run):
* GROQ_API_KEY         enables GroqClient (OpenAI-compatible chat completions)
* GROQ_MODEL           default openai/gpt-oss-120b
* GROQ_BASE_URL        default https://api.groq.com/openai/v1
A hosted client sends evidence to a third party, so the dashboard only uses it
after the analyst turns on consent for the session, and every request is
written to the audit log.
"""

from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass
from urllib.parse import urlsplit

DEFAULT_HOST = "http://127.0.0.1:11434"
DEFAULT_MODEL = "llama3.1:8b"
STATUS_TIMEOUT = 3.0
GENERATION_TIMEOUT = 180.0


class LLMUnavailable(Exception):
    """The model server cannot be used; the message is safe to show."""


def is_local_host(url: str) -> bool:
    host = (urlsplit(url).hostname or "").lower()
    if host in {"localhost"} or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


@dataclass
class ServerStatus:
    reachable: bool
    models: list[str]
    model_available: bool
    message: str


class OllamaClient:
    provider = "Ollama (local)"
    sends_data_off_machine = False

    def __init__(self, host: str | None = None, model: str | None = None, *, session=None,
                 allow_remote: bool | None = None, timeout: float = GENERATION_TIMEOUT) -> None:
        self.host = (host or os.environ.get("OLLAMA_HOST") or DEFAULT_HOST).rstrip("/")
        if not urlsplit(self.host).scheme:
            self.host = "http://" + self.host
        self.model = model or os.environ.get("OLLAMA_MODEL") or DEFAULT_MODEL
        self.allow_remote = (
            allow_remote if allow_remote is not None
            else os.environ.get("OLLAMA_ALLOW_REMOTE", "").strip() == "1"
        )
        self.timeout = timeout
        if session is None:
            import requests

            session = requests.Session()
        self._session = session

    def _check_host(self) -> None:
        if not self.allow_remote and not is_local_host(self.host):
            raise LLMUnavailable(
                f"OLLAMA_HOST points to a non-local server ({urlsplit(self.host).hostname}). "
                "Detection data stays on this machine unless OLLAMA_ALLOW_REMOTE=1 is set."
            )

    def status(self) -> ServerStatus:
        import requests

        try:
            self._check_host()
            response = self._session.get(f"{self.host}/api/tags", timeout=STATUS_TIMEOUT)
            response.raise_for_status()
            models = sorted(
                item.get("name", "") for item in (response.json().get("models") or [])
                if isinstance(item, dict)
            )
        except LLMUnavailable as error:
            return ServerStatus(False, [], False, str(error))
        except (requests.RequestException, ValueError):
            return ServerStatus(
                False, [], False,
                f"Ollama is not reachable at {self.host}. Install Ollama, start it, and pull a "
                f"model (for example: ollama pull {self.model}).",
            )
        names = set(models) | {name.split(":")[0] for name in models}
        available = self.model in names or f"{self.model}:latest" in names
        message = (
            f"Ollama is running with model {self.model}."
            if available else
            f"Ollama is running, but model {self.model} is not installed. Run: ollama pull {self.model}"
        )
        return ServerStatus(True, models, available, message)

    def chat(self, messages: list[dict], *, temperature: float = 0.1, max_tokens: int = 900) -> str:
        import requests

        self._check_host()
        try:
            response = self._session.post(
                f"{self.host}/api/chat",
                json={
                    "model": self.model,
                    "messages": messages,
                    "stream": False,
                    "options": {"temperature": temperature, "num_predict": max_tokens},
                },
                timeout=self.timeout,
            )
        except requests.Timeout as error:
            raise LLMUnavailable(f"The model did not answer within {self.timeout:.0f} seconds.") from error
        except requests.RequestException as error:
            raise LLMUnavailable(f"Could not reach Ollama at {self.host}.") from error
        if response.status_code == 404:
            raise LLMUnavailable(f"Model {self.model} is not installed. Run: ollama pull {self.model}")
        if response.status_code >= 400:
            raise LLMUnavailable(f"Ollama returned HTTP {response.status_code}.")
        try:
            content = response.json()["message"]["content"]
        except (ValueError, KeyError, TypeError) as error:
            raise LLMUnavailable("Ollama returned an unexpected response.") from error
        return str(content).strip()


GROQ_BASE_URL = "https://api.groq.com/openai/v1"
GROQ_DEFAULT_MODEL = "openai/gpt-oss-120b"


class GroqClient:
    """Groq's OpenAI-compatible API with the same interface as OllamaClient.

    The API key is read from GROQ_API_KEY, sent only in the Authorization
    header, kept out of repr, and never included in messages or exceptions.
    """

    provider = "Groq (hosted)"
    sends_data_off_machine = True

    def __init__(self, api_key: str | None = None, model: str | None = None, *, base_url: str | None = None,
                 session=None, timeout: float = 90.0) -> None:
        key = api_key if api_key is not None else os.environ.get("GROQ_API_KEY", "")
        self.__api_key = (key or "").strip()
        self.model = model or os.environ.get("GROQ_MODEL") or GROQ_DEFAULT_MODEL
        self.base_url = (base_url or os.environ.get("GROQ_BASE_URL") or GROQ_BASE_URL).rstrip("/")
        if urlsplit(self.base_url).scheme != "https":
            raise ValueError("GROQ_BASE_URL must use https.")
        self.timeout = timeout
        if session is None:
            import requests

            session = requests.Session()
        self._session = session

    def __repr__(self) -> str:
        return f"GroqClient(model={self.model!r}, configured={self.configured})"

    @property
    def configured(self) -> bool:
        return bool(self.__api_key)

    def _headers(self) -> dict:
        return {"Authorization": f"Bearer {self.__api_key}", "Accept": "application/json"}

    def status(self) -> ServerStatus:
        import requests

        if not self.configured:
            return ServerStatus(False, [], False, "Groq is not configured. Set the GROQ_API_KEY secret.")
        try:
            response = self._session.get(f"{self.base_url}/models", headers=self._headers(),
                                         timeout=STATUS_TIMEOUT * 3)
        except requests.RequestException:
            return ServerStatus(False, [], False, "Groq is not reachable right now. Try again shortly.")
        if response.status_code in (401, 403):
            return ServerStatus(False, [], False, "Groq rejected the API key. Check the GROQ_API_KEY secret.")
        if response.status_code >= 400:
            return ServerStatus(False, [], False, f"Groq returned HTTP {response.status_code}.")
        try:
            models = sorted(
                item.get("id", "") for item in (response.json().get("data") or []) if isinstance(item, dict)
            )
        except (ValueError, AttributeError):
            return ServerStatus(False, [], False, "Groq returned an unexpected model list.")
        available = self.model in models
        message = (
            f"Groq is ready with model {self.model}."
            if available else
            f"Groq is reachable, but model {self.model} is not offered. Set GROQ_MODEL to one of: "
            + ", ".join(models[:8]) + ("…" if len(models) > 8 else "")
        )
        return ServerStatus(True, models, available, message)

    def chat(self, messages: list[dict], *, temperature: float = 0.1, max_tokens: int = 900) -> str:
        import requests

        if not self.configured:
            raise LLMUnavailable("Groq is not configured. Set the GROQ_API_KEY secret.")
        try:
            response = self._session.post(
                f"{self.base_url}/chat/completions",
                headers=self._headers(),
                json={"model": self.model, "messages": messages, "temperature": temperature,
                      "max_tokens": max_tokens, "stream": False},
                timeout=self.timeout,
            )
        except requests.Timeout as error:
            raise LLMUnavailable(f"Groq did not answer within {self.timeout:.0f} seconds.") from error
        except requests.RequestException as error:
            raise LLMUnavailable("Could not reach Groq.") from error
        if response.status_code in (401, 403):
            raise LLMUnavailable("Groq rejected the API key. Check the GROQ_API_KEY secret.")
        if response.status_code == 404:
            raise LLMUnavailable(f"Groq does not offer model {self.model}. Set GROQ_MODEL to an available model.")
        if response.status_code == 429:
            raise LLMUnavailable("Groq's rate limit was reached (free tier). Wait a minute and try again.")
        if response.status_code >= 400:
            raise LLMUnavailable(f"Groq returned HTTP {response.status_code}.")
        try:
            content = response.json()["choices"][0]["message"]["content"]
        except (ValueError, KeyError, IndexError, TypeError) as error:
            raise LLMUnavailable("Groq returned an unexpected response.") from error
        if not content:
            raise LLMUnavailable("Groq returned an empty answer. Try again or choose another GROQ_MODEL.")
        return str(content).strip()


def available_clients() -> list:
    """Model clients the dashboard can offer: Groq when a key is set, then local Ollama."""
    clients = []
    if os.environ.get("GROQ_API_KEY", "").strip():
        clients.append(GroqClient())
    clients.append(OllamaClient())
    return clients
