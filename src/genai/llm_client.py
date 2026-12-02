"""Minimal Ollama client (HTTP API) with local-only defaults and timeouts.

Configuration (environment variables):
* OLLAMA_HOST          default http://127.0.0.1:11434
* OLLAMA_MODEL         default llama3.1:8b
* OLLAMA_ALLOW_REMOTE  set to 1 to allow a non-local host. Off by default so
                       uploaded traffic data is never sent off this machine.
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
