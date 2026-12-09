"""Hosted model (Groq) for the web deployment: client behaviour, consent gate, audit."""

import json
import os
import unittest
from pathlib import Path
from unittest import mock

import numpy as np
import requests
from streamlit.testing.v1 import AppTest

from src.genai.llm_client import (
    GroqClient,
    LLMUnavailable,
    OllamaClient,
    ServerStatus,
    available_clients,
)
from src.audit_log import DEFAULT_AUDIT_PATH
from tests.test_genai import FakeResponse, FakeSession
from tests.test_soc_dashboard_app import make_smoke_dataset

APP_PATH = str(Path(__file__).resolve().parents[1] / "dashboard" / "app.py")
FAKE_KEY = "gsk_test_fake_key_value"
MODELS = {"data": [{"id": "openai/gpt-oss-120b"}, {"id": "llama-3.3-70b-versatile"}]}


def chat_reply(text):
    return FakeResponse(200, {"choices": [{"message": {"content": text}}]})


class GroqClientTests(unittest.TestCase):
    def test_status_and_chat_use_bearer_header_and_openai_payload(self):
        session = FakeSession(FakeResponse(200, MODELS), chat_reply("Answer [D1]"))
        client = GroqClient(FAKE_KEY, session=session)
        status = client.status()
        self.assertTrue(status.reachable and status.model_available)
        self.assertEqual(client.chat([{"role": "user", "content": "q"}]), "Answer [D1]")
        method, url, kwargs = session.calls[1]
        self.assertEqual((method, url), ("POST", "https://api.groq.com/openai/v1/chat/completions"))
        self.assertEqual(kwargs["headers"]["Authorization"], f"Bearer {FAKE_KEY}")
        self.assertEqual(kwargs["json"]["model"], "openai/gpt-oss-120b")
        self.assertIn("timeout", kwargs)

    def test_unknown_model_lists_alternatives(self):
        client = GroqClient(FAKE_KEY, "retired-model", session=FakeSession(FakeResponse(200, MODELS)))
        status = client.status()
        self.assertTrue(status.reachable)
        self.assertFalse(status.model_available)
        self.assertIn("llama-3.3-70b-versatile", status.message)

    def test_errors_are_explained_and_never_contain_the_key(self):
        cases = [
            (FakeResponse(401), "rejected the API key"),
            (FakeResponse(429), "rate limit"),
            (FakeResponse(404), "does not offer model"),
            (FakeResponse(500), "HTTP 500"),
            (FakeResponse(200, {"choices": []}), "unexpected response"),
            (requests.Timeout(), "did not answer"),
            (requests.ConnectionError(), "Could not reach Groq"),
        ]
        for response, expected in cases:
            client = GroqClient(FAKE_KEY, session=FakeSession(response))
            with self.assertRaises(LLMUnavailable) as raised:
                client.chat([{"role": "user", "content": "q"}])
            self.assertIn(expected, str(raised.exception))
            self.assertNotIn(FAKE_KEY, str(raised.exception))
        self.assertNotIn(FAKE_KEY, repr(GroqClient(FAKE_KEY, session=FakeSession())))

    def test_unconfigured_client_makes_no_request(self):
        session = FakeSession()
        with mock.patch.dict(os.environ, {"GROQ_API_KEY": ""}):
            client = GroqClient(session=session)
        self.assertFalse(client.status().reachable)
        with self.assertRaises(LLMUnavailable):
            client.chat([{"role": "user", "content": "q"}])
        self.assertEqual(session.calls, [])

    def test_plain_http_base_url_is_refused(self):
        with self.assertRaises(ValueError):
            GroqClient(FAKE_KEY, base_url="http://api.groq.com/openai/v1", session=FakeSession())

    def test_available_clients_offers_groq_only_with_a_key(self):
        with mock.patch.dict(os.environ, {"GROQ_API_KEY": ""}):
            self.assertEqual([type(c) for c in available_clients()], [OllamaClient])
        with mock.patch.dict(os.environ, {"GROQ_API_KEY": FAKE_KEY}):
            self.assertEqual([type(c) for c in available_clients()], [GroqClient, OllamaClient])


class HostedConsentPageTests(unittest.TestCase):
    def test_no_evidence_is_sent_until_the_analyst_allows_it(self):
        frame = make_smoke_dataset(200).drop(columns=["Attack Type"])
        frame["Label"] = np.where(np.arange(len(frame)) % 2, "BENIGN", "SSH-Bruteforce")
        ready = ServerStatus(True, ["openai/gpt-oss-120b"], True, "Groq is ready with model openai/gpt-oss-120b.")
        # tests/__init__.py points the audit log at a temporary file; read only
        # the entries this test adds.
        audit = Path(DEFAULT_AUDIT_PATH)
        before = len(audit.read_text(encoding="utf-8").splitlines()) if audit.exists() else 0
        with mock.patch.dict(os.environ, {"GROQ_API_KEY": FAKE_KEY}), \
                mock.patch.object(GroqClient, "status", return_value=ready), \
                mock.patch.object(GroqClient, "chat", return_value="Summary [D1].") as chat:
            app = AppTest.from_file(APP_PATH, default_timeout=120).run()
            app.file_uploader[0].set_value(("a.csv", frame.to_csv(index=False).encode(), "text/csv")).run()
            next(b for b in app.button if "Start Threat Detection" in b.label).click().run()
            app.radio(key="app_page").set_value("AI Security Analyst").run()

            self.assertEqual(app.radio(key="ai_provider").value, "Groq (hosted)")
            ask = next(b for b in app.button if b.key == "ai_run")
            self.assertTrue(ask.disabled)
            self.assertTrue(next(b for b in app.button if b.key == "ai_report_run").disabled)
            chat.assert_not_called()

            app.toggle(key="ai_allow_hosted").set_value(True).run()
            app.selectbox(key="ai_task").set_value("Summarize the incident").run()
            ask = next(b for b in app.button if b.key == "ai_run")
            self.assertFalse(ask.disabled)
            ask.click().run()

        self.assertEqual([str(e.value) for e in app.exception], [])
        chat.assert_called_once()
        self.assertTrue(any("Groq (hosted)" in c.value for c in app.caption))
        new_lines = audit.read_text(encoding="utf-8").splitlines()[before:]
        entries = [json.loads(line) for line in new_lines]
        queries = [entry for entry in entries if entry["action"] == "genai.query"]
        self.assertEqual(queries[-1]["details"]["provider"], "Groq (hosted)")
        self.assertNotIn(FAKE_KEY, "\n".join(new_lines))


if __name__ == "__main__":
    unittest.main()
