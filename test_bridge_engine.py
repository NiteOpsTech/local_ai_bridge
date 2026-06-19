import io
import json
import types
import unittest
from unittest.mock import Mock

from bridge_engine import build_payload, iter_ollama_tokens, stream_threat_analysis


class TestBridgeEngine(unittest.TestCase):
    def test_build_payload_uses_local_model_and_streaming(self):
        payload = build_payload("Synthetic alert", model="llama3")

        self.assertEqual(payload["model"], "llama3")
        self.assertTrue(payload["stream"])
        self.assertIn("Synthetic alert", payload["prompt"])

    def test_iter_ollama_tokens_reads_streaming_chunks(self):
        response = Mock()
        response.iter_lines.return_value = [
            json.dumps({"response": "hello "}).encode("utf-8"),
            json.dumps({"response": "world"}).encode("utf-8"),
        ]

        self.assertEqual(list(iter_ollama_tokens(response)), ["hello ", "world"])

    def test_stream_threat_analysis_success(self):
        response = Mock()
        response.iter_lines.return_value = [
            json.dumps({"response": "analysis"}).encode("utf-8")
        ]
        response.raise_for_status.return_value = None
        fake_requests = types.SimpleNamespace(
            post=Mock(return_value=response),
            exceptions=types.SimpleNamespace(
                ConnectionError=ConnectionError,
                Timeout=TimeoutError,
                HTTPError=RuntimeError,
            ),
        )

        output = io.StringIO()
        ok = stream_threat_analysis(
            "Synthetic alert",
            output_stream=output,
            requests_module=fake_requests,
        )

        self.assertTrue(ok)
        self.assertIn("analysis", output.getvalue())

    def test_stream_threat_analysis_connection_failure(self):
        fake_requests = types.SimpleNamespace(
            post=Mock(side_effect=ConnectionError()),
            exceptions=types.SimpleNamespace(
                ConnectionError=ConnectionError,
                Timeout=TimeoutError,
                HTTPError=RuntimeError,
            ),
        )

        output = io.StringIO()
        ok = stream_threat_analysis(
            "Synthetic alert",
            output_stream=output,
            requests_module=fake_requests,
        )

        self.assertFalse(ok)
        self.assertIn("Unable to connect", output.getvalue())


if __name__ == "__main__":
    unittest.main()
