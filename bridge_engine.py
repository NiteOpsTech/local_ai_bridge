import argparse
import json
import sys


DEFAULT_API_URL = "http://127.0.0.1:11434/api/generate"
DEFAULT_MODEL = "llama3"


def build_prompt(raw_log: str) -> str:
    """Create the SOC analyst prompt sent to the local model."""
    return (
        "You are an enterprise SOC analyst. Analyze this sanitized security "
        "telemetry summary for tactical indicators, anomalous attributes, and "
        f"defensive mitigation steps: {raw_log!r}"
    )


def build_payload(raw_log: str, model: str = DEFAULT_MODEL, stream: bool = True) -> dict:
    """Build an Ollama-compatible generation payload."""
    return {
        "model": model,
        "prompt": build_prompt(raw_log),
        "stream": stream,
    }


def iter_ollama_tokens(response):
    """Yield response tokens from an Ollama streaming HTTP response."""
    for line in response.iter_lines():
        if not line:
            continue
        chunk = json.loads(line.decode("utf-8"))
        yield chunk.get("response", "")


def stream_threat_analysis(
    raw_log: str,
    api_url: str = DEFAULT_API_URL,
    model: str = DEFAULT_MODEL,
    timeout: int = 30,
    output_stream=None,
    requests_module=None,
) -> bool:
    """
    Send a sanitized telemetry summary to a local Ollama-compatible endpoint.

    Returns True when the request completes successfully and False when the
    local model endpoint is unavailable.
    """
    output_stream = output_stream or sys.stdout
    payload = build_payload(raw_log, model=model, stream=True)

    print("\n[AI BRIDGE]: Sending sanitized telemetry to local engine.", file=output_stream)
    print("[AI BRIDGE]: Automated SOC analyst evaluation starting.\n" + "=" * 50 + "\n", file=output_stream)

    if requests_module is None:
        try:
            import requests as requests_module
        except ImportError:
            print("\n[ERROR]: Python package 'requests' is not installed.", file=output_stream)
            print("[HINT]: Run 'pip install -r requirements.txt' and retry.", file=output_stream)
            return False

    try:
        response = requests_module.post(api_url, json=payload, stream=True, timeout=timeout)
        response.raise_for_status()

        for token in iter_ollama_tokens(response):
            output_stream.write(token)
            output_stream.flush()

        print("\n\n" + "=" * 50 + "\n[AI BRIDGE]: Local analysis complete.", file=output_stream)
        return True

    except requests_module.exceptions.ConnectionError:
        print("\n[ERROR]: Unable to connect to the local AI engine.", file=output_stream)
        print("[HINT]: Start the local-ai-orchestration container and retry.", file=output_stream)
    except requests_module.exceptions.Timeout:
        print("\n[ERROR]: Local AI engine request timed out.", file=output_stream)
    except requests_module.exceptions.HTTPError as exc:
        print(f"\n[ERROR]: Local AI engine returned an HTTP error: {exc}", file=output_stream)
    except json.JSONDecodeError as exc:
        print(f"\n[ERROR]: Local AI engine returned malformed JSON: {exc}", file=output_stream)
    except Exception as exc:
        print(f"\n[ERROR]: Unexpected runtime error: {exc}", file=output_stream)

    return False


def main() -> int:
    parser = argparse.ArgumentParser(description="Send a sanitized alert summary to a local Ollama endpoint.")
    parser.add_argument(
        "summary",
        nargs="?",
        default=(
            "Synthetic alert: account 'malicious_admin' was added to the local "
            "Administrators group by actor account 'svc-backdoor'."
        ),
        help="Sanitized security alert summary to analyze.",
    )
    parser.add_argument("--api-url", default=DEFAULT_API_URL, help="Ollama-compatible generate endpoint.")
    parser.add_argument("--model", default=DEFAULT_MODEL, help="Local model name.")
    parser.add_argument("--timeout", type=int, default=30, help="HTTP timeout in seconds.")
    args = parser.parse_args()

    ok = stream_threat_analysis(
        args.summary,
        api_url=args.api_url,
        model=args.model,
        timeout=args.timeout,
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
