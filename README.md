# Local AI Bridge

Python bridge for sending sanitized security summaries to a local
Ollama-compatible model endpoint.

## Purpose

This repo connects the NanoMesh detection pipeline to the local AI orchestration
layer. It is optional: parsers, ETL, detections, and SOAR tests should still run
without a model server.

## Safety Defaults

- Uses `http://127.0.0.1:11434/api/generate`
- Sends sanitized summaries, not raw secrets
- Handles connection failures without crashing the pipeline
- Includes tests that do not require Ollama to be running

## Install

```bash
pip install -r requirements.txt
```

## Run

```bash
python bridge_engine.py
```

Custom summary:

```bash
python bridge_engine.py "Synthetic alert: blocked egress to 185.220.101.5 on port 4444"
```

## Run Tests

```bash
python -m unittest discover
```

## NanoMesh Role

This is Level 3 in the NanoMesh support chain:

```text
local-ai-orchestration
-> local_ai_bridge
-> local_detection_pipeline
-> local_soar_engine
-> autonomous_defense_matrix
```

## Safety Boundary

Do not send credentials, API keys, private personal records, or production logs
to the local model. Use sanitized summaries only.
