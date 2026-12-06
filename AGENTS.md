# NetSentry - AI Agent Instructions

Project: NetSentry
Goal: Real-time endpoint-network attack forecasting and adaptive prevention system

Tech stack:
- Python 3.10+
- SQLite
- FastAPI
- Streamlit
- Scapy
- psutil
- scikit-learn
- pytest

Core rules:
- Real execution required; no toy demo.
- Do not hardcode outputs.
- Do not store packet payloads, cookies, tokens, passwords, or sensitive data.
- Capture only network metadata.
- Run NetSentry only on the monitored (victim) machine.
- Incremental implementation: one file or one small module per task.
- Do not create unnecessary files.
- Do not modify unrelated files.
- Use existing configuration and database modules.
- Add error handling, logging, type hints, and docstrings.
- Tests are mandatory for every implemented module.
- Do not claim completion without running tests and verification.

Current phase:
Maintain victim-side capture, host telemetry, correlation, features, detection, forecasting, risk scoring, prevention, API, and dashboard.

Deployment boundary:
The traffic generator is a separate project. It runs only on the attacker VM.
