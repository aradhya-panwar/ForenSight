# ForenSight — Security Incident Investigation Workspace

**Tagline:** *From fragmented security events to an explainable attack story.*

ForenSight is a cybersecurity investigation dashboard designed to reconstruct security incident timelines, detect suspicious activity from fragmented security logs, and provide explainable risk scoring.

## Core Capabilities
- **Incident-Focused Split-Screen Workspace**: Centralized investigation workspace linking correlated incidents, chronological timelines, supporting alerts, and evidence.
- **Log Parsing & Normalization**: Normalizes disparate security logs into a common `SecurityEvent` schema.
- **Deterministic Detection Engine**:
  - **SSH Brute-Force**: Sliding window failed authentication tracker identifying persistent credential guessing.
  - **Port Scan Detection**: Reconnaissance detection tracking connection attempts across diverse destination ports.
- **Incident Timeline Correlation**: Groups alerts and evidence by source entity across temporal windows into coherent incident progressions.
- **MITRE ATT&CK Mapping**: Maps detections directly to formal MITRE ATT&CK techniques (T1110.001, T1046) with mitigation guidance.
- **Transparent Rule-Based Scoring**: Heuristic, explainable risk scores (0–100) with incident severity floor policy and non-double-counting guarantees.
- **IOC Extraction & CSV Export**: Extracts and validates observed IP addresses, distinguishing flagged threat sources from neutral destination entities, with CSV export.
- **Advisory Response Playbooks**: Structured recommended response actions for human analysts (no automated containment).
- **Optional AI Incident Investigation**: On-demand structured investigation grounded strictly in deterministic log evidence (with sensitive configuration and metadata sanitized from user-facing UI).

## Quickstart

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. Run Tests
```bash
python3 -m pytest -v
```

### 3. Launch ForenSight Dashboard
```bash
python3 -m streamlit run app.py --server.port 8501
```

## Optional AI Investigation Setup

The core application works completely offline without an API key or external service. To optionally enable AI-assisted incident investigations:

1. Obtain an API key from your AI provider.
2. Set the environment variable in your terminal:
   ```bash
   export GEMINI_API_KEY="your-api-key"
   ```
3. (Optional) Customize the model if desired:
   ```bash
   export GEMINI_MODEL="gemini-2.5-flash"
   ```
4. In the ForenSight dashboard under **Investigations**, select an incident and click **"Generate AI Report"**.

*Security Notice: The API key is read strictly from `os.environ` and is never logged, printed, or exposed in tooltips or user-facing metadata.*

## Architecture
- `forensight/schema.py`: Canonical data models (`SecurityEvent`, `DetectionAlert`, `Incident`, `IOCRecord`).
- `forensight/parser.py`: JSON log parser with resilient field normalization.
- `forensight/detectors/`: Modular detection engines (`brute_force.py`, `port_scan.py`).
- `forensight/correlation.py`: Incident correlation by shared source IP and time window.
- `forensight/mitre.py`: MITRE ATT&CK taxonomy mappings and mitigations.
- `forensight/scoring.py`: Transparent risk scoring with explainable factors.
- `forensight/ioc.py`: Indicator of Compromise extraction & validation.
- `forensight/llm/client.py`: Optional investigation client and structured report generator.
- `app.py`: Streamlit analyst interface for ForenSight.
