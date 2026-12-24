# ForenSight — AI-Assisted Security Incident Reconstruction and Analysis

**From fragmented security events to an explainable attack story.**

ForenSight is an AI-assisted cybersecurity investigation prototype that analyzes security logs, detects suspicious activity, correlates related events, and reconstructs potential security incidents.

It combines deterministic detection and correlation with optional LLM-assisted investigation to help analysts understand what happened, examine supporting evidence, assess risk, and identify recommended next steps.

The project explores a central question:

> Can fragmented security events be correlated into a coherent, explainable incident, and where does an LLM actually add value to that investigation?

## Key Features

- **Security Log Parsing & Normalization:** Converts incoming security logs into a common `SecurityEvent` schema.
- **SSH Brute-Force Detection:** Uses sliding time windows to identify repeated failed authentication attempts.
- **Port Scan Detection:** Identifies suspicious connection patterns across multiple destination ports.
- **Incident Correlation:** Groups related alerts and events by source entity and temporal relationships.
- **Incident Timeline:** Organizes correlated activity into a chronological investigation view.
- **IOC Extraction:** Extracts and validates indicators such as IP addresses.
- **MITRE ATT&CK Mapping:** Associates detected behavior with relevant ATT&CK techniques, including T1110.001 and T1046.
- **Explainable Risk Scoring:** Uses deterministic scoring factors to assess incident severity.
- **AI-Assisted Investigation:** Optionally generates structured incident investigations using an LLM, with supporting security evidence as context.
- **Analyst Recommendations:** Provides response playbooks for human review, without automatically executing containment actions.
- **CSV Export:** Allows extracted IOC information to be exported for further analysis.

## How It Works

ForenSight follows a structured investigation pipeline:

```text
Security Logs
     |
     v
Parsing & Normalization
     |
     v
Deterministic Detection
     |
     v
Event Correlation
     |
     v
Incident & Timeline Creation
     |
     +----------------------+
     |          |           |
     v          v           v
   IOC       MITRE       Risk
Extraction   Mapping    Scoring
     |          |           |
     +----------+-----------+
                |
                v
       Optional AI Investigation
                |
                v
     Explanation & Recommendations
                |
                v
          Analyst Dashboard
```

Deterministic logic handles detection, correlation, and risk calculations. The LLM is used for contextual investigation and explanation rather than replacing the underlying security logic.

## Technology Stack

| Area | Technology |
|---|---|
| Language | Python |
| Dashboard | Streamlit |
| Data Processing | Python |
| AI Investigation | Google Gemini API |
| Security Framework | MITRE ATT&CK |
| Testing | Pytest |

## Getting Started

### Prerequisites

- Python 3.10 or later (use the version supported by the project dependencies).
- pip
- python-dotenv>=1.0.0

### 1. Clone the repository

```bash
git clone https://github.com/aradhya-panwar/ForenSight.git
cd ForenSight
```

### 2. Create a virtual environment

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install dependencies

```bash
python -m pip install -r requirements.txt
```

### 4. Run the tests

```bash
python -m pytest -v
```

### 5. Launch the dashboard

```bash
python -m streamlit run app.py
```

Open the local URL displayed in the terminal to access the dashboard.

## Optional AI Investigation

The core detection and investigation workflow can run without an AI API key. AI-assisted investigation is an optional capability.

To enable it:

1. Obtain an API key from Google AI Studio.
2. Set the environment variable:

```bash
export GEMINI_API_KEY="your-api-key"
```

3. Optionally configure the model:

```bash
export GEMINI_MODEL="gemini-2.5-flash"
```

4. Launch ForenSight and navigate to **Investigations**.
5. Select an incident and choose **Generate AI Report**.

Never commit API keys or other secrets to the repository. Store credentials locally and keep them out of source control.

## Project Structure

```text
ForenSight/
├── forensight/
│   ├── schema.py
│   ├── parser.py
│   ├── detectors/
│   ├── correlation.py
│   ├── ioc.py
│   ├── mitre.py
│   ├── scoring.py
│   └── llm/
├── data/
│   └── samples/
├── tests/
├── app.py
├── requirements.txt
├── pytest.ini
├── .git
