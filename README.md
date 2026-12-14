# AEGIS__SOC — AI-Assisted SOC Alert Triage & Log Analyzer

An explainable phishing URL triage and threat-analysis workbench built in Python and Streamlit for Tier-1 Security Operations Center (SOC) workflows, with a modular roadmap toward email header forensics, multi-source IOC enrichment, and SIEM/endpoint log correlation.

> **Disclaimer:** Built as a 7th-semester B.Tech minor project and simulated SOC lab tool for educational and defensive triage workflows.

## Key Features (Phase 1 — Implemented)
- **URL Scanner (`URL_SCANNER`):** Performs lexical URL analysis, brand-impersonation similarity checks, redirect unwrapping, WHOIS/OSINT enrichment, trusted-domain allowlisting, and Random Forest risk scoring (`model/phishing_rf_model.joblib`).
- **Explainable Triage Output:** Surfaces hybrid risk score, ML probability, domain age, brand-match percentage, plain-English threat signals, and a copy-ready Tier-1 SOC escalation brief.
- **Modal Scan Terminal:** Optional 75%-width dialog scanner (`@st.dialog`) with progress stages and auto-close on completion.
- **Bulk Feed Triage (`BULK_TRIAGE`):** Batch-processes `.csv` and `.txt` URL lists, ranks results by risk score, and exports triage reports (`.csv`) and high-risk blocklists (`.txt`).
- **Model Explainability (`MODEL_WEIGHTS`):** Displays Random Forest feature importance weights and rankings.

## Roadmap (Planned / In Progress)
- **Phase 2 (Email Forensics & IOC Enrichment):** Raw `.eml` header checks (SPF/DKIM/DMARC), link extraction, and IP/domain/hash reputation lookups.
- **Phase 3 (Endpoint & SIEM Log Correlation):** Windows Event Viewer / Sysmon and Linux auth log correlation paired with local LLM triage assistance (e.g., Ollama).

## Project Structure
```text
├── app/
│   ├── app.py
│   └── assets/
├── data/
├── model/
│   ├── feature_extractor.py
│   └── phishing_rf_model.joblib
├── run.sh
└── README.md
