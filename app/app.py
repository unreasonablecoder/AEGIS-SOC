import base64
import os
import sys
import time
from urllib.parse import urlparse
import joblib
import pandas as pd
import streamlit as st

# Add project root to sys.path so `model.feature_extractor` imports cleanly
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from model.feature_extractor import extract_url_features

MODEL_PATH = os.path.join(PROJECT_ROOT, "model", "phishing_rf_model.joblib")
SCANNER_GIF_PATH = os.path.join(PROJECT_ROOT, "app", "assets", "scanner.gif")

TRUSTED_DOMAINS = {
    "overthewire.org",
    "github.com",
    "google.com",
    "microsoft.com",
    "tryhackme.com",
    "letsdefend.io",
    "portswigger.net",
    "wikipedia.org",
}

st.set_page_config(
    page_title="AEGIS__SOC // Unified Tier-1 Triage Suite",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)

# Minimalist Matte-Obsidian & Ice-Cyan Styling with Bulletin-Dot Toolbar
st.markdown(
    """
    <style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap');

    html, body, [class*="css"] {
        font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
        background-color: #060809;
        color: #F1F5F9;
    }

    header[data-testid="stHeader"] {
        background: transparent;
    }
    .block-container {
        padding-top: 1.1rem;
        padding-bottom: 2.5rem;
        max-width: 1280px;
    }

    /* Top Brand & Status Strip */
    .top-bar-header {
        display: flex;
        justify-content: space-between;
        align-items: center;
        padding-bottom: 0.55rem;
        margin-bottom: 0.45rem;
        border-bottom: 1px solid #141920;
    }
    .top-nav-brand {
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.92rem;
        font-weight: 600;
        letter-spacing: 0.16em;
        color: #FFFFFF;
    }
    .top-nav-status {
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.7rem;
        letter-spacing: 0.14em;
        color: #94A3B8;
    }

    /* Single-Line Centered Bulletin-Dot Toolbar */
    div[data-testid="stRadio"] {
        width: 100%;
        display: flex;
        justify-content: center;
        margin-top: 0.25rem;
        margin-bottom: 0.5rem;
    }
    div[data-testid="stRadio"] > div[role="radiogroup"] {
        display: flex !important;
        flex-direction: row !important;
        flex-wrap: nowrap !important;
        justify-content: center !important;
        align-items: center !important;
        gap: 1.35rem !important;
        width: 100% !important;
    }
    div[data-testid="stRadio"] label {
        display: flex !important;
        align-items: center !important;
        gap: 0.42rem !important;
        margin: 0 !important;
        padding: 4px 2px !important;
        cursor: pointer !important;
        white-space: nowrap !important;
    }
    div[data-testid="stRadio"] label p {
        font-family: 'JetBrains Mono', monospace !important;
        font-size: 0.71rem !important;
        letter-spacing: 0.11em !important;
        text-transform: uppercase !important;
        color: #64748B !important;
        margin: 0 !important;
        transition: color 0.18s ease;
    }
    div[data-testid="stRadio"] label:hover p {
        color: #CBD5E1 !important;
    }
    /* Active Bulletin Dot & Label */
    div[data-testid="stRadio"] label:has(input:checked) p {
        color: #FFFFFF !important;
        font-weight: 600 !important;
    }
    div[data-testid="stRadio"] div[data-baseweb="radio"] > div:first-child {
        width: 9px !important;
        height: 9px !important;
        border-color: #334155 !important;
        background-color: transparent !important;
    }
    div[data-testid="stRadio"] label:has(input:checked) div[data-baseweb="radio"] > div:first-child {
        border-color: #B8ECEC !important;
        background-color: #B8ECEC !important;
        box-shadow: 0 0 8px rgba(184, 236, 236, 0.65) !important;
    }
    /* Hide inner radio dot ring so it renders as a clean solid bulletin dot */
    div[data-testid="stRadio"] div[data-baseweb="radio"] > div:first-child > div {
        display: none !important;
    }

    /* Strictly Centered Hero Block */
    .hero-wrapper {
        width: 100%;
        display: flex;
        flex-direction: column;
        align-items: center;
        justify-content: center;
        text-align: center;
        margin-top: 1.7rem;
        margin-bottom: 1.6rem;
    }
    .hero-kicker {
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.72rem;
        letter-spacing: 0.22em;
        color: #D4AF37;
        text-transform: uppercase;
        text-align: center;
        margin-bottom: 0.55rem;
    }
    .hero-title {
        font-family: 'Inter', sans-serif;
        font-size: 3.1rem;
        font-weight: 800;
        letter-spacing: 0.06em;
        line-height: 1.06;
        text-align: center;
        color: #FFFFFF;
        margin: 0;
        text-transform: uppercase;
    }
    .hero-subtitle {
        font-family: 'Inter', sans-serif;
        font-size: 0.94rem;
        color: #94A3B8;
        text-align: center;
        max-width: 640px;
        margin: 0.95rem auto 0 auto;
        line-height: 1.6;
    }

    /* Primary Ice-Cyan Button & Ghost Secondary Button */
    div.stButton > button[kind="primary"] {
        background-color: #B8ECEC !important;
        color: #060809 !important;
        border: none !important;
        border-radius: 4px !important;
        font-family: 'JetBrains Mono', monospace !important;
        font-size: 0.75rem !important;
        font-weight: 600 !important;
        letter-spacing: 0.12em !important;
        padding: 0.62rem 1.1rem !important;
        text-transform: uppercase;
    }
    div.stButton > button[kind="primary"]:hover {
        background-color: #D4F7F7 !important;
        box-shadow: 0 0 18px rgba(184, 236, 236, 0.35);
    }
    div.stButton > button[kind="secondary"] {
        background-color: #0E1216 !important;
        color: #CBD5E1 !important;
        border: 1px solid #1E293B !important;
        border-radius: 4px !important;
        font-family: 'JetBrains Mono', monospace !important;
        font-size: 0.75rem !important;
        letter-spacing: 0.12em !important;
        padding: 0.62rem 1.1rem !important;
        text-transform: uppercase;
    }
    div.stButton > button[kind="secondary"]:hover {
        border-color: #B8ECEC66 !important;
        color: #FFFFFF !important;
    }

    /* Input Styling */
    .stTextInput input, .stSelectbox div[data-baseweb="select"], .stTextArea textarea {
        background-color: #0B0E11 !important;
        border: 1px solid #1E293B !important;
        border-radius: 4px !important;
        color: #F8FAFC !important;
        font-family: 'JetBrains Mono', monospace !important;
        font-size: 0.83rem !important;
    }

    /* Minimal Roadmap & Architecture Cards */
    .minimal-card {
        background-color: #0B0E11;
        border: 1px solid #1B222C;
        border-radius: 6px;
        padding: 1.5rem 1.8rem;
        margin: 0.8rem auto;
        max-width: 880px;
    }
    .roadmap-badge {
        display: inline-block;
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.68rem;
        letter-spacing: 0.14em;
        color: #060809;
        background-color: #D4AF37;
        padding: 3px 10px;
        border-radius: 3px;
        font-weight: 700;
        margin-bottom: 0.85rem;
    }
    .mono-label {
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.72rem;
        letter-spacing: 0.14em;
        color: #B8ECEC;
        text-transform: uppercase;
        margin-bottom: 0.35rem;
    }

    /* Bottom Telemetry Footer Strip */
    .telemetry-strip {
        margin-top: 2.8rem;
        padding-top: 1.2rem;
        border-top: 1px solid #161B22;
        display: flex;
        justify-content: space-between;
        align-items: flex-end;
        flex-wrap: wrap;
        gap: 1rem;
    }
    .telemetry-kicker {
        font-family: 'JetBrains Mono', monospace;
        font-size: 0.65rem;
        letter-spacing: 0.16em;
        color: #64748B;
        text-transform: uppercase;
    }
    .telemetry-title {
        font-family: 'Inter', sans-serif;
        font-size: 1.3rem;
        font-weight: 700;
        letter-spacing: 0.08em;
        color: #FFFFFF;
        margin-top: 2px;
    }
    .telemetry-metrics {
        display: flex;
        gap: 2rem;
        font-family: 'JetBrains Mono', monospace;
    }
    .metric-label {
        font-size: 0.65rem;
        letter-spacing: 0.14em;
        color: #64748B;
    }
    .metric-val {
        font-size: 1rem;
        font-weight: 600;
        color: #F1F5F9;
        margin-top: 2px;
    }
    .metric-accent {
        color: #D4AF37;
        font-size: 0.72rem;
        margin-left: 6px;
    }

    /* 75% Width Floating Terminal Dialog */
    div[data-testid="stDialog"] div[role="dialog"] {
        width: 75vw !important;
        max-width: 75vw !important;
        min-height: 62vh !important;
        background-color: #060809 !important;
        border: 1px solid rgba(184, 236, 236, 0.35) !important;
        border-radius: 6px !important;
        box-shadow: 0 0 50px rgba(0, 0, 0, 0.9) !important;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


@st.cache_resource
def load_model_artifact():
    if not os.path.exists(MODEL_PATH):
        return None
    return joblib.load(MODEL_PATH)


def get_scanner_gif_b64() -> str:
    if os.path.exists(SCANNER_GIF_PATH):
        with open(SCANNER_GIF_PATH, "rb") as f:
            return base64.b64encode(f.read()).decode("utf-8")
    return ""


@st.dialog("AEGIS__SOC // ACTIVE_THREAT_INGRESS")
def run_modal_scanner(target_url: str, artifact: dict, enable_osint: bool):
    """Renders an unblockable 75%-width floating terminal scanner modal and auto-closes on completion."""
    b64_gif = get_scanner_gif_b64()
    bg_html = (
        f'<img src="data:image/gif;base64,{b64_gif}" '
        f'style="position:absolute;inset:0;width:100%;height:100%;object-fit:cover;opacity:0.35;z-index:0;pointer-events:none;border-radius:4px;" />'
        if b64_gif
        else ""
    )

    st.markdown(
        f"""
        <div style="position:relative;min-height:48vh;padding:1.5rem;background:#060809;border:1px solid #1E293B;border-radius:4px;overflow:hidden;font-family:'JetBrains Mono',monospace;">
            {bg_html}
            <div style="position:relative;z-index:1;background:rgba(6,8,9,0.82);border:1px solid rgba(184,236,236,0.25);padding:1rem 1.25rem;border-radius:4px;margin-bottom:1.2rem;">
                <div style="color:#FFFFFF;font-weight:700;letter-spacing:0.14em;font-size:0.85rem;">TARGET_URI_LOCKED</div>
                <div style="color:#B8ECEC;font-size:0.82rem;word-break:break-all;margin-top:0.35rem;">{target_url}</div>
            </div>
            <div style="position:relative;z-index:1;background:rgba(6,8,9,0.82);border:1px solid rgba(184,236,236,0.2);padding:1rem 1.25rem;border-radius:4px;color:#CBD5E1;font-size:0.78rem;line-height:1.9;">
                <div>[01] EXTRACTING_LEXICAL_ENTROPY & SUBDOMAIN_DEPTH...</div>
                <div>[02] EVALUATING_BRAND_SIMILARITY_MATRIX...</div>
                <div>[03] UNWRAPPING_REDIRECT_CHAIN & WHOIS_AGE...</div>
                <div>[04] COMPUTING_RANDOM_FOREST_INFERENCE...</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    time.sleep(1.3)
    result = evaluate_url(target_url, artifact, enable_live_osint=enable_osint)
    st.session_state["last_scan_result"] = result
    st.rerun()


def parse_uploaded_urls(uploaded_file) -> list[str]:
    filename = uploaded_file.name.lower()
    raw_urls = []

    if filename.endswith(".csv"):
        df_in = pd.read_csv(uploaded_file)
        url_col = next((c for c in df_in.columns if c.strip().lower() == "url"), None)
        if url_col is None:
            url_col = df_in.columns[0]
        raw_urls = df_in[url_col].dropna().astype(str).tolist()
    elif filename.endswith(".txt"):
        content = uploaded_file.getvalue().decode("utf-8", errors="ignore")
        for line in content.splitlines():
            clean_line = line.strip()
            if not clean_line or clean_line.startswith(("#", "//")):
                continue
            token = clean_line.split()[0].strip()
            if token:
                raw_urls.append(token)

    seen = set()
    unique_urls = []
    for u in raw_urls:
        u_clean = u.strip()
        if len(u_clean) > 4 and u_clean not in seen:
            seen.add(u_clean)
            unique_urls.append(u_clean)
    return unique_urls


def evaluate_url(url: str, artifact: dict, enable_live_osint: bool = True) -> dict:
    extraction = extract_url_features(url, enable_live_osint=enable_live_osint)
    features = extraction["features"]
    metadata = extraction["metadata"]
    reasons = extraction["reasons"]

    clf = artifact["model"]
    feature_cols = artifact["feature_columns"]

    input_df = pd.DataFrame([features])[feature_cols]
    ml_prob = float(clf.predict_proba(input_df)[0][1]) * 100.0

    hostname = urlparse(metadata["final_url"]).netloc.lower().removeprefix("www.")
    if any(hostname == d or hostname.endswith("." + d) for d in TRUSTED_DOMAINS):
        return {
            "input_url": metadata["input_url"],
            "final_url": metadata["final_url"],
            "domain_age": metadata["domain_age_days"],
            "osint_checked": metadata["osint_checked"],
            "ml_probability": round(ml_prob, 1),
            "risk_score": 4.5,
            "verdict": "LOW_RISK // VERIFIED_SAFE",
            "reasons": ["Domain matches verified & trusted allowlist."],
            "features": features,
        }

    hybrid_score = ml_prob
    if features["is_newly_registered"] == 1:
        hybrid_score = max(hybrid_score, 85.0)
    if features["brand_similarity"] >= 0.80:
        hybrid_score = max(hybrid_score, 82.0)
    if features["uses_ip"] == 1 and features["keyword_count"] >= 1:
        hybrid_score = max(hybrid_score, 90.0)

    risk_score = round(min(hybrid_score, 99.9), 1)

    if risk_score >= 70.0:
        verdict = "HIGH_RISK // PHISHING"
    elif risk_score >= 40.0:
        verdict = "SUSPICIOUS // REVIEW"
    else:
        verdict = "LOW_RISK // VERIFIED_SAFE"

    return {
        "input_url": metadata["input_url"],
        "final_url": metadata["final_url"],
        "domain_age": metadata["domain_age_days"],
        "osint_checked": metadata["osint_checked"],
        "ml_probability": round(ml_prob, 1),
        "risk_score": risk_score,
        "verdict": verdict,
        "reasons": reasons,
        "features": features,
    }


def build_soc_ticket_note(result: dict) -> str:
    flags_formatted = "\n".join([f"  - {r}" for r in result["reasons"]])
    action = (
        "BLOCK domain/URL at proxy & email gateway; purge matching user clicks."
        if result["risk_score"] >= 70.0
        else "MONITOR / SANDBOX detonation recommended before allow-listing."
        if result["risk_score"] >= 40.0
        else "CLOSE as Benign / False Positive; no containment required."
    )
    return (
        f"AEGIS__SOC // TIER-1 TRIAGE BRIEF\n"
        f"-----------------------------------------\n"
        f"VERDICT       : {result['verdict']} ({result['risk_score']}%)\n"
        f"MITRE ATT&CK  : T1566 (Phishing) / T1204.001\n"
        f"SUBMITTED_URI : {result['input_url']}\n"
        f"UNWRAPPED_URI : {result['final_url']}\n"
        f"DOMAIN_AGE    : {result['domain_age']} days\n"
        f"SIGNALS       :\n{flags_formatted}\n"
        f"CONTAINMENT   : {action}"
    )


def main():
    artifact = load_model_artifact()
    if artifact is None:
        st.error("Model artifact missing at `model/phishing_rf_model.joblib`. Run `python3 model/train_model.py`.")
        st.stop()

    if "sample_url_val" not in st.session_state:
        st.session_state.sample_url_val = ""

    with st.sidebar:
        st.markdown("### SYSTEM_CONTROLS")
        enable_osint = st.toggle("LIVE_OSINT_ENRICHMENT", value=True)
        use_popup_scanner = st.toggle("POPUP_SCAN_TERMINAL (75%)", value=True)

    # ==================== TOP BRAND HEADER ====================
    st.markdown(
        """
        <div class="top-bar-header">
            <div class="top-nav-brand">AEGIS__SOC</div>
            <div class="top-nav-status">ACTIVE_WORKBENCH</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # ==================== FULL-WIDTH SINGLE-LINE BULLETIN TOOLBAR ====================
    selected_view = st.radio(
        "Navigation",
        [
            "URL_SCANNER",
            "BULK_TRIAGE",
            "EMAIL_PHISHING",
            "IOC_INTEL",
            "LOG_FORENSICS",
            "MODEL_WEIGHTS",
            "ARCHITECTURE",
        ],
        horizontal=True,
        key="aegis_bulletin_nav",
        label_visibility="collapsed",
    )

    # ==================== VIEW 1: URL SCANNER (ACTIVE 7TH SEM) ====================
    if selected_view == "URL_SCANNER":
        st.markdown(
            """
            <div class="hero-wrapper">
                <div class="hero-kicker">EXPLAINABLE ML + OSINT</div>
                <div class="hero-title">AEGIS<br/>THREAT ENGINE</div>
                <div class="hero-subtitle">
                    Autonomous lexical inspection, live redirect unwrapping, and Random Forest classification
                    engineered for zero-latency Tier-1 SOC URL triage.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        _, center_col, _ = st.columns([1, 2.2, 1])
        with center_col:
            target_url = st.text_input(
                "TARGET_URI",
                value=st.session_state.sample_url_val,
                placeholder="Enter suspicious URL (e.g., http://hdfc-bank-pan-kyc-update.online/verify)",
                label_visibility="collapsed",
            )

            btn_col1, btn_col2 = st.columns(2)
            with btn_col1:
                scan_clicked = st.button("INITIATE_SCAN", key="btn_scan_url", type="primary", use_container_width=True)
            with btn_col2:
                if st.button("LOAD_SAMPLE_IOC", key="btn_sample_url", type="secondary", use_container_width=True):
                    samples = [
                        "http://hdfc-bank-pan-kyc-update.online/verify/account",
                        "http://192.168.45.12/sbi-kyc-update/login.php",
                        "http://paypa1-secure-verify.com/webapps/mpp/signin",
                        "https://www.github.com/scikit-learn/scikit-learn",
                    ]
                    idx = st.session_state.get("_sample_idx", 0)
                    st.session_state.sample_url_val = samples[idx % len(samples)]
                    st.session_state._sample_idx = idx + 1
                    st.rerun()

        if scan_clicked:
            if not target_url.strip():
                st.warning("Input a target URL before initiating scan.")
            else:
                clean_target = target_url.strip()
                if use_popup_scanner:
                    run_modal_scanner(clean_target, artifact, enable_osint)
                else:
                    with st.spinner("EXECUTING_LEXICAL_AND_OSINT_PIPELINE..."):
                        st.session_state["last_scan_result"] = evaluate_url(
                            clean_target, artifact, enable_live_osint=enable_osint
                        )

        result = st.session_state.get("last_scan_result")
        if result:
            st.markdown("---")
            m1, m2, m3, m4 = st.columns(4)
            m1.metric("HYBRID_RISK", f"{result['risk_score']}%")
            m2.metric("ML_PROBABILITY", f"{result['ml_probability']}%")
            m3.metric("DOMAIN_AGE", f"{result['domain_age']}d" if isinstance(result["domain_age"], int) else "N/A")
            m4.metric("BRAND_MATCH", f"{int(result['features']['brand_similarity'] * 100)}%")

            if result["risk_score"] >= 70.0:
                st.error(f"VERDICT // {result['verdict']}")
            elif result["risk_score"] >= 40.0:
                st.warning(f"VERDICT // {result['verdict']}")
            else:
                st.success(f"VERDICT // {result['verdict']}")

            left_res, right_res = st.columns([1.3, 1])
            with left_res:
                st.markdown('<div class="mono-label">EXPLAINABLE_THREAT_SIGNALS</div>', unsafe_allow_html=True)
                st.write(f"**SUBMITTED:** `{result['input_url']}`")
                st.write(f"**UNWRAPPED:** `{result['final_url']}`")
                for reason in result["reasons"]:
                    st.markdown(f"- {reason}")

            with right_res:
                st.markdown('<div class="mono-label">SOC_ESCALATION_PAYLOAD</div>', unsafe_allow_html=True)
                st.code(build_soc_ticket_note(result), language="text")

    # ==================== VIEW 2: BULK FEED TRIAGE (ACTIVE 7TH SEM) ====================
    elif selected_view == "BULK_TRIAGE":
        st.markdown(
            """
            <div class="hero-wrapper">
                <div class="hero-kicker">BATCH IOC INGESTION</div>
                <div class="hero-title" style="font-size:2.1rem;">BULK FEED TRIAGE</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        _, mid, _ = st.columns([1, 2.2, 1])
        with mid:
            bulk_osint = st.checkbox("ENABLE_LIVE_OSINT (Recommended for < 50 URLs)", value=False)
            uploaded_file = st.file_uploader("DROP .CSV OR .TXT FEED", type=["csv", "txt"])

            if uploaded_file is not None:
                urls = parse_uploaded_urls(uploaded_file)
                if not urls:
                    st.warning("No valid URLs detected in file.")
                else:
                    st.info(f"PARSED_UNIQUE_URIS: {len(urls)}")
                    if st.button("EXECUTE_BATCH_SCAN", key="btn_batch_scan", type="primary", use_container_width=True):
                        triage_rows = []
                        bar = st.progress(0)
                        for idx, u in enumerate(urls):
                            res = evaluate_url(u, artifact, enable_live_osint=bulk_osint)
                            triage_rows.append(
                                {
                                    "RISK_%": res["risk_score"],
                                    "VERDICT": res["verdict"],
                                    "SUBMITTED_URL": res["input_url"],
                                    "FINAL_URL": res["final_url"],
                                    "DOMAIN_AGE": res["domain_age"],
                                    "EXPLANATION": " | ".join(res["reasons"]),
                                }
                            )
                            bar.progress((idx + 1) / len(urls))

                        results_df = pd.DataFrame(triage_rows).sort_values(by="RISK_%", ascending=False).reset_index(drop=True)
                        st.dataframe(results_df, use_container_width=True)

                        c1, c2 = st.columns(2)
                        with c1:
                            st.download_button(
                                "EXPORT_REPORT (.CSV)",
                                data=results_df.to_csv(index=False).encode("utf-8"),
                                file_name="aegis_triage_report.csv",
                                mime="text/csv",
                                use_container_width=True,
                            )
                        with c2:
                            blocklist = "\n".join(results_df[results_df["RISK_%"] >= 70.0]["SUBMITTED_URL"].tolist()).encode("utf-8")
                            st.download_button(
                                "EXPORT_BLOCKLIST (.TXT)",
                                data=blocklist,
                                file_name="aegis_firewall_blocklist.txt",
                                mime="text/plain",
                                use_container_width=True,
                            )

    # ==================== VIEW 3: EMAIL PHISHING FORENSICS (8TH SEM ROADMAP) ====================
    elif selected_view == "EMAIL_PHISHING":
        st.markdown(
            """
            <div class="hero-wrapper">
                <div class="hero-kicker">EXPANSION MODULE // EMAIL SECURITY</div>
                <div class="hero-title" style="font-size:2.1rem;">EMAIL PHISHING & HEADER FORENSICS</div>
            </div>
            <div class="minimal-card">
                <div class="roadmap-badge">WORKING PHASE 2</div>
                <div class="mono-label">MODULE_OBJECTIVE</div>
                <p>Automated parsing of raw <code>.eml</code> files and SMTP email headers to detect sender spoofing, lookalike reply-to traps, and embedded malicious payloads before user click.</p>
                <div class="mono-label" style="margin-top:1rem;">PLANNED_DETECTION_PIPELINE</div>
                <ul>
                    <li><b>Authentication Verification:</b> Automated validation of <code>Received-SPF</code>, <code>DKIM-Signature</code>, and <code>DMARC</code> alignment records.</li>
                    <li><b>Sender & Routing Forensics:</b> Mismatch detection between <code>From:</code> display headers and <code>Return-Path</code> / <code>X-Originating-IP</code> hops.</li>
                    <li><b>Cross-Module Integration:</b> Automatically extracts all embedded hyperlinks from the email body and routes them directly into the <b>AEGIS URL_SCANNER</b> engine.</li>
                    <li><b>MITRE ATT&CK Coverage:</b> <code>T1566.001</code> (Spearphishing Attachment) & <code>T1566.002</code> (Spearphishing Link).</li>
                </ul>
            </div>
            """,
            unsafe_allow_html=True,
        )

    # ==================== VIEW 4: IOC THREAT INTEL ENRICHMENT (8TH SEM ROADMAP) ====================
    elif selected_view == "IOC_INTEL":
        st.markdown(
            """
            <div class="hero-wrapper">
                <div class="hero-kicker">EXPANSION MODULE // THREAT INTELLIGENCE</div>
                <div class="hero-title" style="font-size:2.1rem;">MULTI-SOURCE IOC ENRICHMENT</div>
            </div>
            <div class="minimal-card">
                <div class="roadmap-badge">WORKING PHASE 2</div>
                <div class="mono-label">MODULE_OBJECTIVE</div>
                <p>Unified Indicator of Compromise (IOC) lookup console allowing Tier-1 analysts to enrich suspicious IPv4 addresses, domains, and SHA-256 file hashes in a single query.</p>
                <div class="mono-label" style="margin-top:1rem;">PLANNED_API_&_OSINT_INTEGRATIONS</div>
                <ul>
                    <li><b>Reputation Feeds:</b> Automated REST API querying against <b>VirusTotal</b>, <b>AbuseIPDB</b>, and <b>AlienVault OTX</b> threat pulses.</li>
                    <li><b>Local Indicator Caching:</b> SQLite/JSON local cache to prevent redundant API rate-limit exhaustion during high-volume SOC shifts.</li>
                    <li><b>Automated Defanging:</b> One-click IOC defanging (<code>hxxps://</code>, <code>[.]</code>) for safe inclusion in executive incident advisories.</li>
                </ul>
            </div>
            """,
            unsafe_allow_html=True,
        )

    # ==================== VIEW 5: ENDPOINT & LOG FORENSICS (8TH SEM ROADMAP) ====================
    elif selected_view == "LOG_FORENSICS":
        st.markdown(
            """
            <div class="hero-wrapper">
                <div class="hero-kicker">EXPANSION MODULE // SIEM & ENDPOINT TRIAGE</div>
                <div class="hero-title" style="font-size:2.1rem;">ENDPOINT & AUTH LOG CORRELATION</div>
            </div>
            <div class="minimal-card">
                <div class="roadmap-badge">PLANNED PHASE 3</div>
                <div class="mono-label">MODULE_OBJECTIVE</div>
                <p>Correlating browser/URL click telemetry with downstream endpoint authentication and process execution logs across Windows and Linux hosts.</p>
                <div class="mono-label" style="margin-top:1rem;">PLANNED_TELEMETRY_SOURCES</div>
                <ul>
                    <li><b>Windows Endpoint Forensics:</b> Ingestion of <b>Sysmon</b> and Windows Security Event Logs (<code>Event ID 4625</code> Failed Logons, <code>Event ID 4688</code> Process Creation, <code>Sysmon ID 3</code> Network Connections).</li>
                    <li><b>Linux Server Triage:</b> Automated parsing of <code>/var/log/auth.log</code> for SSH brute-force bursts and unauthorized <code>sudo</code> escalations.</li>
                    <li><b>Local LLM Triage Copilot:</b> On-premise <b>Ollama</b> integration to summarize correlated log timelines into structured Tier-1 incident tickets with zero cloud data leakage.</li>
                </ul>
            </div>
            """,
            unsafe_allow_html=True,
        )

    # ==================== VIEW 6: MODEL EXPLAINABILITY ====================
    elif selected_view == "MODEL_WEIGHTS":
        st.markdown(
            """
            <div class="hero-wrapper">
                <div class="hero-kicker">RANDOM FOREST TRANSPARENCY</div>
                <div class="hero-title" style="font-size:2.1rem;">FEATURE IMPORTANCE MATRIX</div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        _, chart_col, _ = st.columns([0.5, 3, 0.5])
        with chart_col:
            clf = artifact["model"]
            feature_cols = artifact["feature_columns"]
            importances_df = (
                pd.DataFrame({"FEATURE": feature_cols, "WEIGHT": clf.feature_importances_})
                .sort_values(by="WEIGHT", ascending=False)
                .reset_index(drop=True)
            )
            st.bar_chart(importances_df.set_index("FEATURE"), height=320)
            st.dataframe(importances_df, use_container_width=True)

    # ==================== VIEW 7: ARCHITECTURE ====================
    elif selected_view == "ARCHITECTURE":
        st.markdown(
            """
            <div class="hero-wrapper">
                <div class="hero-kicker">UPCOMING DEVELOPMENT ROADMAP</div>
                <div class="hero-title" style="font-size:2.1rem;">SYSTEM ARCHITECTURE</div>
            </div>
            <div class="minimal-card">
                <div class="mono-label">PHASE 1 (IMPLEMENTED) // EXPLAINABLE URL TRIAGE ENGINE</div>
                <p>Combines static lexical decomposition, fuzzy brand-impersonation detection (<code>SequenceMatcher</code>), live HTTP redirect unwrapping, WHOIS domain age checks, and Scikit-Learn Random Forest classification with plain-English analyst reasoning.</p>
                <div class="mono-label" style="margin-top:1.1rem;">PHASE 2 (WORKING) // EMAIL FORENSICS & IOC ENRICHMENT</div>
                <p>Extends ingestion to raw <code>.eml</code> SMTP headers (SPF/DKIM/DMARC verification) and multi-source threat intelligence APIs (VirusTotal, AbuseIPDB, AlienVault OTX).</p>
                <div class="mono-label" style="margin-top:1.1rem;">PHASE 3 (PLANNED) // SIEM LOG CORRELATION & LOCAL LLM COPILOT</div>
                <p>Integrates Windows Sysmon / Wazuh SIEM alert JSONs and Linux <code>auth.log</code> telemetry with an on-premise <b>Ollama</b> LLM for automated MITRE ATT&CK incident reporting.</p>
            </div>
            """,
            unsafe_allow_html=True,
        )

    # ==================== BOTTOM TELEMETRY FOOTER STRIP ====================
    st.markdown(
        """
        <div class="telemetry-strip">
            <div>
                <div class="telemetry-kicker">UNIFIED SOC WORKBENCH ARCHITECTURE</div>
                <div class="telemetry-title">AEGIS__MESH</div>
            </div>
            <div class="telemetry-metrics">
                <div>
                    <div class="metric-label">System Version: V1.0.1</div>
                    <div class="metric-val">URL_ML <span class="metric-accent">ONLINE</span></div>
                </div>
                <div>
                    <div class="metric-label">Upcoming_Development</div>
                    <div class="metric-val">EMAIL • IOC • SIEM</div>
                </div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


if __name__ == "__main__":
    main()