"""ForenSight: Security Incident Investigation Workspace.

Enterprise cybersecurity investigation console providing deterministic threat detection,
MITRE ATT&CK mapping, chronological event reconstruction, IOC intelligence, and
optional AI-assisted investigation.

Tagline: From fragmented security events to an explainable attack story.
"""
from dotenv import load_dotenv

load_dotenv()

import json
import os
from pathlib import Path
from typing import List, Optional

import altair as alt
import pandas as pd
import streamlit as st

from forensight.correlation import correlate_incidents
from forensight.detectors.brute_force import SSHBruteForceDetector
from forensight.detectors.port_scan import PortScanDetector
from forensight.ioc import extract_iocs
from forensight.llm.client import InvestigationReport, investigate_incident, sanitize_error_message
from forensight.mitre import get_mitigations_for_techniques, get_technique_info
from forensight.parser import load_events_from_json
from forensight.schema import DetectionAlert, Incident, IOCRecord, SecurityEvent

# ---------------------------------------------------------------------------
# Page configuration (No emojis in page icon)
# ---------------------------------------------------------------------------
st.set_page_config(
    page_title="ForenSight — Security Incident Investigation Workspace",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ---------------------------------------------------------------------------
# Design system — ForenSight Light Analyst Workspace Theme
# ---------------------------------------------------------------------------
st.markdown(
    """
    <style>
    /* ── Typography with Robust Fallbacks ── */
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600;700&display=swap');

    /* ── Canvas & Root Styles ── */
    html, body, [data-testid="stAppViewContainer"], [data-testid="stMain"] {
        background-color: #F3F7F8 !important;
        color: #172B36 !important;
        font-family: 'Inter', -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif !important;
        font-size: 15px !important;
        line-height: 1.55 !important;
    }

    /* ── Eliminate Excessive Margin/Padding on Main Block ── */
    [data-testid="stMainBlockContainer"],
    .main .block-container {
        max-width: 100% !important;
        padding-top: 1.5rem !important;
        padding-bottom: 3rem !important;
        padding-left: 1.5rem !important;
        padding-right: 1.5rem !important;
    }

    /* ── Column Containers: Full Width & Tight 16px Gap ── */
    [data-testid="stHorizontalBlock"] {
        width: 100% !important;
        gap: 16px !important;
    }
    [data-testid="column"] {
        width: 100% !important;
    }

    /* ── Sidebar Styles ── */
    [data-testid="stSidebar"] {
        background-color: #FFFFFF !important;
        border-right: 1px solid #D9E3E8 !important;
        padding-top: 1rem !important;
    }
    [data-testid="stSidebar"] * {
        color: #172B36 !important;
    }

    /* ── Professional SaaS Sidebar Navigation Menu ── */
    [data-testid="stSidebar"] [data-testid="stRadio"] div[role="radiogroup"] {
        display: flex !important;
        flex-direction: column !important;
        gap: 3px !important;
        width: 100% !important;
        padding: 0 !important;
    }
    [data-testid="stSidebar"] [data-testid="stRadio"] div[role="radiogroup"] > label {
        display: flex !important;
        align-items: center !important;
        width: 100% !important;
        padding: 9px 12px !important;
        margin: 0 !important;
        border-radius: 6px !important;
        background: transparent !important;
        border: none !important;
        border-left: 3px solid transparent !important;
        cursor: pointer !important;
        transition: background 0.12s ease, color 0.12s ease, border-color 0.12s ease !important;
    }
    [data-testid="stSidebar"] [data-testid="stRadio"] div[role="radiogroup"] > label:hover {
        background: #F3F7F8 !important;
        border-left: 3px solid #D9E3E8 !important;
    }
    [data-testid="stSidebar"] [data-testid="stRadio"] div[role="radiogroup"] > label:hover p {
        color: #087F8C !important;
    }
    /* Hide the default radio circle in sidebar */
    [data-testid="stSidebar"] [data-testid="stRadio"] div[role="radiogroup"] > label > div:first-of-type {
        display: none !important;
    }
    /* Selected active state */
    [data-testid="stSidebar"] [data-testid="stRadio"] div[role="radiogroup"] > label[data-checked="true"],
    [data-testid="stSidebar"] [data-testid="stRadio"] div[role="radiogroup"] > label:has(input:checked) {
        background: #DDF3F1 !important;
        border-left: 3px solid #087F8C !important;
        border-radius: 0 6px 6px 0 !important;
    }
    [data-testid="stSidebar"] [data-testid="stRadio"] div[role="radiogroup"] > label[data-checked="true"] p,
    [data-testid="stSidebar"] [data-testid="stRadio"] div[role="radiogroup"] > label:has(input:checked) p {
        color: #087F8C !important;
        font-weight: 600 !important;
    }
    [data-testid="stSidebar"] [data-testid="stRadio"] div[role="radiogroup"] > label p {
        font-size: 14px !important;
        font-weight: 500 !important;
        color: #172B36 !important;
        margin: 0 !important;
        padding-left: 4px !important;
    }

    /* ── Product Branding in Sidebar ── */
    .product-wordmark {
        display: flex;
        align-items: center;
        gap: 10px;
        padding: 4px 0 6px 0;
    }
    .product-wordmark .icon {
        width: 28px;
        height: 28px;
        flex-shrink: 0;
    }
    .product-wordmark .name {
        font-size: 22px;
        font-weight: 700;
        color: #087F8C !important;
        letter-spacing: -0.02em;
    }
    .product-tagline {
        font-size: 13px;
        color: #647782 !important;
        line-height: 1.45;
        padding-bottom: 12px;
        border-bottom: 1px solid #D9E3E8;
        margin-bottom: 14px;
    }

    /* ── Sidebar labels & controls ── */
    .sidebar-section-label {
        font-size: 11px;
        font-weight: 700;
        letter-spacing: 0.06em;
        text-transform: uppercase;
        color: #647782 !important;
        padding: 14px 0 8px 0;
        border-top: 1px solid #D9E3E8;
        margin-top: 10px;
    }

    /* ── Header Bar ── */
    .soc-header {
        background: #FFFFFF;
        border: 1px solid #D9E3E8;
        border-radius: 8px;
        padding: 16px 20px;
        margin-bottom: 14px;
        box-shadow: 0 1px 3px rgba(0, 0, 0, 0.02);
    }
    .soc-header-content {
        display: flex;
        justify-content: space-between;
        align-items: center;
        flex-wrap: wrap;
        gap: 12px;
    }
    .soc-title-row {
        display: flex;
        align-items: center;
        gap: 12px;
    }
    .soc-title {
        font-size: 34px !important;
        font-weight: 700 !important;
        color: #172B36 !important;
        letter-spacing: -0.025em !important;
        margin: 0 !important;
        line-height: 1.15 !important;
    }
    .soc-subtitle {
        font-size: 15px !important;
        font-weight: 500 !important;
        color: #647782 !important;
        line-height: 1.4 !important;
        margin-top: 3px !important;
    }
    .soc-tagline {
        font-size: 14px !important;
        color: #087F8C !important;
        font-style: italic !important;
        font-weight: 600 !important;
    }
    .ingest-badge {
        font-family: 'JetBrains Mono', monospace;
        font-size: 12px;
        font-weight: 600;
        padding: 6px 12px;
        border-radius: 5px;
        letter-spacing: 0.03em;
        text-transform: uppercase;
        display: inline-block;
    }
    .ingest-synthetic {
        background: #DDF3F1;
        color: #087F8C;
        border: 1px solid #A4E0D9;
    }
    .ingest-uploaded {
        background: #EDF7ED;
        color: #247044;
        border: 1px solid #C3E6CB;
    }
    .ingest-pending {
        background: #FEF9E7;
        color: #9A6700;
        border: 1px solid #FCE588;
    }

    /* ── KPI Metric Strip ── */
    .kpi-strip {
        display: grid;
        grid-template-columns: repeat(5, 1fr);
        gap: 12px;
        margin-bottom: 18px;
    }
    .kpi-cell {
        background: #FFFFFF;
        border: 1px solid #D9E3E8;
        border-radius: 8px;
        padding: 14px 16px;
        box-shadow: 0 1px 3px rgba(0, 0, 0, 0.02);
        transition: all 0.15s ease-in-out;
    }
    .kpi-cell:hover {
        border-color: #087F8C;
        box-shadow: 0 3px 8px rgba(8, 127, 140, 0.08);
        transform: translateY(-1px);
    }
    .kpi-label {
        font-size: 13px;
        font-weight: 600;
        letter-spacing: 0.02em;
        text-transform: uppercase;
        color: #647782;
        margin-bottom: 4px;
    }
    .kpi-value {
        font-size: 30px;
        font-weight: 700;
        color: #172B36;
        font-family: 'JetBrains Mono', monospace;
        line-height: 1.1;
    }
    .kpi-value.critical { color: #B42318; }
    .kpi-value.warning  { color: #C65D16; }
    .kpi-value.ok       { color: #247044; }

    /* ── Severity Badges ── */
    .sev {
        display: inline-block;
        font-size: 12px;
        font-weight: 700;
        letter-spacing: 0.04em;
        text-transform: uppercase;
        padding: 3px 8px;
        border-radius: 4px;
        vertical-align: middle;
        font-family: 'JetBrains Mono', monospace;
    }
    .sev-CRITICAL { background: #FDE8E8; color: #B42318; border: 1px solid #F8B4B4; }
    .sev-HIGH     { background: #FEF0E6; color: #C65D16; border: 1px solid #FCD3B6; }
    .sev-MEDIUM   { background: #FEF9E7; color: #9A6700; border: 1px solid #FCE588; }
    .sev-LOW      { background: #EDF7ED; color: #247044; border: 1px solid #C3E6CB; }
    .sev-INFO     { background: #DDF3F1; color: #087F8C; border: 1px solid #A4E0D9; }

    /* ── Status Dispositions ── */
    .disp-tag {
        display: inline-block;
        font-size: 12px;
        font-weight: 700;
        font-family: 'JetBrains Mono', monospace;
        padding: 3px 8px;
        border-radius: 4px;
        text-transform: uppercase;
    }
    .disp-success  { background: #EDF7ED; color: #247044; border: 1px solid #C3E6CB; }
    .disp-failure  { background: #FDE8E8; color: #B42318; border: 1px solid #F8B4B4; }
    .disp-rejected { background: #FEF9E7; color: #9A6700; border: 1px solid #FCE588; }
    .disp-dropped  { background: #FEF0E6; color: #C65D16; border: 1px solid #FCD3B6; }
    .disp-generic  { background: #F3F7F8; color: #647782; border: 1px solid #D9E3E8; }

    /* ── MITRE ATT&CK Chips ── */
    .mitre-chip {
        display: inline-block;
        font-size: 12px;
        font-weight: 600;
        font-family: 'JetBrains Mono', monospace;
        padding: 3px 8px;
        border-radius: 4px;
        background: #DDF3F1;
        color: #087F8C;
        border: 1px solid #A4E0D9;
        margin: 2px 4px 2px 0;
    }

    /* ── Split-Screen Incident Cards (Left Panel) ── */
    .incident-list-card {
        background: #FFFFFF;
        border: 1px solid #D9E3E8;
        border-radius: 8px;
        padding: 12px 14px;
        margin-bottom: 8px;
        transition: all 0.15s ease-in-out;
        box-shadow: 0 1px 3px rgba(0, 0, 0, 0.02);
    }
    .incident-list-card:hover {
        border-color: #087F8C;
        box-shadow: 0 2px 6px rgba(8, 127, 140, 0.08);
    }
    .incident-list-card.active {
        border: 2px solid #087F8C;
        background: #FAFCFC;
        box-shadow: 0 2px 6px rgba(8, 127, 140, 0.1);
    }

    /* ── Incident Header Summary (Right Panel) ── */
    .incident-header {
        display: grid;
        grid-template-columns: 1.2fr 1fr 1.2fr;
        gap: 16px;
        background: #FFFFFF;
        border: 1px solid #D9E3E8;
        border-radius: 8px;
        padding: 16px 18px;
        margin-bottom: 14px;
        box-shadow: 0 1px 3px rgba(0, 0, 0, 0.02);
    }
    .inc-field-label {
        font-size: 13px;
        font-weight: 600;
        letter-spacing: 0.02em;
        text-transform: uppercase;
        color: #647782;
        margin-bottom: 3px;
    }
    .inc-field-value {
        font-size: 15px;
        color: #172B36;
        font-family: 'JetBrains Mono', monospace;
        font-weight: 600;
    }

    /* ── Section Headings ── */
    .section-heading {
        font-size: 22px !important;
        font-weight: 600 !important;
        color: #172B36 !important;
        margin: 20px 0 10px 0 !important;
        padding-bottom: 6px !important;
        border-bottom: 1px solid #D9E3E8 !important;
        letter-spacing: -0.01em !important;
    }

    /* ── Beginner-Friendly Explanatory Callouts ── */
    .cyber-callout {
        background: #FFFFFF;
        border-left: 4px solid #087F8C;
        border-top: 1px solid #D9E3E8;
        border-right: 1px solid #D9E3E8;
        border-bottom: 1px solid #D9E3E8;
        border-radius: 6px;
        padding: 12px 16px;
        margin-bottom: 14px;
        font-size: 14px;
        color: #172B36;
        line-height: 1.55;
    }
    .cyber-callout-title {
        font-size: 15px;
        font-weight: 700;
        color: #087F8C;
        margin-bottom: 3px;
    }

    /* ── AI Investigation Panel ── */
    .ai-panel {
        background: #FAFCFC;
        border: 1px solid #A4E0D9;
        border-left: 4px solid #087F8C;
        border-radius: 8px;
        padding: 16px 18px;
        margin-top: 16px;
    }
    .ai-panel-title {
        font-size: 18px !important;
        font-weight: 700 !important;
        color: #087F8C !important;
        letter-spacing: -0.01em !important;
        margin-bottom: 3px !important;
    }
    .ai-panel-subtitle {
        font-size: 14px;
        color: #647782;
        margin-bottom: 12px;
        line-height: 1.5;
    }
    .ai-fact-label {
        font-size: 13px;
        font-weight: 700;
        letter-spacing: 0.03em;
        text-transform: uppercase;
        color: #172B36;
        margin: 12px 0 4px 0;
    }
    .ai-summary-text {
        font-size: 15px;
        color: #172B36;
        line-height: 1.6;
        border-left: 3px solid #087F8C;
        background: #FFFFFF;
        padding: 12px 16px;
        border-radius: 0 6px 6px 0;
        border-top: 1px solid #D9E3E8;
        border-right: 1px solid #D9E3E8;
        border-bottom: 1px solid #D9E3E8;
    }
    .ai-list-item {
        font-size: 14px;
        color: #172B36;
        padding: 8px 12px;
        border-left: 3px solid #087F8C;
        background: #FFFFFF;
        border-radius: 0 5px 5px 0;
        margin: 5px 0;
        border-top: 1px solid #EAEFF2;
        border-right: 1px solid #EAEFF2;
        border-bottom: 1px solid #EAEFF2;
    }
    .ai-hyp-item {
        font-size: 14px;
        color: #9A6700;
        padding: 8px 12px;
        border-left: 3px solid #9A6700;
        background: #FEF9E7;
        margin: 5px 0;
        border-radius: 0 5px 5px 0;
        border-top: 1px solid #FCE588;
        border-right: 1px solid #FCE588;
        border-bottom: 1px solid #FCE588;
    }
    .ai-rec-item {
        font-size: 14px;
        color: #247044;
        padding: 8px 12px;
        border-left: 3px solid #247044;
        background: #EDF7ED;
        margin: 5px 0;
        border-radius: 0 5px 5px 0;
        border-top: 1px solid #C3E6CB;
        border-right: 1px solid #C3E6CB;
        border-bottom: 1px solid #C3E6CB;
    }
    .ai-notice {
        font-size: 13px;
        color: #647782;
        font-style: italic;
        margin-top: 12px;
        padding-top: 8px;
        border-top: 1px solid #D9E3E8;
    }

    /* ── Alert Card ── */
    .alert-card {
        background: #FFFFFF;
        border: 1px solid #D9E3E8;
        border-radius: 8px;
        padding: 14px 16px;
        margin-bottom: 12px;
        box-shadow: 0 1px 3px rgba(0, 0, 0, 0.02);
    }
    .alert-rule-name {
        font-size: 17px;
        font-weight: 600;
        color: #172B36;
    }
    .alert-desc {
        font-size: 14px;
        color: #647782;
        margin-top: 4px;
        line-height: 1.5;
    }
    .alert-meta {
        font-size: 13px;
        color: #172B36;
        font-family: 'JetBrains Mono', monospace;
    }

    /* ── Response Playbook Card ── */
    .playbook-card {
        background: #FFFFFF;
        border: 1px solid #D9E3E8;
        border-left: 4px solid #087F8C;
        border-radius: 8px;
        padding: 14px 16px;
        margin-bottom: 12px;
        box-shadow: 0 1px 3px rgba(0, 0, 0, 0.02);
    }
    .playbook-title {
        font-size: 17px;
        font-weight: 600;
        color: #172B36;
        margin-bottom: 4px;
    }
    .playbook-action {
        font-size: 14px;
        color: #172B36;
        line-height: 1.55;
    }
    .playbook-src {
        font-size: 13px;
        color: #647782;
        font-family: 'JetBrains Mono', monospace;
        margin-top: 6px;
    }

    /* ── Status Notices ── */
    .status-clean {
        background: #EDF7ED;
        border: 1px solid #C3E6CB;
        border-radius: 6px;
        padding: 12px 16px;
        font-size: 14px;
        color: #247044;
        font-weight: 500;
    }
    .status-info {
        background: #DDF3F1;
        border: 1px solid #A4E0D9;
        border-radius: 6px;
        padding: 12px 16px;
        font-size: 14px;
        color: #087F8C;
        font-weight: 500;
    }

    /* ── Native Streamlit Overrides ── */
    .stButton > button {
        background: #087F8C !important;
        color: #FFFFFF !important;
        border: 1px solid #087F8C !important;
        border-radius: 6px !important;
        font-size: 14px !important;
        font-weight: 600 !important;
        padding: 6px 16px !important;
        transition: all 0.15s ease-in-out !important;
    }
    .stButton > button:hover {
        background: #066772 !important;
        border-color: #066772 !important;
        color: #FFFFFF !important;
        box-shadow: 0 2px 6px rgba(8, 127, 140, 0.15) !important;
    }
    .stDownloadButton > button {
        background: #FFFFFF !important;
        color: #087F8C !important;
        border: 1.5px solid #087F8C !important;
        border-radius: 6px !important;
        font-size: 14px !important;
        font-weight: 600 !important;
        padding: 6px 16px !important;
        transition: all 0.15s ease-in-out !important;
    }
    .stDownloadButton > button:hover {
        background: #DDF3F1 !important;
        color: #066772 !important;
        border-color: #066772 !important;
    }
    [data-testid="stExpander"] summary {
        font-size: 15px !important;
        font-weight: 600 !important;
        color: #172B36 !important;
        background: #FFFFFF !important;
        border: 1px solid #D9E3E8 !important;
        border-radius: 6px !important;
        padding: 10px 14px !important;
        transition: all 0.15s ease-in-out !important;
    }
    [data-testid="stExpander"] summary:hover {
        border-color: #087F8C !important;
        background: #F9FBFC !important;
    }
    [data-testid="stExpander"] { border: none !important; }
    [data-testid="stDataFrame"] {
        width: 100% !important;
        border: 1px solid #D9E3E8 !important;
        border-radius: 6px !important;
        background: #FFFFFF !important;
    }
    [data-testid="stDataFrame"] * {
        font-size: 14px !important;
    }
    [data-testid="stAlert"] {
        border-radius: 6px !important;
        font-size: 14px !important;
    }

    /* ── Reduced Motion Accessibility ── */
    @media (prefers-reduced-motion: reduce) {
        *, *::before, *::after {
            animation-duration: 0.01ms !important;
            animation-iteration-count: 1 !important;
            transition-duration: 0.01ms !important;
            transform: none !important;
        }
    }

    /* ── Responsive Stacking for Smaller Screens ── */
    @media (max-width: 900px) {
        .incident-header {
            grid-template-columns: 1fr !important;
            gap: 12px !important;
        }
        .kpi-strip {
            grid-template-columns: repeat(2, 1fr) !important;
        }
    }

    /* Hide Streamlit deployment branding */
    #MainMenu { visibility: hidden; }
    [data-testid="stDeployButton"] { display: none !important; }
    [data-testid="stStatusWidget"] { display: none !important; }
    footer .viewerBadge_container__r5tak { display: none !important; }
    footer { visibility: hidden; height: 0; overflow: hidden; }
    </style>
    """,
    unsafe_allow_html=True,
)

# ---------------------------------------------------------------------------
# Sample data paths
# ---------------------------------------------------------------------------
SAMPLES_DIR = Path(__file__).parent / "data" / "samples"
SAMPLE_OPTIONS = {
    "Multi-Stage Incident (Recon + Brute-Force + Compromise)": SAMPLES_DIR / "multi_stage_incident.json",
    "Multi-Source IP Attack Scenario (3 Correlated Incidents)": SAMPLES_DIR / "forensight_multi_attack_demo.json",
    "SSH Brute-Force Attack": SAMPLES_DIR / "ssh_bruteforce.json",
    "Port Scan Reconnaissance": SAMPLES_DIR / "port_scan.json",
    "Benign Baseline Traffic (Zero False Positives)": SAMPLES_DIR / "benign_traffic.json",
}

# ---------------------------------------------------------------------------
# Visual Brand & Vector Line Icon (No Emojis)
# ---------------------------------------------------------------------------
FORENSIGHT_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" '
    'stroke="#087F8C" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">'
    '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>'
    '<circle cx="12" cy="11" r="3"/>'
    '<path d="M12 8v-1"/>'
    '<path d="M12 15v-1"/>'
    '<path d="M9 11h-1"/>'
    '<path d="M16 11h-1"/>'
    "</svg>"
)

# ---------------------------------------------------------------------------
# Sidebar — Brand, Navigation & Detection Controls
# ---------------------------------------------------------------------------
st.sidebar.markdown(
    f'<div class="product-wordmark">'
    f'<div class="icon">{FORENSIGHT_SVG}</div>'
    f'<span class="name">ForenSight</span>'
    f"</div>"
    f'<div class="product-tagline">Security Incident Investigation Workspace<br>'
    f'<em>From fragmented security events to an explainable attack story.</em></div>',
    unsafe_allow_html=True,
)

# Workspace Navigation Destinations (Clean Text, No Emojis)
NAV_SECTIONS = [
    "Investigations",
    "Overview",
    "Timeline & Evidence",
    "Detections",
    "IOC Intelligence",
    "ATT&CK Mapping",
    "Response Guidance",
    "Normalized Logs",
    "Data & Settings",
]

if "nav_section" not in st.session_state:
    st.session_state["nav_section"] = "Investigations"

def _on_nav_change():
    st.session_state["nav_section"] = st.session_state["sidebar_nav"]

st.sidebar.markdown('<div class="sidebar-section-label">Navigation</div>', unsafe_allow_html=True)
current_nav_index = NAV_SECTIONS.index(st.session_state["nav_section"]) if st.session_state["nav_section"] in NAV_SECTIONS else 0
active_nav = st.sidebar.radio(
    "Navigation Menu",
    NAV_SECTIONS,
    index=current_nav_index,
    key="sidebar_nav",
    on_change=_on_nav_change,
    label_visibility="collapsed",
)
st.session_state["nav_section"] = active_nav

# Data Ingestion Source in Sidebar
st.sidebar.markdown('<div class="sidebar-section-label">Data Ingestion</div>', unsafe_allow_html=True)
data_mode = st.sidebar.radio(
    "Log source",
    ["Preset Synthetic Scenario", "Upload JSON Log"],
    label_visibility="collapsed",
    help="Select a benchmark synthetic scenario or upload an external JSON security log.",
)

raw_events: List[SecurityEvent] = []
ingest_label = ""
ingest_type = "synthetic"

if data_mode == "Preset Synthetic Scenario":
    chosen_scenario = st.sidebar.selectbox("Benchmark Scenario", list(SAMPLE_OPTIONS.keys()))
    scenario_path = SAMPLE_OPTIONS[chosen_scenario]
    ingest_label = chosen_scenario
    ingest_type = "synthetic"
    if scenario_path.exists():
        raw_events = load_events_from_json(scenario_path)
    else:
        st.sidebar.error(f"Sample file not found: {scenario_path}")
else:
    uploaded_file = st.sidebar.file_uploader(
        "Upload JSON Security Log",
        type=["json"],
        help="Upload a supported log file for parsing and security analysis.",
    )
    if uploaded_file is not None:
        ingest_label = uploaded_file.name
        ingest_type = "uploaded"
        try:
            if hasattr(uploaded_file, "seek"):
                uploaded_file.seek(0)
            content = (
                uploaded_file.getvalue().decode("utf-8")
                if hasattr(uploaded_file, "getvalue")
                else uploaded_file.read().decode("utf-8")
            )
            raw_events = load_events_from_json(content)
            if not raw_events:
                st.sidebar.warning("Uploaded JSON contains no valid security events.")
            else:
                st.sidebar.success(f"Parsed {len(raw_events)} events.")
        except json.JSONDecodeError as jde:
            st.sidebar.error(f"Malformed JSON: {jde.msg} (line {jde.lineno}, col {jde.colno})")
        except UnicodeDecodeError:
            st.sidebar.error("Encoding error: Uploaded log must be UTF-8 encoded.")
        except Exception as e:
            st.sidebar.error(f"Parse error: {e}")
    else:
        ingest_label = "Awaiting Log Upload"
        ingest_type = "pending"

# Collapsible Detection Parameter Expander (Preserved)
with st.sidebar.expander("Detection Parameters", expanded=False):
    bf_threshold = st.slider(
        "SSH Failed-Login Threshold",
        min_value=3,
        max_value=20,
        value=5,
        step=1,
        help="Number of failed SSH login attempts required to trigger a brute-force alert within the selected time window.",
    )
    bf_window = st.slider(
        "SSH Sliding Window (s)",
        min_value=30,
        max_value=600,
        value=120,
        step=30,
        help="Time interval used to group failed SSH login attempts when checking the brute-force threshold.",
    )
    ps_threshold = st.slider(
        "Port Scan Distinct Port Threshold",
        min_value=3,
        max_value=25,
        value=5,
        step=1,
        help="Minimum number of distinct destination ports that must be observed before a port-scan alert is triggered.",
    )
    ps_window = st.slider(
        "Port Scan Window (s)",
        min_value=30,
        max_value=600,
        value=180,
        step=30,
        help="Time interval used to evaluate the port-scan threshold.",
    )
    correlation_window = st.slider(
        "Correlation Window (min)",
        min_value=5,
        max_value=60,
        value=30,
        step=5,
        help="Time interval used to group related alerts into a single incident.",
    ) * 60

st.sidebar.markdown(
    "<div style='padding-top:10px;font-size:12px;color:#647782;line-height:1.45;'>"
    "Scores are heuristic summaries calculated from available incident characteristics, not statistical probabilities.</div>",
    unsafe_allow_html=True,
)

# ---------------------------------------------------------------------------
# Core pipeline execution
# ---------------------------------------------------------------------------
bf_detector = SSHBruteForceDetector(failure_threshold=bf_threshold, window_seconds=bf_window)
ps_detector = PortScanDetector(port_threshold=ps_threshold, window_seconds=ps_window)

alerts: List[DetectionAlert] = []
if raw_events:
    alerts = bf_detector.detect(raw_events) + ps_detector.detect(raw_events)

incidents: List[Incident] = []
if raw_events:
    incidents = correlate_incidents(raw_events, alerts, window_seconds=correlation_window)

iocs: List[IOCRecord] = []
if raw_events:
    iocs = extract_iocs(raw_events, alerts)

# ---------------------------------------------------------------------------
# Helpers for Badge, Callout & Chart Rendering
# ---------------------------------------------------------------------------
def _sev_badge(level: str) -> str:
    lvl = level.upper()
    return f"<span class='sev sev-{lvl}'>{lvl}</span>"


def _mitre_chips(techniques: list) -> str:
    return " ".join(f"<span class='mitre-chip'>{t}</span>" for t in techniques)


def _render_callout(text: str, title: Optional[str] = None) -> None:
    title_html = f"<div class='cyber-callout-title'>{title}</div>" if title else ""
    st.markdown(
        f"<div class='cyber-callout'>{title_html}{text}</div>",
        unsafe_allow_html=True,
    )


def _configure_chart_light(chart: alt.Chart) -> alt.Chart:
    return (
        chart
        .configure_view(strokeWidth=0)
        .configure_axis(
            gridColor="#EAEFF2",
            domainColor="#D9E3E8",
            tickColor="#D9E3E8",
            labelColor="#647782",
            titleColor="#172B36",
            labelFont="Inter",
            titleFont="Inter",
            titleFontWeight="bold",
        )
        .configure_legend(
            labelColor="#172B36",
            titleColor="#647782",
            labelFont="Inter",
            titleFont="Inter",
        )
    )


status_color_scale = alt.Scale(
    domain=["failure", "success", "rejected", "dropped", "unknown"],
    range=["#B42318", "#247044", "#9A6700", "#C65D16", "#087F8C"],
)

# ---------------------------------------------------------------------------
# Workspace Header & Search Control
# ---------------------------------------------------------------------------
badge_class = (
    "ingest-uploaded" if ingest_type == "uploaded"
    else ("ingest-synthetic" if ingest_type == "synthetic" else "ingest-pending")
)
badge_prefix = (
    "INGESTED LOG" if ingest_type == "uploaded"
    else ("BENCHMARK SCENARIO" if ingest_type == "synthetic" else "STATUS")
)
display_label = ingest_label[:40] + ("\u2026" if len(ingest_label) > 40 else "")

st.markdown(
    f"""
    <div class="soc-header">
      <div class="soc-header-content">
        <div>
          <div class="soc-title-row">
            <h1 class="soc-title">ForenSight</h1>
            <span class="ingest-badge {badge_class}">{badge_prefix}: {display_label}</span>
          </div>
          <div class="soc-subtitle">
            Security Incident Investigation Workspace &nbsp;&bull;&nbsp;
            <span class="soc-tagline">From fragmented security events to an explainable attack story.</span>
          </div>
        </div>
      </div>
    </div>
    """,
    unsafe_allow_html=True,
)

# Search Input
search_query = st.text_input(
    "Search events or IP entities",
    placeholder="Search by IP address, port, service, or event keyword…",
    label_visibility="collapsed",
    key="global_search_input",
)

# Apply search filter if query is present
active_events = raw_events
if search_query.strip():
    q = search_query.strip().lower()
    active_events = [
        e for e in raw_events
        if q in e.source_ip.lower()
        or q in e.destination_ip.lower()
        or q in e.service.lower()
        or q in e.event_type.lower()
        or q in e.message.lower()
        or (e.user and q in e.user.lower())
    ]
    st.info(f"Search filter active: showing {len(active_events)} of {len(raw_events)} events matching '{search_query}'.")

# ---------------------------------------------------------------------------
# KPI Summary Metrics Calculation
# ---------------------------------------------------------------------------
max_risk = max((inc.risk_score for inc in incidents), default=0.0)
flagged_iocs_count = sum(1 for i in iocs if i.is_flagged_threat)

risk_cls = "critical" if max_risk >= 70 else ("warning" if max_risk >= 40 else "ok")
alert_cls = "critical" if len(alerts) > 0 else "ok"
ioc_cls = "warning" if flagged_iocs_count > 0 else "ok"

# ---------------------------------------------------------------------------
# NAVIGATION: 1. INVESTIGATIONS (Primary Workspace)
# ---------------------------------------------------------------------------
if active_nav == "Investigations":
    _render_callout(
        "An investigation combines related security alerts and events so an analyst can examine the "
        "possible sequence of suspicious activity. Correlation groups related observations; "
        "it does not automatically prove they share a single malicious cause.",
        "Investigation Workspace",
    )

    if not incidents:
        if raw_events:
            st.markdown(
                "<div class='status-clean'>No suspicious incidents correlated. "
                "All observed traffic conforms to baseline behavior.</div>",
                unsafe_allow_html=True,
            )
        else:
            st.markdown(
                "<div class='status-info'>No security events loaded. "
                "Select a benchmark scenario or upload a JSON log in the sidebar to begin investigation.</div>",
                unsafe_allow_html=True,
            )
    else:
        # Balanced 30% / 70% Incident Workspace Layout with small 16px gap
        split_left, split_right = st.columns([30, 70], gap="small")

        # ── LEFT PANEL: Incident Selector (approx 30% width) ──
        with split_left:
            st.markdown(
                f"<div style='font-size:15px;font-weight:700;color:#172B36;margin-bottom:10px;text-transform:uppercase;letter-spacing:0.04em;'>"
                f"Correlated Incidents ({len(incidents)})</div>",
                unsafe_allow_html=True,
            )

            # Session state tracking for selected incident
            incident_ids = [inc.incident_id for inc in incidents]
            if "selected_incident_id" not in st.session_state or st.session_state["selected_incident_id"] not in incident_ids:
                st.session_state["selected_incident_id"] = incident_ids[0]

            selected_id = st.session_state["selected_incident_id"]

            for inc in incidents:
                is_selected = (inc.incident_id == selected_id)
                active_card_cls = "active" if is_selected else ""

                st.markdown(
                    f"""
                    <div class="incident-list-card {active_card_cls}">
                      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:5px;">
                        <span style="font-family:'JetBrains Mono',monospace;font-weight:700;font-size:14px;color:#172B36;">{inc.incident_id}</span>
                        {_sev_badge(inc.risk_level)}
                      </div>
                      <div style="font-size:14px;font-weight:600;color:#172B36;margin-bottom:3px;">
                        Source: <code style="font-size:13px;background:#F3F7F8;padding:2px 6px;border-radius:4px;border:1px solid #D9E3E8;">{inc.source_ip}</code>
                      </div>
                      <div style="font-size:13px;color:#647782;margin-bottom:6px;">
                        Target: <span style="color:#172B36;font-weight:500;">{', '.join(inc.target_ips) if inc.target_ips else 'None'}</span>
                      </div>
                      <div style="display:flex;justify-content:space-between;align-items:center;font-size:13px;color:#647782;padding-top:6px;border-top:1px solid #EAEFF2;">
                        <span>Heuristic Risk: <strong style="color:#172B36;font-size:14px;">{inc.risk_score:.0f}/100</strong></span>
                        <span>{len(inc.alerts)} Alert(s) &bull; {len(inc.events)} Event(s)</span>
                      </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

                if not is_selected:
                    if st.button(
                        f"Inspect {inc.incident_id}",
                        key=f"btn_select_{inc.incident_id}",
                        use_container_width=True,
                    ):
                        st.session_state["selected_incident_id"] = inc.incident_id
                        st.rerun()

        # ── TOP ROW RIGHT: Selected Incident Summary (approx 70% width) ──
        with split_right:
            selected_inc = next((i for i in incidents if i.incident_id == st.session_state["selected_incident_id"]), incidents[0])

            # Incident Summary Heading showing selected incident ID
            st.markdown(
                f"<div style='font-size:15px;font-weight:700;color:#172B36;margin-bottom:10px;text-transform:uppercase;letter-spacing:0.04em;'>"
                f"Selected Incident Summary &mdash; <span style='font-family:\"JetBrains Mono\",monospace;color:#087F8C;text-transform:none;'>{selected_inc.incident_id}</span></div>",
                unsafe_allow_html=True,
            )

            # 1. Incident Identity & Summary
            mitre_html = (
                _mitre_chips(selected_inc.mitre_techniques)
                if selected_inc.mitre_techniques
                else "<span style='color:#647782;font-size:13px;'>None identified</span>"
            )
            st.markdown(
                f"""
                <div class="incident-header">
                  <div>
                    <div class="inc-field-label">Threat Source (Attacker IP)</div>
                    <div class="inc-field-value">{selected_inc.source_ip}</div>
                    <div class="inc-field-label" style="margin-top:12px;">Targeted Host(s)</div>
                    <div class="inc-field-value">{', '.join(selected_inc.target_ips) if selected_inc.target_ips else 'None'}</div>
                  </div>
                  <div>
                    <div class="inc-field-label">Heuristic Risk Score</div>
                    <div class="inc-field-value">
                      <span style="font-size:20px;font-weight:700;font-family:'JetBrains Mono',monospace;">{selected_inc.risk_score:.0f} / 100</span>
                    </div>
                    <div class="inc-field-label" style="margin-top:10px;">Alert-Based Incident Severity</div>
                    <div class="inc-field-value" style="display:flex;align-items:center;gap:8px;">
                      {_sev_badge(selected_inc.risk_level)}
                    </div>
                    <div class="inc-field-label" style="margin-top:10px;">Correlated Evidence Volume</div>
                    <div class="inc-field-value">{len(selected_inc.alerts)} alert(s) &mdash; {len(selected_inc.events)} event(s)</div>
                  </div>
                  <div>
                    <div class="inc-field-label">Temporal Window (UTC)</div>
                    <div class="inc-field-value" style="font-size:13px;line-height:1.4;">
                      {selected_inc.start_time.strftime('%Y-%m-%d %H:%M:%S')}<br>
                      &rarr; {selected_inc.end_time.strftime('%Y-%m-%d %H:%M:%S')}
                    </div>
                    <div class="inc-field-label" style="margin-top:10px;">Mapped MITRE ATT&amp;CK</div>
                    <div style="margin-top:2px;">{mitre_html}</div>
                  </div>
                </div>
                """,
                unsafe_allow_html=True,
            )

        # ── END OF TOP ROW (columns exit here) ──

        # ── FULL-WIDTH WORKSPACE: Explainable Risk, Evidence & Investigation ──
        # 2. Severity and Heuristic Risk Score Breakdown
        st.markdown('<div class="section-heading">Explainable Risk Score Breakdown</div>', unsafe_allow_html=True)
        if selected_inc.score_factors:
            factors_data = []
            for f in selected_inc.score_factors:
                pts = float(f.get("points", 0.0))
                factors_data.append({
                    "Contributing Factor": f.get("factor", ""),
                    "Points Value": pts,
                    "Points": f"+{pts:.0f}" if pts > 0 else f"{pts:.0f}",
                    "Rule Rationale": f.get("explanation", ""),
                })
            factors_df = pd.DataFrame(factors_data)

            # Full-width bar chart with moderate Y-axis label space
            risk_chart_df = factors_df[factors_df["Points Value"] > 0]
            if not risk_chart_df.empty:
                bar_chart = (
                    alt.Chart(risk_chart_df)
                    .mark_bar(cornerRadius=3, height=20, color="#087F8C")
                    .encode(
                        x=alt.X(
                            "Points Value:Q",
                            title="Points Added to Risk Score",
                            scale=alt.Scale(domain=[0, max(50, risk_chart_df["Points Value"].max() + 5)]),
                            axis=alt.Axis(labelFontSize=12, titleFontSize=13),
                        ),
                        y=alt.Y(
                            "Contributing Factor:N",
                            sort="-x",
                            title=None,
                            axis=alt.Axis(labelLimit=250, labelFontSize=13),
                        ),
                        tooltip=["Contributing Factor", "Points", "Rule Rationale"],
                    )
                    .properties(
                        width="container",
                        height=max(70, len(risk_chart_df) * 32),
                        background="transparent",
                    )
                )
                st.altair_chart(_configure_chart_light(bar_chart), width="stretch")

            # Native Streamlit Dataframe with full column configuration and text wrapping (No raw HTML)
            st.dataframe(
                factors_df[["Contributing Factor", "Points", "Rule Rationale"]],
                hide_index=True,
                width="stretch",
                column_config={
                    "Contributing Factor": st.column_config.TextColumn(
                        "Contributing Factor",
                        width="medium",
                        help="Detection rule or heuristic factor contributing to score",
                    ),
                    "Points": st.column_config.TextColumn(
                        "Points",
                        width="small",
                        help="Points added to heuristic risk score",
                    ),
                    "Rule Rationale": st.column_config.TextColumn(
                        "Rule Rationale",
                        width="large",
                        help="Reasoning behind this factor addition",
                    ),
                },
            )
        else:
            st.markdown(
                "<div style='font-size:14px;color:#647782;'>No specific score factors recorded.</div>",
                unsafe_allow_html=True,
            )

        st.markdown(
            "<div style='font-size:13px;color:#647782;margin:4px 0 16px 0;font-style:italic;'>"
            "The risk score is a heuristic summary calculated from available incident characteristics. "
            "It helps prioritize investigations but is not a probability that the system has been compromised. "
            "Floor policy: An incident risk level is never lower than its most severe alert.</div>",
            unsafe_allow_html=True,
        )

        # 3. Observed Incident Event Sequence
        with st.expander(f"Incident Event Timeline ({len(selected_inc.events)} Observed Events)", expanded=True):
            inc_events_data = []
            for e in selected_inc.events:
                inc_events_data.append({
                    "Time (UTC)": e.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                    "Status": e.status.upper(),
                    "Source IP": e.source_ip,
                    "Target IP": e.destination_ip,
                    "Port": e.destination_port or 0,
                    "Service": e.service,
                    "User": e.user or "—",
                    "Message": e.message,
                })
            inc_events_df = pd.DataFrame(inc_events_data)
            st.dataframe(inc_events_df, width="stretch", hide_index=True)

        # 4. Supporting Evidence & Detection Alerts
        with st.expander(f"Supporting Detection Alerts ({len(selected_inc.alerts)})", expanded=True):
            for alt_rec in selected_inc.alerts:
                st.markdown(
                    f"""
                    <div class="alert-card">
                      <div style="display:flex;align-items:center;gap:10px;margin-bottom:6px;">
                        <div class="alert-rule-name">{alt_rec.rule_name}</div>
                        {_sev_badge(alt_rec.severity)}
                      </div>
                      <div class="alert-desc">{alt_rec.description}</div>
                      <div style="margin-top:12px;display:grid;grid-template-columns:1fr 1fr;gap:10px;">
                        <div>
                          <div class="inc-field-label">Source &rarr; Target</div>
                          <div class="alert-meta">{alt_rec.source_ip} &rarr; {alt_rec.target_ip}</div>
                        </div>
                        <div>
                          <div class="inc-field-label">Triggered (UTC)</div>
                          <div class="alert-meta">{alt_rec.timestamp.strftime('%Y-%m-%d %H:%M:%S')}</div>
                        </div>
                        <div>
                          <div class="inc-field-label">Supporting Evidence Events</div>
                          <div class="alert-meta">{alt_rec.evidence_count} event(s)</div>
                        </div>
                        <div>
                          <div class="inc-field-label">MITRE ATT&amp;CK Mapping</div>
                          <div class="alert-meta">
                            <span class="mitre-chip">{alt_rec.mitre_technique_id}</span>
                            {alt_rec.mitre_tactic}
                          </div>
                        </div>
                      </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

        # 5. Relevant Indicators of Compromise
        inc_iocs = [i for i in iocs if i.ip == selected_inc.source_ip or i.ip in selected_inc.target_ips]
        if inc_iocs:
            with st.expander(f"Relevant Indicators of Compromise ({len(inc_iocs)})", expanded=False):
                ioc_summary = []
                for i in inc_iocs:
                    ioc_summary.append({
                        "IP Address": i.ip,
                        "Observed Role": i.category,
                        "Disposition": "FLAGGED THREAT" if i.is_flagged_threat else "BENIGN / TARGET ASSET",
                        "Rule Triggers": i.detection_count,
                        "Analyst Notes": i.notes,
                    })
                st.dataframe(pd.DataFrame(ioc_summary), width="stretch", hide_index=True)

        # 6. MITRE ATT&CK Mappings
        if selected_inc.mitre_techniques:
            with st.expander(f"MITRE ATT&CK Mappings ({len(selected_inc.mitre_techniques)})", expanded=False):
                for tech_id in selected_inc.mitre_techniques:
                    tinfo = get_technique_info(tech_id)
                    tname = tinfo.get("technique_name", tech_id) if tinfo else tech_id
                    ttactic = tinfo.get("tactic", "Adversary Tactic") if tinfo else "Adversary Tactic"
                    tdesc = tinfo.get("description", "") if tinfo else ""
                    turl = tinfo.get("url", "#") if tinfo else "#"
                    st.markdown(
                        f"""
                        <div style="background:#FFFFFF;border:1px solid #D9E3E8;border-radius:8px;padding:14px 16px;margin-bottom:10px;">
                          <div style="display:flex;align-items:center;gap:10px;margin-bottom:6px;">
                            <span class="mitre-chip">{tech_id}</span>
                            <strong style="font-size:15px;color:#172B36;">{tname}</strong>
                            <span style="font-size:13px;color:#647782;">({ttactic})</span>
                          </div>
                          <div style="font-size:14px;color:#172B36;line-height:1.5;">{tdesc}</div>
                          <div style="margin-top:8px;font-size:13px;">
                            <a href="{turl}" target="_blank" style="color:#087F8C;text-decoration:none;font-weight:600;">View MITRE ATT&amp;CK Knowledge Base Reference &rarr;</a>
                          </div>
                        </div>
                        """,
                        unsafe_allow_html=True,
                    )

        # 7. AI-Assisted Investigation Advisory
        investigation_key = f"investigation_{selected_inc.incident_id}"
        has_api_key = bool(os.environ.get("GEMINI_API_KEY", "").strip())

        st.markdown(
            """
            <div class='ai-panel'>
              <div class='ai-panel-title'>AI-Assisted Investigation Advisory</div>
              <div class='ai-panel-subtitle'>
                The AI-assisted investigation summarizes available evidence, explains a possible interpretation
                of the activity, and suggests next steps. Its conclusions should be checked against the underlying security events.
              </div>
            """,
            unsafe_allow_html=True,
        )

        if not has_api_key:
            st.markdown(
                "<div class='status-info' style='margin:0 0 12px 0;font-size:13px;'>"
                "AI investigation service is not configured. Set the investigation API key in the environment to enable this feature. "
                "All deterministic detection, correlation, and scoring remain fully operational without it.</div>",
                unsafe_allow_html=True,
            )

        generate_clicked = st.button(
            "Generate AI Report",
            key=f"btn_investigate_{selected_inc.incident_id}",
            help="Generate an investigation report using the available incident evidence.",
        )

        if generate_clicked:
            if not has_api_key:
                st.warning(
                    "Investigation service API key is not configured in the environment. "
                    "All deterministic detections, scoring, and correlation remain available."
                )
            else:
                with st.spinner("Analyzing incident evidence and generating investigation report…"):
                    try:
                        report = investigate_incident(selected_inc)
                        st.session_state[investigation_key] = report
                    except Exception as e:
                        sanitized = sanitize_error_message(e)
                        st.error(f"Unable to generate AI investigation report. Deterministic analysis remains available.")

        if investigation_key in st.session_state:
            rep: InvestigationReport = st.session_state[investigation_key]
            st.markdown(
                "<div style='font-size:13px;color:#247044;margin-bottom:12px;font-weight:600;'>"
                "Investigation report generated successfully.</div>",
                unsafe_allow_html=True,
            )

            st.markdown('<div class="ai-fact-label">Executive Summary</div>', unsafe_allow_html=True)
            st.markdown(
                f"<div class='ai-summary-text'>{rep.summary}</div>",
                unsafe_allow_html=True,
            )

            if rep.event_sequence:
                st.markdown('<div class="ai-fact-label">Evidence-Supported Event Sequence</div>', unsafe_allow_html=True)
                for step in rep.event_sequence:
                    st.markdown(f"<div class='ai-list-item'>{step}</div>", unsafe_allow_html=True)

            if rep.confirmed_observations:
                st.markdown('<div class="ai-fact-label">Confirmed Observations (Observed Evidence)</div>', unsafe_allow_html=True)
                for obs in rep.confirmed_observations:
                    st.markdown(f"<div class='ai-list-item'>{obs}</div>", unsafe_allow_html=True)

            if rep.hypotheses_and_uncertainties:
                st.markdown('<div class="ai-fact-label">Hypotheses &amp; Uncertainties (Unconfirmed - Advisory Only)</div>', unsafe_allow_html=True)
                for hyp in rep.hypotheses_and_uncertainties:
                    st.markdown(f"<div class='ai-hyp-item'>&bull; {hyp}</div>", unsafe_allow_html=True)

            if rep.recommended_steps:
                st.markdown('<div class="ai-fact-label">Recommended Analyst Next Steps</div>', unsafe_allow_html=True)
                for nxt in rep.recommended_steps:
                    st.markdown(f"<div class='ai-rec-item'>{nxt}</div>", unsafe_allow_html=True)

            st.markdown(
                "<div class='ai-notice'>AI-assisted advisory content. Validate all findings against authoritative "
                "log evidence before escalation. Deterministic risk scores and detection rules are authoritative.</div>",
                unsafe_allow_html=True,
            )

        st.markdown("</div>", unsafe_allow_html=True)  # close .ai-panel

        # 8. Recommended Next Steps or Response Playbook
        if selected_inc.mitre_techniques:
            st.markdown('<div class="section-heading" style="margin-top:24px;">Advisory Response Guidance</div>', unsafe_allow_html=True)
            inc_mitigations = get_mitigations_for_techniques(selected_inc.mitre_techniques)
            for mit in inc_mitigations:
                st.markdown(
                    f"""
                    <div class="playbook-card">
                      <div class="playbook-title">[{mit['id']}] {mit['name']}</div>
                      <div class="playbook-action">{mit['action']}</div>
                      <div class="playbook-src">Derived from ATT&amp;CK Technique: {mit['source_technique']}</div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )


# ---------------------------------------------------------------------------
# NAVIGATION: 2. OVERVIEW
# ---------------------------------------------------------------------------
elif active_nav == "Overview":
    _render_callout(
        "An overview of the uploaded security events, triggered alerts, correlated incidents, and calculated risk scores.",
        "System Overview",
    )

    # Full KPI Strip
    st.markdown(
        f"""
        <div class="kpi-strip">
          <div class="kpi-cell">
            <div class="kpi-label">Total Events</div>
            <div class="kpi-value">{len(raw_events)}</div>
          </div>
          <div class="kpi-cell">
            <div class="kpi-label">Detection Alerts</div>
            <div class="kpi-value {alert_cls}">{len(alerts)}</div>
          </div>
          <div class="kpi-cell">
            <div class="kpi-label">Correlated Incidents</div>
            <div class="kpi-value">{len(incidents)}</div>
          </div>
          <div class="kpi-cell">
            <div class="kpi-label">Flagged Threat IPs</div>
            <div class="kpi-value {ioc_cls}">{flagged_iocs_count}</div>
          </div>
          <div class="kpi-cell">
            <div class="kpi-label">Highest Risk Score (Heuristic)</div>
            <div class="kpi-value {risk_cls}">{max_risk:.0f}<span style="font-size:16px;color:#647782;"> / 100</span></div>
          </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # Highest-risk incident spotlight shortcut
    if incidents:
        highest_inc = max(incidents, key=lambda i: i.risk_score)
        st.markdown(
            f"""
            <div style="background:#FFFFFF;border:1px solid #D9E3E8;border-left:5px solid #B42318;border-radius:8px;padding:16px 20px;margin-bottom:16px;">
              <div style="display:flex;justify-content:space-between;align-items:center;">
                <div>
                  <div style="font-size:12px;font-weight:700;color:#B42318;text-transform:uppercase;letter-spacing:0.05em;">Priority Investigation</div>
                  <div style="font-size:20px;font-weight:700;color:#172B36;margin-top:4px;">
                    Incident {highest_inc.incident_id} &mdash; Threat Source <code>{highest_inc.source_ip}</code>
                  </div>
                  <div style="font-size:14px;color:#647782;margin-top:6px;">
                    Severity: {_sev_badge(highest_inc.risk_level)} &bull; Risk Score: <strong>{highest_inc.risk_score:.0f}/100</strong> &bull; {len(highest_inc.alerts)} Alert(s)
                  </div>
                </div>
              </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        if st.button("Inspect Highest-Risk Incident", key="btn_shortcut_highest"):
            st.session_state["selected_incident_id"] = highest_inc.incident_id
            st.session_state["nav_section"] = "Investigations"
            st.rerun()

    # Visualizations: Event Volume & Distribution
    if raw_events:
        st.markdown('<div class="section-heading">Event Distribution &amp; Volume</div>', unsafe_allow_html=True)
        timeline_rows = []
        for ev in raw_events:
            timeline_rows.append({
                "Timestamp": ev.timestamp,
                "Time (UTC)": ev.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                "Source IP": ev.source_ip,
                "Target IP": ev.destination_ip,
                "Port": ev.destination_port if ev.destination_port is not None else 0,
                "Service": ev.service,
                "Category": ev.event_type,
                "Status": ev.status.lower(),
                "Status Display": ev.status.upper(),
                "User": ev.user or "—",
                "Message": ev.message,
            })
        tl_df = pd.DataFrame(timeline_rows)

        col_v1, col_v2 = st.columns([1.5, 1])
        with col_v1:
            st.markdown(
                "<div style='font-size:14px;font-weight:600;color:#647782;margin-bottom:8px;text-transform:uppercase;letter-spacing:0.04em;'>"
                "Event Volume by Service &amp; Disposition</div>",
                unsafe_allow_html=True,
            )
            dist_chart = (
                alt.Chart(tl_df)
                .mark_bar(cornerRadius=3)
                .encode(
                    x=alt.X("count():Q", title="Event Count", axis=alt.Axis(labelFontSize=12, titleFontSize=13)),
                    y=alt.Y("Service:N", sort="-x", title=None, axis=alt.Axis(labelFontSize=13)),
                    color=alt.Color("Status:N", scale=status_color_scale, legend=None),
                    tooltip=["Service", "Status", alt.Tooltip("count():Q", title="Events")],
                )
                .properties(width="container", height=150, background="transparent")
            )
            st.altair_chart(_configure_chart_light(dist_chart), width="stretch")

        with col_v2:
            st.markdown(
                "<div style='font-size:14px;font-weight:600;color:#647782;margin-bottom:8px;text-transform:uppercase;letter-spacing:0.04em;'>"
                "Event Disposition Summary</div>",
                unsafe_allow_html=True,
            )
            summary_counts = tl_df["Status Display"].value_counts().reset_index()
            summary_counts.columns = ["Disposition", "Total Count"]
            st.dataframe(summary_counts, width="stretch", hide_index=True)


# ---------------------------------------------------------------------------
# NAVIGATION: 3. TIMELINE & EVIDENCE
# ---------------------------------------------------------------------------
elif active_nav == "Timeline & Evidence":
    _render_callout(
        "The timeline arranges available security events by time so an analyst can understand the sequence of activity. "
        "Evidence records show which observations support a finding.",
        "Timeline & Evidence",
    )

    if not raw_events:
        st.markdown(
            "<div class='status-info'>Load a benchmark scenario or upload a JSON log to view the reconstructed attack timeline.</div>",
            unsafe_allow_html=True,
        )
    else:
        timeline_rows = []
        for ev in raw_events:
            timeline_rows.append({
                "Timestamp": ev.timestamp,
                "Time (UTC)": ev.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                "Source IP": ev.source_ip,
                "Target IP": ev.destination_ip,
                "Port": ev.destination_port if ev.destination_port is not None else 0,
                "Service": ev.service,
                "Category": ev.event_type,
                "Status": ev.status.lower(),
                "Status Display": ev.status.upper(),
                "User": ev.user or "—",
                "Message": ev.message,
            })
        tl_df = pd.DataFrame(timeline_rows)

        st.markdown(
            "<div style='font-size:14px;font-weight:600;color:#647782;margin-bottom:8px;text-transform:uppercase;letter-spacing:0.04em;'>"
            "Chronological Event Sequence</div>",
            unsafe_allow_html=True,
        )

        timeline_chart = (
            alt.Chart(tl_df)
            .mark_circle(size=140, opacity=0.9)
            .encode(
                x=alt.X("Timestamp:T", title="Timestamp (UTC)", axis=alt.Axis(format="%H:%M:%S", labelFontSize=12, titleFontSize=13)),
                y=alt.Y("Service:N", title="Observed Service", sort="-x", axis=alt.Axis(labelFontSize=13, titleFontSize=13)),
                color=alt.Color("Status:N", scale=status_color_scale, legend=alt.Legend(title="Disposition", titleFontSize=13, labelFontSize=12)),
                tooltip=[
                    alt.Tooltip("Time (UTC):N", title="Time"),
                    alt.Tooltip("Source IP:N", title="Source IP"),
                    alt.Tooltip("Target IP:N", title="Target IP"),
                    alt.Tooltip("Service:N", title="Service"),
                    alt.Tooltip("Port:Q", title="Port"),
                    alt.Tooltip("Status Display:N", title="Status"),
                    alt.Tooltip("User:N", title="User"),
                    alt.Tooltip("Message:N", title="Log Message"),
                ],
            )
            .properties(width="container", height=180, background="transparent")
        )
        st.altair_chart(_configure_chart_light(timeline_chart), width="stretch")

        st.markdown(
            "<div style='font-size:14px;font-weight:600;color:#647782;margin:20px 0 8px 0;text-transform:uppercase;letter-spacing:0.04em;'>"
            "Chronological Event Stream</div>",
            unsafe_allow_html=True,
        )

        filter_status = st.selectbox("Filter events by disposition", ["All Events", "Failures Only", "Successes Only"])
        filtered_tl = tl_df
        if filter_status == "Failures Only":
            filtered_tl = tl_df[tl_df["Status"] == "failure"]
        elif filter_status == "Successes Only":
            filtered_tl = tl_df[tl_df["Status"] == "success"]

        display_df = filtered_tl[[
            "Time (UTC)",
            "Status Display",
            "Source IP",
            "Target IP",
            "Port",
            "Service",
            "Category",
            "User",
            "Message",
        ]].rename(columns={"Status Display": "Status"})
        st.dataframe(display_df, width="stretch", hide_index=True)


# ---------------------------------------------------------------------------
# NAVIGATION: 4. DETECTIONS
# ---------------------------------------------------------------------------
elif active_nav == "Detections":
    _render_callout(
        "Alerts are generated when observed events match configured detection rules, such as repeated "
        "failed SSH logins or activity involving multiple destination ports.",
        "Detection Engine",
    )

    col_det1, col_det2 = st.columns(2)
    with col_det1:
        st.markdown(
            """
            <div style="background:#FFFFFF;border:1px solid #D9E3E8;border-radius:8px;padding:14px 16px;margin-bottom:12px;">
              <div style="font-size:15px;font-weight:700;color:#087F8C;text-transform:uppercase;">SSH Brute-Force Detection Rule</div>
              <div style="font-size:14px;color:#647782;margin-top:4px;line-height:1.5;">
                A brute-force attempt involves repeated authentication attempts intended to guess or obtain valid credentials.
                The detector checks failed SSH logins against the configured count threshold and time window.
              </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with col_det2:
        st.markdown(
            """
            <div style="background:#FFFFFF;border:1px solid #D9E3E8;border-radius:8px;padding:14px 16px;margin-bottom:12px;">
              <div style="font-size:15px;font-weight:700;color:#087F8C;text-transform:uppercase;">Port-Scan Detection Rule</div>
              <div style="font-size:14px;color:#647782;margin-top:4px;line-height:1.5;">
                A port scan probes multiple network ports to discover available services.
                This detector checks the number of distinct destination ports observed for an actor within the configured time window.
              </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.markdown('<div class="section-heading">Deterministic Rule Detections</div>', unsafe_allow_html=True)
    if not alerts:
        st.markdown(
            "<div class='status-clean'>No detection alerts triggered with current threshold settings.</div>",
            unsafe_allow_html=True,
        )
    else:
        for alert in alerts:
            tech_info = get_technique_info(alert.mitre_technique_id)
            mitre_url = tech_info.get("url", "#") if tech_info else "#"
            technique_name = (
                tech_info.get("technique_name", alert.mitre_technique_id)
                if tech_info
                else alert.mitre_technique_id
            )
            st.markdown(
                f"""
                <div class="alert-card">
                  <div style="display:flex;align-items:center;gap:10px;margin-bottom:6px;">
                    <div class="alert-rule-name">{alert.rule_name}</div>
                    {_sev_badge(alert.severity)}
                  </div>
                  <div class="alert-desc">{alert.description}</div>
                  <div style="margin-top:12px;display:grid;grid-template-columns:1fr 1fr;gap:10px;">
                    <div>
                      <div class="inc-field-label">Source &rarr; Target</div>
                      <div class="alert-meta">{alert.source_ip} &rarr; {alert.target_ip}</div>
                    </div>
                    <div>
                      <div class="inc-field-label">Triggered (UTC)</div>
                      <div class="alert-meta">{alert.timestamp.strftime('%Y-%m-%d %H:%M:%S')}</div>
                    </div>
                    <div>
                      <div class="inc-field-label">Supporting Evidence Events</div>
                      <div class="alert-meta">{alert.evidence_count} event(s)</div>
                    </div>
                    <div>
                      <div class="inc-field-label">MITRE ATT&amp;CK Mapping</div>
                      <div class="alert-meta">
                        <span class="mitre-chip">{alert.mitre_technique_id}</span>
                        {alert.mitre_tactic} &mdash; {technique_name}
                      </div>
                    </div>
                  </div>
                </div>
                """,
                unsafe_allow_html=True,
            )
            if mitre_url and mitre_url != "#":
                st.markdown(
                    f"<div style='font-size:13px;margin:-8px 0 8px 0;'>"
                    f"<a href='{mitre_url}' target='_blank' style='color:#087F8C;text-decoration:none;font-weight:600;'>"
                    f"MITRE ATT&amp;CK Reference: {alert.mitre_technique_id} ({technique_name}) &rarr;</a></div>",
                    unsafe_allow_html=True,
                )
            with st.expander(f"Supporting evidence events for {alert.alert_id} ({alert.evidence_count} event(s))"):
                ev_rows = [e.to_dict() for e in alert.evidence_events]
                st.dataframe(pd.DataFrame(ev_rows), width="stretch", hide_index=True)

    # Observed Communication & Finding Matrix
    if raw_events:
        st.markdown('<div class="section-heading">Observed Communication &amp; Finding Matrix</div>', unsafe_allow_html=True)
        pairs_dict = {}
        for ev in raw_events:
            pair = (ev.source_ip, ev.destination_ip)
            if pair not in pairs_dict:
                pairs_dict[pair] = {
                    "Source IP": ev.source_ip,
                    "Target IP": ev.destination_ip,
                    "Target Ports": set(),
                    "Services": set(),
                    "Total Events": 0,
                    "Failures": 0,
                    "Successes": 0,
                }
            pairs_dict[pair]["Total Events"] += 1
            if ev.destination_port:
                pairs_dict[pair]["Target Ports"].add(str(ev.destination_port))
            if ev.service:
                pairs_dict[pair]["Services"].add(ev.service)
            if ev.status == "failure":
                pairs_dict[pair]["Failures"] += 1
            elif ev.status == "success":
                pairs_dict[pair]["Successes"] += 1

        matrix_rows = []
        for pair, data in pairs_dict.items():
            triggered_rules = [a.rule_name for a in alerts if a.source_ip == pair[0] and a.target_ip == pair[1]]
            matrix_rows.append({
                "Source IP": data["Source IP"],
                "Target IP": data["Target IP"],
                "Observed Ports": ", ".join(sorted(data["Target Ports"])) if data["Target Ports"] else "—",
                "Services": ", ".join(sorted(data["Services"])) if data["Services"] else "—",
                "Total Events": data["Total Events"],
                "Failures": data["Failures"],
                "Successes": data["Successes"],
                "Triggered Rule(s)": ", ".join(triggered_rules) if triggered_rules else "None (Baseline)",
            })
        matrix_df = pd.DataFrame(matrix_rows)
        st.dataframe(matrix_df, width="stretch", hide_index=True)


# ---------------------------------------------------------------------------
# NAVIGATION: 5. IOC INTELLIGENCE
# ---------------------------------------------------------------------------
elif active_nav == "IOC Intelligence":
    _render_callout(
        "An IOC (Indicator of Compromise) is an observable value, such as an IP address, domain, "
        "file hash, or other artifact, that may help an analyst investigate suspicious activity. "
        "Its meaning depends on the surrounding evidence and context. An IOC is a clue used in "
        "investigation, not automatic proof that an IP address or asset is malicious.",
        "Indicator of Compromise (IOC) Intelligence",
    )

    if not iocs:
        st.markdown("<div class='status-info'>No IP entities observed in active dataset.</div>", unsafe_allow_html=True)
    else:
        filter_role = st.selectbox(
            "Filter by role",
            ["All Indicators", "SUSPICIOUS_ACTOR (Threat Sources)", "TARGET_ASSET (Targeted Systems)", "OBSERVED_NEUTRAL (Benign)"],
        )

        filtered_iocs = iocs
        if filter_role == "SUSPICIOUS_ACTOR (Threat Sources)":
            filtered_iocs = [i for i in iocs if i.category == "SUSPICIOUS_ACTOR"]
        elif filter_role == "TARGET_ASSET (Targeted Systems)":
            filtered_iocs = [i for i in iocs if i.category == "TARGET_ASSET"]
        elif filter_role == "OBSERVED_NEUTRAL (Benign)":
            filtered_iocs = [i for i in iocs if i.category == "OBSERVED_NEUTRAL"]

        ioc_data = []
        for i in filtered_iocs:
            ioc_data.append({
                "IP Address": i.ip,
                "Observed Role": i.category,
                "Threat Disposition": "FLAGGED THREAT" if i.is_flagged_threat else "BENIGN / TARGET ASSET",
                "Rule Triggers": i.detection_count,
                "Associated Detection(s)": ", ".join(i.associated_rules) if i.associated_rules else "—",
                "First Seen (UTC)": i.first_seen.strftime("%Y-%m-%d %H:%M:%S"),
                "Last Seen (UTC)": i.last_seen.strftime("%Y-%m-%d %H:%M:%S"),
                "Analyst Notes": i.notes,
            })

        ioc_df = pd.DataFrame(ioc_data)
        st.dataframe(ioc_df, width="stretch", hide_index=True)

        csv_data = ioc_df.to_csv(index=False)
        st.download_button(
            label="Download IOC Feed (CSV)",
            data=csv_data,
            file_name="forensight_ioc_feed.csv",
            mime="text/csv",
            help="Download the currently available IOC records as a CSV file.",
        )


# ---------------------------------------------------------------------------
# NAVIGATION: 6. ATT&CK MAPPING
# ---------------------------------------------------------------------------
elif active_nav == "ATT&CK Mapping":
    _render_callout(
        "MITRE ATT&CK (Adversarial Tactics, Techniques, and Common Knowledge) is a knowledge base that "
        "organizes observed adversary behavior into tactics and techniques. Mapping an alert to a "
        "technique helps describe the type of activity that may be occurring. "
        "Mappings reflect deterministic rule matches and do not constitute definitive proof of attacker intent.",
        "MITRE ATT&CK Framework Mapping",
    )

    all_technique_ids = sorted(list({a.mitre_technique_id for a in alerts if a.mitre_technique_id}))

    if not all_technique_ids:
        st.markdown(
            "<div class='status-clean'>No active ATT&CK techniques mapped. Current observations conform to baseline.</div>",
            unsafe_allow_html=True,
        )
    else:
        st.markdown(
            f"<div style='font-size:15px;color:#172B36;margin-bottom:14px;'>"
            f"Active Technique Mappings: {_mitre_chips(all_technique_ids)}</div>",
            unsafe_allow_html=True,
        )

        for tid in all_technique_ids:
            tech_info = get_technique_info(tid)
            tname = tech_info.get("technique_name", tid) if tech_info else tid
            ttactic = tech_info.get("tactic", "Adversary Tactic") if tech_info else "Adversary Tactic"
            tdesc = tech_info.get("description", "") if tech_info else ""
            turl = tech_info.get("url", "#") if tech_info else "#"
            matching_alerts = [a for a in alerts if a.mitre_technique_id == tid]

            st.markdown(
                f"""
                <div style="background:#FFFFFF;border:1px solid #D9E3E8;border-radius:8px;padding:16px;margin-bottom:12px;">
                  <div style="display:flex;align-items:center;gap:10px;margin-bottom:8px;">
                    <span class="mitre-chip" style="font-size:13px;">{tid}</span>
                    <strong style="font-size:17px;color:#172B36;">{tname}</strong>
                    <span style="font-size:13px;color:#647782;font-weight:600;">Tactic: {ttactic}</span>
                  </div>
                  <div style="font-size:14px;color:#172B36;line-height:1.55;margin-bottom:8px;">{tdesc}</div>
                  <div style="font-size:13px;color:#647782;">
                    Triggered by <strong>{len(matching_alerts)}</strong> detection alert(s) in active analysis.
                  </div>
                  <div style="margin-top:10px;font-size:13px;">
                    <a href="{turl}" target="_blank" style="color:#087F8C;text-decoration:none;font-weight:600;">
                      View Official MITRE ATT&amp;CK Reference &rarr;
                    </a>
                  </div>
                </div>
                """,
                unsafe_allow_html=True,
            )


# ---------------------------------------------------------------------------
# NAVIGATION: 7. RESPONSE GUIDANCE
# ---------------------------------------------------------------------------
elif active_nav == "Response Guidance":
    _render_callout(
        "A response playbook is a structured set of recommended steps for investigating, containing, "
        "and reducing the risk of a security incident. Recommendations are advisory guidance for human "
        "incident responders; ForenSight does not execute automated containment or modify external systems.",
        "Incident Response Playbooks & Advisory Guidance",
    )

    all_technique_ids = sorted(list({a.mitre_technique_id for a in alerts if a.mitre_technique_id}))

    if not all_technique_ids:
        st.markdown(
            "<div class='status-clean'>No active threat techniques identified. "
            "Standard baseline defensive monitoring recommended.</div>",
            unsafe_allow_html=True,
        )
    else:
        mitigations = get_mitigations_for_techniques(all_technique_ids)
        for mit in mitigations:
            st.markdown(
                f"""
                <div class="playbook-card">
                  <div class="playbook-title">[{mit['id']}] {mit['name']}</div>
                  <div class="playbook-action">{mit['action']}</div>
                  <div class="playbook-src">Derived from ATT&amp;CK Technique: {mit['source_technique']}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )


# ---------------------------------------------------------------------------
# NAVIGATION: 8. NORMALIZED LOGS
# ---------------------------------------------------------------------------
elif active_nav == "Normalized Logs":
    _render_callout(
        "Normalized logs are records converted into a consistent structure so events from different "
        "sources can be compared, filtered, and analyzed using common fields.",
        "Authoritative Normalized Security Log Stream",
    )

    if raw_events:
        st.markdown(
            f"<div style='font-size:14px;color:#647782;margin-bottom:12px;'>"
            f"Displaying {len(active_events)} normalized event record(s) chronologically ordered.</div>",
            unsafe_allow_html=True,
        )
        events_df = pd.DataFrame([e.to_dict() for e in active_events])
        st.dataframe(events_df, width="stretch", hide_index=True)
    else:
        st.markdown("<div class='status-info'>No security events currently loaded.</div>", unsafe_allow_html=True)


# ---------------------------------------------------------------------------
# NAVIGATION: 9. DATA & SETTINGS
# ---------------------------------------------------------------------------
elif active_nav == "Data & Settings":
    _render_callout(
        "Choose the input dataset and adjust the existing detection and correlation parameters used for the current analysis.",
        "Data Ingestion & Detection Settings",
    )

    st.markdown('<div class="section-heading">Active Configuration Summary</div>', unsafe_allow_html=True)
    cfg_data = [
        {"Parameter": "Active Dataset", "Value": ingest_label, "Purpose": "Input log events under investigation"},
        {"Parameter": "SSH Failed-Login Threshold", "Value": f"{bf_threshold} attempts", "Purpose": "Failed logins required to trigger SSH brute-force alert"},
        {"Parameter": "SSH Sliding Window", "Value": f"{bf_window} seconds", "Purpose": "Temporal window for evaluating SSH failed logins"},
        {"Parameter": "Port Scan Distinct Port Threshold", "Value": f"{ps_threshold} distinct ports", "Purpose": "Minimum ports probed to trigger port-scan alert"},
        {"Parameter": "Port Scan Window", "Value": f"{ps_window} seconds", "Purpose": "Temporal window for evaluating reconnaissance probes"},
        {"Parameter": "Correlation Window", "Value": f"{int(correlation_window / 60)} minutes", "Purpose": "Time interval used to group related alerts into a single incident"},
    ]
    st.dataframe(pd.DataFrame(cfg_data), width="stretch", hide_index=True)

    st.markdown('<div class="section-heading" style="margin-top:20px;">Parameter Tuning Guidance</div>', unsafe_allow_html=True)
    col_t1, col_t2 = st.columns(2)
    with col_t1:
        st.markdown(
            """
            <div style="background:#FFFFFF;border:1px solid #D9E3E8;border-radius:8px;padding:14px 16px;line-height:1.55;">
              <strong style="color:#087F8C;font-size:15px;">SSH Threshold Sensitivity</strong><br>
              <span style="font-size:14px;color:#172B36;">
                Lower thresholds detect brute-force attempts earlier, but may produce more false alarms during benign credential typos.
                Higher thresholds reduce alert volume but may overlook low-and-slow authentication attacks.
              </span>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with col_t2:
        st.markdown(
            """
            <div style="background:#FFFFFF;border:1px solid #D9E3E8;border-radius:8px;padding:14px 16px;line-height:1.55;">
              <strong style="color:#087F8C;font-size:15px;">Port-Scan Threshold Sensitivity</strong><br>
              <span style="font-size:14px;color:#172B36;">
                Lower port thresholds catch brief reconnaissance probes across common ports, but may flag legitimate multi-service clients.
                Higher port thresholds ensure high-confidence detection of sweeping network port scans.
              </span>
            </div>
            """,
            unsafe_allow_html=True,
        )

    st.markdown(
        """
        <div style="background:#FFFFFF;border:1px solid #D9E3E8;border-radius:8px;padding:14px 16px;margin-top:12px;line-height:1.55;">
          <strong style="color:#087F8C;font-size:15px;">Event Correlation Window</strong><br>
          <span style="font-size:14px;color:#172B36;">
            Event correlation groups alerts or observations that share relevant characteristics, such as a source IP and a time window,
            to help reconstruct a possible incident. The correlation window determines how far apart two alerts from the same source IP can be
            while still being joined into a single incident story.
          </span>
        </div>
        """,
        unsafe_allow_html=True,
    )
