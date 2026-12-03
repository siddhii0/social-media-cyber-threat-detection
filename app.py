"""ThreatLens — Hybrid Social Media Cyber Threat Detection Dashboard."""

from __future__ import annotations

from html import escape
from io import BytesIO
from pathlib import Path
import shutil

import pandas as pd
import streamlit as st

from threatlens.engine import (
    MODEL_MODE,
    analyse,
    baseline_ready,
    load_metrics,
    models_ready,
    transformer_cached,
)
from threatlens.reports import make_pdf
from threatlens.storage import clear_history, init_db, recent_scans, save_scan, scan_summary

st.set_page_config(
    page_title="ThreatLens | Cyber Threat Detection",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)
init_db()

st.markdown(
    """
<style>
:root {
    --tl-bg: #0A1120;
    --tl-surface: #111B2E;
    --tl-surface-2: #162238;
    --tl-border: #23344F;
    --tl-text: #E2E8F0;
    --tl-muted: #94A3B8;
    --tl-accent: #38BDF8;
    --tl-high: #EF4444;
    --tl-med: #F59E0B;
    --tl-low: #10B981;
}

.block-container {
    padding-top: 1.6rem;
    padding-bottom: 2.5rem;
    max-width: 1180px;
}

.tl-hero {
    background: linear-gradient(135deg, rgba(17, 27, 46, 0.96) 0%, rgba(14, 34, 58, 0.94) 100%);
    border: 1px solid var(--tl-border);
    border-radius: 16px;
    padding: 1.35rem 1.6rem;
    margin-bottom: 1.25rem;
    box-shadow: 0 10px 30px rgba(0, 0, 0, 0.25);
}

.tl-hero-top {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 1rem;
    flex-wrap: wrap;
}

.tl-hero h1 {
    margin: 0;
    font-size: 1.75rem;
    font-weight: 700;
    letter-spacing: -0.02em;
    color: #F8FAFC;
}

.tl-hero p {
    margin: 0.35rem 0 0 0;
    color: var(--tl-muted);
    font-size: 0.95rem;
    line-height: 1.5;
}

.tl-pill-row {
    display: flex;
    gap: 0.5rem;
    flex-wrap: wrap;
}

.tl-pill {
    display: inline-flex;
    align-items: center;
    padding: 0.25rem 0.65rem;
    border-radius: 999px;
    font-size: 0.76rem;
    font-weight: 600;
    letter-spacing: 0.02em;
    border: 1px solid var(--tl-border);
    background: rgba(15, 23, 42, 0.7);
    color: #CBD5E1;
}

.tl-pill-accent {
    border-color: rgba(56, 189, 248, 0.45);
    background: rgba(56, 189, 248, 0.12);
    color: #7DD3FC;
}

.tl-card {
    background: var(--tl-surface);
    border: 1px solid var(--tl-border);
    border-radius: 14px;
    padding: 1.1rem 1.25rem;
    margin-bottom: 1rem;
}

.tl-risk-banner {
    border-radius: 14px;
    padding: 1.1rem 1.3rem;
    border: 1px solid var(--tl-border);
    margin-bottom: 1rem;
}

.tl-risk-high {
    background: linear-gradient(135deg, rgba(239, 68, 68, 0.16), rgba(17, 27, 46, 0.95));
    border-color: rgba(239, 68, 68, 0.45);
}

.tl-risk-medium {
    background: linear-gradient(135deg, rgba(245, 158, 11, 0.16), rgba(17, 27, 46, 0.95));
    border-color: rgba(245, 158, 11, 0.45);
}

.tl-risk-low {
    background: linear-gradient(135deg, rgba(16, 185, 129, 0.15), rgba(17, 27, 46, 0.95));
    border-color: rgba(16, 185, 129, 0.45);
}

.tl-bar-track {
    width: 100%;
    height: 10px;
    border-radius: 999px;
    background: rgba(148, 163, 184, 0.18);
    overflow: hidden;
    margin-top: 0.65rem;
}

.tl-bar-fill {
    height: 100%;
    border-radius: 999px;
    transition: width 0.3s ease;
}

.tl-indicator-item {
    padding: 0.55rem 0.75rem;
    margin-bottom: 0.45rem;
    border-radius: 9px;
    background: var(--tl-surface-2);
    border-left: 3px solid var(--tl-accent);
    font-size: 0.9rem;
    color: var(--tl-text);
}

.tl-mono {
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 0.85rem;
}

div[data-testid="stMetric"] {
    background: var(--tl-surface);
    border: 1px solid var(--tl-border);
    border-radius: 12px;
    padding: 0.85rem 1rem;
}
</style>
""",
    unsafe_allow_html=True,
)

SAMPLES = {
    "phishing": {
        "label": "Phishing Lure",
        "text": "URGENT: Your SBI YONO KYC expires today. Verify OTP and netbanking password at http://sbi-kyc-update.xyz/login to avoid account freeze.",
        "url": "http://sbi-kyc-update.xyz/login",
    },
    "scam": {
        "label": "Advance-Fee Scam",
        "text": "Congratulations! You won Rs 25,00,000 in the lucky draw. Pay Rs 1,500 processing fee now to release your prize money.",
        "url": "",
    },
    "url": {
        "label": "Suspicious IP URL",
        "text": "Your parcel is detained at customs. Complete verification immediately.",
        "url": "http://192.168.1.45/customs/pay-fee?id=9482",
    },
    "safe": {
        "label": "Safe Academic",
        "text": "Hey team, can someone share the DBMS lecture notes PDF and project slides before tomorrow's 10 AM lab?",
        "url": "https://github.com/python/cpython",
    },
}


def _find_tesseract_exe() -> str | None:
    on_path = shutil.which("tesseract")
    if on_path:
        return on_path
    candidates = [
        Path(r"C:\Program Files\Tesseract-OCR\tesseract.exe"),
        Path(r"C:\Program Files (x86)\Tesseract-OCR\tesseract.exe"),
        Path.home() / "AppData" / "Local" / "Programs" / "Tesseract-OCR" / "tesseract.exe",
        Path.home() / "AppData" / "Local" / "Tesseract-OCR" / "tesseract.exe",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    return None


def _load_sample(sample_key: str) -> None:
    sample = SAMPLES[sample_key]
    st.session_state["analysis_message"] = sample["text"]
    st.session_state["analysis_url"] = sample["url"]


def _clear_inputs() -> None:
    st.session_state["analysis_message"] = ""
    st.session_state["analysis_url"] = ""
    st.session_state.pop("last_result", None)


with st.sidebar:
    st.markdown("## 🛡️ ThreatLens")
    st.caption("Hybrid Cyber Threat Detection")
    page = st.radio("Navigation", ["Analyse", "History", "Model & Architecture"], label_visibility="collapsed")
    st.divider()

    default_idx = 1 if MODEL_MODE == "baseline" else 0
    engine_choice = st.selectbox(
        "Detection Engine",
        ["Transformer (Recommended)", "Local TF-IDF Baseline"],
        index=default_idx,
        help="Transformer uses the cached Hugging Face model; Local Baseline uses scikit-learn TF-IDF + Logistic Regression.",
    )
    selected_mode = "baseline" if "Baseline" in engine_choice else "transformer"

    st.markdown("**System Status**")
    ocr_exe = _find_tesseract_exe()
    st.caption(f"{'🟢' if transformer_cached() else '🟡'} Transformer cache: {'Ready (Local)' if transformer_cached() else 'Downloads on 1st run'}")
    st.caption(f"{'🟢' if baseline_ready() else '🔴'} Baseline TF-IDF: {'Trained' if baseline_ready() else 'Missing'}")
    st.caption(f"{'🟢' if ocr_exe else '🟡'} OCR Engine: {'Ready' if ocr_exe else 'Not installed'}")
    st.caption("🔒 Privacy: 100% local analysis • URLs are never visited or executed.")

active_mode_badge = "Local TF-IDF Baseline" if selected_mode == "baseline" else "Transformer + URL Hybrid"
st.markdown(
    f"""
<div class="tl-hero">
  <div class="tl-hero-top">
    <div>
      <h1>ThreatLens</h1>
      <p>Hybrid social-media message, screenshot OCR, and offline URL structural threat analysis.</p>
    </div>
    <div class="tl-pill-row">
      <span class="tl-pill tl-pill-accent">{escape(active_mode_badge)}</span>
      <span class="tl-pill">Offline-First</span>
      <span class="tl-pill">SQLite + PDF</span>
    </div>
  </div>
</div>
""",
    unsafe_allow_html=True,
)

if selected_mode == "baseline" and not baseline_ready():
    st.warning("Local baseline model is missing. Run `uv run --python .venv\\Scripts\\python.exe python scripts\\train_models.py`, then refresh.")


if page == "Analyse":
    st.markdown("##### Quick Demo Presets")
    p_cols = st.columns([1, 1, 1, 1, 0.8])
    for idx, key in enumerate(["phishing", "scam", "url", "safe"]):
        p_cols[idx].button(SAMPLES[key]["label"], on_click=_load_sample, args=(key,), width="stretch")
    p_cols[4].button("Clear", on_click=_clear_inputs, width="stretch")

    c1, c2 = st.columns([1.25, 0.75], gap="large")

    with c1:
        text = st.text_area(
            "Message / post / comment",
            height=185,
            placeholder="Paste a suspicious DM, SMS, email snippet, or social-media post here…",
            key="analysis_message",
        )
        url = st.text_input(
            "URL (optional — embedded links in text are also extracted automatically)",
            placeholder="https://example.com/login",
            key="analysis_url",
        )

    with c2:
        st.markdown("**Screenshot OCR (optional)**")
        uploaded = st.file_uploader(
            "Upload PNG/JPG screenshot",
            type=["png", "jpg", "jpeg"],
            key="analysis_screenshot",
        )
        if uploaded is not None:
            try:
                from PIL import Image
                import pytesseract

                tesseract_exe = _find_tesseract_exe()
                if tesseract_exe:
                    pytesseract.pytesseract.tesseract_cmd = tesseract_exe

                pytesseract.get_tesseract_version()
                image = Image.open(BytesIO(uploaded.getvalue())).convert("RGB")
                ocr_text = pytesseract.image_to_string(image, lang="eng").strip()
                st.session_state["last_ocr_text"] = ocr_text
                if ocr_text:
                    st.success("OCR extracted text — included automatically.")
                    st.text_area("Extracted text", ocr_text, height=115, disabled=True)
                else:
                    st.warning("No readable text detected in this screenshot.")
            except Exception as exc:
                st.session_state["last_ocr_text"] = ""
                st.error(f"OCR unavailable: {type(exc).__name__}")
                st.caption("Install Tesseract OCR to enable screenshot text extraction.")
        else:
            st.session_state["last_ocr_text"] = ""

    analyse_button = st.button("🔍 Analyse Threat", type="primary", width="stretch")

    if analyse_button:
        extracted_ocr = st.session_state.get("last_ocr_text", "")
        text_parts = [part.strip() for part in (text, extracted_ocr) if part and part.strip()]
        analysis_text = "\n\n".join(text_parts)
        analysis_url = (url or "").strip()

        if not analysis_text and not analysis_url:
            st.error("Enter a message, URL, or readable screenshot first.")
        elif analysis_text and selected_mode == "baseline" and not models_ready("baseline"):
            st.error("Baseline model is missing. Run `scripts/train_models.py` first.")
        else:
            try:
                with st.spinner("Running hybrid threat analysis..."):
                    result = analyse(analysis_text, analysis_url, model_mode=selected_mode)
                    save_scan(result)
                    st.session_state["last_result"] = result
            except Exception as exc:
                st.error(f"Analysis failed: {type(exc).__name__}: {exc}")

    result = st.session_state.get("last_result")
    if result:
        st.divider()
        band = result["risk_band"]
        score = result["risk_score"]
        band_cls = "tl-risk-high" if band == "High" else "tl-risk-medium" if band == "Medium" else "tl-risk-low"
        bar_color = "#EF4444" if band == "High" else "#F59E0B" if band == "Medium" else "#10B981"
        headline = (
            "HIGH RISK — Strong phishing, scam, or structural threat indicators detected."
            if band == "High"
            else "MEDIUM RISK — Suspicious signals found; verify via an independent official channel."
            if band == "Medium"
            else "LOW RISK — No strong threat indicators detected by this assessment."
        )

        st.markdown(
            f"""
<div class="tl-risk-banner {band_cls}">
  <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:0.5rem;">
    <div>
      <div style="font-size:0.8rem;text-transform:uppercase;letter-spacing:0.06em;color:#94A3B8;font-weight:600;">Assessment Verdict</div>
      <div style="font-size:1.1rem;font-weight:700;color:#F8FAFC;margin-top:0.15rem;">{escape(headline)}</div>
    </div>
    <div style="font-size:1.55rem;font-weight:800;color:{bar_color};">{score}/100</div>
  </div>
  <div class="tl-bar-track">
    <div class="tl-bar-fill" style="width:{score}%;background:{bar_color};"></div>
  </div>
</div>
""",
            unsafe_allow_html=True,
        )

        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Risk Band", band)
        m2.metric("Text Category", result["category"])
        m3.metric("Text Threat Score", f"{result['text_score']}/100")
        m4.metric("URL Score", f"{result['url_score']}/100" if result["url_score"] is not None else "N/A")

        st.caption(
            f"Model: `{result.get('model_name', 'Unknown')}` • "
            f"Top class score: **{result['confidence']:.1f}%**"
        )

        left_col, right_col = st.columns([1.15, 0.85], gap="large")
        with left_col:
            st.markdown("#### Why it was flagged")
            for item in result["indicators"]:
                st.markdown(f'<div class="tl-indicator-item">{escape(item)}</div>', unsafe_allow_html=True)

            if result.get("extracted_urls"):
                st.caption("Inspected URLs: " + ", ".join(f"`{u}`" for u in result["extracted_urls"]))

            st.download_button(
                "⬇️ Download PDF Security Report",
                data=make_pdf(result),
                file_name="threatlens_report.pdf",
                mime="application/pdf",
                width="stretch",
            )

        with right_col:
            if result.get("class_probabilities"):
                st.markdown("#### Model Class Score Distribution")
                scores_df = pd.DataFrame.from_dict(
                    result["class_probabilities"], orient="index", columns=["Model score (%)"]
                ).sort_values("Model score (%)", ascending=False)
                st.bar_chart(scores_df, width="stretch", height=230)

        if result.get("url_details"):
            with st.expander("URL Structural & Lexical Details"):
                ud = result["url_details"]
                feats = ud["features"]
                st.markdown(f"**Hostname:** `{ud['host']}`")
                kv_rows = [{"Feature": k, "Value": str(v)} for k, v in feats.items()]
                st.dataframe(pd.DataFrame(kv_rows), width="stretch", hide_index=True)


elif page == "History":
    st.subheader("Local Scan History & Insights")
    summary = scan_summary()
    k1, k2, k3, k4, k5 = st.columns(5)
    k1.metric("Total Scans", summary["total"])
    k2.metric("High Risk", summary["high"])
    k3.metric("Medium Risk", summary["medium"])
    k4.metric("Low Risk", summary["low"])
    k5.metric("Average Risk", f"{summary['avg_risk']:.1f}")

    rows = recent_scans(250)
    if rows:
        df = pd.DataFrame([dict(r) for r in rows])
        f1, f2 = st.columns([0.35, 0.65])
        band_filter = f1.selectbox("Filter by risk level", ["All", "High", "Medium", "Low"])
        search_q = f2.text_input("Search message or category", placeholder="Filter history…")

        filtered = df.copy()
        if band_filter != "All":
            filtered = filtered[filtered["risk_band"] == band_filter]
        if search_q.strip():
            q = search_q.strip().lower()
            filtered = filtered[
                filtered["input_preview"].str.lower().str.contains(q, na=False)
                | filtered["category"].str.lower().str.contains(q, na=False)
            ]

        display_cols = ["created_at", "input_type", "category", "risk_score", "risk_band", "model_name", "input_preview"]
        available_cols = [c for c in display_cols if c in filtered.columns]
        st.dataframe(filtered[available_cols], width="stretch", hide_index=True)

        b1, b2, b3 = st.columns([1, 1, 1.5])
        b1.download_button(
            "⬇️ Export CSV",
            filtered.to_csv(index=False).encode("utf-8"),
            file_name="threatlens_history.csv",
            mime="text/csv",
            width="stretch",
        )
        confirm_clear = b3.checkbox("Confirm clear all local history")
        if b2.button("🗑️ Delete History", disabled=not confirm_clear, width="stretch"):
            clear_history()
            st.success("Local scan history cleared.")
            st.rerun()
    else:
        st.info("No scans saved yet. Run an analysis in the Analyse tab to populate local history.")


else:
    st.subheader("System Architecture & Model Evaluation")
    st.write(
        "ThreatLens is an offline-first hybrid cyber threat detection system. "
        "It analyses user-submitted text, URLs, and screenshots locally without opening external links "
        "or transmitting data to third-party APIs."
    )

    a1, a2, a3 = st.columns(3)
    with a1:
        st.markdown(
            '<div class="tl-card"><strong>1. NLP Classification</strong><br/>'
            '<span style="color:#94A3B8;font-size:0.9rem;">Primary Hugging Face transformer '
            '(<code>Horizon-Labs/phishing-scam-detector-base</code>) cached locally, paired with a '
            'scikit-learn Word + Char TF-IDF Logistic Regression baseline.</span></div>',
            unsafe_allow_html=True,
        )
    with a2:
        st.markdown(
            '<div class="tl-card"><strong>2. Offline URL Engine</strong><br/>'
            '<span style="color:#94A3B8;font-size:0.9rem;">Uses bundled Public Suffix List parsing via '
            '<code>tldextract</code> to inspect IP hosts, brand impersonation, punycode, shorteners, '
            'risky TLDs, entropy, and credential/lure tokens.</span></div>',
            unsafe_allow_html=True,
        )
    with a3:
        st.markdown(
            '<div class="tl-card"><strong>3. Hybrid Risk Fusion</strong><br/>'
            '<span style="color:#94A3B8;font-size:0.9rem;">Combines text and URL scores with '
            'high-severity preservation, transparent indicator rationale, SQLite logging, and '
            'ReportLab PDF export.</span></div>',
            unsafe_allow_html=True,
        )

    metrics = load_metrics()
    if metrics:
        st.markdown("#### Baseline Model Evaluation (Held-Out Stratified Split)")
        ds = metrics["dataset"]
        ho = metrics["held_out_test"]
        cv = metrics["cross_validation_5fold"]

        e1, e2, e3, e4 = st.columns(4)
        e1.metric("Unique Samples", ds["deduplicated_rows"])
        e2.metric("Held-Out Accuracy", f"{ho['accuracy']:.1%}")
        e3.metric("Held-Out Macro-F1", f"{ho['macro_f1']:.1%}")
        e4.metric("5-Fold CV Accuracy", f"{cv['accuracy_mean']:.1%} ± {cv['accuracy_std']:.1%}")

        pc_col, cm_col = st.columns(2, gap="large")
        with pc_col:
            st.markdown("**Per-Class Held-Out Metrics**")
            per_class_rows = [
                {
                    "Class": lbl,
                    "Precision": f"{vals['precision']:.1%}",
                    "Recall": f"{vals['recall']:.1%}",
                    "F1-Score": f"{vals['f1']:.1%}",
                    "Support": vals["support"],
                }
                for lbl, vals in ho["per_class"].items()
            ]
            st.dataframe(pd.DataFrame(per_class_rows), width="stretch", hide_index=True)

        with cm_col:
            st.markdown("**Confusion Matrix (Rows = True, Cols = Predicted)**")
            labels = ho["labels"]
            cm_df = pd.DataFrame(ho["confusion_matrix"], index=labels, columns=labels)
            st.dataframe(cm_df, width="stretch")

        st.caption(
            f"Generated {metrics.get('generated_at_utc', '')} on {ds['train_rows']} train / "
            f"{ds['test_rows']} test samples from `data/training_data.csv`."
        )
