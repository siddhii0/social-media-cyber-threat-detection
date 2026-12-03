"""Hybrid threat detection engine combining NLP classification and URL structural analysis."""

from __future__ import annotations

from functools import lru_cache
import json
import os
from pathlib import Path
import re

import joblib
import torch
from transformers import AutoModelForSequenceClassification, AutoTokenizer

from threatlens.url_features import extract_urls_from_text, url_risk

ROOT = Path(__file__).resolve().parents[1]
TEXT_MODEL = ROOT / "models" / "text_model.joblib"
METRICS_FILE = ROOT / "models" / "metrics.json"
HF_MODEL_ID = os.getenv("THREATLENS_HF_MODEL", "Horizon-Labs/phishing-scam-detector-base")
MODEL_MODE = os.getenv("THREATLENS_MODEL_MODE", "transformer").lower()

_CONTENT_SIGNAL_RULES: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(r"\b(otp|pin|mpin|cvv|password|passcode|atm pin|upi pin|verification code)\b", re.I),
        "Requests sensitive credentials or authentication codes (OTP/PIN/password/CVV)",
    ),
    (
        re.compile(r"\b(urgent|immediately|expires?|suspended|blocked|deactivated|freeze|midnight|within \d+ hours?|turant|band ho)\b", re.I),
        "Uses high-urgency or account-suspension pressure tactics",
    ),
    (
        re.compile(r"\b(kyc|pan card|aadhaar|netbanking|yono|fastag|refund|customs|parcel)\b", re.I),
        "References KYC, banking, tax/refund, or parcel-clearance triggers",
    ),
    (
        re.compile(r"\b(lottery|won|winner|prize|gift card|guaranteed|double your|lucky draw|registration fee|joining fee|jeeto)\b", re.I),
        "Contains prize, lottery, or advance-fee financial lure patterns",
    ),
]

_BENIGN_ACADEMIC_RE = re.compile(
    r"\b(lecture notes|python notes|practical|assignment|syllabus|exam|viva|library|hall ticket|college|professor|seminar|project report|please send me|git|pull request)\b",
    re.I,
)


def baseline_ready() -> bool:
    return TEXT_MODEL.exists()


def transformer_cached() -> bool:
    """Check without network requests whether the Hugging Face checkpoint is cached locally."""
    try:
        AutoTokenizer.from_pretrained(HF_MODEL_ID, local_files_only=True)
        return True
    except Exception:
        return False


def models_ready(mode: str | None = None) -> bool:
    active_mode = (mode or MODEL_MODE).lower()
    if active_mode == "baseline":
        return baseline_ready()
    return baseline_ready() or transformer_cached()


def load_metrics() -> dict | None:
    if not METRICS_FILE.exists():
        return None
    try:
        return json.loads(METRICS_FILE.read_text(encoding="utf-8"))
    except Exception:
        return None


@lru_cache(maxsize=1)
def load_text_model():
    if not TEXT_MODEL.exists():
        raise FileNotFoundError("Baseline model is not trained. Run scripts/train_models.py")
    return joblib.load(TEXT_MODEL)


@lru_cache(maxsize=1)
def _load_transformer():
    """Load the Hugging Face classifier exclusively from local files."""

    local_model_path = (
        ROOT / "models" / "huggingface" /
        "phishing-scam-detector-base"
    )

    if not local_model_path.exists():
        raise FileNotFoundError(
            "Offline Hugging Face model not found. "
            "Run download_model.py while internet is available."
        )

    tokenizer = AutoTokenizer.from_pretrained(
        str(local_model_path),
        local_files_only=True
    )

    model = AutoModelForSequenceClassification.from_pretrained(
        str(local_model_path),
        local_files_only=True
    )

    model.eval()

    if torch.cuda.is_available():
        model.to("cuda")

    return tokenizer, model


def _extract_content_signals(text: str) -> list[str]:
    return [label for pattern, label in _CONTENT_SIGNAL_RULES if pattern.search(text)]


def _apply_safe_context_adjustment(text: str, category: str, threat_score: int, signals: list[str]) -> tuple[int, bool]:
    """Conservative adjustment for messages already predicted Safe with benign academic cues."""
    if category == "Safe" and not signals and _BENIGN_ACADEMIC_RE.search(text):
        adjusted = max(0, round(threat_score * 0.5))
        return adjusted, adjusted != threat_score
    return threat_score, False


def _transformer_classify(text: str) -> dict:
    tokenizer, model = _load_transformer()
    device = next(model.parameters()).device
    inputs = tokenizer(text, return_tensors="pt", truncation=True, max_length=512)
    inputs = {k: v.to(device) for k, v in inputs.items()}
    with torch.inference_mode():
        logits = model(**inputs).logits
        probs = torch.softmax(logits, dim=-1)[0].detach().cpu().tolist()

    id2label = model.config.id2label
    raw = {str(id2label.get(i, f"LABEL_{i}")).lower(): float(p) for i, p in enumerate(probs)}

    def find_label(fragment: str, fallback: str) -> float:
        for name, score in raw.items():
            if fragment in name:
                return score
        return raw.get(fallback, 0.0)

    if all(name.startswith("label_") for name in raw):
        raise RuntimeError(f"Model checkpoint returned generic labels {raw}; cannot safely map categories.")

    legitimate = find_label("legit", "label_0")
    spam = find_label("spam", "label_1")
    fraud = find_label("fraud", "label_2")

    category = max(
        [("Safe", legitimate), ("Spam", spam), ("Phishing / Scam", fraud)],
        key=lambda item: item[1],
    )[0]
    threat_score = min(100, round((fraud + spam) * 100))
    confidence = max(raw.values()) * 100

    return {
        "category": category,
        "confidence": round(confidence, 1),
        "threat_score": threat_score,
        "class_probabilities": {
            "Legitimate": round(legitimate * 100, 1),
            "Spam": round(spam * 100, 1),
            "Fraud / Phishing": round(fraud * 100, 1),
        },
        "model_name": HF_MODEL_ID,
        "model_type": "Hugging Face transformer",
    }


def _baseline_classify(text: str) -> dict:
    model = load_text_model()
    prediction = model.predict([text])[0]
    probabilities = model.predict_proba([text])[0]
    classes = list(model.classes_)
    confidence = float(probabilities[classes.index(prediction)])
    threat_prob = sum(float(probabilities[i]) for i, label in enumerate(classes) if label != "Safe")
    return {
        "category": str(prediction),
        "confidence": round(confidence * 100, 1),
        "threat_score": round(threat_prob * 100),
        "class_probabilities": {str(c): round(float(p) * 100, 1) for c, p in zip(classes, probabilities)},
        "model_name": "TF-IDF + Logistic Regression baseline",
        "model_type": "Local baseline",
    }


def classify_text(text: str, model_mode: str | None = None) -> dict:
    if not text or not text.strip():
        raise ValueError("Please enter some text to analyse.")
    mode = (model_mode or MODEL_MODE).lower()
    if mode == "baseline":
        return _baseline_classify(text)
    try:
        return _transformer_classify(text)
    except Exception as exc:
        raise RuntimeError(
            "Transformer model could not be loaded or run. Check internet on first launch, "
            "then retry. To use the local TF-IDF baseline instead, select 'Local Baseline' "
            "or set THREATLENS_MODEL_MODE=baseline. Details: " + str(exc)[:300]
        ) from exc


def _resolve_url_assessment(text: str, explicit_url: str) -> tuple[dict | None, list[str]]:
    """Evaluate explicit URL and any URLs embedded inside the message text."""
    candidates: list[str] = []
    if explicit_url and explicit_url.strip():
        candidates.append(explicit_url.strip())
    embedded = extract_urls_from_text(text)
    for u in embedded:
        if u not in candidates:
            candidates.append(u)

    if not candidates:
        return None, []

    assessments: list[dict] = []
    for candidate in candidates:
        try:
            assessments.append(url_risk(candidate))
        except ValueError:
            if explicit_url and candidate == explicit_url.strip():
                raise

    if not assessments:
        return None, []

    # Pick the highest-risk URL as primary technical breakdown.
    best = max(assessments, key=lambda item: item["score"])
    return best, [a["normalized_url"] for a in assessments]


def analyse(text: str = "", url: str = "", model_mode: str | None = None) -> dict:
    clean_text = (text or "").strip()
    clean_url = (url or "").strip()

    if not clean_text and not clean_url:
        raise ValueError("Please enter a message or URL to analyse.")

    if clean_text:
        text_result = classify_text(clean_text, model_mode=model_mode)
        content_signals = _extract_content_signals(clean_text)
        adjusted_score, was_adjusted = _apply_safe_context_adjustment(
            clean_text, text_result["category"], text_result["threat_score"], content_signals
        )
        text_result["threat_score"] = adjusted_score
    else:
        text_result = {
            "category": "URL-only analysis",
            "confidence": 0.0,
            "threat_score": 0,
            "class_probabilities": {},
            "model_name": "URL structural engine",
            "model_type": "URL rules",
        }
        content_signals = []
        was_adjusted = False

    url_result, analysed_urls = _resolve_url_assessment(clean_text, clean_url)

    if url_result and clean_text:
        t_score = text_result["threat_score"]
        u_score = url_result["score"]
        weighted = round(0.65 * t_score + 0.35 * u_score)
        # Prevent a severe threat in one modality from being masked by a neutral other modality.
        if u_score >= 60:
            risk = max(weighted, round(0.80 * u_score))
        elif t_score >= 80:
            risk = max(weighted, round(0.85 * t_score))
        else:
            risk = weighted
    elif url_result:
        risk = url_result["score"]
    else:
        risk = text_result["threat_score"]

    indicators: list[str] = []
    if text_result["category"] not in ("Safe", "URL-only analysis") and clean_text:
        indicators.append(f"NLP classifier predicted '{text_result['category']}' ({text_result['confidence']:.1f}% top score)")
    for sig in content_signals:
        if sig not in indicators:
            indicators.append(sig)
    if url_result:
        for item in url_result["indicators"]:
            if item != "No strong structural warning signs detected" and item not in indicators:
                indicators.append(item)
        if not clean_url and analysed_urls:
            indicators.append(f"Automatically extracted and inspected embedded URL ({url_result['host']})")
    if was_adjusted:
        indicators.append("Conservative benign academic/social coordination adjustment applied")

    if not indicators:
        indicators = ["No strong threat or structural warning indicators detected"]

    risk = max(0, min(100, int(risk)))
    band = "High" if risk >= 65 else "Medium" if risk >= 35 else "Low"

    if clean_text and (clean_url or url_result):
        input_type = "Combined"
    elif clean_text:
        input_type = "Text"
    else:
        input_type = "URL"

    return {
        "input_type": input_type,
        "input_preview": (clean_text or clean_url)[:240],
        "category": text_result["category"],
        "confidence": text_result["confidence"],
        "model_name": text_result["model_name"],
        "model_type": text_result["model_type"],
        "text_score": int(text_result["threat_score"]),
        "url_score": url_result["score"] if url_result else None,
        "risk_score": risk,
        "risk_band": band,
        "indicators": indicators,
        "extracted_urls": analysed_urls,
        "url_details": url_result,
        "class_probabilities": text_result["class_probabilities"],
    }

# Force Hugging Face and Transformers to use local files.
os.environ["HF_HUB_OFFLINE"] = "1"
os.environ["TRANSFORMERS_OFFLINE"] = "1"

