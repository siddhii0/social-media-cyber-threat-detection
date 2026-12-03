import pytest

from threatlens.engine import analyse, load_metrics


def test_requires_text_or_url():
    with pytest.raises(ValueError):
        analyse("", "")


def test_baseline_phishing_detection():
    result = analyse(
        "URGENT: Your UPI refund is pending share OTP and bank PIN now",
        model_mode="baseline",
    )
    assert result["risk_band"] == "High"
    assert result["risk_score"] >= 65
    assert result["category"] != "Safe"


def test_baseline_benign_academic_message():
    result = analyse(
        "Please send me the Python lecture notes before tomorrow's lab",
        model_mode="baseline",
    )
    assert result["category"] == "Safe"
    assert result["risk_band"] == "Low"


def test_embedded_url_is_automatically_analysed():
    result = analyse(
        "Check this message http://192.168.1.45/sbi/kyc/login/otp",
        model_mode="baseline",
    )
    assert result["input_type"] == "Combined"
    assert result["url_score"] is not None
    assert result["url_score"] >= 60
    assert result["risk_band"] == "High"


def test_metrics_file_is_valid():
    metrics = load_metrics()
    assert metrics is not None
    assert metrics["held_out_test"]["accuracy"] > 0.7
