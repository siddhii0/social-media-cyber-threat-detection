from threatlens.url_features import extract_url_features, extract_urls_from_text, url_risk


def test_extract_url_features():
    result = extract_url_features("https://example.com/path")
    assert result["host"] == "example.com"
    assert result["https"] == 1
    assert result["subdomain_count"] == 0


def test_multipart_tld_does_not_inflate_subdomains():
    result = extract_url_features("https://portal.iitb.ac.in/students")
    assert result["registered_domain"] == "iitb.ac.in"
    assert result["subdomain_count"] == 1
    risk = url_risk("https://portal.iitb.ac.in/students")
    assert risk["band"] == "Low"


def test_ip_url_is_flagged():
    result = url_risk("http://192.168.1.20/login")
    assert result["score"] > 30
    assert any("IP address" in x for x in result["indicators"])


def test_brand_impersonation_and_risky_tld_flagged():
    result = url_risk("http://sbi-kyc-update.xyz/login/otp")
    assert result["band"] == "High"
    assert result["features"]["brand_impersonation"] == 1
    assert result["features"]["risky_tld"] == 1


def test_official_brand_domain_not_flagged_as_impersonation():
    result = url_risk("https://www.google.com/search?q=python")
    assert result["features"]["brand_impersonation"] == 0
    assert result["band"] == "Low"


def test_extract_urls_from_text():
    text = "Verify at http://sbi-kyc.xyz/login, or check https://example.com."
    urls = extract_urls_from_text(text)
    assert urls == ["http://sbi-kyc.xyz/login", "https://example.com"]
