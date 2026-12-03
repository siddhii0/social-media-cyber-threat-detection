from fastapi.testclient import TestClient

import api
from threatlens import storage
from threatlens.engine import analyse
from threatlens.reports import make_pdf


def test_storage_and_pdf_report(tmp_path, monkeypatch):
    monkeypatch.setattr(storage, "DB_PATH", tmp_path / "test_threatlens.db")
    storage.init_db()

    result = analyse(
        "Urgent: verify your KYC at http://sbi-kyc.xyz/login",
        model_mode="baseline",
    )
    storage.save_scan(result)

    rows = storage.recent_scans(10)
    assert len(rows) == 1
    summary = storage.scan_summary()
    assert summary["total"] == 1
    assert summary["high"] == 1

    pdf_bytes = make_pdf(result)
    assert pdf_bytes.startswith(b"%PDF-")
    assert len(pdf_bytes) > 1000

    storage.clear_history()
    assert storage.scan_summary()["total"] == 0


def test_api_endpoints(tmp_path, monkeypatch):
    monkeypatch.setattr(storage, "DB_PATH", tmp_path / "api_test.db")
    storage.init_db()
    client = TestClient(api.app)

    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    bad = client.post("/analyse", json={"text": "", "url": ""})
    assert bad.status_code == 400

    res = client.post(
        "/analyse",
        json={
            "text": "Can you share the DBMS lecture notes from yesterday?",
            "url": "",
            "model_mode": "baseline",
        },
    )
    assert res.status_code == 200
    body = res.json()
    assert body["category"] == "Safe"
    assert body["risk_band"] == "Low"

    hist = client.get("/history")
    assert hist.status_code == 200
    assert hist.json()["summary"]["total"] == 1
