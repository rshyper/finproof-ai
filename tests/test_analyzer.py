from __future__ import annotations

from backend.services.analyzer import detect_income_anomalies, generate_plain_english_summary


def test_isolation_forest_flags_large_spike() -> None:
    txs = [
        {"id": f"t{i}", "tx_date": f"2026-0{i}-05", "description": "Salary", "amount": 30000.0, "category": "salary"}
        for i in range(1, 10)
    ]
    txs.append({"id": "t10", "tx_date": "2026-10-05", "description": "One-off bonus", "amount": 250000.0, "category": "business"})

    anomalies, flags = detect_income_anomalies(txs)
    assert len(flags) == 10
    assert any(a["transaction_id"] == "t10" for a in anomalies)


def test_summary_fallback_when_no_gemini_key() -> None:
    result = {
        "period_months": 6,
        "monthly_average": 65000.0,
        "total_verified_income": 390000.0,
        "threshold_required": 50000.0,
        "threshold_passed": True,
        "consistency_score": 100.0,
        "source_breakdown": {"salary": 30000.0, "freelance": 25000.0, "business": 10000.0},
        "excluded_transfers": [{}],
        "excluded_duplicates": [{}],
        "invoice_matches": [{} for _ in range(6)],
        "anomalies": [],
    }
    text, provider = generate_plain_english_summary(result=result, gemini_api_key="", use_gemini=True)
    assert provider == "deterministic_fallback"
    assert "PASSED" in text
    assert "65,000.00" in text
