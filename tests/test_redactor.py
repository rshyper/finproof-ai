from __future__ import annotations

import pymupdf

from backend.services.redactor import (
    generate_redacted_verification_pdf,
    redact_sensitive_text_in_pdf,
)


def _sample_statement_pdf() -> bytes:
    doc = pymupdf.open()
    page = doc.new_page()
    page.insert_text((40, 60), "Account Number: 450188991234", fontsize=11)
    page.insert_text((40, 85), "2026-12-05 | Salary Credit | CREDIT | 30000.00", fontsize=10)
    page.insert_text((40, 110), "2026-12-20 | Swiggy Food Delivery | DEBIT | 1850.00", fontsize=10)
    page.insert_text((40, 135), "2026-12-22 | Amazon Shopping Order | DEBIT | 4200.00", fontsize=10)
    data = doc.tobytes()
    doc.close()
    return data


def test_permanent_redaction_removes_text_completely() -> None:
    raw_pdf = _sample_statement_pdf()
    redacted_pdf = redact_sensitive_text_in_pdf(
        raw_pdf,
        ["Swiggy Food Delivery", "Amazon Shopping Order"],
    )

    doc = pymupdf.open(stream=redacted_pdf, filetype="pdf")
    text = "\n".join(p.get_text("text") for p in doc)
    doc.close()

    assert "Swiggy Food Delivery" not in text
    assert "Amazon Shopping Order" not in text
    assert "450188991234" not in text
    assert "XXXX-1234" in text
    assert "Salary Credit" in text


def test_generated_report_pdf_leaks_zero_personal_data() -> None:
    payload = {
        "purpose": "Rental income verification",
        "owner_name": "Aarav Sharma",
        "period_months": 6,
        "monthly_average": 65000.0,
        "threshold_required": 50000.0,
        "threshold_passed": True,
        "consistency_score": 100.0,
        "source_breakdown": {"salary": 30000.0, "freelance": 25000.0, "business": 10000.0},
        "excluded_transfer_count": 1,
        "excluded_duplicate_count": 1,
        "corroborated_invoice_count": 6,
        "redacted_row_count": 18,
        "ai_summary": "Verified income exceeds threshold.",
        "supporting_transactions": [
            {
                "tx_date": "2026-12-05",
                "category": "salary",
                "account_number_masked": "XXXX-1234",
                "description": "Salary Credit - NorthStar Tech",
                "amount": 30000.0,
            }
        ],
        "approved_at": "2026-12-29T12:00:00+00:00",
        "expires_at": "2027-01-05T12:00:00+00:00",
    }
    pdf_bytes = generate_redacted_verification_pdf(
        report_payload=payload,
        payload_sha256="a" * 64,
        signature_ed25519="b" * 88,
    )
    doc = pymupdf.open(stream=pdf_bytes, filetype="pdf")
    text = "\n".join(p.get_text("text") for p in doc)
    doc.close()

    assert "65,000.00" in text
    assert "XXXX-1234" in text
    assert "Swiggy" not in text
    assert "450188991234" not in text
