from __future__ import annotations

from backend.services.reconciler import reconcile_transactions


def test_rental_scenario_exact_65000_average_excluding_self_transfer_and_duplicates() -> None:
    docs = {
        "doc-hdfc": {"doc_type": "bank_statement"},
        "doc-icici": {"doc_type": "bank_statement"},
        "doc-inv": {"doc_type": "invoice"},
        "doc-sal": {"doc_type": "salary_slip"},
    }

    txs = []
    tid = 0

    def add(doc_id, date, desc, amount, direction, category, acc, ref=""):
        nonlocal tid
        tid += 1
        txs.append(
            {
                "id": f"tx-{tid:03d}",
                "document_id": doc_id,
                "tx_date": date,
                "description": desc,
                "amount": amount,
                "direction": direction,
                "category": category,
                "account_number_masked": acc,
                "reference_id": ref,
            }
        )

    for ym, idx in [("2026-07", "01"), ("2026-08", "02"), ("2026-09", "03"), ("2026-10", "04"), ("2026-11", "05"), ("2026-12", "06")]:
        add("doc-hdfc", f"{ym}-05", "Salary Credit - NorthStar Tech", 30000.0, "credit", "salary", "XXXX-1234", f"SAL-{ym}")
        add("doc-hdfc", f"{ym}-12", "Freelance Client Payment - PixelCraft", 25000.0, "credit", "freelance", "XXXX-1234", f"INV-2026-{idx}")
        add("doc-hdfc", f"{ym}-18", "Business Payout - Razorpay Store", 10000.0, "credit", "business", "XXXX-1234", f"PAY-{ym}")
        add("doc-hdfc", f"{ym}-20", "Swiggy Food Delivery", 1850.0, "debit", "personal_expense", "XXXX-1234")
        add("doc-inv", f"{ym}-10", "Freelance Invoice - PixelCraft Design", 25000.0, "credit", "invoice", "XXXX-1234", f"INV-2026-{idx}")

    # Overlapping duplicate salary row
    add("doc-hdfc", "2026-12-05", "Salary Credit - NorthStar Tech", 30000.0, "credit", "salary", "XXXX-1234", "SAL-2026-12")
    # Corroborating salary slip (must NOT double-count)
    add("doc-sal", "2026-12-05", "Salary Slip - Net Pay", 30000.0, "credit", "salary", "XXXX-1234", "SAL-2026-12")
    # Internal self-transfer ₹20,000 between own accounts within 24h (must NOT count as income)
    add("doc-hdfc", "2026-10-14", "Self Transfer to Own ICICI Account", 20000.0, "debit", "transfer", "XXXX-1234", "UTR-SELF")
    add("doc-icici", "2026-10-15", "Self Transfer from Own HDFC Account", 20000.0, "credit", "transfer", "XXXX-5678", "UTR-SELF")

    res = reconcile_transactions(
        transactions=txs,
        documents_by_id=docs,
        period_months=6,
        min_monthly_income=50000.0,
    )

    assert res["monthly_average"] == 65000.0
    assert res["total_verified_income"] == 390000.0
    assert res["threshold_passed"] is True
    assert res["source_breakdown"] == {"salary": 30000.0, "freelance": 25000.0, "business": 10000.0}
    assert len(res["excluded_duplicates"]) == 1
    assert len(res["excluded_transfers"]) == 1
    assert len(res["invoice_matches"]) == 6
    assert res["consistency_score"] == 100.0
