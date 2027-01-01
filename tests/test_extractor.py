from __future__ import annotations

import pymupdf

from backend.services.extractor import extract_document_transactions


def _build_hdfc_style_statement_pdf() -> bytes:
    """Build a realistic multi-line column-aligned HDFC Bank statement PDF matching DD/MM/YY layout."""
    doc = pymupdf.open()
    page = doc.new_page(width=595, height=842)

    page.insert_text((36, 48), "HDFC BANK LTD.", fontsize=14, fontname="helv")
    page.insert_text((300, 62), "Account No : 50100492183746", fontsize=9, fontname="cour")

    # Header row matching real HDFC x-positions
    page.insert_text((36, 100), "DATE", fontsize=7.5, fontname="helv")
    page.insert_text((88, 100), "NARRATION", fontsize=7.5, fontname="helv")
    page.insert_text((285, 100), "CHQ./REF.NO.", fontsize=7.5, fontname="helv")
    page.insert_text((362, 100), "VALUE DT", fontsize=7.5, fontname="helv")
    page.insert_text((415, 92), "WITHDRAWAL", fontsize=7.2, fontname="helv")
    page.insert_text((430, 102), "AMT.", fontsize=7.2, fontname="helv")
    page.insert_text((482, 92), "DEPOSIT", fontsize=7.2, fontname="helv")
    page.insert_text((490, 102), "AMT.", fontsize=7.2, fontname="helv")
    page.insert_text((528, 92), "CLOSING", fontsize=7.2, fontname="helv")
    page.insert_text((528, 102), "BALANCE", fontsize=7.2, fontname="helv")

    y = 122
    entries = [
        ("01/09/26", ["B/F ... OPENING BALANCE"], "", "01/09/26", "", "", "142500.00"),
        ("02/09/26", ["NEFT CR-HDFC0000240-APEX MERIDIAN", "PVT LTD-SALARY AUG 2026-HDFCN262451029"], "HDFCN262451029", "02/09/26", "", "53700.00", "196200.00"),
        ("03/09/26", ["UPI-RAJESH VERMA-RENT SEP 2026"], "00004247182930", "03/09/26", "18000.00", "", "178200.00"),
        ("21/09/26", ["IMPS-626419283710-STUDIO PIXEL-INV 041"], "IMPS2609219182", "21/09/26", "", "5000.00", "183200.00"),
        ("30/09/26", ["CREDIT INTEREST CAPITALISED"], "INT2609300012", "30/09/26", "", "1275.00", "184475.00"),
        ("01/10/26", ["NEFT CR-APEX MERIDIAN-SALARY SEP 2026"], "HDFCN262741088", "01/10/26", "", "53700.00", "238175.00"),
        ("20/10/26", ["UPI-AMAZON REFUND-ORDER 408-192"], "00004294182736", "20/10/26", "", "2000.00", "240175.00"),
        ("02/11/26", ["NEFT CR-APEX MERIDIAN-SALARY OCT 2026"], "HDFCN263061015", "02/11/26", "", "53700.00", "293875.00"),
        ("19/11/26", ["IMPS-APEX MERIDIAN-REIMBURSEMENT TRAVEL"], "IMPS2611199182", "19/11/26", "", "4000.00", "297875.00"),
    ]
    for date_s, desc_lines, ref_s, vdt, wd, dp, bal in entries:
        page.insert_text((36, y), date_s, fontsize=7.5, fontname="cour")
        page.insert_text((88, y), desc_lines[0], fontsize=7.0, fontname="cour")
        if ref_s:
            page.insert_text((285, y), ref_s, fontsize=7.0, fontname="cour")
        page.insert_text((362, y), vdt, fontsize=7.5, fontname="cour")
        if wd:
            page.insert_text((420, y), wd, fontsize=7.5, fontname="cour")
        if dp:
            page.insert_text((480, y), dp, fontsize=7.5, fontname="cour")
        page.insert_text((528, y), bal, fontsize=7.5, fontname="cour")
        for extra in desc_lines[1:]:
            y += 10
            page.insert_text((88, y), extra, fontsize=7.0, fontname="cour")
        y += 16

    page.insert_text((36, y + 12), "STATEMENT SUMMARY :- Opening Balance  142500.00", fontsize=7.5, fontname="cour")

    data = doc.tobytes()
    doc.close()
    return data


def test_columnar_hdfc_statement_extracts_exact_income_and_filters_refunds() -> None:
    pdf_bytes = _build_hdfc_style_statement_pdf()
    res = extract_document_transactions(
        file_bytes=pdf_bytes,
        filename="hdfc_real_style.pdf",
        doc_type="bank_statement",
        enable_paddle_ocr=False,
    )

    assert res.account_number_masked == "XXXX-3746"
    # 8 actual transactions (Opening Balance and Statement Summary MUST be skipped)
    assert len(res.rows) == 8

    salaries = [r for r in res.rows if r["category"] == "salary" and r["direction"] == "credit"]
    assert len(salaries) == 3
    assert sum(r["amount"] for r in salaries) == 161100.0

    freelance = [r for r in res.rows if r["category"] == "freelance" and r["direction"] == "credit"]
    assert len(freelance) == 1
    assert freelance[0]["amount"] == 5000.0

    # Rent debit, Amazon refund, credit interest, and travel reimbursement MUST NOT be counted as salary/freelance
    debits = [r for r in res.rows if r["direction"] == "debit"]
    assert len(debits) == 1
    assert debits[0]["amount"] == 18000.0
    assert debits[0]["category"] == "personal_expense"

    others = [r for r in res.rows if r["category"] == "other" and r["direction"] == "credit"]
    assert sorted(r["amount"] for r in others) == [1275.0, 2000.0, 4000.0]


def test_salary_slip_with_words_line_extracts_net_salary_payable() -> None:
    doc = pymupdf.open()
    page = doc.new_page()
    lines = [
        "Apex Meridian Technologies Pvt. Ltd.",
        "PAYSLIP",
        "November 2026",
        "Pay Period: 01 Nov - 30 Nov 2026",
        "Account Number: XXXX XXXX 4921",
        "Total Earnings (Gross) 60,000.00",
        "Net Salary Payable",
        "Rupees Fifty-Three Thousand Seven Hundred Only",
        "INR 53,700.00",
    ]
    y = 60
    for ln in lines:
        page.insert_text((40, y), ln, fontsize=10)
        y += 18
    pdf_bytes = doc.tobytes()
    doc.close()

    res = extract_document_transactions(
        file_bytes=pdf_bytes,
        filename="Sample Salary1.pdf",
        doc_type="salary_slip",
        enable_paddle_ocr=False,
    )
    assert len(res.rows) == 1
    assert res.rows[0]["amount"] == 53700.0
    assert res.rows[0]["tx_date"] == "2026-11-30"
    assert res.rows[0]["category"] == "salary"
    assert res.rows[0]["account_number_masked"] == "XXXX-4921"
