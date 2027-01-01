from __future__ import annotations

import re
from typing import Any

import pymupdf  # PyMuPDF


def redact_sensitive_text_in_pdf(pdf_bytes: bytes, sensitive_terms: list[str]) -> bytes:
    """Permanently scrub matching terms and long account numbers from a digital PDF via PyMuPDF."""
    doc = pymupdf.open(stream=pdf_bytes, filetype="pdf")
    try:
        cleaned_terms = [t.strip() for t in sensitive_terms if t and len(t.strip()) >= 3]
        for page in doc:
            # Redact explicit sensitive descriptions/values
            for term in cleaned_terms:
                for rect in page.search_for(term):
                    page.add_redact_annot(rect, text="[REDACTED]", fill=(0.08, 0.09, 0.12), text_color=(1, 1, 1))

            # Redact full account numbers (10-18 consecutive digits)
            page_text = page.get_text("text") or ""
            for match in re.findall(r"\b\d{10,18}\b", page_text):
                masked = f"XXXX-{match[-4:]}"
                for rect in page.search_for(match):
                    page.add_redact_annot(rect, text=masked, fill=(0.08, 0.09, 0.12), text_color=(1, 1, 1))

            page.apply_redactions(images=pymupdf.PDF_REDACT_IMAGE_REMOVE)

        return doc.tobytes(garbage=4, deflate=True, clean=True)
    finally:
        doc.close()


def generate_redacted_verification_pdf(
    *,
    report_payload: dict[str, Any],
    payload_sha256: str,
    signature_ed25519: str,
    redact_descriptions: bool = False,
) -> bytes:
    """Generate a clean, freshly constructed PDF containing ONLY owner-approved data.

    Because this PDF is rendered strictly from the approved, redacted payload,
    zero personal debit rows, hidden text layers, or full account numbers can leak.
    """
    doc = pymupdf.open()
    try:
        margin = 44
        page_w, page_h = 595, 842  # A4 portrait
        page = doc.new_page(width=page_w, height=page_h)
        y = margin

        teal = (0.06, 0.46, 0.43)
        dark = (0.06, 0.09, 0.16)
        muted = (0.39, 0.45, 0.55)
        light_bg = (0.94, 0.98, 0.97)
        border = (0.80, 0.85, 0.90)
        green = (0.09, 0.50, 0.24)
        red = (0.72, 0.11, 0.11)

        def new_page_if_needed(needed: float = 40) -> None:
            nonlocal page, y
            if y + needed > page_h - margin:
                page = doc.new_page(width=page_w, height=page_h)
                y = margin

        # Header banner
        page.draw_rect(pymupdf.Rect(0, 0, page_w, 84), color=None, fill=teal)
        page.insert_text((margin, 36), "FinProof AI — Verified Income Report", fontsize=18, fontname="helv", color=(1, 1, 1))
        page.insert_text(
            (margin, 58),
            "Privacy-Preserving Selective Disclosure  |  Digitally Signed (Ed25519 + SHA-256)",
            fontsize=9.5,
            fontname="helv",
            color=(0.85, 0.97, 0.95),
        )
        y = 104

        # Status card
        passed = bool(report_payload.get("threshold_passed"))
        status_label = "REQUIREMENT MET (PASSED)" if passed else "REQUIREMENT NOT MET"
        status_color = green if passed else red

        page.draw_rect(pymupdf.Rect(margin, y, page_w - margin, y + 82), color=border, fill=light_bg, width=0.8)
        page.insert_text((margin + 14, y + 22), f"Purpose: {report_payload.get('purpose', 'Income Verification')}", fontsize=10.5, fontname="helv", color=dark)
        page.insert_text(
            (margin + 14, y + 40),
            f"Owner: {report_payload.get('owner_name', 'Verified Owner')}  |  Period: {report_payload.get('period_months', 6)} months",
            fontsize=9.5,
            fontname="helv",
            color=muted,
        )
        page.insert_text(
            (margin + 14, y + 62),
            f"Avg Monthly Income: Rs. {float(report_payload.get('monthly_average', 0)):,.2f}  "
            f"(Required: Rs. {float(report_payload.get('threshold_required', 0)):,.2f})",
            fontsize=11.5,
            fontname="helv",
            color=dark,
        )
        page.insert_text((page_w - margin - 165, y + 24), status_label, fontsize=9.5, fontname="helv", color=status_color)
        page.insert_text(
            (page_w - margin - 165, y + 42),
            f"Consistency: {float(report_payload.get('consistency_score', 0)):.1f} / 100",
            fontsize=9,
            fontname="helv",
            color=muted,
        )
        y += 100

        # Source Breakdown
        page.insert_text((margin, y), "Monthly Income Breakdown (Owner-Approved)", fontsize=12, fontname="helv", color=teal)
        y += 10
        page.draw_line((margin, y), (page_w - margin, y), color=teal, width=1.0)
        y += 16
        bd = report_payload.get("source_breakdown", {}) or {}
        for cat, val in bd.items():
            page.insert_text((margin + 8, y), cat.capitalize(), fontsize=10, fontname="helv", color=dark)
            page.insert_text((page_w - margin - 120, y), f"Rs. {float(val):,.2f} / mo", fontsize=10, fontname="helv", color=dark)
            y += 16
        y += 6

        # Redaction & Reconciliation Guarantees
        page.insert_text((margin, y), "Privacy & Reconciliation Guarantees", fontsize=12, fontname="helv", color=teal)
        y += 10
        page.draw_line((margin, y), (page_w - margin, y), color=teal, width=1.0)
        y += 16
        page.insert_text(
            (margin + 8, y),
            f"- Internal self-transfers excluded: {int(report_payload.get('excluded_transfer_count', 0))}   "
            f"- Duplicate rows removed: {int(report_payload.get('excluded_duplicate_count', 0))}   "
            f"- Invoices matched: {int(report_payload.get('corroborated_invoice_count', 0))}",
            fontsize=9,
            fontname="helv",
            color=dark,
        )
        y += 14
        page.insert_text(
            (margin + 8, y),
            f"- Personal/unrelated rows permanently omitted: {int(report_payload.get('redacted_row_count', 0))}   "
            f"- Bank accounts masked as XXXX-1234",
            fontsize=9,
            fontname="helv",
            color=dark,
        )
        y += 22

        # Plain-English AI Summary (dynamic height so long Gemini responses never clip)
        summary = str(report_payload.get("ai_summary", "")).strip()
        if summary:
            est_lines = sum(max(1, (len(p) + 89) // 90) for p in summary.splitlines() or [summary])
            box_h = max(62, est_lines * 13.5 + 16)
            new_page_if_needed(box_h + 36)
            page.insert_text((margin, y), "Explainable Summary", fontsize=12, fontname="helv", color=teal)
            y += 10
            page.draw_line((margin, y), (page_w - margin, y), color=teal, width=1.0)
            y += 10
            box_rect = pymupdf.Rect(margin, y, page_w - margin, y + box_h)
            page.insert_textbox(box_rect, summary, fontsize=9, fontname="helv", color=dark, align=pymupdf.TEXT_ALIGN_LEFT)
            y += box_h + 10

        # Supporting Income Rows
        tx_rows = report_payload.get("supporting_transactions", []) or []
        new_page_if_needed(80)
        page.insert_text((margin, y), "Approved Supporting Income Transactions", fontsize=12, fontname="helv", color=teal)
        y += 10
        page.draw_line((margin, y), (page_w - margin, y), color=teal, width=1.0)
        y += 14

        # Table header
        page.draw_rect(pymupdf.Rect(margin, y - 10, page_w - margin, y + 6), color=None, fill=(0.91, 0.94, 0.96))
        page.insert_text((margin + 4, y + 2), "Date", fontsize=8.5, fontname="helv", color=dark)
        page.insert_text((margin + 72, y + 2), "Category", fontsize=8.5, fontname="helv", color=dark)
        page.insert_text((margin + 132, y + 2), "Account", fontsize=8.5, fontname="helv", color=dark)
        page.insert_text((margin + 200, y + 2), "Description", fontsize=8.5, fontname="helv", color=dark)
        page.insert_text((page_w - margin - 78, y + 2), "Amount (INR)", fontsize=8.5, fontname="helv", color=dark)
        y += 18

        for tx in tx_rows:
            new_page_if_needed(20)
            desc = "[Description redacted by Owner]" if redact_descriptions else str(tx.get("description", ""))[:46]
            page.insert_text((margin + 4, y), str(tx.get("tx_date", "")), fontsize=8, fontname="helv", color=dark)
            page.insert_text((margin + 72, y), str(tx.get("category", "")).capitalize(), fontsize=8, fontname="helv", color=dark)
            page.insert_text((margin + 132, y), str(tx.get("account_number_masked", "XXXX-0000")), fontsize=8, fontname="helv", color=muted)
            page.insert_text((margin + 200, y), desc, fontsize=8, fontname="helv", color=dark)
            page.insert_text((page_w - margin - 78, y), f"{float(tx.get('amount', 0)):,.2f}", fontsize=8, fontname="helv", color=dark)
            page.draw_line((margin, y + 4), (page_w - margin, y + 4), color=(0.90, 0.92, 0.94), width=0.5)
            y += 14

        # Digital Signature Footer Block
        new_page_if_needed(96)
        y += 14
        page.draw_rect(pymupdf.Rect(margin, y, page_w - margin, y + 78), color=teal, fill=light_bg, width=0.9)
        page.insert_text((margin + 10, y + 16), "Cryptographic Integrity & Digital Signature", fontsize=9.5, fontname="helv", color=teal)
        page.insert_text((margin + 10, y + 32), f"SHA-256 Payload Hash: {payload_sha256}", fontsize=7.2, fontname="cour", color=dark)
        page.insert_text((margin + 10, y + 46), f"Ed25519 Signature:    {signature_ed25519[:64]}...", fontsize=7.2, fontname="cour", color=dark)
        page.insert_text(
            (margin + 10, y + 62),
            f"Approved At (UTC): {report_payload.get('approved_at', '')}   |   Expires At (UTC): {report_payload.get('expires_at', '')}",
            fontsize=7.8,
            fontname="helv",
            color=muted,
        )

        # Strip identifying PDF metadata
        doc.set_metadata({"title": "FinProof AI Verified Income Report", "producer": "FinProof AI"})
        return doc.tobytes(garbage=4, deflate=True, clean=True)
    finally:
        doc.close()
