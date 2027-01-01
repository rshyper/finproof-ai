from __future__ import annotations

import io
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import pymupdf  # PyMuPDF
from PIL import Image

from backend.security import mask_account_number, sha256_hex

# Lazily loaded PaddleOCR instance so digital PDFs run fast on low-RAM environments
_PADDLE_OCR_INSTANCE: Any = None


@dataclass
class ExtractionResult:
    rows: list[dict[str, Any]] = field(default_factory=list)
    method: str = "pymupdf"
    account_number_masked: str = "XXXX-0000"
    raw_text_length: int = 0
    warnings: list[str] = field(default_factory=list)


_DATE_PATTERN = re.compile(r"\b(\d{4}-\d{2}-\d{2}|\d{2}[-/]\d{2}[-/]\d{4}|\d{2}[-/]\d{2}[-/]\d{2})\b")
_DATE_START_PATTERN = re.compile(r"^(\d{4}-\d{2}-\d{2}|\d{2}[-/]\d{2}[-/]\d{4}|\d{2}[-/]\d{2}[-/]\d{2})$")
_ACCOUNT_PATTERN = re.compile(
    r"(?:account(?:\s*(?:no|number|#))?|a/c(?:\s*no)?)\s*[:\-]?\s*([X\d\-\s]{6,22})",
    re.IGNORECASE,
)
_REF_PATTERN = re.compile(
    r"\b((?:INV|TXN|UTR|REF|SAL|PAY|IMPS|HDFCN|ACH|POS|ATM|INT|BP)[A-Z0-9\-]{2,22})\b",
    re.IGNORECASE,
)
_INV_REF_SPACE_PATTERN = re.compile(r"\b(INV[\s\-]?\d{1,6}(?:[\s\-]\d{1,4})?)\b", re.IGNORECASE)
_AMOUNT_PATTERN = re.compile(r"(?:₹|INR|Rs\.?)?\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)", re.IGNORECASE)
_MONEY_STRICT_PATTERN = re.compile(r"^[0-9][0-9,]*\.[0-9]{2}$")

_SALARY_KW = ("salary", "payroll", "net pay", "employer", "stipend", "wages", "sal credit")
_FREELANCE_KW = (
    "freelance", "consulting", "retainer", "client", "upwork", "fiverr",
    "design", "dev project", "invoice", "studio ", "inv ", "inv-",
)
_BUSINESS_KW = ("business", "sales", "merchant", "stripe", "razorpay", "store revenue", "shop", "settlement", "payout")
_TRANSFER_KW = ("self transfer", "own account", "internal transfer", "to self", "from self", "imps self", "neft self")
_NON_INCOME_CREDIT_KW = (
    "refund", "reversal", "reimbursement", "cashback", "credit interest",
    "interest capitalised", "opening balance", "b/f", "chargeback",
)
_PERSONAL_KW = (
    "swiggy", "zomato", "amazon", "flipkart", "myntra", "uber", "ola", "netflix",
    "spotify", "grocery", "bigbasket", "blinkit", "dining", "coffee", "starbucks",
    "movie", "shopping", "mall", "fuel", "petrol", "rent", "electricity", "recharge",
    "dmart", "broadband", "pharmacy", "medical", "bookmyshow", "zerodha", "sip ",
)


def _normalize_date(raw: str) -> str | None:
    raw = raw.strip()
    for fmt in ("%Y-%m-%d", "%d-%m-%Y", "%d/%m/%Y", "%d/%m/%y", "%d-%m-%y"):
        try:
            return datetime.strptime(raw, fmt).strftime("%Y-%m-%d")
        except ValueError:
            continue
    return None


def _to_float(raw: str) -> float:
    return round(float(raw.replace(",", "").strip()), 2)


def _classify_category(description: str, direction: str, doc_type: str) -> str:
    low = description.lower()
    if doc_type == "invoice":
        return "invoice"
    if any(k in low for k in _TRANSFER_KW):
        return "transfer"
    if direction == "debit":
        return "personal_expense"
    if any(k in low for k in _NON_INCOME_CREDIT_KW):
        return "other"
    if doc_type == "salary_slip" or any(k in low for k in _SALARY_KW):
        return "salary"
    if any(k in low for k in _FREELANCE_KW):
        return "freelance"
    if any(k in low for k in _BUSINESS_KW):
        return "business"
    return "other"


def _extract_account_mask(text: str, fallback: str = "") -> str:
    if fallback and fallback != "XXXX-0000":
        return mask_account_number(fallback)
    match = _ACCOUNT_PATTERN.search(text)
    if match:
        return mask_account_number(match.group(1))
    return "XXXX-0000"


def _extract_reference(text: str) -> str:
    inv_m = _INV_REF_SPACE_PATTERN.search(text)
    if inv_m:
        return re.sub(r"\s+", "-", inv_m.group(1).upper())
    ref_m = _REF_PATTERN.search(text)
    return ref_m.group(1).upper() if ref_m else ""


def _get_paddle_ocr():
    global _PADDLE_OCR_INSTANCE
    if _PADDLE_OCR_INSTANCE is None:
        from paddleocr import PaddleOCR  # type: ignore

        _PADDLE_OCR_INSTANCE = PaddleOCR(use_angle_cls=True, lang="en", show_log=False)
    return _PADDLE_OCR_INSTANCE


def _ocr_image_bytes(img_bytes: bytes) -> str:
    """Run PaddleOCR on PNG/JPEG bytes and return extracted lines."""
    import numpy as np

    ocr = _get_paddle_ocr()
    img = Image.open(io.BytesIO(img_bytes)).convert("RGB")
    arr = np.array(img)
    result = ocr.ocr(arr, cls=True)
    lines: list[str] = []
    if result:
        for page in result:
            if not page:
                continue
            for item in page:
                if item and len(item) >= 2 and isinstance(item[1], (list, tuple)):
                    lines.append(str(item[1][0]))
    return "\n".join(lines)


def _group_words_into_lines(words: list[tuple[Any, ...]], y_tol: float = 3.5) -> list[list[tuple[Any, ...]]]:
    """Group PyMuPDF word tuples `(x0, y0, x1, y1, text, ...)` into visual rows sorted top-to-bottom."""
    if not words:
        return []
    sorted_words = sorted(words, key=lambda w: (round(float(w[1]), 1), float(w[0])))
    lines: list[list[tuple[Any, ...]]] = []
    for w in sorted_words:
        y_center = (float(w[1]) + float(w[3])) / 2.0
        if lines:
            prev_y = sum((float(pw[1]) + float(pw[3])) / 2.0 for pw in lines[-1]) / len(lines[-1])
            if abs(y_center - prev_y) <= y_tol:
                lines[-1].append(w)
                continue
        lines.append([w])
    for line in lines:
        line.sort(key=lambda w: float(w[0]))
    return lines


def _extract_columnar_statement_rows(file_bytes: bytes, doc_type: str, account_masked: str) -> list[dict[str, Any]]:
    """Parse multi-line, column-aligned bank statements (HDFC, ICICI, Axis, SBI, Kotak style).

    Detects Withdrawal / Deposit / Closing Balance column x-coordinates from the header row
    and verifies credit vs debit direction using the running closing balance delta when available.
    """
    if doc_type != "bank_statement":
        return []

    try:
        doc = pymupdf.open(stream=file_bytes, filetype="pdf")
    except Exception as exc:
        raise ValueError(f"Uploaded file is not a valid readable PDF: {exc}") from exc
    try:
        rows: list[dict[str, Any]] = []
        col_bounds: dict[str, float] | None = None
        prev_balance: float | None = None
        current: dict[str, Any] | None = None
        stop_all = False

        def flush_current() -> None:
            nonlocal current, prev_balance
            if not current:
                return
            desc = re.sub(r"\s+", " ", " ".join(current["desc_parts"])).strip(" |-:,.")
            low_desc = desc.lower()

            # Opening balance sets baseline closing balance and is never a transaction
            if "opening balance" in low_desc or low_desc.startswith("b/f"):
                if current["balance"] is not None:
                    prev_balance = current["balance"]
                current = None
                return

            wd = current["withdrawal"]
            dp = current["deposit"]
            bal = current["balance"]

            direction: str | None = None
            amount: float | None = None

            if bal is not None and prev_balance is not None:
                delta = round(bal - prev_balance, 2)
                if abs(delta) > 0.009:
                    direction = "credit" if delta > 0 else "debit"
                    amount = abs(delta)
            if amount is None:
                if dp is not None and wd is None:
                    direction, amount = "credit", dp
                elif wd is not None and dp is None:
                    direction, amount = "debit", wd
                elif dp is not None and wd is not None:
                    # Pick whichever is non-zero
                    if dp > 0 and wd == 0:
                        direction, amount = "credit", dp
                    elif wd > 0 and dp == 0:
                        direction, amount = "debit", wd

            if bal is not None:
                prev_balance = bal

            if amount and amount > 0 and direction:
                ref = current["ref"] or _extract_reference(desc)
                rows.append(
                    {
                        "tx_date": current["tx_date"],
                        "description": desc or "Transaction",
                        "amount": round(float(amount), 2),
                        "direction": direction,
                        "category": _classify_category(desc, direction, doc_type),
                        "account_number_masked": account_masked,
                        "reference_id": ref,
                    }
                )
            current = None

        for page in doc:
            if stop_all:
                break
            words = page.get_text("words") or []
            lines = _group_words_into_lines(words)

            in_table = False
            # Scan lines on this page
            for line in lines:
                line_text = " ".join(str(w[4]) for w in line).strip()
                upper_line = line_text.upper()

                # Stop parsing at statement summary / footer
                if (
                    "STATEMENT SUMMARY" in upper_line
                    or "END OF STATEMENT" in upper_line
                    or upper_line.startswith("NOTE: THIS IS A COMPUTER")
                    or (upper_line.startswith("HDFC BANK LTD") and "PAGE " in upper_line)
                    or (re.search(r"\bPAGE\s+\d+\s+OF\s+\d+\b", upper_line) and not _DATE_START_PATTERN.match(str(line[0][4])))
                ):
                    flush_current()
                    if "STATEMENT SUMMARY" in upper_line or "END OF STATEMENT" in upper_line:
                        stop_all = True
                        break
                    in_table = False
                    continue

                # Skip horizontal divider lines made of dashes/equals
                if set(line_text.replace(" ", "")) <= {"-", "=", "_"}:
                    continue

                # Detect column header row
                has_date = any(str(w[4]).upper().startswith("DATE") for w in line)
                has_desc = any(k in upper_line for k in ("NARRATION", "DESCRIPTION", "PARTICULARS"))
                has_wd_or_bal = any(k in upper_line for k in ("WITHDRAWAL", "DEBIT", "DEPOSIT", "CREDIT", "BALANCE", "AMT"))
                if has_date and has_desc:
                    prev_bounds = col_bounds or {}
                    wd_x = prev_bounds.get("wd_x")
                    dp_x = prev_bounds.get("dp_x")
                    bal_x = prev_bounds.get("bal_x")
                    ref_x = prev_bounds.get("ref_x")
                    val_x = prev_bounds.get("val_x")
                    for w in line:
                        tok = str(w[4]).upper()
                        cx = (float(w[0]) + float(w[2])) / 2.0
                        if tok.startswith(("WITHDRAW", "DEBIT", "DR")):
                            wd_x = float(w[0])
                        elif tok.startswith(("DEPOSIT", "CREDIT", "CR")):
                            dp_x = float(w[0])
                        elif tok.startswith(("CLOSING", "BALANCE", "BAL")):
                            if bal_x is None or tok.startswith("BAL"):
                                bal_x = float(w[0])
                        elif "CHQ" in tok or "REF" in tok:
                            ref_x = float(w[0])
                        elif tok == "VALUE":
                            val_x = float(w[0])
                        elif has_wd_or_bal and tok == "AMT." and wd_x is not None and dp_x is None:
                            dp_x = cx
                    if wd_x is not None or dp_x is not None or bal_x is not None:
                        col_bounds = {
                            "ref_x": ref_x if ref_x is not None else 280.0,
                            "val_x": val_x if val_x is not None else 360.0,
                            "wd_x": wd_x if wd_x is not None else 420.0,
                            "dp_x": dp_x if dp_x is not None else 480.0,
                            "bal_x": bal_x if bal_x is not None else 530.0,
                        }
                    in_table = True
                    continue

                if not in_table or col_bounds is None:
                    # Handle continuation pages where header text might sit slightly split across 2 lines
                    if any(k in upper_line for k in ("WITHDRAWAL", "DEPOSIT", "CLOSING BALANCE")):
                        for w in line:
                            tok = str(w[4]).upper()
                            if tok.startswith(("WITHDRAW", "DEBIT")):
                                col_bounds = col_bounds or {}
                                col_bounds["wd_x"] = float(w[0])
                            elif tok.startswith(("DEPOSIT", "CREDIT")):
                                col_bounds = col_bounds or {}
                                col_bounds["dp_x"] = float(w[0])
                            elif tok.startswith("CLOSING"):
                                col_bounds = col_bounds or {}
                                col_bounds["bal_x"] = float(w[0])
                    continue

                # Ignore wrapped header continuation words right beneath header row (e.g. "AMT. AMT. BALANCE")
                if all(str(w[4]).upper().strip(".") in ("AMT", "BALANCE", "DT", "NO", "CLOSING", "WITHDRAWAL", "DEPOSIT", "VALUE") for w in line):
                    continue

                # Check if this visual line starts a new transaction (first word is a date in left column)
                first_w = line[0]
                first_text = str(first_w[4]).strip()
                is_new_tx = float(first_w[0]) < 95.0 and bool(_DATE_START_PATTERN.match(first_text))

                if is_new_tx:
                    tx_date = _normalize_date(first_text)
                    if not tx_date:
                        continue
                    flush_current()
                    current = {
                        "tx_date": tx_date,
                        "desc_parts": [],
                        "ref": "",
                        "withdrawal": None,
                        "deposit": None,
                        "balance": None,
                    }
                    content_words = line[1:]
                elif current is not None:
                    # Wrapped narration / ref line belonging to the current transaction
                    content_words = line
                else:
                    continue

                wd_x = col_bounds.get("wd_x", 420.0)
                dp_x = col_bounds.get("dp_x", 480.0)
                bal_x = col_bounds.get("bal_x", 530.0)
                ref_x = col_bounds.get("ref_x", 280.0)
                val_x = col_bounds.get("val_x", 360.0)

                # Compute column midpoints from right-edge/left-edge x positions
                wd_dp_split = (wd_x + dp_x) / 2.0
                dp_bal_split = (dp_x + bal_x) / 2.0

                for w in content_words:
                    wx0 = float(w[0])
                    wx1 = float(w[2])
                    w_center = (wx0 + wx1) / 2.0
                    token = str(w[4]).strip()
                    if not token:
                        continue

                    if _MONEY_STRICT_PATTERN.match(token) and wx0 >= (wd_x - 28.0):
                        val = _to_float(token)
                        if w_center >= dp_bal_split:
                            current["balance"] = val
                        elif w_center >= wd_dp_split:
                            current["deposit"] = val
                        else:
                            current["withdrawal"] = val
                    elif is_new_tx and wx0 >= val_x - 10.0 and _DATE_START_PATTERN.match(token):
                        # Value date column — skip
                        continue
                    elif wx0 >= ref_x - 12.0 and wx0 < val_x + 12.0 and not _DATE_START_PATTERN.match(token):
                        if not current["ref"]:
                            current["ref"] = token.upper()
                    else:
                        current["desc_parts"].append(token)

        flush_current()
        return rows
    finally:
        doc.close()


def _extract_text_hybrid(file_bytes: bytes, filename: str, enable_paddle_ocr: bool) -> tuple[str, str, list[str]]:
    """Extract text via PyMuPDF first; fall back to PaddleOCR for scanned PDFs/images."""
    lower = filename.lower()
    warnings: list[str] = []

    if lower.endswith((".png", ".jpg", ".jpeg")):
        if not enable_paddle_ocr:
            raise RuntimeError("PaddleOCR is disabled on this server; upload a digital PDF or enable ENABLE_PADDLE_OCR=true.")
        try:
            text = _ocr_image_bytes(file_bytes)
            return text, "paddleocr", warnings
        except ImportError as exc:
            raise RuntimeError("PaddleOCR is not installed. Run requirements-ocr.txt setup to process scanned images.") from exc

    try:
        doc = pymupdf.open(stream=file_bytes, filetype="pdf")
    except Exception as exc:
        raise ValueError(f"Uploaded file is not a valid readable PDF: {exc}") from exc
    try:
        digital_chunks = [page.get_text("text") or "" for page in doc]
        digital_text = "\n".join(digital_chunks).strip()
        if len(digital_text) >= 40:
            return digital_text, "pymupdf", warnings

        # Likely scanned PDF -> PaddleOCR fallback
        if not enable_paddle_ocr:
            warnings.append("PDF contains minimal embedded text and PaddleOCR is disabled.")
            return digital_text, "pymupdf", warnings

        try:
            ocr_pages: list[str] = []
            for page in doc:
                pix = page.get_pixmap(dpi=200)
                ocr_pages.append(_ocr_image_bytes(pix.tobytes("png")))
            return "\n".join(ocr_pages).strip(), "paddleocr", warnings
        except ImportError:
            warnings.append("Scanned PDF detected, but PaddleOCR is not installed; returning available PDF text.")
            return digital_text, "pymupdf", warnings
        except Exception as exc:
            warnings.append(f"PaddleOCR fallback failed: {exc}")
            return digital_text, "pymupdf", warnings
    finally:
        doc.close()


def _parse_pipe_or_tab_row(line: str, doc_type: str, account_masked: str) -> dict[str, Any] | None:
    """Parse structured lines like: '2026-07-05 | Salary Credit - Acme | CREDIT | 30000.00 | SAL-2026-07'."""
    parts = [p.strip() for p in line.split("|")]
    if len(parts) < 4:
        return None
    tx_date = _normalize_date(parts[0])
    if not tx_date:
        return None
    description = parts[1]
    dir_token = parts[2].upper()
    if dir_token in ("CR", "CREDIT", "INVOICE", "INCOME", "RECEIVED"):
        direction = "credit"
    elif dir_token in ("DR", "DEBIT", "EXPENSE", "PAID"):
        direction = "debit"
    else:
        return None

    amt_match = _AMOUNT_PATTERN.search(parts[3])
    if not amt_match:
        return None
    amount = _to_float(amt_match.group(1))
    if amount <= 0:
        return None

    ref = parts[4] if len(parts) >= 5 else _extract_reference(description)
    category = _classify_category(description, direction, doc_type)
    return {
        "tx_date": tx_date,
        "description": description,
        "amount": amount,
        "direction": direction,
        "category": category,
        "account_number_masked": account_masked,
        "reference_id": ref,
    }


def _parse_freeform_line(line: str, doc_type: str, account_masked: str) -> dict[str, Any] | None:
    """Fallback parser for typical single-line bank statement text."""
    if any(k in line.upper() for k in ("OPENING BALANCE", "STATEMENT SUMMARY", "GENERATED ON", "FROM :", "B/F")):
        return None
    date_m = _DATE_PATTERN.search(line)
    if not date_m:
        return None
    tx_date = _normalize_date(date_m.group(1))
    if not tx_date:
        return None

    rest = line[date_m.end():].strip(" |-:\t")
    if not rest:
        return None

    low = rest.lower()
    if re.search(r"\b(dr|debit|withdrawal)\b", low):
        direction = "debit"
    elif re.search(r"\b(cr|credit|deposit)\b", low):
        direction = "credit"
    else:
        direction = "debit" if any(k in low for k in _PERSONAL_KW) else "credit"

    money_vals = [_to_float(m.group(0)) for m in re.finditer(r"[0-9][0-9,]*\.[0-9]{2}", rest)]
    money_vals = [a for a in money_vals if a > 0]
    if not money_vals:
        return None
    # When both amount and closing balance exist on one line, take the second-to-last value
    amount = money_vals[-2] if len(money_vals) >= 2 else money_vals[0]

    ref = _extract_reference(rest)
    description = re.sub(r"(?:₹|INR|Rs\.?)?\s*[0-9][0-9,]*\.[0-9]{2}", "", rest, flags=re.IGNORECASE)
    description = re.sub(r"\b\d{2}[-/]\d{2}[-/]\d{2,4}\b", "", description)
    description = re.sub(r"\b(CR|DR|CREDIT|DEBIT)\b", "", description, flags=re.IGNORECASE)
    description = re.sub(r"\s{2,}", " ", description).strip(" |-:,") or "Transaction"

    category = _classify_category(description, direction, doc_type)
    return {
        "tx_date": tx_date,
        "description": description,
        "amount": amount,
        "direction": direction,
        "category": category,
        "account_number_masked": account_masked,
        "reference_id": ref,
    }


def _parse_month_year_date(text: str) -> str | None:
    """Parse dates like '30 Nov 2026', '14 Aug 2023', or 'November 2026'."""
    m = re.search(
        r"(?:pay\s*period\s*[:\-]?\s*[^\n]*?(\d{1,2}\s+[A-Za-z]{3,9}\s+\d{4}))",
        text,
        re.IGNORECASE,
    )
    if m:
        for fmt in ("%d %b %Y", "%d %B %Y"):
            try:
                return datetime.strptime(m.group(1).strip(), fmt).strftime("%Y-%m-%d")
            except ValueError:
                continue
    m2 = re.search(r"payslip\s*\n?\s*([A-Za-z]{3,9}\s+\d{4})", text, re.IGNORECASE)
    if m2:
        for fmt in ("%B %Y", "%b %Y"):
            try:
                return datetime.strptime(m2.group(1).strip(), fmt).strftime("%Y-%m-01")
            except ValueError:
                continue
    return None


def _parse_salary_slip_summary(text: str, account_masked: str) -> list[dict[str, Any]]:
    """Extract Net Pay entry if a salary slip does not list pipe-delimited ledger rows."""
    net_match = re.search(
        r"(?:net\s*(?:salary\s*payable|pay|salary)|take\s*home)[\s\S]{0,120}?(?:₹|INR|Rs\.?)\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)",
        text,
        re.IGNORECASE,
    )
    if not net_match:
        net_match = re.search(
            r"(?:net\s*(?:salary\s*payable|pay|salary)|take\s*home)\s*[:\-]?\s*([0-9][0-9,]*\.[0-9]{2})",
            text,
            re.IGNORECASE,
        )
    date_match = re.search(
        r"(?:pay\s*date|date|credited\s*on)\s*[:\-]?\s*(\d{4}-\d{2}-\d{2}|\d{2}[-/]\d{2}[-/]\d{2,4})",
        text,
        re.IGNORECASE,
    )
    if not net_match:
        return []
    amount = _to_float(net_match.group(1))
    tx_date = _normalize_date(date_match.group(1)) if date_match else _parse_month_year_date(text)
    # Grab employer name from top line if present
    first_line = next((ln.strip() for ln in text.splitlines() if ln.strip()), "")
    desc = f"Salary Slip — {first_line[:45]}" if first_line and len(first_line) > 3 else "Salary Slip — Net Pay"
    return [
        {
            "tx_date": tx_date or datetime.utcnow().strftime("%Y-%m-01"),
            "description": desc,
            "amount": amount,
            "direction": "credit",
            "category": "salary",
            "account_number_masked": account_masked,
            "reference_id": _extract_reference(text),
        }
    ]


def _parse_invoice_summary(text: str, account_masked: str) -> list[dict[str, Any]]:
    """Extract invoice total if an invoice PDF uses a key-value summary layout."""
    total_match = re.search(
        r"(?:total\s*(?:amount|due)?|invoice\s*total|amount\s*due)\s*[:\-]?\s*(?:₹|INR|Rs\.?)?\s*([0-9][0-9,]*(?:\.[0-9]{1,2})?)",
        text,
        re.IGNORECASE,
    )
    date_match = re.search(
        r"(?:invoice\s*date|issued\s*on|date)\s*[:\-]?\s*(\d{4}-\d{2}-\d{2}|\d{2}[-/]\d{2}[-/]\d{2,4})",
        text,
        re.IGNORECASE,
    )
    if not total_match:
        return []
    amount = _to_float(total_match.group(1))
    tx_date = _normalize_date(date_match.group(1)) if date_match else datetime.utcnow().strftime("%Y-%m-01")
    client_m = re.search(r"(?:bill\s*to|client)\s*[:\-]?\s*([A-Za-z0-9 &\.\-]{3,60})", text, re.IGNORECASE)
    client = client_m.group(1).strip() if client_m else "Freelance Client"
    return [
        {
            "tx_date": tx_date or datetime.utcnow().strftime("%Y-%m-01"),
            "description": f"Invoice — {client}",
            "amount": amount,
            "direction": "credit",
            "category": "invoice",
            "account_number_masked": account_masked,
            "reference_id": _extract_reference(text),
        }
    ]


def extract_document_transactions(
    *,
    file_bytes: bytes,
    filename: str,
    doc_type: str,
    account_number_hint: str = "",
    enable_paddle_ocr: bool = True,
) -> ExtractionResult:
    text, method, warnings = _extract_text_hybrid(file_bytes, filename, enable_paddle_ocr)
    account_masked = _extract_account_mask(text, account_number_hint)

    rows: list[dict[str, Any]] = []

    # 1. Try pipe-delimited structured rows first (clean CSV/ledger PDFs)
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.lower().startswith(("date |", "date,", "---", "===")):
            continue
        parsed = _parse_pipe_or_tab_row(line, doc_type, account_masked)
        if parsed is not None:
            rows.append(parsed)

    # 2. Try column-aware bank statement parser (real HDFC/ICICI/Axis/SBI multi-line PDFs)
    if not rows and doc_type == "bank_statement" and filename.lower().endswith(".pdf") and method == "pymupdf":
        rows = _extract_columnar_statement_rows(file_bytes, doc_type, account_masked)

    # 3. Freeform line fallback
    if not rows:
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line or line.lower().startswith(("date |", "date,", "---", "===")):
                continue
            parsed = _parse_freeform_line(line, doc_type, account_masked)
            if parsed is not None:
                rows.append(parsed)

    # 4. Key-value fallbacks for single-page salary slips and invoices
    if not rows and doc_type == "salary_slip":
        rows = _parse_salary_slip_summary(text, account_masked)
    elif not rows and doc_type == "invoice":
        rows = _parse_invoice_summary(text, account_masked)

    for row in rows:
        row["row_hash"] = sha256_hex(
            f"{row['tx_date']}|{row['amount']:.2f}|{row['direction']}|{row['description'].lower().strip()}|{row['account_number_masked']}|{row['reference_id']}"
        )

    return ExtractionResult(
        rows=rows,
        method=method,
        account_number_masked=account_masked,
        raw_text_length=len(text),
        warnings=warnings,
    )
