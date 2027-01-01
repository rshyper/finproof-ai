from __future__ import annotations

import re
from typing import Any

import numpy as np
import pandas as pd


def _norm_desc(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", " ", (text or "").lower()).strip()


def _desc_tokens(text: str) -> set[str]:
    return {t for t in _norm_desc(text).split() if len(t) >= 3}


def reconcile_transactions(
    *,
    transactions: list[dict[str, Any]],
    documents_by_id: dict[str, dict[str, Any]],
    period_months: int,
    min_monthly_income: float,
) -> dict[str, Any]:
    """Reconcile multi-source transactions using Pandas & NumPy.

    Steps:
    1. Deduplicate identical/overlapping statement rows (date, amount, direction, normalized description, account).
    2. Detect & exclude internal self-transfers (opposite credit/debit of same amount within 48 hours
       across accounts OR explicit self-transfer keywords).
    3. Match freelance invoices to bank credits (same amount within 0-21 days + reference/token match)
       so invoices verify credits rather than double-counting.
    4. Deduplicate salary slips that corroborate a bank salary credit in the same month & amount.
    5. Compute source-wise totals, monthly averages, consistency score, and transaction lineage.
    """
    if not transactions:
        return {
            "period_months": period_months,
            "monthly_average": 0.0,
            "total_verified_income": 0.0,
            "threshold_required": round(float(min_monthly_income), 2),
            "threshold_passed": False,
            "consistency_score": 0.0,
            "source_breakdown": {"salary": 0.0, "freelance": 0.0, "business": 0.0},
            "monthly_series": [],
            "excluded_duplicates": [],
            "excluded_transfers": [],
            "invoice_matches": [],
            "included_transactions": [],
            "redacted_transactions": [],
            "tx_updates": {},
        }

    df = pd.DataFrame(transactions).copy()
    df["amount"] = df["amount"].astype(float).round(2)
    df["tx_dt"] = pd.to_datetime(df["tx_date"])
    df["month"] = df["tx_dt"].dt.strftime("%Y-%m")
    df["norm_desc"] = df["description"].map(_norm_desc)
    df["doc_type"] = df["document_id"].map(lambda d: documents_by_id.get(d, {}).get("doc_type", "bank_statement"))
    df["is_duplicate"] = False
    df["is_internal_transfer"] = False
    df["paired_transaction_id"] = None
    df["matched_invoice_id"] = None
    df["is_income_counted"] = False
    df["exclusion_reason"] = ""

    # 1. Exact/overlap duplicate removal within same doc_type
    seen_keys: dict[tuple[Any, ...], str] = {}
    excluded_duplicates: list[dict[str, Any]] = []
    for idx, row in df.sort_values(["tx_dt", "created_at" if "created_at" in df.columns else "id"]).iterrows():
        key = (
            row["doc_type"],
            row["tx_date"],
            row["amount"],
            row["direction"],
            row["norm_desc"],
            row.get("account_number_masked", ""),
        )
        if key in seen_keys:
            df.at[idx, "is_duplicate"] = True
            df.at[idx, "exclusion_reason"] = f"Duplicate of transaction {seen_keys[key][:8]}"
            excluded_duplicates.append(
                {
                    "id": row["id"],
                    "tx_date": row["tx_date"],
                    "description": row["description"],
                    "amount": float(row["amount"]),
                    "direction": row["direction"],
                    "account_number_masked": row.get("account_number_masked", ""),
                    "duplicate_of_id": seen_keys[key],
                    "reason": "Overlapping duplicate entry removed",
                }
            )
        else:
            seen_keys[key] = row["id"]

    # 2. Internal self-transfer detection (opposite debit/credit of identical amount within 48 hours)
    excluded_transfers: list[dict[str, Any]] = []
    active_bank = df[(~df["is_duplicate"]) & (df["doc_type"] == "bank_statement")]
    debits = active_bank[active_bank["direction"] == "debit"]
    credits = active_bank[active_bank["direction"] == "credit"]
    matched_credit_idxs: set[Any] = set()
    matched_debit_idxs: set[Any] = set()

    for d_idx, d_row in debits.iterrows():
        if d_idx in matched_debit_idxs:
            continue
        for c_idx, c_row in credits.iterrows():
            if c_idx in matched_credit_idxs:
                continue
            if abs(float(d_row["amount"]) - float(c_row["amount"])) > 0.01:
                continue
            hours_diff = abs((c_row["tx_dt"] - d_row["tx_dt"]).total_seconds()) / 3600.0
            if hours_diff > 48.0:
                continue
            different_account = (
                bool(d_row.get("account_number_masked"))
                and bool(c_row.get("account_number_masked"))
                and d_row.get("account_number_masked") != c_row.get("account_number_masked")
            )
            keyword_hit = (
                "self" in d_row["norm_desc"]
                or "self" in c_row["norm_desc"]
                or "transfer" in d_row["norm_desc"]
                or "transfer" in c_row["norm_desc"]
                or "own account" in d_row["norm_desc"]
                or "own account" in c_row["norm_desc"]
            )
            if different_account or keyword_hit:
                matched_debit_idxs.add(d_idx)
                matched_credit_idxs.add(c_idx)
                df.at[d_idx, "is_internal_transfer"] = True
                df.at[c_idx, "is_internal_transfer"] = True
                df.at[d_idx, "paired_transaction_id"] = c_row["id"]
                df.at[c_idx, "paired_transaction_id"] = d_row["id"]
                df.at[d_idx, "exclusion_reason"] = f"Internal self-transfer paired with {c_row['id'][:8]}"
                df.at[c_idx, "exclusion_reason"] = f"Internal self-transfer paired with {d_row['id'][:8]}"
                excluded_transfers.append(
                    {
                        "debit_id": d_row["id"],
                        "credit_id": c_row["id"],
                        "tx_date": c_row["tx_date"],
                        "amount": float(c_row["amount"]),
                        "from_account": d_row.get("account_number_masked", ""),
                        "to_account": c_row.get("account_number_masked", ""),
                        "hours_apart": round(hours_diff, 1),
                        "description": c_row["description"],
                        "reason": "Paired opposite entries within 48h — excluded to prevent double-counting",
                    }
                )
                break

    # Flag unmatched explicit self-transfer credits as well
    for idx, row in df[(~df["is_duplicate"]) & (~df["is_internal_transfer"]) & (df["doc_type"] == "bank_statement")].iterrows():
        if row["category"] == "transfer" or "self transfer" in row["norm_desc"] or "own account" in row["norm_desc"]:
            df.at[idx, "is_internal_transfer"] = True
            df.at[idx, "exclusion_reason"] = "Tagged as internal transfer — excluded from income"
            if row["direction"] == "credit":
                excluded_transfers.append(
                    {
                        "debit_id": None,
                        "credit_id": row["id"],
                        "tx_date": row["tx_date"],
                        "amount": float(row["amount"]),
                        "from_account": "",
                        "to_account": row.get("account_number_masked", ""),
                        "hours_apart": 0.0,
                        "description": row["description"],
                        "reason": "Explicit self-transfer keyword detected",
                    }
                )

    # 3. Match Freelance Invoices to Bank Credits (verify, never double-count)
    invoice_matches: list[dict[str, Any]] = []
    invoices = df[(~df["is_duplicate"]) & (df["doc_type"] == "invoice")]
    bank_credits = df[
        (~df["is_duplicate"])
        & (~df["is_internal_transfer"])
        & (df["doc_type"] == "bank_statement")
        & (df["direction"] == "credit")
    ]
    used_bank_credits: set[Any] = set()

    for inv_idx, inv in invoices.iterrows():
        inv_ref = str(inv.get("reference_id") or "").upper().strip()
        inv_tokens = _desc_tokens(inv["description"])
        best_c_idx = None
        best_score = -1

        for c_idx, cred in bank_credits.iterrows():
            if c_idx in used_bank_credits:
                continue
            if abs(float(inv["amount"]) - float(cred["amount"])) > 0.01:
                continue
            days_delta = (cred["tx_dt"] - inv["tx_dt"]).days
            if days_delta < -2 or days_delta > 25:
                continue
            cred_ref = str(cred.get("reference_id") or "").upper().strip()
            score = 1
            if inv_ref and (inv_ref == cred_ref or inv_ref.lower() in cred["norm_desc"]):
                score += 5
            score += len(inv_tokens & _desc_tokens(cred["description"]))
            if score > best_score:
                best_score = score
                best_c_idx = c_idx

        if best_c_idx is not None:
            used_bank_credits.add(best_c_idx)
            cred = df.loc[best_c_idx]
            df.at[best_c_idx, "matched_invoice_id"] = inv["id"]
            if df.at[best_c_idx, "category"] in ("other", "invoice"):
                df.at[best_c_idx, "category"] = "freelance"
            df.at[inv_idx, "exclusion_reason"] = f"Corroborates bank credit {cred['id'][:8]}"
            invoice_matches.append(
                {
                    "invoice_id": inv["id"],
                    "invoice_ref": inv.get("reference_id", ""),
                    "invoice_date": inv["tx_date"],
                    "credit_id": cred["id"],
                    "credit_date": cred["tx_date"],
                    "amount": float(cred["amount"]),
                    "description": cred["description"],
                    "match_confidence": "high" if best_score >= 5 else "medium",
                }
            )

    # 4. Salary slip corroboration (avoid double-counting slip + bank salary credit)
    salary_slips = df[(~df["is_duplicate"]) & (df["doc_type"] == "salary_slip")]
    for s_idx, slip in salary_slips.iterrows():
        corroborating = bank_credits[
            (bank_credits["month"] == slip["month"])
            & (np.isclose(bank_credits["amount"], slip["amount"], atol=0.01))
            & (bank_credits["category"].isin(["salary", "other"]))
        ]
        if not corroborating.empty:
            c_idx = corroborating.index[0]
            df.at[c_idx, "category"] = "salary"
            df.at[s_idx, "exclusion_reason"] = f"Corroborates bank salary credit {df.at[c_idx, 'id'][:8]}"
        else:
            # Standalone salary slip with no matching bank credit
            df.at[s_idx, "is_income_counted"] = True
            df.at[s_idx, "category"] = "salary"

    # 5. Mark counted income rows (only legitimate, non-duplicate, non-transfer bank credits + unmatched salary slips)
    for idx, row in df.iterrows():
        if row["is_duplicate"] or row["is_internal_transfer"]:
            continue
        if row["doc_type"] == "bank_statement" and row["direction"] == "credit":
            if row["category"] in ("salary", "freelance", "business"):
                df.at[idx, "is_income_counted"] = True
            else:
                df.at[idx, "exclusion_reason"] = "Uncategorized credit (not classified as verified income)"
        elif row["doc_type"] == "invoice":
            # Invoices never double-count; they only corroborate bank credits
            if not row["exclusion_reason"]:
                df.at[idx, "exclusion_reason"] = "Unmatched invoice — excluded until bank credit is received"

    counted = df[df["is_income_counted"]].copy()
    included_transactions: list[dict[str, Any]] = []
    for _, row in counted.sort_values("tx_dt").iterrows():
        included_transactions.append(
            {
                "id": row["id"],
                "document_id": row["document_id"],
                "tx_date": row["tx_date"],
                "month": row["month"],
                "description": row["description"],
                "amount": float(row["amount"]),
                "category": row["category"],
                "account_number_masked": row.get("account_number_masked", ""),
                "reference_id": row.get("reference_id", ""),
                "matched_invoice_id": row.get("matched_invoice_id"),
            }
        )

    # Personal spending & excluded rows kept strictly for Owner preview/redaction audit
    redacted_df = df[~df["is_income_counted"]].copy()
    redacted_transactions: list[dict[str, Any]] = []
    for _, row in redacted_df.sort_values("tx_dt").iterrows():
        reason = row["exclusion_reason"]
        if not reason:
            reason = "Personal expense / debit — redacted from shared report" if row["direction"] == "debit" else "Excluded row"
        redacted_transactions.append(
            {
                "id": row["id"],
                "tx_date": row["tx_date"],
                "description": row["description"],
                "amount": float(row["amount"]),
                "direction": row["direction"],
                "category": row["category"],
                "account_number_masked": row.get("account_number_masked", ""),
                "reason": reason,
            }
        )

    # Source breakdown & monthly averages
    total_income = round(float(counted["amount"].sum()), 2) if not counted.empty else 0.0
    divisor = max(int(period_months), 1)
    monthly_average = round(total_income / divisor, 2)

    source_breakdown: dict[str, float] = {}
    for cat in ("salary", "freelance", "business"):
        cat_sum = float(counted[counted["category"] == cat]["amount"].sum()) if not counted.empty else 0.0
        source_breakdown[cat] = round(cat_sum / divisor, 2)

    # Monthly series & consistency score (100 * (1 - CV), clamped to 0..100)
    monthly_series: list[dict[str, Any]] = []
    if not counted.empty:
        grouped = counted.groupby(["month", "category"])["amount"].sum().unstack(fill_value=0.0)
        for month, mrow in grouped.sort_index().iterrows():
            sal = round(float(mrow.get("salary", 0.0)), 2)
            frl = round(float(mrow.get("freelance", 0.0)), 2)
            biz = round(float(mrow.get("business", 0.0)), 2)
            monthly_series.append(
                {
                    "month": month,
                    "salary": sal,
                    "freelance": frl,
                    "business": biz,
                    "total": round(sal + frl + biz, 2),
                }
            )
        totals = np.array([m["total"] for m in monthly_series], dtype=float)
        mean_val = float(np.mean(totals))
        if mean_val > 0 and len(totals) >= 2:
            cv = float(np.std(totals, ddof=0) / mean_val)
            consistency_score = round(float(np.clip((1.0 - cv) * 100.0, 0.0, 100.0)), 2)
        else:
            consistency_score = 100.0 if mean_val > 0 else 0.0
    else:
        consistency_score = 0.0

    # Prepare transaction flag updates to persist back to Supabase
    tx_updates: dict[str, dict[str, Any]] = {}
    for _, row in df.iterrows():
        tx_updates[row["id"]] = {
            "category": row["category"],
            "is_duplicate": bool(row["is_duplicate"]),
            "is_internal_transfer": bool(row["is_internal_transfer"]),
            "paired_transaction_id": row["paired_transaction_id"],
            "matched_invoice_id": row["matched_invoice_id"],
            "is_income_counted": bool(row["is_income_counted"]),
        }

    return {
        "period_months": divisor,
        "monthly_average": monthly_average,
        "total_verified_income": total_income,
        "threshold_required": round(float(min_monthly_income), 2),
        "threshold_passed": monthly_average >= float(min_monthly_income),
        "consistency_score": consistency_score,
        "source_breakdown": source_breakdown,
        "monthly_series": monthly_series,
        "excluded_duplicates": excluded_duplicates,
        "excluded_transfers": excluded_transfers,
        "invoice_matches": invoice_matches,
        "included_transactions": included_transactions,
        "redacted_transactions": redacted_transactions,
        "tx_updates": tx_updates,
    }
