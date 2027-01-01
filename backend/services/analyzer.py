from __future__ import annotations

from typing import Any

import numpy as np
from sklearn.ensemble import IsolationForest


def detect_income_anomalies(included_transactions: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    """Run Scikit-learn IsolationForest on verified income transactions to flag outliers/patterns."""
    if len(included_transactions) < 4:
        return [], {}

    amounts = np.array([[float(t["amount"])] for t in included_transactions], dtype=float)
    # Use a conservative contamination rate so genuine steady salaries aren't falsely flagged
    model = IsolationForest(n_estimators=100, contamination=0.1, random_state=42)
    preds = model.fit_predict(amounts)
    scores = model.decision_function(amounts)

    median_amt = float(np.median(amounts))
    anomalies: list[dict[str, Any]] = []
    tx_flags: dict[str, dict[str, Any]] = {}

    for tx, pred, score in zip(included_transactions, preds, scores):
        is_anom = bool(pred == -1 and abs(float(tx["amount"]) - median_amt) > 0.35 * max(median_amt, 1.0))
        tx_flags[tx["id"]] = {
            "is_anomaly": is_anom,
            "anomaly_score": round(float(score), 4),
        }
        if is_anom:
            anomalies.append(
                {
                    "transaction_id": tx["id"],
                    "tx_date": tx["tx_date"],
                    "description": tx["description"],
                    "amount": float(tx["amount"]),
                    "category": tx["category"],
                    "anomaly_score": round(float(score), 4),
                    "reason": "Amount deviates significantly from typical monthly income entries.",
                }
            )
    return anomalies, tx_flags


def _build_deterministic_summary(result: dict[str, Any]) -> str:
    status_word = "PASSED" if result["threshold_passed"] else "NOT MET"
    bd = result["source_breakdown"]
    parts = [
        f"{cat.capitalize()}: Rs. {amt:,.2f}/mo"
        for cat, amt in bd.items()
        if amt > 0
    ]
    breakdown_str = ", ".join(parts) if parts else "no verified income sources"
    summary = (
        f"Income verification {status_word}. Across {result['period_months']} month(s), "
        f"the reconciled average monthly income is Rs. {result['monthly_average']:,.2f} "
        f"(total Rs. {result['total_verified_income']:,.2f}) against the requested minimum "
        f"of Rs. {result['threshold_required']:,.2f}/month. "
        f"Monthly breakdown: {breakdown_str}. "
        f"Income consistency score is {result['consistency_score']:.1f}/100. "
        f"Reconciliation excluded {len(result['excluded_transfers'])} internal self-transfer(s) "
        f"and {len(result['excluded_duplicates'])} duplicate row(s), and corroborated "
        f"{len(result['invoice_matches'])} freelance invoice(s) against bank credits."
    )
    if result.get("anomalies"):
        summary += f" {len(result['anomalies'])} unusual income entry/entries were flagged for Owner review."
    return summary


def generate_plain_english_summary(
    *,
    result: dict[str, Any],
    gemini_api_key: str,
    gemini_model: str = "gemini-3.5-flash-lite",
    use_gemini: bool = True,
) -> tuple[str, str]:
    """Generate a concise plain-English summary using Gemini API (`google-genai`).

    Falls back to a deterministic template if GEMINI_API_KEY is missing or the API call fails.
    """
    if not use_gemini or not gemini_api_key or gemini_api_key.startswith("your-"):
        return _build_deterministic_summary(result), "deterministic_fallback"

    prompt = (
        "You are FinProof AI's explainable financial verification assistant. "
        "Write a concise, clear, factual plain-English summary (3-4 sentences max) "
        "explaining the income verification result below. Use 'Rs.' or 'INR' formatting. "
        "Do NOT invent any numbers, account numbers, or personal spending details.\n\n"
        f"- Period: {result['period_months']} months\n"
        f"- Required minimum monthly income: Rs. {result['threshold_required']:,.2f}\n"
        f"- Reconciled average monthly income: Rs. {result['monthly_average']:,.2f}\n"
        f"- Total verified income: Rs. {result['total_verified_income']:,.2f}\n"
        f"- Threshold status: {'PASSED' if result['threshold_passed'] else 'NOT MET'}\n"
        f"- Monthly source breakdown: {result['source_breakdown']}\n"
        f"- Income consistency score: {result['consistency_score']:.1f}/100\n"
        f"- Excluded internal self-transfers: {len(result['excluded_transfers'])}\n"
        f"- Excluded duplicate rows: {len(result['excluded_duplicates'])}\n"
        f"- Corroborated invoices: {len(result['invoice_matches'])}\n"
        f"- Flagged anomalies: {len(result.get('anomalies', []))}\n"
    )
    try:
        from google import genai  # type: ignore

        client = genai.Client(api_key=gemini_api_key)
        response = client.models.generate_content(model=gemini_model, contents=prompt)
        text = (response.text or "").strip()
        if text:
            return text, f"gemini:{gemini_model}"
    except Exception:
        pass
    return _build_deterministic_summary(result), "deterministic_fallback"
