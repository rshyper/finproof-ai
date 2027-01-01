"""Generate multiple realistic synthetic PDF scenario packs for testing every FinProof AI condition."""

from __future__ import annotations

from pathlib import Path

import pymupdf  # PyMuPDF

OUT_DIR = Path(__file__).resolve().parents[1] / "demo_data"


def _write_pdf(path: Path, title: str, subtitle: str, lines: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    doc = pymupdf.open()
    page = doc.new_page(width=595, height=842)
    y = 48
    page.insert_text((42, y), title, fontsize=15, fontname="helv", color=(0.06, 0.46, 0.43))
    y += 18
    page.insert_text((42, y), subtitle, fontsize=9.2, fontname="helv", color=(0.35, 0.40, 0.48))
    y += 14
    page.draw_line((42, y), (553, y), color=(0.06, 0.46, 0.43), width=1.0)
    y += 20

    for line in lines:
        if y > 790:
            page = doc.new_page(width=595, height=842)
            y = 48
        page.insert_text((42, y), line, fontsize=8.3, fontname="cour", color=(0.08, 0.11, 0.16))
        y += 14

    doc.save(path)
    doc.close()


def _write_hdfc_columnar_pdf(
    path: Path,
    account_no: str,
    entries: list[tuple[str, list[str], str, str, str, str, str]],
) -> None:
    """Write a realistic multi-line column-aligned HDFC Bank statement PDF (DD/MM/YY)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    doc = pymupdf.open()
    page = doc.new_page(width=595, height=842)

    def draw_header(p) -> float:
        p.insert_text((36, 44), "HDFC BANK LTD.", fontsize=14, fontname="helv", color=(0.06, 0.25, 0.48))
        p.insert_text((305, 58), f"Account No : {account_no}", fontsize=8.8, fontname="cour")
        p.insert_text((412, 88), "WITHDRAWAL", fontsize=7.0, fontname="helv")
        p.insert_text((476, 88), "DEPOSIT", fontsize=7.0, fontname="helv")
        p.insert_text((528, 88), "CLOSING", fontsize=7.0, fontname="helv")
        p.insert_text((36, 98), "DATE", fontsize=7.2, fontname="helv")
        p.insert_text((84, 98), "NARRATION", fontsize=7.2, fontname="helv")
        p.insert_text((288, 98), "CHQ./REF.NO.", fontsize=7.2, fontname="helv")
        p.insert_text((356, 98), "VALUE DT", fontsize=7.2, fontname="helv")
        p.insert_text((432, 98), "AMT.", fontsize=7.0, fontname="helv")
        p.insert_text((489, 98), "AMT.", fontsize=7.0, fontname="helv")
        p.insert_text((528, 98), "BALANCE", fontsize=7.0, fontname="helv")
        p.draw_line((34, 104), (562, 104), color=(0.1, 0.1, 0.1), width=0.7)
        return 118.0

    y = draw_header(page)
    for date_s, desc_lines, ref_s, vdt, wd, dp, bal in entries:
        if y > 760:
            page = doc.new_page(width=595, height=842)
            y = draw_header(page)
        page.insert_text((36, y), date_s, fontsize=7.4, fontname="cour")
        page.insert_text((84, y), desc_lines[0], fontsize=6.9, fontname="cour")
        if ref_s:
            page.insert_text((288, y), ref_s, fontsize=6.8, fontname="cour")
        page.insert_text((356, y), vdt, fontsize=7.4, fontname="cour")
        if wd:
            page.insert_text((418, y), wd, fontsize=7.4, fontname="cour")
        if dp:
            page.insert_text((472, y), dp, fontsize=7.4, fontname="cour")
        page.insert_text((520, y), bal, fontsize=7.4, fontname="cour")
        for extra in desc_lines[1:]:
            y += 10
            page.insert_text((84, y), extra, fontsize=6.9, fontname="cour")
        y += 15

    page.insert_text((36, y + 10), "STATEMENT SUMMARY :- End of Demo Statement", fontsize=7.5, fontname="cour")
    doc.save(path)
    doc.close()


def generate_all(out_dir: Path = OUT_DIR) -> list[Path]:
    """Generate the default 4 rental-scenario PDFs directly in out_dir (backward compatible)."""
    out_dir.mkdir(parents=True, exist_ok=True)
    months = [
        ("2026-07", "01"),
        ("2026-08", "02"),
        ("2026-09", "03"),
        ("2026-10", "04"),
        ("2026-11", "05"),
        ("2026-12", "06"),
    ]

    hdfc_lines = [
        "Account Holder: Aarav Sharma",
        "Account Number: 450188991234",
        "Statement Period: 2026-07-01 to 2026-12-31",
        "---",
        "DATE | DESCRIPTION | TYPE | AMOUNT | REF",
    ]
    for ym, idx in months:
        hdfc_lines.extend(
            [
                f"{ym}-05 | Salary Credit - NorthStar Tech | CREDIT | 30000.00 | SAL-{ym}",
                f"{ym}-12 | Freelance Client Payment - PixelCraft | CREDIT | 25000.00 | INV-2026-{idx}",
                f"{ym}-18 | Business Payout - Razorpay Store | CREDIT | 10000.00 | PAY-{ym}-BIZ",
                f"{ym}-20 | Swiggy Food Delivery | DEBIT | 1850.00 | TXN-{ym}-SWG",
                f"{ym}-22 | Amazon Shopping Order | DEBIT | 4200.00 | TXN-{ym}-AMZ",
                f"{ym}-25 | Netflix Monthly Subscription | DEBIT | 649.00 | TXN-{ym}-NFLX",
            ]
        )
    hdfc_lines.append("2026-10-14 | Self Transfer to Own ICICI Account | DEBIT | 20000.00 | UTR-SELF-20261014")
    hdfc_lines.append("2026-12-05 | Salary Credit - NorthStar Tech | CREDIT | 30000.00 | SAL-2026-12")
    p_hdfc = out_dir / "hdfc_primary_6m.pdf"
    _write_pdf(p_hdfc, "HDFC Bank — Primary Savings Statement", "Synthetic 6-Month Statement (Demo Data)", hdfc_lines)

    icici_lines = [
        "Account Holder: Aarav Sharma",
        "Account Number: 980044555678",
        "Statement Period: 2026-07-01 to 2026-12-31",
        "---",
        "DATE | DESCRIPTION | TYPE | AMOUNT | REF",
        "2026-10-15 | Self Transfer from Own HDFC Account | CREDIT | 20000.00 | UTR-SELF-20261014",
        "2026-10-19 | Uber Ride & Coffee | DEBIT | 920.00 | TXN-202610-UBR",
    ]
    p_icici = out_dir / "icici_secondary_6m.pdf"
    _write_pdf(p_icici, "ICICI Bank — Secondary Savings Statement", "Synthetic Statement with Internal Self-Transfer", icici_lines)

    sal_lines = [
        "Employer: NorthStar Tech Pvt Ltd",
        "Employee: Aarav Sharma",
        "Account Number: 450188991234",
        "Pay Date: 2026-12-05",
        "Gross Pay: INR 33000.00",
        "Deductions: INR 3000.00",
        "Net Pay: INR 30000.00",
        "Reference: SAL-2026-12",
    ]
    p_sal = out_dir / "salary_slip_dec2026.pdf"
    _write_pdf(p_sal, "Salary Slip — December 2026", "Part-Time Employment Earnings Statement", sal_lines)

    inv_lines = [
        "Freelancer: Aarav Sharma Design Studio",
        "Account Number: 450188991234",
        "---",
        "DATE | DESCRIPTION | TYPE | AMOUNT | REF",
    ]
    for ym, idx in months:
        inv_lines.append(f"{ym}-10 | Freelance Invoice - PixelCraft Design | INVOICE | 25000.00 | INV-2026-{idx}")
    p_inv = out_dir / "freelance_invoices_6m.pdf"
    _write_pdf(p_inv, "Freelance Invoices Summary (Jul–Dec 2026)", "6 Client Invoices Corroborating Bank Credits", inv_lines)

    return [p_hdfc, p_icici, p_sal, p_inv]


def generate_all_scenarios(base_dir: Path = OUT_DIR) -> dict[str, list[Path]]:
    """Generate 6 complete multi-scenario demo packs covering every condition of FinProof AI."""
    packs: dict[str, list[Path]] = {}

    # Scenario 1: Flagship Freelancer Rental Pass (Rs. 65,000/mo, 6m, PASSED)
    packs["scenario_1_freelancer_pass"] = generate_all(base_dir / "scenario_1_freelancer_pass")

    # Scenario 2: Real-World Multi-Line HDFC Statement + Payslip (3m: Rs. 55,366.67 PASS; 6m: Rs. 27,683.33 FAIL)
    s2 = base_dir / "scenario_2_salaried_hdfc_3m"
    p_s2_bank = s2 / "hdfc_salary_statement_3m.pdf"
    _write_hdfc_columnar_pdf(
        p_s2_bank,
        "50100492183746",
        [
            ("01/09/26", ["B/F ... OPENING BALANCE"], "", "01/09/26", "", "", "142500.00"),
            ("02/09/26", ["NEFT CR-HDFC0000240-APEX MERIDIAN", "PVT LTD-SALARY AUG 2026-HDFCN262451029"], "HDFCN262451029", "02/09/26", "", "53700.00", "196200.00"),
            ("03/09/26", ["UPI-RAJESH VERMA-RENT SEP 2026"], "00004247182930", "03/09/26", "18000.00", "", "178200.00"),
            ("15/09/26", ["UPI-SWIGGY-FOOD ORDER"], "00004259182736", "15/09/26", "680.00", "", "177520.00"),
            ("21/09/26", ["IMPS-626419283710-STUDIO PIXEL-INV 041"], "IMPS2609219182", "21/09/26", "", "5000.00", "182520.00"),
            ("30/09/26", ["CREDIT INTEREST CAPITALISED"], "INT2609300012", "30/09/26", "", "1275.00", "183795.00"),
            ("01/10/26", ["NEFT CR-APEX MERIDIAN-SALARY SEP 2026"], "HDFCN262741088", "01/10/26", "", "53700.00", "237495.00"),
            ("20/10/26", ["UPI-AMAZON REFUND-RETURN ORDER 408"], "00004294182736", "20/10/26", "", "2000.00", "239495.00"),
            ("02/11/26", ["NEFT CR-APEX MERIDIAN-SALARY OCT 2026"], "HDFCN263061015", "02/11/26", "", "53700.00", "293195.00"),
            ("19/11/26", ["IMPS-APEX MERIDIAN-REIMBURSEMENT TRAVEL"], "IMPS2611199182", "19/11/26", "", "4000.00", "297195.00"),
        ],
    )
    p_s2_slip = s2 / "payslip_nov2026.pdf"
    _write_pdf(
        p_s2_slip,
        "Apex Meridian Technologies Pvt. Ltd.",
        "PAYSLIP  |  November 2026",
        [
            "Employee Name: Aarav Sharma",
            "Pay Period: 01 Nov - 30 Nov 2026",
            "Account Number: XXXX XXXX 4921",
            "Total Earnings (Gross): 60,000.00",
            "Total Deductions: 6,300.00",
            "Net Salary Payable",
            "Rupees Fifty-Three Thousand Seven Hundred Only",
            "INR 53,700.00",
        ],
    )
    packs["scenario_2_salaried_hdfc_3m"] = [p_s2_bank, p_s2_slip]

    # Scenario 3: Below Threshold (FAIL) — Rs. 42,000/mo vs Rs. 50,000 required (3m)
    s3 = base_dir / "scenario_3_below_threshold_fail"
    p_s3_bank = s3 / "axis_junior_dev_3m.pdf"
    _write_pdf(
        p_s3_bank,
        "Axis Bank — Junior Developer Account",
        "Scenario 3: Below Threshold (Expected Rs. 42,000/mo — NOT MET vs Rs. 50,000)",
        [
            "Account Holder: Rohan Verma",
            "Account Number: 621099884433",
            "Statement Period: 2026-10-01 to 2026-12-31",
            "---",
            "DATE | DESCRIPTION | TYPE | AMOUNT | REF",
            "2026-10-03 | Salary Credit - CloudSpark | CREDIT | 35000.00 | SAL-2026-10",
            "2026-10-14 | Freelance Consulting - Local Cafe | CREDIT | 7000.00 | INV-301",
            "2026-10-19 | Zomato Dining Order | DEBIT | 980.00 | TXN-ZMT1",
            "2026-10-24 | Flipkart Refund Order 991 | CREDIT | 3500.00 | REF-FLPK1",
            "2026-11-03 | Salary Credit - CloudSpark | CREDIT | 35000.00 | SAL-2026-11",
            "2026-11-16 | Freelance Consulting - Local Cafe | CREDIT | 7000.00 | INV-302",
            "2026-11-22 | BigBasket Grocery | DEBIT | 2400.00 | TXN-BB1",
            "2026-12-03 | Salary Credit - CloudSpark | CREDIT | 35000.00 | SAL-2026-12",
            "2026-12-15 | Freelance Consulting - Local Cafe | CREDIT | 7000.00 | INV-303",
        ],
    )
    p_s3_slip = s3 / "salary_slip_junior_nov2026.pdf"
    _write_pdf(
        p_s3_slip,
        "CloudSpark Systems",
        "Salary Slip — November 2026",
        [
            "Account Number: 621099884433",
            "Pay Date: 2026-11-03",
            "Net Pay: INR 35000.00",
            "Reference: SAL-2026-11",
        ],
    )
    packs["scenario_3_below_threshold_fail"] = [p_s3_bank, p_s3_slip]

    # Scenario 4: Self-Transfer Trap + Unpaid Invoice (Naive = Rs. 95k/mo; True = Rs. 30k/mo NOT MET)
    s4 = base_dir / "scenario_4_self_transfer_trap"
    p_s4_a = s4 / "sbi_account_a_3m.pdf"
    _write_pdf(
        p_s4_a,
        "SBI Bank — Account A (Primary)",
        "Scenario 4: Heavy Internal Self-Transfers OUT (Rs. 40,000/mo)",
        [
            "Account Holder: Neha Kulkarni",
            "Account Number: 330011221111",
            "---",
            "DATE | DESCRIPTION | TYPE | AMOUNT | REF",
            "2026-10-01 | Salary Credit - BrightWorks | CREDIT | 30000.00 | SAL-2026-10",
            "2026-10-05 | Self Transfer to Own Kotak Account | DEBIT | 40000.00 | UTR-ST-10",
            "2026-11-01 | Salary Credit - BrightWorks | CREDIT | 30000.00 | SAL-2026-11",
            "2026-11-05 | Self Transfer to Own Kotak Account | DEBIT | 40000.00 | UTR-ST-11",
            "2026-12-01 | Salary Credit - BrightWorks | CREDIT | 30000.00 | SAL-2026-12",
            "2026-12-05 | Self Transfer to Own Kotak Account | DEBIT | 40000.00 | UTR-ST-12",
        ],
    )
    p_s4_b = s4 / "kotak_account_b_3m.pdf"
    _write_pdf(
        p_s4_b,
        "Kotak Bank — Account B (Secondary)",
        "Scenario 4: Incoming Self-Transfers IN within 24h (MUST ALL BE EXCLUDED)",
        [
            "Account Holder: Neha Kulkarni",
            "Account Number: 770099882222",
            "---",
            "DATE | DESCRIPTION | TYPE | AMOUNT | REF",
            "2026-10-06 | Self Transfer from Own SBI Account | CREDIT | 40000.00 | UTR-ST-10",
            "2026-11-06 | Self Transfer from Own SBI Account | CREDIT | 40000.00 | UTR-ST-11",
            "2026-12-06 | Self Transfer from Own SBI Account | CREDIT | 40000.00 | UTR-ST-12",
            "2026-12-10 | Starbucks Coffee | DEBIT | 550.00 | TXN-SBX1",
        ],
    )
    p_s4_inv = s4 / "unpaid_invoice_pending.pdf"
    _write_pdf(
        p_s4_inv,
        "Pending Unpaid Freelance Invoice",
        "Scenario 4: Unmatched Invoice (NO bank credit received — MUST BE EXCLUDED)",
        [
            "Account Number: 330011221111",
            "---",
            "DATE | DESCRIPTION | TYPE | AMOUNT | REF",
            "2026-12-18 | Freelance Invoice - Delta Media Unpaid | INVOICE | 25000.00 | INV-UNPAID-99",
        ],
    )
    packs["scenario_4_self_transfer_trap"] = [p_s4_a, p_s4_b, p_s4_inv]

    # Scenario 5: Irregular Income + Scikit-learn IsolationForest Anomaly Spike
    s5 = base_dir / "scenario_5_irregular_anomaly"
    p_s5 = s5 / "irregular_freelancer_6m.pdf"
    _write_pdf(
        p_s5,
        "ICICI Bank — Irregular Freelancer Statement",
        "Scenario 5: Triggers IsolationForest Anomaly Detection + Low Consistency Score",
        [
            "Account Holder: Kabir Mehta",
            "Account Number: 889900112233",
            "---",
            "DATE | DESCRIPTION | TYPE | AMOUNT | REF",
            "2026-07-10 | Freelance Project - Client Alpha | CREDIT | 20000.00 | INV-A1",
            "2026-08-11 | Freelance Project - Client Beta | CREDIT | 22000.00 | INV-A2",
            "2026-09-12 | Freelance Project - Client Alpha | CREDIT | 19000.00 | INV-A3",
            "2026-10-10 | Freelance Project - Client Gamma | CREDIT | 21000.00 | INV-A4",
            "2026-11-11 | Freelance Project - Client Beta | CREDIT | 23000.00 | INV-A5",
            "2026-12-15 | Business Payout - One-off Annual Contract | CREDIT | 180000.00 | PAY-SPIKE-01",
            "2026-12-18 | Myntra Shopping Order | DEBIT | 6500.00 | TXN-MYN1",
        ],
    )
    packs["scenario_5_irregular_anomaly"] = [p_s5]

    # Scenario 6: Overlapping Quarterly Statements (October appears in BOTH PDFs — MUST deduplicate!)
    s6 = base_dir / "scenario_6_duplicates_overlap"
    p_s6_1 = s6 / "hdfc_jul_oct_2026.pdf"
    _write_pdf(
        p_s6_1,
        "HDFC Bank — Statement Part 1 (Jul–Oct 2026)",
        "Scenario 6: Overlaps with Part 2 on October 2026",
        [
            "Account Holder: Priya Nair",
            "Account Number: 554433229988",
            "---",
            "DATE | DESCRIPTION | TYPE | AMOUNT | REF",
            "2026-07-05 | Salary Credit - Orion Labs | CREDIT | 50000.00 | SAL-2026-07",
            "2026-08-05 | Salary Credit - Orion Labs | CREDIT | 50000.00 | SAL-2026-08",
            "2026-09-05 | Salary Credit - Orion Labs | CREDIT | 50000.00 | SAL-2026-09",
            "2026-10-05 | Salary Credit - Orion Labs | CREDIT | 50000.00 | SAL-2026-10",
            "2026-10-12 | Swiggy Food Delivery | DEBIT | 1200.00 | TXN-SWG-OCT",
        ],
    )
    p_s6_2 = s6 / "hdfc_oct_dec_2026.pdf"
    _write_pdf(
        p_s6_2,
        "HDFC Bank — Statement Part 2 (Oct–Dec 2026)",
        "Scenario 6: Overlaps with Part 1 on October 2026 (Expected Avg Rs. 50,000/mo, NOT Rs. 58,333)",
        [
            "Account Holder: Priya Nair",
            "Account Number: 554433229988",
            "---",
            "DATE | DESCRIPTION | TYPE | AMOUNT | REF",
            "2026-10-05 | Salary Credit - Orion Labs | CREDIT | 50000.00 | SAL-2026-10",
            "2026-10-12 | Swiggy Food Delivery | DEBIT | 1200.00 | TXN-SWG-OCT",
            "2026-11-05 | Salary Credit - Orion Labs | CREDIT | 50000.00 | SAL-2026-11",
            "2026-12-05 | Salary Credit - Orion Labs | CREDIT | 50000.00 | SAL-2026-12",
        ],
    )
    packs["scenario_6_duplicates_overlap"] = [p_s6_1, p_s6_2]

    return packs


if __name__ == "__main__":
    root_paths = generate_all(OUT_DIR)
    print(f"Generated {len(root_paths)} default demo PDFs in {OUT_DIR}")
    scenario_packs = generate_all_scenarios(OUT_DIR)
    for name, paths in scenario_packs.items():
        print(f"  [{name}] ({len(paths)} PDFs):")
        for p in paths:
            print(f"    - {p.name}")
