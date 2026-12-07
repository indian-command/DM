"""Generate REPORT.docx and REPORT.pdf for Team Nova."""

from __future__ import annotations

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

TEAM_ROWS = [
    ["Team No.", "1"],
    ["Team Name", "Nova"],
    ["No. of Student Members", "4"],
    [
        "Student Members",
        "1. S. Nag Nishal\n2. Vemana Hemanth babu\n3. Shankara Vasishta\n4. Praneeth Achari",
    ],
    ["Topic", "Password Strength Checker with Search-Space Estimator"],
]

SAMPLE_ROWS = [
    ["Password", "Rating", "Checks", "N", "Exact Space (N^L)", "Inc-Exc Space", "Entropy", "GPU Avg (1e10/s)"],
    ["abc", "Very Weak", "1/5", "26", "17,576", "17,576", "14.10 bits", "0.88 µs"],
    ["password1", "Moderate", "3/5", "36", "1.016e+14", "9.613e+13", "46.53 bits", "1.41 hours"],
    ["Abcdef1!", "Moderate", "5/5", "94", "6.096e+15", "2.808e+15", "52.44 bits", "3.53 days"],
    ["G7!kP9@mQ2#z", "Strong", "5/5", "94", "4.759e+23", "3.331e+23", "78.66 bits", "754.05k years"],
]


def _shade_cell(cell, hex_color: str) -> None:
    tc_pr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), hex_color)
    tc_pr.append(shd)


def build_docx(output_path: str) -> None:
    doc = Document()

    for section in doc.sections:
        section.top_margin = Inches(0.8)
        section.bottom_margin = Inches(0.8)
        section.left_margin = Inches(0.85)
        section.right_margin = Inches(0.85)

    normal_style = doc.styles["Normal"]
    normal_style.font.name = "Calibri"
    normal_style.font.size = Pt(11)

    # Title
    title = doc.add_paragraph()
    title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = title.add_run("Password Strength Checker with Search-Space Estimator")
    run.bold = True
    run.font.size = Pt(18)
    run.font.color.rgb = RGBColor(0x1B, 0x36, 0x5D)

    subtitle = doc.add_paragraph()
    subtitle.alignment = WD_ALIGN_PARAGRAPH.CENTER
    sub_run = subtitle.add_run("Discrete Mathematics Project Report")
    sub_run.italic = True
    sub_run.font.size = Pt(12)
    sub_run.font.color.rgb = RGBColor(0x4A, 0x55, 0x68)

    # Team Table
    team_table = doc.add_table(rows=len(TEAM_ROWS), cols=2)
    team_table.style = "Table Grid"
    team_table.alignment = WD_TABLE_ALIGNMENT.CENTER
    for i, (k, v) in enumerate(TEAM_ROWS):
        c0, c1 = team_table.rows[i].cells
        c0.width = Inches(2.2)
        c1.width = Inches(4.5)
        p0 = c0.paragraphs[0]
        r0 = p0.add_run(k)
        r0.bold = True
        _shade_cell(c0, "EDF2F7")
        c1.paragraphs[0].text = v

    doc.add_paragraph()

    def add_heading(text: str) -> None:
        h = doc.add_heading(text, level=1)
        for r in h.runs:
            r.font.color.rgb = RGBColor(0x1B, 0x36, 0x5D)
            r.font.size = Pt(13.5)

    # 1. Abstract
    add_heading("1. Abstract")
    doc.add_paragraph(
        "Password security relies on two core pillars of Discrete Mathematics: propositional logic "
        "(verifying whether a password satisfies structural policy predicates) and combinatorics "
        "(quantifying the size of the search space an attacker must explore). This project implements "
        "a Python-based Password Strength Checker with Search-Space Estimator (password_checker.py) "
        "that checks logical conditions, computes exact, cumulative, and Inclusion-Exclusion search "
        "spaces, calculates bit entropy, and estimates brute-force cracking times across four attacker "
        "hardware profiles."
    )

    # 2. Logical Foundations
    add_heading("2. Logical Foundations (Predicate Checks)")
    doc.add_paragraph(
        "Given a password P of length L = |P| and minimum length threshold L_min (default 8), "
        "the checker evaluates five boolean predicates:"
    )
    predicates = [
        "Length predicate: C_len(P) := (L >= L_min)",
        "Lowercase predicate: C_lower(P) := exists c in P such that c in [a-z] (26 characters)",
        "Uppercase predicate: C_upper(P) := exists c in P such that c in [A-Z] (26 characters)",
        "Digit predicate: C_digit(P) := exists c in P such that c in [0-9] (10 characters)",
        "Symbol predicate: C_symbol(P) := exists c in P such that c in string.punctuation (32 characters)",
    ]
    for item in predicates:
        doc.add_paragraph(item, style="List Bullet")

    doc.add_paragraph(
        "Full policy compliance is the logical conjunction: "
        "PolicyValid(P) = C_len(P) AND C_lower(P) AND C_upper(P) AND C_digit(P) AND C_symbol(P)."
    )

    # 3. Combinatorial Search-Space Model
    add_heading("3. Combinatorial Search-Space Model")
    doc.add_paragraph(
        "Let A = {C_1, C_2, ..., C_m} be the active character classes in P with sizes c_1, ..., c_m. "
        "The active character pool size is N = sum(c_i). When all four standard classes are active, "
        "N = 26 + 26 + 10 + 32 = 94."
    )
    formulas = [
        "Exact-Length Space (Product Rule): S_exact = N^L",
        "Cumulative Space (Lengths 1..L, Geometric Series): S_cum = N * (N^L - 1) / (N - 1) for N > 1",
        "Policy-Constrained Space (Principle of Inclusion-Exclusion): "
        "S_IE = sum_{S subseteq {1..m}} (-1)^|S| * (N - sum_{i in S} c_i)^L",
        "Information Entropy: H = L * log2(N) bits",
    ]
    for f in formulas:
        doc.add_paragraph(f, style="List Bullet")

    # 4. Brute-Force Time Estimation
    add_heading("4. Brute-Force Time Estimation")
    doc.add_paragraph(
        "For an attacker rate of R guesses per second, worst-case time is T_worst = S_exact / R and "
        "average-case time (50% of search space) is T_avg = S_exact / (2R). Four profiles are modeled:"
    )
    profiles = [
        "Online (rate-limited): 10^2 guesses/s",
        "Offline slow hash (bcrypt / Argon2): 10^4 guesses/s",
        "Offline fast hash (single GPU): 10^10 guesses/s",
        "GPU cluster / cracking rig: 10^12 guesses/s",
    ]
    for p in profiles:
        doc.add_paragraph(p, style="List Bullet")

    # 5. Observed Sample Results
    add_heading("5. Observed Sample Results")
    res_table = doc.add_table(rows=len(SAMPLE_ROWS), cols=8)
    res_table.style = "Table Grid"
    res_table.alignment = WD_TABLE_ALIGNMENT.CENTER
    for r_idx, row in enumerate(SAMPLE_ROWS):
        for c_idx, val in enumerate(row):
            cell = res_table.rows[r_idx].cells[c_idx]
            p = cell.paragraphs[0]
            run = p.add_run(val)
            run.font.size = Pt(9)
            if r_idx == 0:
                run.bold = True
                run.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)
                _shade_cell(cell, "1B365D")
            elif r_idx % 2 == 1:
                _shade_cell(cell, "F7FAFC")

    doc.add_paragraph()

    # 6. Verification & Conclusion
    add_heading("6. Verification & Conclusion")
    doc.add_paragraph(
        "The project includes an automated unit test suite (test_password_checker.py) with 11 test cases "
        "covering logical predicates, edge cases, duration formatting, CLI JSON output, and direct "
        "verification of the Inclusion-Exclusion formula against exhaustive Cartesian product enumeration. "
        "All 11/11 tests pass in 0.003s."
    )
    doc.add_paragraph(
        "Conclusion: Combining logical policy checks with combinatorial search-space estimation clearly "
        "demonstrates exponential growth in password security—extending an 8-character full-charset password "
        "(Abcdef1!, 52.44 bits, 3.53 days average on a single GPU) to 12 characters (G7!kP9@mQ2#z, 78.66 bits) "
        "raises the estimated average single-GPU crack time to 754.05 thousand years."
    )

    doc.save(output_path)


def build_pdf(output_path: str) -> None:
    doc = SimpleDocTemplate(
        output_path,
        pagesize=A4,
        leftMargin=0.65 * inch,
        rightMargin=0.65 * inch,
        topMargin=0.65 * inch,
        bottomMargin=0.65 * inch,
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Title"],
        fontSize=17,
        leading=21,
        textColor=colors.HexColor("#1B365D"),
        alignment=TA_CENTER,
        spaceAfter=4,
    )
    subtitle_style = ParagraphStyle(
        "ReportSubtitle",
        parent=styles["Normal"],
        fontSize=11,
        leading=14,
        textColor=colors.HexColor("#4A5568"),
        alignment=TA_CENTER,
        spaceAfter=14,
    )
    heading_style = ParagraphStyle(
        "SectionHeading",
        parent=styles["Heading2"],
        fontSize=12.5,
        leading=16,
        textColor=colors.HexColor("#1B365D"),
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "Body",
        parent=styles["Normal"],
        fontSize=10,
        leading=14,
        alignment=TA_LEFT,
        spaceAfter=6,
    )
    bullet_style = ParagraphStyle(
        "BulletItem",
        parent=body_style,
        leftIndent=16,
        firstLineIndent=-10,
        spaceAfter=3,
    )
    cell_style = ParagraphStyle(
        "Cell",
        parent=styles["Normal"],
        fontSize=8.5,
        leading=11,
    )
    header_cell_style = ParagraphStyle(
        "HeaderCell",
        parent=cell_style,
        textColor=colors.white,
        fontName="Helvetica-Bold",
    )

    story = [
        Paragraph("Password Strength Checker with Search-Space Estimator", title_style),
        Paragraph("Discrete Mathematics Project Report", subtitle_style),
    ]

    # Team table
    team_data = [
        [
            Paragraph(f"<b>{k}</b>", cell_style),
            Paragraph(v.replace("\n", "<br/>"), cell_style),
        ]
        for k, v in TEAM_ROWS
    ]
    team_table = Table(team_data, colWidths=[1.8 * inch, 5.1 * inch])
    team_table.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E0")),
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#EDF2F7")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ("LEFTPADDING", (0, 0), (-1, -1), 7),
                ("RIGHTPADDING", (0, 0), (-1, -1), 7),
            ]
        )
    )
    story.extend([team_table, Spacer(1, 10)])

    story.append(Paragraph("1. Abstract", heading_style))
    story.append(
        Paragraph(
            "Password security relies on two core pillars of Discrete Mathematics: propositional logic "
            "(verifying whether a password satisfies structural policy predicates) and combinatorics "
            "(quantifying the size of the search space an attacker must explore). This project implements "
            "a Python-based <b>Password Strength Checker with Search-Space Estimator</b> "
            "(<i>password_checker.py</i>) that checks logical conditions, computes exact, cumulative, and "
            "Inclusion–Exclusion search spaces, calculates bit entropy, and estimates brute-force cracking "
            "times across four attacker hardware profiles.",
            body_style,
        )
    )

    story.append(Paragraph("2. Logical Foundations (Predicate Checks)", heading_style))
    story.append(
        Paragraph(
            "Given a password <i>P</i> of length <i>L = |P|</i> and minimum length threshold "
            "<i>L<sub>min</sub></i> (default 8), five boolean predicates are evaluated:",
            body_style,
        )
    )
    for item in [
        "• <b>Length</b>: C<sub>len</sub>(P) ≡ (L ≥ L<sub>min</sub>)",
        "• <b>Lowercase</b>: C<sub>lower</sub>(P) ≡ ∃ c ∈ P : c ∈ [a–z] (26 characters)",
        "• <b>Uppercase</b>: C<sub>upper</sub>(P) ≡ ∃ c ∈ P : c ∈ [A–Z] (26 characters)",
        "• <b>Digit</b>: C<sub>digit</sub>(P) ≡ ∃ c ∈ P : c ∈ [0–9] (10 characters)",
        "• <b>Symbol</b>: C<sub>symbol</sub>(P) ≡ ∃ c ∈ P : c ∈ string.punctuation (32 characters)",
    ]:
        story.append(Paragraph(item, bullet_style))

    story.append(
        Paragraph(
            "Full policy compliance holds iff: PolicyValid(P) ≡ C<sub>len</sub>(P) ∧ "
            "C<sub>lower</sub>(P) ∧ C<sub>upper</sub>(P) ∧ C<sub>digit</sub>(P) ∧ C<sub>symbol</sub>(P).",
            body_style,
        )
    )

    story.append(Paragraph("3. Combinatorial Search-Space Model", heading_style))
    story.append(
        Paragraph(
            "Let <i>A = {C<sub>1</sub>, ..., C<sub>m</sub>}</i> be the active character classes in "
            "<i>P</i> with sizes <i>c<sub>1</sub>, ..., c<sub>m</sub></i>, and pool size "
            "<i>N = ∑ c<sub>i</sub></i> (maximum 94 for standard printable ASCII).",
            body_style,
        )
    )
    for item in [
        "• <b>Exact-Length Space (Product Rule)</b>: S<sub>exact</sub> = N<sup>L</sup>",
        "• <b>Cumulative Space (Lengths 1..L)</b>: S<sub>cum</sub> = N(N<sup>L</sup> − 1) / (N − 1) for N &gt; 1",
        "• <b>Inclusion–Exclusion Space</b>: S<sub>IE</sub> = ∑<sub>S⊆{1..m}</sub> (−1)<sup>|S|</sup> (N − ∑<sub>i∈S</sub> c<sub>i</sub>)<sup>L</sup>",
        "• <b>Information Entropy</b>: H = L log<sub>2</sub>(N) bits",
    ]:
        story.append(Paragraph(item, bullet_style))

    story.append(Paragraph("4. Brute-Force Time Estimation", heading_style))
    story.append(
        Paragraph(
            "For an attacker rate <i>R</i> guesses/sec, worst-case time is <i>T<sub>worst</sub> = S<sub>exact</sub> / R</i> "
            "and average-case time is <i>T<sub>avg</sub> = S<sub>exact</sub> / (2R)</i> across four profiles: "
            "Online rate-limited (10<sup>2</sup>/s), Offline slow hash / bcrypt (10<sup>4</sup>/s), "
            "Offline fast hash / single GPU (10<sup>10</sup>/s), and GPU cluster (10<sup>12</sup>/s).",
            body_style,
        )
    )

    story.append(Paragraph("5. Observed Sample Results", heading_style))
    table_data = []
    for r_idx, row in enumerate(SAMPLE_ROWS):
        st = header_cell_style if r_idx == 0 else cell_style
        table_data.append([Paragraph(val, st) for val in row])

    col_widths = [
        0.95 * inch,
        0.75 * inch,
        0.55 * inch,
        0.35 * inch,
        1.05 * inch,
        1.00 * inch,
        0.80 * inch,
        1.45 * inch,
    ]
    res_table = Table(table_data, colWidths=col_widths)
    res_table.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E0")),
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1B365D")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F7FAFC")]),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("LEFTPADDING", (0, 0), (-1, -1), 4),
                ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.extend([res_table, Spacer(1, 10)])

    story.append(Paragraph("6. Verification & Conclusion", heading_style))
    story.append(
        Paragraph(
            "Automated testing via <i>python3 -m unittest -v test_password_checker.py</i> passed "
            "<b>11/11 tests</b> in 0.003s, confirming predicate evaluation, duration formatting, CLI JSON "
            "output, and exact agreement between the Inclusion–Exclusion formula and exhaustive Cartesian "
            "product enumeration.",
            body_style,
        )
    )
    story.append(
        Paragraph(
            "<b>Conclusion:</b> Increasing a full-charset password from 8 characters (<i>Abcdef1!</i>, "
            "52.44 bits, 3.53 days average on a single GPU) to 12 characters (<i>G7!kP9@mQ2#z</i>, 78.66 bits) "
            "expands the average single-GPU crack time to <b>754.05 thousand years</b>.",
            body_style,
        )
    )

    doc.build(story)


if __name__ == "__main__":
    build_docx("/Users/nagnishal/DM/REPORT.docx")
    build_pdf("/Users/nagnishal/DM/REPORT.pdf")
    print("Generated REPORT.docx and REPORT.pdf successfully.")
