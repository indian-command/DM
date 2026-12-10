# Password Strength Checker with Search-Space Estimator

---

## 1. Cover Page

| Field | Details |
| :--- | :--- |
| **Project Title** | Password Strength Checker with Search-Space Estimator |
| **Course Name** | Discrete Mathematics |
| **Group Number** | Group 1 (Team Nova) |
| **Group Members & Registration Numbers** | 1. S. Nag Nishal — `24UG00332`<br>2. Vemana Hemanth babu — `24UG00338`<br>3. Shankara Vasishta — `24UG00541`<br>4. Praneeth Achari — `24UG00316` |
| **Faculty Name** | *[To be filled]* |

---

## 2. Abstract

The **Password Strength Checker with Search-Space Estimator** is a Discrete Mathematics project designed to evaluate password security both qualitatively (via logical policy rules) and quantitatively (via combinatorial search-space size and brute-force time estimation). Traditional password meters often rely on opaque heuristics or simple length checks that fail to show *why* one password is exponentially stronger than another. Our system addresses this problem by modeling password validation as a **propositional logic** conjunction over **disjoint character sets**, and by computing the exact number of possible passwords using **combinatorics**—specifically the **Rule of Sum**, **Rule of Product ($N^L$)**, **Geometric Series ($\sum_{k=1}^L N^k$)**, and the **Principle of Inclusion–Exclusion ($S_{\text{IE}}$)**—alongside bit entropy ($H = L \log_2 N$) and brute-force crack-time estimates across four attacker hardware tiers.

---

## 3. Problem Statement

- **Problem Definition:** Users frequently choose weak passwords or rely on simple checklist rules (e.g., "8 characters with 1 symbol") without understanding the actual size of the search space an automated attacker must explore.
- **Why It Needs to Be Solved:** Weak passwords remain one of the leading causes of unauthorized account access and credential compromise. Without a mathematical search-space estimator, users cannot see how small changes—such as increasing length from 8 to 12 characters—multiply cracking resistance by tens of millions of times.
- **Real-World Relevance:** Password policy enforcement, NIST SP 800-63B entropy guidance, security auditing tools, and user-facing password strength meters in web authentication systems all depend on quantifying keyspace size and resistance against online and offline (GPU/ASIC) brute-force attacks.

---

## 4. Objectives

1. Implement boolean predicate checks to verify whether a password satisfies length, lowercase, uppercase, digit, and symbol requirements.
2. Partition printable ASCII characters into disjoint sets and compute the active character pool size $N$.
3. Apply combinatorial counting principles ($N^L$, cumulative geometric series, and Inclusion–Exclusion) to calculate exact and policy-constrained search spaces.
4. Compute information entropy ($H = L \log_2 N$ bits) and classify password strength into clear tiers (`Very Weak`, `Weak`, `Moderate`, `Strong`, `Very Strong`).
5. Estimate average-case ($50\%$) and worst-case ($100\%$) brute-force cracking times across four realistic attacker profiles ($10^2$, $10^4$, $10^{10}$, and $10^{12}$ guesses/sec).
6. Deliver both a Python CLI/library (`password_checker.py`) and an interactive web application (`index.html`, `report.html`) deployed on Vercel.

---

## 5. Discrete Mathematics Concepts Used

### 5.1 Logic and Propositional Logic
A proposition is a declarative statement that is either `True` or `False`. Given a password $P$ of length $L = |P|$ and minimum threshold $L_{\min}$ (default $8$), we define five boolean predicates:
- $C_{\text{len}}(P) \equiv (L \ge L_{\min})$
- $C_{\text{lower}}(P) \equiv \exists\, c \in P : c \in \Sigma_{\text{lower}}$
- $C_{\text{upper}}(P) \equiv \exists\, c \in P : c \in \Sigma_{\text{upper}}$
- $C_{\text{digit}}(P) \equiv \exists\, c \in P : c \in \Sigma_{\text{digit}}$
- $C_{\text{symbol}}(P) \equiv \exists\, c \in P : c \in \Sigma_{\text{symbol}}$

Full policy validity is the logical conjunction ($\land$):
$$\text{PolicyValid}(P) \equiv C_{\text{len}}(P) \land C_{\text{lower}}(P) \land C_{\text{upper}}(P) \land C_{\text{digit}}(P) \land C_{\text{symbol}}(P)$$

### 5.2 Sets and Set Operations
The 94 printable ASCII characters are partitioned into four pairwise disjoint sets ($\Sigma_i \cap \Sigma_j = \emptyset$ for $i \ne j$):
- $\Sigma_{\text{lower}} = \{a, \dots, z\}$, $|\Sigma_{\text{lower}}| = 26$
- $\Sigma_{\text{upper}} = \{A, \dots, Z\}$, $|\Sigma_{\text{upper}}| = 26$
- $\Sigma_{\text{digit}} = \{0, \dots, 9\}$, $|\Sigma_{\text{digit}}| = 10$
- $\Sigma_{\text{symbol}} = \texttt{string.punctuation}$, $|\Sigma_{\text{symbol}}| = 32$

The active character pool $\Sigma_{\text{active}}$ is the union of all character classes detected in $P$, and by the **Rule of Sum** for disjoint sets:
$$N = |\Sigma_{\text{active}}| = \sum_{i=1}^{m} |\Sigma_i| \le 94$$

### 5.3 Relations and Functions
- **Search-Space Function:** Maps $(N, L) \mapsto N^L$ (and $(L, \{c_1,\dots,c_m\}) \mapsto S_{\text{IE}}$).
- **Entropy Function:** $H(N, L) = L \log_2(N)$ maps search-space size to bits of entropy.
- **Crack-Time Function:** $T_{\text{avg}}(S, R) = \dfrac{S}{2R}$ maps search space $S$ and attacker guess rate $R$ to expected cracking duration.

### 5.4 Combinatorics
1. **Rule of Product (Permutations with Repetition):** Each of the $L$ positions can take any of $N$ characters, giving $S_{\text{exact}} = N^L$.
2. **Geometric Series (Cumulative Space for lengths $1 \dots L$):**
   $$S_{\text{cum}} = \sum_{k=1}^{L} N^k = \begin{cases} L, & N = 1 \\ N \cdot \dfrac{N^L - 1}{N - 1}, & N > 1 \end{cases}$$
3. **Principle of Inclusion–Exclusion (Policy-Constrained Space):**
   Let $U$ be all $N^L$ strings and $A_i$ be strings missing class $C_i$. The exact number of strings of length $L$ containing at least one character from every active class is:
   $$S_{\text{IE}} = \left| U \setminus \bigcup_{i=1}^{m} A_i \right| = \sum_{S \subseteq \{1,\dots,m\}} (-1)^{|S|} \left( N - \sum_{i \in S} c_i \right)^L$$

---

## 6. Methodology / Working Principle

1. **Input Acquisition:** Accept candidate password $P$ and minimum length $L_{\min}$ (CLI argument, hidden `getpass` prompt, or web input).
2. **Predicate Evaluation:** Check $C_{\text{len}}, C_{\text{lower}}, C_{\text{upper}}, C_{\text{digit}}, C_{\text{symbol}}$ and count passed predicates (`passed_count`).
3. **Set Detection:** Identify which disjoint character classes appear in $P$ and sum their sizes to obtain $N$.
4. **Combinatorial Calculation:** Compute $S_{\text{exact}} = N^L$, $S_{\text{cum}} = \sum_{k=1}^L N^k$, $S_{\text{IE}}$ via Inclusion–Exclusion over all $2^m$ subsets of active classes, and bit entropy $H = L \log_2 N$.
5. **Strength Classification:** Assign rating (`Empty`, `Very Weak`, `Weak`, `Moderate`, `Strong`, `Very Strong`) from $H$ and policy compliance.
6. **Brute-Force Estimation:** Compute $T_{\text{worst}} = N^L / R$ and $T_{\text{avg}} = N^L / (2R)$ for $R \in \{10^2, 10^4, 10^{10}, 10^{12}\}$ guesses/s and format into human-readable units.

```
[Password P] ──▶ [Predicate Checks] ──▶ [Active Sets & Pool N]
                                                │
[Crack-Time Estimates] ◀── [Entropy & Rating] ◀── [N^L, Cumulative, Inc-Exc (S_IE)]
```

---

## 7. Implementation

- **Programming Languages:** Python 3.12 (CLI/library) and HTML5 / JavaScript (`BigInt`) / Tailwind CSS (web dashboard).
- **Libraries & Tools:** Python standard library (`string`, `math`, `itertools.combinations`, `dataclasses`, `argparse`, `json`, `getpass`), Vercel static hosting (`vercel.json`).
- **Key Implementation (`password_checker.py`):**

```python
def inclusion_exclusion_count(length: int, class_sizes: list[int]) -> int:
    """Count passwords of `length` containing >= 1 character from every class."""
    if length <= 0 or not class_sizes or length < len(class_sizes):
        return 0
    total_pool = sum(class_sizes)
    m = len(class_sizes)
    valid_count = 0
    for r in range(m + 1):
        sign = -1 if r % 2 == 1 else 1
        for subset in combinations(class_sizes, r):
            remaining = total_pool - sum(subset)
            valid_count += sign * (remaining ** length)
    return valid_count
```

- **Web Dashboard (`index.html` & `report.html`):** Evaluates predicates and `BigInt` combinatorics in real time in the browser with zero server latency, and provides a dedicated Project Report viewer at `/report`.

---

## 8. Results and Output

### 8.1 Sample CLI Output (`python3 password_checker.py "G7!kP9@mQ2#z"`)
- **Overall Rating:** `Strong` (`5/5` policy checks passed)
- **Active Pool ($N$):** `94` (`26 + 26 + 10 + 32`)
- **Exact Length Space ($N^{12}$):** `475,920,314,814,253,376,475,136 (~4.759e+23)`
- **Constrained (Inc–Exc):** `333,061,772,956,016,262,512,640 (~3.331e+23)`
- **Entropy:** `78.66 bits`
- **Single GPU ($10^{10}$/s):** `avg 754.05 thousand years | worst 1.51 million years`

### 8.2 Comparative Sample Inputs and Outputs

| Metric | `abc` | `password1` | `Abcdef1!` | `G7!kP9@mQ2#z` |
| :--- | :--- | :--- | :--- | :--- |
| **Strength Rating** | Very Weak | Moderate | Moderate | Strong |
| **Policy Checks** | 1/5 | 3/5 | 5/5 | 5/5 |
| **Length ($L$) / Pool ($N$)** | 3 / 26 | 9 / 36 | 8 / 94 | 12 / 94 |
| **Exact Space ($N^L$)** | `17,576` | `1.016e+14` | `6.096e+15` | `4.759e+23` |
| **Inclusion–Exclusion ($S_{\text{IE}}$)** | `17,576` | `9.613e+13` | `2.808e+15` | `3.331e+23` |
| **Entropy ($H$)** | `14.10 bits` | `46.53 bits` | `52.44 bits` | `78.66 bits` |
| **Online ($10^2$/s) Avg** | 1.46 min | 16.09k yr | 965.80k yr | 7.54e+13 yr |
| **Slow Hash ($10^4$/s) Avg** | 878.80 ms | 160.91 yr | 9.66k yr | 754.05B yr |
| **Single GPU ($10^{10}$/s) Avg** | 0.88 µs | 1.41 hr | 3.53 days | 754.05k yr |
| **GPU Cluster ($10^{12}$/s) Avg** | 0.01 µs | 50.78 s | 50.80 min | 7.54k yr |

These outputs directly solve the problem by showing both *which* logical conditions fail and *how* length and character-class diversity expand the brute-force search space.

---

## 9. Analysis and Application of Discrete Mathematics

- **Which DM Concepts Are Used:** Propositional Logic (predicates and conjunctions), Set Theory (disjoint character partitions and unions), Functions, and Combinatorics (Rule of Sum, Rule of Product, Geometric Series, Inclusion–Exclusion Principle).
- **How They Are Incorporated:** Predicate logic drives the rule-checker (`check_conditions`); set cardinality drives pool size $N$; product/power rules compute $N^L$; and Inclusion–Exclusion over all $2^m$ subsets of active classes computes the exact policy-compliant keyspace $S_{\text{IE}}$.
- **Why They Are Necessary:** Simple regex checks cannot quantify attacker effort. Without combinatorics, a user cannot tell that `Abcdef1!` (8 chars, 3.53 days on a single GPU) is ~78 million times weaker against brute force than `G7!kP9@mQ2#z` (12 chars, 754.05 thousand years).
- **How the Mathematical Approach Improves the Solution:** It replaces arbitrary heuristic scores with exact, verifiable mathematical bounds—for example, proving via Inclusion–Exclusion that requiring all 4 classes in an 8-character password retains `46.06%` ($2.808 \times 10^{15}$) of the raw $94^8$ keyspace.

---

## 10. Limitations and Future Scope

- **Current Limitations:**
  - Assumes uniform random character selection; dictionary words (e.g., `password1`) or keyboard patterns have much lower real-world entropy.
  - Does not check against leaked password databases (e.g., Have I Been Pwned).
- **Future Scope:**
  - Add Markov-chain / `zxcvbn`-style pattern and dictionary detection.
  - Integrate k-anonymity breached-password prefix lookup.
  - Extend combinatorics to Diceware passphrases ($W^k$ word-list search spaces).

---

## 11. Conclusion

This project demonstrates how Discrete Mathematics directly powers practical cybersecurity analysis. By combining propositional logic with combinatorial counting (Rule of Sum, Rule of Product, Geometric Series, and Inclusion–Exclusion), our team built both a Python CLI engine and an interactive web dashboard that quantify password strength objectively. The group learned how exponential growth ($N^L$) makes password length the dominant factor in brute-force resistance and how Inclusion–Exclusion provides exact counts under multi-class policy constraints.

---

## 12. References

1. Kenneth H. Rosen, *Discrete Mathematics and Its Applications*, 8th Edition, McGraw-Hill.
2. NIST Special Publication 800-63B, *Digital Identity Guidelines: Authentication and Lifecycle Management*.
3. Python 3.12 Standard Library Documentation (`string`, `math`, `itertools`).
4. MDN Web Docs — JavaScript `BigInt` Reference.
5. Google Antigravity AI Assistant & Stitch Design System (used for UI scaffolding and report formatting).

---

## 13. AI Prompts (If AI Tools Were Used)

| AI Tool | Prompt Used | Purpose |
| :--- | :--- | :--- |
| **Google Antigravity** | *"Password Strength Checker with Search-Space Estimator: Check if a password satisfies logical conditions (length, uppercase, digit, symbol). Use combinatorics to calculate the total possible password space and roughly estimate brute-force time."* | Designed and implemented `password_checker.py` with Inclusion–Exclusion and brute-force estimation. |
| **Google Antigravity** | *"build a dashboard... fix it (using vercel to deploy) and add a page in that site to view Report also"* | Built the web dashboard (`index.html`), report viewer (`report.html`), and Vercel deployment config (`vercel.json`). |
| **Stitch + Antigravity** | *Integrated `stitch_password_strength_estimator.zip` Keyspace UI into `index.html` and `report.html`* | Applied the Fraunces/Inter/Fira Code visual design system to the web app. |
| **Google Antigravity** | *"generate report (pdf and docx) ... and report should be detailed explanation ... this is the report format"* | Structured and generated the detailed academic reports (`REPORT.md`, `REPORT.pdf`, `REPORT.docx`, `report.html`). |
