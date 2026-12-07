# Password Strength Checker with Search-Space Estimator

**Discrete Mathematics Project Report**

| Field | Details |
| :--- | :--- |
| **Team No.** | 1 |
| **Team Name** | Nova |
| **No. of Student Members** | 4 |
| **Student Members** | 1. S. Nag Nishal<br>2. Vemana Hemanth babu<br>3. Shankara Vasishta<br>4. Praneeth Achari |
| **Topic** | Password Strength Checker with Search-Space Estimator |

---

## 1. Abstract

Password security is fundamentally governed by **propositional logic** (evaluating whether a password satisfies policy predicates) and **combinatorics** (quantifying the total number of possible passwords an attacker must search). This project implements a Python-based **Password Strength Checker with Search-Space Estimator** ([password_checker.py](file:///Users/nagnishal/DM/password_checker.py)) that:

1. Evaluates logical policy conditions (minimum length, lowercase, uppercase, digit, and symbol predicates).
2. Calculates the combinatorial search space using:
   - **Product Rule ($N^L$)** for fixed-length strings with repetition,
   - **Geometric Series ($\sum_{k=1}^L N^k$)** for cumulative search spaces up to length $L$,
   - **Principle of Inclusion–Exclusion** for the exact count of policy-compliant passwords containing at least one character from every active character class, and
   - **Bit Entropy ($L \log_2 N$)**.
3. Estimates average-case ($50\%$) and worst-case ($100\%$) brute-force cracking times across four realistic attacker hardware profiles.

---

## 2. Logical Foundations (Predicate Checks)

Given a password $P$ of length $L = |P|$ and a minimum length threshold $L_{\min}$ (default $8$), the checker evaluates five boolean predicates:

- $C_{\text{len}}(P) \equiv (L \ge L_{\min})$
- $C_{\text{lower}}(P) \equiv \exists\, c \in P : c \in \Sigma_{\text{lower}}$ ($|\Sigma_{\text{lower}}| = 26$)
- $C_{\text{upper}}(P) \equiv \exists\, c \in P : c \in \Sigma_{\text{upper}}$ ($|\Sigma_{\text{upper}}| = 26$)
- $C_{\text{digit}}(P) \equiv \exists\, c \in P : c \in \Sigma_{\text{digit}}$ ($|\Sigma_{\text{digit}}| = 10$)
- $C_{\text{symbol}}(P) \equiv \exists\, c \in P : c \in \Sigma_{\text{symbol}}$ ($|\Sigma_{\text{symbol}}| = 32$)

A password satisfies the full policy if and only if the conjunction holds:

$$\text{PolicyValid}(P) \equiv C_{\text{len}}(P) \land C_{\text{lower}}(P) \land C_{\text{upper}}(P) \land C_{\text{digit}}(P) \land C_{\text{symbol}}(P)$$

---

## 3. Combinatorial Search-Space Model

### 3.1 Character Pool Size ($N$)

Let $A = \{C_1, C_2, \dots, C_m\}$ be the set of active character classes present in $P$, with respective sizes $c_1, c_2, \dots, c_m$. The total active alphabet size is:

$$N = \sum_{i=1}^{m} c_i$$

For a password using lowercase, uppercase, digits, and standard ASCII punctuation symbols, $N = 26 + 26 + 10 + 32 = 94$.

### 3.2 Exact-Length Search Space ($N^L$)

By the **Rule of Product**, the number of strings of exact length $L$ over an alphabet of size $N$ (with repetition allowed) is:

$$S_{\text{exact}} = N^L$$

### 3.3 Cumulative Search Space (Lengths $1 \dots L$)

If an attacker tests all passwords of length $1$ through $L$, the total search space is a geometric series:

$$S_{\text{cum}} = \sum_{k=1}^{L} N^k = \begin{cases} L, & N = 1 \\ N \cdot \dfrac{N^L - 1}{N - 1}, & N > 1 \end{cases}$$

### 3.4 Policy-Constrained Space (Inclusion–Exclusion Principle)

When a password of length $L$ **must** include at least one character from each of the $m$ active classes, let $U$ be all $N^L$ strings and let $A_i$ be the set of strings missing class $C_i$. By the **Principle of Inclusion–Exclusion**:

$$S_{\text{IE}} = \left| U \setminus \bigcup_{i=1}^{m} A_i \right| = \sum_{S \subseteq \{1,\dots,m\}} (-1)^{|S|} \left(N - \sum_{i \in S} c_i\right)^L$$

### 3.5 Information Entropy

$$H = L \log_2(N) \text{ bits}$$

---

## 4. Brute-Force Time Estimation

For an attacker capable of $R$ guesses per second, the worst-case and average-case cracking times are:

$$T_{\text{worst}} = \frac{S_{\text{exact}}}{R}, \qquad T_{\text{avg}} = \frac{S_{\text{exact}}}{2R}$$

The estimator models four hardware tiers:
1. **Online (rate-limited)**: $10^2$ guesses/s
2. **Offline slow hash (bcrypt / Argon2)**: $10^4$ guesses/s
3. **Offline fast hash (single GPU)**: $10^{10}$ guesses/s
4. **GPU cluster / cracking rig**: $10^{12}$ guesses/s

---

## 5. Implementation & Architecture

- **`password_checker.py`**:
  - `check_conditions(password, min_length=8)` — Evaluates the 5 logical predicates.
  - `inclusion_exclusion_count(length, class_sizes)` — Computes $S_{\text{IE}}$ using `itertools.combinations`.
  - `calculate_search_space(password)` — Computes $N$, $N^L$, cumulative space, $S_{\text{IE}}$, and bit entropy.
  - `estimate_brute_force_times(search_space)` & `format_duration(seconds)` — Computes and formats crack times from microseconds to cosmological timescales.
  - `analyze_password(password, min_length=8)` & `main()` — CLI supporting positional input, hidden `getpass` prompt, `--min-length`, and `--json`.
- **`test_password_checker.py`**:
  - 11 unit tests verifying predicate checks, search-space formulas, Inclusion–Exclusion exactness against exhaustive `itertools.product` enumeration, duration formatting, and CLI JSON output.

---

## 6. Observed Sample Results

| Sample Password | Rating | Policy Passed | Pool ($N$) | Exact Space ($N^L$) | Inclusion–Exclusion ($S_{\text{IE}}$) | Entropy (bits) | Single GPU Avg Time ($10^{10}$/s) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `abc` | Very Weak | 1/5 | 26 | 17,576 | 17,576 | 14.10 | 0.88 µs |
| `password1` | Moderate | 3/5 | 36 | $1.016 \times 10^{14}$ | $9.613 \times 10^{13}$ | 46.53 | 1.41 hours |
| `Abcdef1!` | Moderate | 5/5 | 94 | $6.096 \times 10^{15}$ | $2.808 \times 10^{15}$ | 52.44 | 3.53 days |
| `G7!kP9@mQ2#z` | Strong | 5/5 | 94 | $4.759 \times 10^{23}$ | $3.331 \times 10^{23}$ | 78.66 | 754.05 thousand years |

---

## 7. Verification & Testing

Running the automated test suite:

```bash
python3 -m unittest -v test_password_checker.py
```

**Result:** All **11/11** unit tests passed in `0.003s`, confirming both the logical predicate checks and the exact agreement between the Inclusion–Exclusion formula and brute-force enumeration.

---

## 8. Conclusion

By combining propositional logic with combinatorial counting (Product Rule, Geometric Series, and Inclusion–Exclusion), this tool demonstrates how password length and character-class diversity exponentially expand the brute-force search space. Increasing a password from 8 to 12 characters over the 94-character ASCII pool increases the single-GPU average crack time from **3.53 days** to **754.05 thousand years**.
