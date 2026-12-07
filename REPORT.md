# Password Strength Checker with Search-Space Estimator

**Discrete Mathematics Project — Detailed Technical Report**

| Field | Details |
| :--- | :--- |
| **Team No.** | 1 |
| **Team Name** | Nova |
| **No. of Student Members** | 4 |
| **Student Members** | 1. S. Nag Nishal (`24UG00332`)<br>2. Vemana Hemanth babu (`24UG00338`)<br>3. Shankara Vasishta (`24UG00541`)<br>4. Praneeth Achari (`24UG00316`) |
| **Topic** | Password Strength Checker with Search-Space Estimator |

---

## 1. Introduction & Problem Statement

Modern authentication systems rely heavily on user-chosen passwords, yet simple pass/fail rules (such as "must be at least 8 characters") often fail to communicate *how* secure a password actually is against an automated attacker. A password that satisfies basic rules may still fall within a small search space if it is short or lacks character-class diversity, while a 12-character mixed password can increase cracking resistance by orders of magnitude.

This project bridges **Discrete Mathematics** and **Applied Security** by combining:
1. **Propositional Logic** — Formally evaluating whether a candidate password satisfies structural policy predicates (minimum length, lowercase, uppercase, digit, and symbol requirements).
2. **Combinatorics** — Computing the exact size of the password search space using the **Rule of Sum**, **Rule of Product**, **Geometric Series**, and the **Principle of Inclusion–Exclusion**.
3. **Information Theory & Brute-Force Modeling** — Measuring bit entropy ($H = L \log_2 N$) and estimating average-case and worst-case brute-force cracking times across realistic attacker hardware profiles.

---

## 2. Propositional Logic & Predicate Verification

Let $P$ denote a candidate password string of length $L = |P|$, and let $L_{\min}$ be the minimum required length (default $L_{\min} = 8$). We partition the standard printable ASCII character set (94 characters) into four disjoint character classes:

- **Lowercase letters**: $\Sigma_{\text{lower}} = \{a, b, \dots, z\}$, $|\Sigma_{\text{lower}}| = 26$
- **Uppercase letters**: $\Sigma_{\text{upper}} = \{A, B, \dots, Z\}$, $|\Sigma_{\text{upper}}| = 26$
- **Decimal digits**: $\Sigma_{\text{digit}} = \{0, 1, \dots, 9\}$, $|\Sigma_{\text{digit}}| = 10$
- **ASCII punctuation symbols**: $\Sigma_{\text{symbol}} = \texttt{string.punctuation}$, $|\Sigma_{\text{symbol}}| = 32$

### 2.1 Policy Predicates

The checker evaluates five boolean predicates over $P$:

1. **Minimum Length Predicate**:
   $$C_{\text{len}}(P) \equiv (L \ge L_{\min})$$
2. **Lowercase Predicate**:
   $$C_{\text{lower}}(P) \equiv \exists\, c \in P : c \in \Sigma_{\text{lower}}$$
3. **Uppercase Predicate**:
   $$C_{\text{upper}}(P) \equiv \exists\, c \in P : c \in \Sigma_{\text{upper}}$$
4. **Digit Predicate**:
   $$C_{\text{digit}}(P) \equiv \exists\, c \in P : c \in \Sigma_{\text{digit}}$$
5. **Symbol Predicate**:
   $$C_{\text{symbol}}(P) \equiv \exists\, c \in P : c \in \Sigma_{\text{symbol}}$$

### 2.2 Full Policy Conjunction & Partial Scoring

A password satisfies the complete structural policy if and only if the logical conjunction of all five predicates evaluates to `True`:

$$\text{PolicyValid}(P) \equiv C_{\text{len}}(P) \land C_{\text{lower}}(P) \land C_{\text{upper}}(P) \land C_{\text{digit}}(P) \land C_{\text{symbol}}(P)$$

In addition to the strict boolean conjunction, the system computes `passed_count` $\in \{0, 1, 2, 3, 4, 5\}$ to measure partial compliance and inform the overall strength classification.

---

## 3. Combinatorial Search-Space Analysis

### 3.1 Active Character Pool Size ($N$) — Rule of Sum

Because the four character classes $\Sigma_{\text{lower}}, \Sigma_{\text{upper}}, \Sigma_{\text{digit}}, \Sigma_{\text{symbol}}$ are pairwise disjoint, the total active alphabet size $N$ is the sum of the sizes of the $m$ character classes present in $P$:

$$N = \sum_{i=1}^{m} c_i$$

For example:
- Lowercase only: $N = 26$
- Lowercase + Digits: $N = 26 + 10 = 36$
- Lowercase + Uppercase + Digits: $N = 26 + 26 + 10 = 62$
- All four classes: $N = 26 + 26 + 10 + 32 = 94$

### 3.2 Exact-Length Search Space ($N^L$) — Rule of Product

Each of the $L$ positions in a password can independently take any of the $N$ characters in the active pool (selection with repetition). By the **Rule of Product**, the total number of distinct strings of exact length $L$ is:

$$S_{\text{exact}} = \underbrace{N \times N \times \dots \times N}_{L \text{ times}} = N^L$$

**Worked Example (`Abcdef1!`):** $L = 8$, all 4 classes active ($N = 94$):
$$S_{\text{exact}} = 94^8 = 6,095,689,385,410,816 \approx 6.096 \times 10^{15}$$

### 3.3 Cumulative Search Space ($\sum_{k=1}^{L} N^k$) — Geometric Series

If an attacker does not know the password length $L$ in advance and exhaustively tests all lengths from $1$ up to $L$, the total search space is a finite geometric series:

$$S_{\text{cum}} = \sum_{k=1}^{L} N^k = \begin{cases} L, & N = 1 \\ N \cdot \dfrac{N^L - 1}{N - 1}, & N > 1 \end{cases}$$

For `Abcdef1!` ($N = 94, L = 8$), $S_{\text{cum}} = 6,161,234,432,565,770 \approx 6.161 \times 10^{15}$ (only ~1.08% larger than $N^8$, because $94^8$ dominates all shorter lengths combined).

### 3.4 Policy-Constrained Search Space — Principle of Inclusion–Exclusion

In practice, if an attacker knows a password **must** contain at least one character from each of the $m$ active classes $C_1, \dots, C_m$, strings that omit one or more classes are invalid and can be skipped.

Let $U$ be the universe of all $N^L$ strings of length $L$, and let $A_i \subseteq U$ be the subset of strings that contain **no** characters from class $C_i$. The number of valid policy-compliant passwords is:

$$S_{\text{IE}} = \left| U \setminus \bigcup_{i=1}^{m} A_i \right|$$

By the **Principle of Inclusion–Exclusion**:

$$S_{\text{IE}} = \sum_{S \subseteq \{1,\dots,m\}} (-1)^{|S|} \left( N - \sum_{i \in S} c_i \right)^L$$

Expanded for $m = 4$ classes ($c_1 = 26, c_2 = 26, c_3 = 10, c_4 = 32$, $N = 94$):
- $|S| = 0$: $+94^L$
- $|S| = 1$: $-(68^L + 68^L + 84^L + 62^L)$
- $|S| = 2$: $+(42^L + 58^L + 36^L + 58^L + 36^L + 52^L)$
- $|S| = 3$: $-(32^L + 10^L + 26^L + 26^L)$
- $|S| = 4$: $+0^L = 0$

**Worked Example (`Abcdef1!`, $L=8$):**
$$S_{\text{IE}} = 2,807,657,387,458,560 \approx 2.808 \times 10^{15}$$
Notice that $S_{\text{IE}} / N^8 \approx 46.06\%$ — enforcing all four character classes eliminates ~53.94% of raw 8-character strings, yet the remaining space is still in the quadrillions.

### 3.5 Information Entropy & Strength Classification

Assuming uniform random selection from the active pool $N$, the **Shannon / Hartley bit entropy** is:

$$H = L \log_2(N) \text{ bits}$$

Each additional character adds $\log_2(N)$ bits of entropy ($\approx 6.55$ bits per character when $N = 94$). Our classifier combines entropy $H$ with logical policy compliance:

| Rating | Criteria |
| :--- | :--- |
| **Empty** | $L = 0$ |
| **Very Weak** | $H < 28$ bits or $L < L_{\min}$ |
| **Weak** | $28 \le H < 45$ bits or `passed_count` $< 3$ |
| **Moderate** | $45 \le H < 60$ bits or not all 5 policy checks met |
| **Strong** | $60 \le H < 80$ bits and all 5 policy checks met |
| **Very Strong** | $H \ge 80$ bits and all 5 policy checks met |

---

## 4. Brute-Force Time Estimation Model

Given a search space $S = N^L$ and an attacker capable of testing $R$ candidate passwords per second:

- **Worst-Case Time** (password is the very last guess):
  $$T_{\text{worst}} = \frac{S}{R}$$
- **Average-Case Time** (expected time, 50% of space searched):
  $$T_{\text{avg}} = \frac{S}{2R}$$

We evaluate four realistic attacker profiles representing different threat models:

| Attacker Profile | Rate ($R$) | Threat Scenario |
| :--- | :---: | :--- |
| **Online (rate-limited)** | $10^2$ guesses/s | Remote web login with throttling / lockout |
| **Offline slow hash (bcrypt/Argon2)** | $10^4$ guesses/s | Leaked password database using memory-hard / slow KDF |
| **Offline fast hash (single GPU)** | $10^{10}$ guesses/s | Leaked unsalted/fast hash (MD5/SHA-256) on a modern GPU |
| **GPU cluster / cracking rig** | $10^{12}$ guesses/s | Dedicated multi-GPU cracking farm or ASIC cluster |

---

## 5. System Architecture & Implementation

The project is delivered in two complementary interfaces:

1. **Python CLI & Library ([password_checker.py](file:///Users/nagnishal/DM/password_checker.py))**:
   - `check_conditions(password, min_length=8)` — Evaluates the 5 logical predicates.
   - `inclusion_exclusion_count(length, class_sizes)` — Exact arbitrary-precision Inclusion–Exclusion calculation using `itertools.combinations`.
   - `calculate_search_space(password)` — Computes $N$, $N^L$, $S_{\text{cum}}$, $S_{\text{IE}}$, and bit entropy $H$.
   - `estimate_brute_force_times(search_space)` & `format_duration(seconds)` — Computes and formats durations from microseconds (`µs`) to cosmological timescales.
   - Supports positional arguments, hidden `getpass` input, `--min-length`, and `--json`.

2. **Interactive Web Application ([index.html](file:///Users/nagnishal/DM/index.html) & [report.html](file:///Users/nagnishal/DM/report.html))**:
   - Deployed statically on Vercel via [vercel.json](file:///Users/nagnishal/DM/vercel.json).
   - Uses JavaScript `BigInt` for exact arbitrary-precision $N^L$ and Inclusion–Exclusion arithmetic directly in the browser.
   - Provides real-time predicate feedback, character-pool breakdown, attack-rate presets, and an integrated Project Report viewer with PDF/DOCX downloads.

---

## 6. Observed Sample Results (Detailed Comparison)

All values below were directly observed from `password_checker.py`:

| Metric | `abc` | `password1` | `Abcdef1!` | `G7!kP9@mQ2#z` |
| :--- | :--- | :--- | :--- | :--- |
| **Strength Rating** | Very Weak | Moderate | Moderate | Strong |
| **Policy Checks Passed** | 1/5 | 3/5 | 5/5 | 5/5 |
| **Length ($L$)** | 3 | 9 | 8 | 12 |
| **Active Pool ($N$)** | 26 | 36 | 94 | 94 |
| **Exact Space ($N^L$)** | `17,576` | `101,559,956,668,416` | `6,095,689,385,410,816` | `4.759e+23` |
| **Inclusion–Exclusion ($S_{\text{IE}}$)** | `17,576` | `96,129,452,989,440` | `2,807,657,387,458,560` | `3.331e+23` |
| **Cumulative Space ($1 \dots L$)** | `18,278` | `104,461,669,716,084` | `6,161,234,432,565,770` | `4.810e+23` |
| **Entropy ($H$)** | `14.10 bits` | `46.53 bits` | `52.44 bits` | `78.66 bits` |
| **Online ($10^2$/s) Avg / Worst** | 1.46 min / 2.93 min | 16.09k yr / 32.18k yr | 965.80k yr / 1.93M yr | 7.54e+13 yr / 1.51e+14 yr |
| **Slow Hash ($10^4$/s) Avg / Worst** | 878.80 ms / 1.76 s | 160.91 yr / 321.82 yr | 9.66k yr / 19.32k yr | 754.05B yr / 1.51e+12 yr |
| **Single GPU ($10^{10}$/s) Avg / Worst** | 0.88 µs / 1.76 µs | 1.41 hr / 2.82 hr | 3.53 days / 7.06 days | 754.05k yr / 1.51M yr |
| **GPU Cluster ($10^{12}$/s) Avg / Worst** | 0.01 µs / 0.02 µs | 50.78 s / 1.69 min | 50.80 min / 1.69 hr | 7.54k yr / 15.08k yr |

---

## 7. Conclusion & Security Takeaways

1. **Length Dominates Complexity**: Increasing a full-charset password from 8 characters (`Abcdef1!`, 52.44 bits) to 12 characters (`G7!kP9@mQ2#z`, 78.66 bits) multiplies the search space by $94^4 \approx 7.81 \times 10^7$, raising the single-GPU average crack time from **3.53 days** to **754.05 thousand years**.
2. **Inclusion–Exclusion Quantifies Policy Cost**: Requiring all 4 character classes in an 8-character password narrows the valid space to 46.06% of $94^8$, yet still yields $2.808 \times 10^{15}$ valid combinations.
3. **Hashing Matters**: Even a 9-character lowercase+digit password (`password1`) takes **160.91 years** on average against a slow KDF (`bcrypt`/`Argon2` at $10^4$/s), versus just **50.78 seconds** on a GPU cluster ($10^{12}$/s) for a fast hash.
4. **Uniform Randomness Assumption**: Combinatorial estimates assume uniform random selection; predictable dictionary words (such as `password1`) are vulnerable to dictionary/rule-based attacks in practice.
