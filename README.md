# Password Strength Checker & Search-Space Estimator

A lightweight Python CLI and library that checks logical password policy conditions, calculates the combinatorial search space, and estimates brute-force cracking times across common attacker hardware profiles.

## Features

1. **Logical Policy Checks**
   - Minimum length (configurable, default `8`)
   - Lowercase letters (`a–z`, 26 chars)
   - Uppercase letters (`A–Z`, 26 chars)
   - Digits (`0–9`, 10 chars)
   - Symbols (`string.punctuation`, 32 chars)

2. **Combinatorial Search-Space Estimation**
   - **Character pool size ($N$)**: Sum of active character class sizes.
   - **Exact-length space ($N^L$)**: Total strings of length $L$ over the active pool.
   - **Policy-constrained space (Inclusion–Exclusion Principle)**: Exact number of passwords of length $L$ containing at least one character from each active class:
     $$\sum_{S \subseteq \{1,\dots,m\}} (-1)^{|S|} \left(N - \sum_{i \in S} c_i\right)^L$$
   - **Cumulative space ($\sum_{k=1}^{L} N^k$)**: Total strings up to length $L$.
   - **Entropy**: $L \log_2 N$ bits.

3. **Brute-Force Time Estimates**
   - Average-case ($50\%$ of space) and worst-case ($100\%$ of space) durations across:
     - Online rate-limited (`1e2` guesses/s)
     - Offline slow hash / bcrypt (`1e4` guesses/s)
     - Offline fast hash / single GPU (`1e10` guesses/s)
     - GPU cluster / cracking rig (`1e12` guesses/s)

## Usage

```bash
# Analyze a password passed as an argument
python3 password_checker.py "G7!kP9@mQ2#z"

# Secure interactive prompt (hides input)
python3 password_checker.py

# Custom minimum length and JSON output
python3 password_checker.py --min-length 12 --json "G7!kP9@mQ2#z"
```

## Web App & Reports

- **`index.html`** — Interactive Keyspace Password Strength & Search-Space Estimator web app
- **`report.html`** — Project report viewer page (`/report` on Vercel)
- **`REPORT.pdf` / `REPORT.docx` / `REPORT.md`** — Team 1 (Nova) academic project reports

To preview the web app locally:

```bash
python3 -m http.server 8000
```
