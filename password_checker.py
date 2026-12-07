"""Password Strength Checker with Combinatorial Search-Space Estimator."""

from __future__ import annotations

import argparse
import getpass
import json
import math
import string
import sys
from dataclasses import asdict, dataclass
from itertools import combinations

LOWERCASE_CHARS = string.ascii_lowercase  # 26
UPPERCASE_CHARS = string.ascii_uppercase  # 26
DIGIT_CHARS = string.digits               # 10
SYMBOL_CHARS = string.punctuation         # 32

ATTACK_PROFILES: tuple[tuple[str, float], ...] = (
    ("Online (rate-limited)", 1e2),
    ("Offline slow hash (bcrypt/Argon2)", 1e4),
    ("Offline fast hash (single GPU)", 1e10),
    ("GPU cluster / cracking rig", 1e12),
)


@dataclass(frozen=True)
class LogicalConditions:
    """Boolean results for standard password policy predicates."""

    min_length_met: bool
    has_lowercase: bool
    has_uppercase: bool
    has_digit: bool
    has_symbol: bool
    length: int
    min_length_required: int

    @property
    def all_met(self) -> bool:
        return (
            self.min_length_met
            and self.has_lowercase
            and self.has_uppercase
            and self.has_digit
            and self.has_symbol
        )

    @property
    def passed_count(self) -> int:
        return sum(
            [
                self.min_length_met,
                self.has_lowercase,
                self.has_uppercase,
                self.has_digit,
                self.has_symbol,
            ]
        )


@dataclass(frozen=True)
class SearchSpaceMetrics:
    """Combinatorial search-space metrics for a password."""

    length: int
    charset_size: int
    active_classes: tuple[str, ...]
    exact_length_space: int
    cumulative_space: int
    inclusion_exclusion_space: int
    entropy_bits: float


@dataclass(frozen=True)
class BruteForceEstimate:
    """Estimated brute-force crack times for a given attacker profile."""

    profile: str
    guesses_per_second: float
    average_seconds: float
    worst_case_seconds: float
    average_human: str
    worst_case_human: str


@dataclass(frozen=True)
class PasswordReport:
    """Complete analysis report for a password."""

    conditions: LogicalConditions
    search_space: SearchSpaceMetrics
    strength_rating: str
    brute_force_estimates: tuple[BruteForceEstimate, ...]


def check_conditions(password: str, min_length: int = 8) -> LogicalConditions:
    """Evaluate logical policy conditions on the given password."""
    if min_length < 1:
        raise ValueError("min_length must be at least 1")

    return LogicalConditions(
        min_length_met=len(password) >= min_length,
        has_lowercase=any(c in LOWERCASE_CHARS for c in password),
        has_uppercase=any(c in UPPERCASE_CHARS for c in password),
        has_digit=any(c in DIGIT_CHARS for c in password),
        has_symbol=any(c in SYMBOL_CHARS for c in password),
        length=len(password),
        min_length_required=min_length,
    )


def _detect_character_classes(password: str) -> list[tuple[str, int]]:
    """Return active character classes and their pool sizes for a password."""
    classes: list[tuple[str, int]] = []
    if any(c in LOWERCASE_CHARS for c in password):
        classes.append((f"lowercase ({len(LOWERCASE_CHARS)})", len(LOWERCASE_CHARS)))
    if any(c in UPPERCASE_CHARS for c in password):
        classes.append((f"uppercase ({len(UPPERCASE_CHARS)})", len(UPPERCASE_CHARS)))
    if any(c in DIGIT_CHARS for c in password):
        classes.append((f"digits ({len(DIGIT_CHARS)})", len(DIGIT_CHARS)))
    if any(c in SYMBOL_CHARS for c in password):
        classes.append((f"symbols ({len(SYMBOL_CHARS)})", len(SYMBOL_CHARS)))

    other_chars = {
        c
        for c in password
        if c not in LOWERCASE_CHARS
        and c not in UPPERCASE_CHARS
        and c not in DIGIT_CHARS
        and c not in SYMBOL_CHARS
    }
    if other_chars:
        has_space = any(c == " " for c in other_chars)
        non_space_count = len(other_chars) - (1 if has_space else 0)
        if has_space:
            classes.append(("space (1)", 1))
        if non_space_count > 0:
            # Conservative estimate for additional Unicode/whitespace characters
            classes.append((f"other ({non_space_count})", non_space_count))

    return classes


def inclusion_exclusion_count(length: int, class_sizes: list[int]) -> int:
    """
    Count passwords of `length` containing >= 1 character from every class.

    Uses the Principle of Inclusion-Exclusion:
        sum_{S subseteq {1..m}} (-1)^|S| * (N - sum_{i in S} c_i)^L
    """
    if length <= 0 or not class_sizes or length < len(class_sizes):
        return 0

    total_pool = sum(class_sizes)
    m = len(class_sizes)
    valid_count = 0

    for r in range(m + 1):
        sign = -1 if r % 2 == 1 else 1
        for subset in combinations(class_sizes, r):
            remaining = total_pool - sum(subset)
            valid_count += sign * (remaining**length)

    return valid_count


def calculate_search_space(password: str) -> SearchSpaceMetrics:
    """Calculate combinatorial search-space size and bit entropy."""
    length = len(password)
    if length == 0:
        return SearchSpaceMetrics(
            length=0,
            charset_size=0,
            active_classes=(),
            exact_length_space=0,
            cumulative_space=0,
            inclusion_exclusion_space=0,
            entropy_bits=0.0,
        )

    classes = _detect_character_classes(password)
    class_names = tuple(name for name, _ in classes)
    class_sizes = [size for _, size in classes]
    charset_size = sum(class_sizes)

    exact_length_space = charset_size**length
    if charset_size == 1:
        cumulative_space = length
    else:
        cumulative_space = charset_size * (charset_size**length - 1) // (charset_size - 1)

    ie_space = inclusion_exclusion_count(length, class_sizes)
    entropy_bits = length * math.log2(charset_size) if charset_size > 0 else 0.0

    return SearchSpaceMetrics(
        length=length,
        charset_size=charset_size,
        active_classes=class_names,
        exact_length_space=exact_length_space,
        cumulative_space=cumulative_space,
        inclusion_exclusion_space=ie_space,
        entropy_bits=round(entropy_bits, 2),
    )


def format_duration(seconds: float) -> str:
    """Convert a duration in seconds into a human-readable string."""
    if seconds <= 0:
        return "instant (< 1 µs)"
    if seconds < 1e-3:
        return f"{seconds * 1e6:.2f} µs"
    if seconds < 1:
        return f"{seconds * 1e3:.2f} ms"
    if seconds < 60:
        return f"{seconds:.2f} seconds"
    if seconds < 3600:
        return f"{seconds / 60:.2f} minutes"
    if seconds < 86400:
        return f"{seconds / 3600:.2f} hours"

    days = seconds / 86400
    if days < 365.25:
        return f"{days:.2f} days"

    years = days / 365.25
    if years < 1e3:
        return f"{years:.2f} years"
    if years < 1e6:
        return f"{years / 1e3:.2f} thousand years"
    if years < 1e9:
        return f"{years / 1e6:.2f} million years"
    if years < 1e12:
        return f"{years / 1e9:.2f} billion years"
    return f"{years:.2e} years"


def estimate_brute_force_times(
    search_space: int,
    profiles: tuple[tuple[str, float], ...] = ATTACK_PROFILES,
) -> tuple[BruteForceEstimate, ...]:
    """Estimate average (50% space) and worst-case (100% space) crack times."""
    estimates: list[BruteForceEstimate] = []
    for name, rate in profiles:
        worst_sec = search_space / rate if search_space > 0 else 0.0
        avg_sec = worst_sec / 2.0
        estimates.append(
            BruteForceEstimate(
                profile=name,
                guesses_per_second=rate,
                average_seconds=avg_sec,
                worst_case_seconds=worst_sec,
                average_human=format_duration(avg_sec),
                worst_case_human=format_duration(worst_sec),
            )
        )
    return tuple(estimates)


def classify_strength(conditions: LogicalConditions, entropy_bits: float) -> str:
    """Classify overall password strength from policy checks and entropy."""
    if conditions.length == 0:
        return "Empty"
    if entropy_bits < 28 or not conditions.min_length_met:
        return "Very Weak"
    if entropy_bits < 45 or conditions.passed_count < 3:
        return "Weak"
    if entropy_bits < 60 or not conditions.all_met:
        return "Moderate"
    if entropy_bits < 80:
        return "Strong"
    return "Very Strong"


def analyze_password(password: str, min_length: int = 8) -> PasswordReport:
    """Run full logical, combinatorial, and brute-force analysis on a password."""
    conditions = check_conditions(password, min_length=min_length)
    search_space = calculate_search_space(password)
    rating = classify_strength(conditions, search_space.entropy_bits)
    estimates = estimate_brute_force_times(search_space.exact_length_space)

    return PasswordReport(
        conditions=conditions,
        search_space=search_space,
        strength_rating=rating,
        brute_force_estimates=estimates,
    )


def _format_large_int(value: int) -> str:
    if value < 1_000_000:
        return f"{value:,}"
    return f"{value:,} (~{value:.3e})"


def render_report(report: PasswordReport) -> str:
    """Format a PasswordReport as a readable terminal summary."""
    c = report.conditions
    s = report.search_space
    mark = lambda ok: "[PASS]" if ok else "[FAIL]"

    lines = [
        "=== Password Strength & Search-Space Report ===",
        f"Overall Rating : {report.strength_rating}",
        "",
        "Logical Conditions:",
        f"  {mark(c.min_length_met)} Length >= {c.min_length_required} (actual: {c.length})",
        f"  {mark(c.has_lowercase)} Contains lowercase (a-z)",
        f"  {mark(c.has_uppercase)} Contains uppercase (A-Z)",
        f"  {mark(c.has_digit)} Contains digit (0-9)",
        f"  {mark(c.has_symbol)} Contains symbol (!@#$...)",
        "",
        "Combinatorial Search Space:",
        f"  Active character classes : {', '.join(s.active_classes) if s.active_classes else 'none'}",
        f"  Character pool size (N)  : {s.charset_size}",
        f"  Exact length space (N^L) : {_format_large_int(s.exact_length_space)}",
        f"  Constrained (Inc-Exc)    : {_format_large_int(s.inclusion_exclusion_space)}",
        f"  Cumulative (len 1..L)    : {_format_large_int(s.cumulative_space)}",
        f"  Entropy                  : {s.entropy_bits:.2f} bits",
        "",
        "Estimated Brute-Force Time (based on N^L):",
    ]

    for est in report.brute_force_estimates:
        lines.append(
            f"  - {est.profile} ({est.guesses_per_second:.0e} guesses/s):"
            f" avg {est.average_human} | worst {est.worst_case_human}"
        )

    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Check password logical conditions and estimate combinatorial search space."
    )
    parser.add_argument(
        "password",
        nargs="?",
        help="Password to evaluate (omit to enter securely via prompt).",
    )
    parser.add_argument(
        "--min-length",
        type=int,
        default=8,
        help="Minimum required password length (default: 8).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Output the analysis report as JSON.",
    )

    args = parser.parse_args(argv)
    password = args.password
    if password is None:
        if sys.stdin.isatty():
            password = getpass.getpass("Enter password to analyze: ")
        else:
            password = sys.stdin.readline().rstrip("\r\n")

    report = analyze_password(password, min_length=args.min_length)
    if args.as_json:
        payload = asdict(report)
        payload["conditions"]["all_met"] = report.conditions.all_met
        payload["conditions"]["passed_count"] = report.conditions.passed_count
        print(json.dumps(payload, indent=2))
    else:
        print(render_report(report))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
