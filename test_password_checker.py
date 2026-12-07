"""Unit tests for password_checker.py."""

import itertools
import json
import math
import unittest

from password_checker import (
    analyze_password,
    calculate_search_space,
    check_conditions,
    estimate_brute_force_times,
    format_duration,
    inclusion_exclusion_count,
    main,
)


class TestLogicalConditions(unittest.TestCase):
    def test_all_conditions_met(self) -> None:
        cond = check_conditions("Abcdef1!", min_length=8)
        self.assertTrue(cond.min_length_met)
        self.assertTrue(cond.has_lowercase)
        self.assertTrue(cond.has_uppercase)
        self.assertTrue(cond.has_digit)
        self.assertTrue(cond.has_symbol)
        self.assertTrue(cond.all_met)
        self.assertEqual(cond.passed_count, 5)

    def test_missing_conditions(self) -> None:
        cond = check_conditions("abc", min_length=8)
        self.assertFalse(cond.min_length_met)
        self.assertTrue(cond.has_lowercase)
        self.assertFalse(cond.has_uppercase)
        self.assertFalse(cond.has_digit)
        self.assertFalse(cond.has_symbol)
        self.assertFalse(cond.all_met)
        self.assertEqual(cond.passed_count, 1)

    def test_invalid_min_length(self) -> None:
        with self.assertRaises(ValueError):
            check_conditions("Abc1!", min_length=0)


class TestCombinatoricsAndSearchSpace(unittest.TestCase):
    def test_empty_password(self) -> None:
        space = calculate_search_space("")
        self.assertEqual(space.length, 0)
        self.assertEqual(space.charset_size, 0)
        self.assertEqual(space.exact_length_space, 0)
        self.assertEqual(space.cumulative_space, 0)
        self.assertEqual(space.inclusion_exclusion_space, 0)
        self.assertEqual(space.entropy_bits, 0.0)

    def test_lowercase_only_search_space(self) -> None:
        space = calculate_search_space("abcd")
        self.assertEqual(space.charset_size, 26)
        self.assertEqual(space.exact_length_space, 26**4)
        self.assertEqual(space.cumulative_space, 26 + 26**2 + 26**3 + 26**4)
        # Single active class -> every string of length 4 has >= 1 lowercase char
        self.assertEqual(space.inclusion_exclusion_space, 26**4)
        self.assertAlmostEqual(space.entropy_bits, 4 * math.log2(26), places=2)

    def test_all_four_classes_pool_size(self) -> None:
        space = calculate_search_space("Aa1!")
        # 26 + 26 + 10 + 32 = 94
        self.assertEqual(space.charset_size, 94)
        self.assertEqual(space.exact_length_space, 94**4)

    def test_inclusion_exclusion_matches_enumeration(self) -> None:
        # Verify inclusion-exclusion against direct Cartesian product enumeration
        class_a = ["a", "b"]
        class_b = ["0", "1", "2"]
        class_c = ["!"]
        alphabet = class_a + class_b + class_c

        for length in (2, 3, 4):
            expected = 0
            for combo in itertools.product(alphabet, repeat=length):
                if (
                    any(ch in class_a for ch in combo)
                    and any(ch in class_b for ch in combo)
                    and any(ch in class_c for ch in combo)
                ):
                    expected += 1
            actual = inclusion_exclusion_count(
                length, [len(class_a), len(class_b), len(class_c)]
            )
            self.assertEqual(actual, expected)


class TestBruteForceEstimation(unittest.TestCase):
    def test_format_duration_scales(self) -> None:
        self.assertEqual(format_duration(0), "instant (< 1 µs)")
        self.assertIn("µs", format_duration(5e-5))
        self.assertIn("ms", format_duration(0.05))
        self.assertIn("seconds", format_duration(12.5))
        self.assertIn("minutes", format_duration(120))
        self.assertIn("hours", format_duration(7200))
        self.assertIn("days", format_duration(86400 * 10))
        self.assertIn("years", format_duration(86400 * 365.25 * 5))

    def test_estimate_brute_force_times(self) -> None:
        estimates = estimate_brute_force_times(
            1000, profiles=(("TestRig", 100.0),)
        )
        self.assertEqual(len(estimates), 1)
        self.assertEqual(estimates[0].worst_case_seconds, 10.0)
        self.assertEqual(estimates[0].average_seconds, 5.0)

    def test_strong_password_report(self) -> None:
        report = analyze_password("G7!kP9@mQ2#z")
        self.assertTrue(report.conditions.all_met)
        self.assertEqual(report.search_space.charset_size, 94)
        self.assertEqual(report.strength_rating, "Strong")
        self.assertGreater(len(report.brute_force_estimates), 0)


class TestCLI(unittest.TestCase):
    def test_cli_json_output(self) -> None:
        from io import StringIO
        import contextlib

        buf = StringIO()
        with contextlib.redirect_stdout(buf):
            code = main(["--json", "Abc123!@"])
        self.assertEqual(code, 0)
        data = json.loads(buf.getvalue())
        self.assertTrue(data["conditions"]["all_met"])
        self.assertEqual(data["search_space"]["charset_size"], 94)


if __name__ == "__main__":
    unittest.main()
