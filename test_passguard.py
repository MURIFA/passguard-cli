import unittest
from passguard import (
    AMBIGUOUS_CHARS,
    analyze_password,
    calculate_entropy,
    estimate_crack_time,
    generate_passphrase,
    generate_password,
    generate_passwords,
    get_password_feedback,
    is_common_password,
)


class TestPassGuard(unittest.TestCase):
    def test_weak_password(self):
        entropy, rating = calculate_entropy("12345")
        self.assertLess(entropy, 36)
        self.assertEqual(rating, "Very Weak")

    def test_strong_password(self):
        entropy, rating = calculate_entropy("Tr0ub4dor&3#xYz9")
        self.assertGreaterEqual(entropy, 80)
        self.assertEqual(rating, "Strong")

    def test_common_password_detection(self):
        self.assertTrue(is_common_password("Password123"))
        self.assertFalse(is_common_password("Tr0ub4dor&3#xYz9"))

    def test_password_feedback_weak_and_repeated(self):
        feedback = get_password_feedback("aaa111")
        self.assertIn("Increase length to at least 12 characters.", feedback)
        self.assertIn("Add uppercase letters (A-Z).", feedback)
        self.assertIn("Add special symbols (!@#$%^&*).", feedback)
        self.assertIn(
            "Avoid repeating the same character 3+ times in a row.", feedback
        )

    def test_password_feedback_strong_clean(self):
        self.assertEqual(get_password_feedback("Tr0ub4dor&3#xYz9"), [])

    def test_analyze_password_dict_structure(self):
        report = analyze_password("password")
        self.assertEqual(report["length"], 8)
        self.assertTrue(report["is_common"])
        self.assertIn("entropy_bits", report)
        self.assertIn("crack_time", report)
        self.assertIsInstance(report["suggestions"], list)

    def test_estimate_crack_time_instant(self):
        self.assertEqual(estimate_crack_time(20.0), "Instant (< 1 second)")

    def test_estimate_crack_time_extreme_entropy(self):
        self.assertEqual(estimate_crack_time(1200.0), "Billion+ years")

    def test_generate_password_length(self):
        pwd = generate_password(20)
        self.assertEqual(len(pwd), 20)

    def test_generate_password_no_symbols(self):
        pwd = generate_password(24, use_symbols=False)
        self.assertEqual(len(pwd), 24)
        self.assertTrue(pwd.isalnum())

    def test_generate_password_exclude_ambiguous(self):
        pwd = generate_password(120, exclude_ambiguous=True)
        self.assertFalse(any(c in AMBIGUOUS_CHARS for c in pwd))

    def test_generate_password_min_length_error(self):
        with self.assertRaises(ValueError):
            generate_password(4)

    def test_generate_multiple_passwords(self):
        pwds = generate_passwords(count=3, length=12)
        self.assertEqual(len(pwds), 3)
        self.assertTrue(all(len(p) == 12 for p in pwds))

    def test_generate_multiple_passwords_exclude_ambiguous(self):
        pwds = generate_passwords(count=5, length=32, exclude_ambiguous=True)
        for pwd in pwds:
            self.assertFalse(any(c in AMBIGUOUS_CHARS for c in pwd))

    def test_generate_multiple_passwords_invalid_count(self):
        with self.assertRaises(ValueError):
            generate_passwords(count=0)

    def test_generate_passphrase_format(self):
        phrase = generate_passphrase(words=5, separator="_")
        parts = phrase.split("_")
        self.assertEqual(len(parts), 5)

    def test_generate_passphrase_min_words_error(self):
        with self.assertRaises(ValueError):
            generate_passphrase(words=2)


if __name__ == "__main__":
    unittest.main()