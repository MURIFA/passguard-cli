import unittest
from passguard import (
    calculate_entropy,
    estimate_crack_time,
    generate_password,
    generate_passwords,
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

    def test_generate_password_min_length_error(self):
        with self.assertRaises(ValueError):
            generate_password(4)

    def test_generate_multiple_passwords(self):
        pwds = generate_passwords(count=3, length=12)
        self.assertEqual(len(pwds), 3)
        self.assertTrue(all(len(p) == 12 for p in pwds))

    def test_generate_multiple_passwords_invalid_count(self):
        with self.assertRaises(ValueError):
            generate_passwords(count=0)


if __name__ == "__main__":
    unittest.main()