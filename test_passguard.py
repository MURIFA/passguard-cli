import unittest
from passguard import calculate_entropy, generate_password


class TestPassGuard(unittest.TestCase):
    def test_weak_password(self):
        entropy, rating = calculate_entropy("12345")
        self.assertLess(entropy, 36)
        self.assertEqual(rating, "Very Weak")

    def test_strong_password(self):
        entropy, rating = calculate_entropy("Tr0ub4dor&3#xYz9")
        self.assertGreaterEqual(entropy, 80)
        self.assertEqual(rating, "Strong")

    def test_generate_password_length(self):
        pwd = generate_password(20)
        self.assertEqual(len(pwd), 20)

    def test_generate_password_min_length_error(self):
        with self.assertRaises(ValueError):
            generate_password(4)


if __name__ == "__main__":
    unittest.main()