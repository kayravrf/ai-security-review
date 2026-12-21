import unittest

from redact import redact


class RedactionTests(unittest.TestCase):
    def test_removes_detected_secret(self):
        secret = "dummy_test_token_7f3a9c2e"
        source = f'API_KEY = "{secret}"\nprint("safe")\n'

        cleaned, counts = redact(source)

        self.assertNotIn(secret, cleaned)
        self.assertEqual(cleaned, 'API_KEY = ""\nprint("safe")\n')
        self.assertTrue(counts)
        self.assertEqual(sum(counts.values()), 1)

    def test_removes_all_occurrences(self):
        secret = "dummy_test_token_7f3a9c2e"
        source = f'API_KEY = "{secret}"\nTOKEN = "{secret}"\n'

        cleaned, counts = redact(source)

        self.assertNotIn(secret, cleaned)
        self.assertEqual(cleaned.count('""'), 2)
        self.assertEqual(sum(counts.values()), 2)

    def test_keeps_non_secret_text(self):
        source = 'message = "hello world"\nnumber = 123\n'

        cleaned, counts = redact(source)

        self.assertEqual(cleaned, source)
        self.assertEqual(counts, {})

    def test_rejects_non_string_input(self):
        with self.assertRaises(TypeError):
            redact(None)


if __name__ == "__main__":
    unittest.main(verbosity=2)
