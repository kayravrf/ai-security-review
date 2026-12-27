import unittest

from build_diff import redact_line


class RedactLineTest(unittest.TestCase):
    def test_reported_line_is_blanked(self):
        found = {("a.py", 2)}
        self.assertEqual(redact_line(found, "a.py", 2, "secret"), "a.py:2: ")

    def test_marker_text_alone_is_kept(self):
        line = 'if "gitleaks:allow" in text:'
        self.assertEqual(redact_line(set(), "a.py", 1, line), "a.py:1: " + line)


if __name__ == "__main__":
    unittest.main()
