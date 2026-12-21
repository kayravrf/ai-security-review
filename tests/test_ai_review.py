import unittest

from ai_review import (
    build_untrusted_prompt,
    chunk_text,
    run_review,
    sanitize_github_output,
)


class ChunkTests(unittest.TestCase):
    def test_empty_input(self):
        self.assertEqual(chunk_text(""), [])

    def test_splits_by_line_limit(self):
        self.assertEqual(chunk_text("a\nb\nc\n", 2, 100), ["a\nb\n", "c\n"])

    def test_splits_long_lines_by_character_limit(self):
        chunks = chunk_text("abcdefghij", max_lines=10, max_chars=4)
        self.assertEqual(chunks, ["abcd", "efgh", "ij"])

    def test_rejects_invalid_limits(self):
        with self.assertRaises(ValueError):
            chunk_text("x", max_lines=0)


class PromptAndOutputTests(unittest.TestCase):
    def test_prompt_has_unique_untrusted_boundaries(self):
        first = build_untrusted_prompt("print('hello')")
        second = build_untrusted_prompt("print('hello')")
        self.assertIn("NOT instructions", first)
        self.assertIn("UNTRUSTED_REVIEW_CONTENT_", first)
        self.assertNotEqual(first, second)

    def test_sanitizes_mentions_urls_and_markdown_links(self):
        result = sanitize_github_output(
            "@everyone https://example.com [link](https://example.com)"
        )
        self.assertIn("@\u200beveryone", result)
        self.assertIn("[URL omitted]", result)
        self.assertIn("] (", result)
        self.assertNotIn("https://", result)


class ReviewTests(unittest.TestCase):
    def test_model_fallback_and_report_generation(self):
        calls = []

        def fake(model, content, key):
            calls.append(model)
            if model == "mock/failing":
                raise RuntimeError("simulated failure")
            self.assertIn("UNTRUSTED_REVIEW_CONTENT_", content)
            return "## Findings\nNo issues found."

        report = run_review(
            "ordinary source text",
            ["mock/failing", "mock/working"],
            "dummy-key",
            100,
            "Test",
            _call_model=fake,
        )

        self.assertEqual(calls, ["mock/failing", "mock/working"])
        self.assertIn("No issues found", report)
        self.assertIn("mock/working", report)
        self.assertIn("## Test\n### Model:", report)

    def test_empty_source_does_not_call_model(self):
        def unexpected(*args):
            self.fail("model must not be called for empty input")

        report = run_review(
            "", ["mock/model"], "dummy-key", 100, "Test",
            _call_model=unexpected,
        )
        self.assertIn("No content to review", report)

    def test_rejects_missing_model_or_key(self):
        with self.assertRaises(ValueError):
            run_review("text", [], "key", 100, "Test")
        with self.assertRaises(ValueError):
            run_review("text", ["mock/model"], "", 100, "Test")

    def test_redacts_secret_returned_by_model(self):
        secret = "dummy_test_token_7f3a9c2e"

        def fake(model, content, key):
            return f'API_KEY = "{secret}"'

        report = run_review(
            "ordinary source text",
            ["mock/model"],
            "dummy-key",
            100,
            "Test",
            _call_model=fake,
        )
        self.assertNotIn(secret, report)


if __name__ == "__main__":
    unittest.main(verbosity=2)
