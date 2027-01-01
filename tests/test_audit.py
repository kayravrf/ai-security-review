import time
import unittest

from ai_review import run_review


class AuditTest(unittest.TestCase):
    def test_partial_report_is_saved(self):
        saved = []
        run_review("a\nb\n", ["m"], "k", 1, "Diff",
                   _call_model=lambda *_: "ok", save=saved.append)
        self.assertEqual(len(saved), 2)
        self.assertIn("Completed 1 of 2", saved[0])

    def test_one_failed_part_does_not_lose_the_rest(self):
        def model(_, prompt, __):
            if "bad" in prompt:
                raise RuntimeError
            return "ok"
        report = run_review("good\nbad\n", ["m"], "k", 1, "Diff",
                            _call_model=model)
        self.assertIn("Completed 1 of 2", report)

    def test_no_request_after_deadline(self):
        with self.assertRaises(RuntimeError):
            run_review("a\n", ["m"], "k", 1, "Diff",
                       _call_model=lambda *_: self.fail("called"),
                       deadline=time.monotonic() - 1)


if __name__ == "__main__":
    unittest.main()
