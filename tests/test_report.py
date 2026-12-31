import unittest

from ai_review import run_review, sanitize_github_output


class ReportTest(unittest.TestCase):
    def test_parts_are_grouped_by_model(self):
        text = "\n".join(str(n) for n in range(10))
        report = run_review(text, ["a", "b"], "k", 5, "Diff",
                            _call_model=lambda model, *_: "ok " + model)
        order = [line.split("`")[1] for line in report.splitlines()
                 if line.startswith("### Model")]
        self.assertEqual(order, sorted(order))
        self.assertEqual(order.count("a"), order.count("b"))

    def test_tags_cannot_rebuild_mentions_or_links(self):
        out = sanitize_github_output(
            "@<b></b>octocat [x]<i></i>(//evil.example/a) <<b>img src=x>")
        self.assertNotIn("@octocat", out)
        self.assertNotIn("](", out)
        self.assertNotIn(" (//evil", out)
        self.assertNotIn("<", out)


if __name__ == "__main__":
    unittest.main()
