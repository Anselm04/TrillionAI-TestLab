import unittest

from python_straight_line_definitions_test import run_loads


def observe(body):
    return run_loads("def f(flag, initial):\n" + body, schemaVersion=2)


class StructuredDefinitionsTests(unittest.TestCase):
    def test_branch_join_preserves_both_assignments(self):
        report = observe("    if flag:\n        x = initial\n    else:\n        x = 1\n    return x\n")
        self.assertEqual(report["status"], "CLASSIFIED", report)
        self.assertEqual(report["schemaVersion"], 2)
        use = report["uses"][-1]
        self.assertEqual(use["classification"], "MULTIPLE_REACHING_DEFINITIONS")
        self.assertEqual([d["line"] for d in use["definitions"]], [3, 5])
        self.assertFalse(use["mayBeUnbound"])

    def test_early_return_does_not_contribute_to_join(self):
        report = observe("    if flag:\n        x = 1\n        return x\n    return x\n")
        self.assertEqual(report["status"], "CLASSIFIED", report)
        self.assertEqual(report["uses"][-2]["definitions"][0]["line"], 3)
        self.assertEqual(report["uses"][-1]["classification"], "LOCAL_BEFORE_DEFINITION")
        self.assertTrue(report["uses"][-1]["mayBeUnbound"])

    def test_missing_branch_preserves_unbound_alternative(self):
        report = observe("    if flag:\n        x = 1\n    return x\n")
        self.assertEqual(report["status"], "CLASSIFIED", report)
        self.assertEqual(report["uses"][-1]["classification"], "POSSIBLY_UNBOUND_LOCAL")
        self.assertEqual([d["line"] for d in report["uses"][-1]["definitions"]], [3])

    def test_loop_fixed_point_and_zero_iterations(self):
        report = observe("    x = initial\n    while flag:\n        y = x\n        x = y\n    return x\n")
        self.assertEqual(report["status"], "CLASSIFIED", report)
        for use in (report["uses"][2], report["uses"][-1]):
            self.assertEqual([d["line"] for d in use["definitions"]], [2, 5])
            self.assertFalse(use["mayBeUnbound"])

    def test_break_bypasses_else_and_continue_returns_to_header(self):
        report = observe(
            "    while flag:\n        if initial:\n            x = 1\n            continue\n"
            "        x = 2\n        break\n    else:\n        x = 3\n    return x\n"
        )
        self.assertEqual(report["status"], "CLASSIFIED", report)
        self.assertEqual([d["line"] for d in report["uses"][-1]["definitions"]], [6, 9])

    def test_unsupported_dead_code_clears_report(self):
        report = observe("    return initial\n    x = call()\n")
        self.assertEqual(report["status"], "UNMODELED_SCOPE", report)
        self.assertEqual(report["uses"], [])

    def test_excessive_nesting_clears_report(self):
        body = "".join("    " * depth + "if flag:\n" for depth in range(1, 70))
        report = observe(body + "    " * 70 + "return initial\n")
        self.assertEqual(report["status"], "UNMODELED_SCOPE", report)
        self.assertEqual(report["uses"], [])


if __name__ == "__main__":
    unittest.main()
