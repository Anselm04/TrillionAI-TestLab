from collections import defaultdict
import dis
import inspect
import sys
import unittest

from python_straight_line_definitions_test import run_loads


def observe(body):
    return run_loads("def f(flag, initial):\n" + body, schemaVersion=2)


def branch_and_loop(selector, flag):
    if selector:
        x = 10
    else:
        x = 20
    while flag:
        sampled = x
        x = 30
    return x


class Repeat:
    def __init__(self, iterations):
        self.remaining = iterations

    def __bool__(self):
        self.remaining -= 1
        return self.remaining >= 0


class StructuredDefinitionsTests(unittest.TestCase):
    def test_cpython_opcode_oracle_agrees_on_branch_and_loop_definitions(self):
        # Execute only the test-owned function. The worker receives its text separately.
        code = branch_and_loop.__code__
        instructions = {instruction.offset: instruction for instruction in dis.get_instructions(code)}
        observed = defaultdict(set)
        last_store = None

        def trace(_code, offset):
            nonlocal last_store
            instruction = instructions[offset]
            line = instruction.positions.lineno - code.co_firstlineno + 1
            if instruction.opname == "STORE_FAST" and instruction.argval == "x":
                last_store = line
            if instruction.opname in {"LOAD_FAST", "LOAD_FAST_CHECK"} and instruction.argval == "x":
                observed[line].add(last_store)

        monitor = sys.monitoring
        tool_id = 3
        monitor.use_tool_id(tool_id, "testlab-reaching-definitions-oracle")
        try:
            monitor.register_callback(tool_id, monitor.events.INSTRUCTION, trace)
            monitor.set_local_events(tool_id, code, monitor.events.INSTRUCTION)
            for selector in (False, True):
                for iterations in (0, 1, 2):
                    last_store = None
                    branch_and_loop(selector, Repeat(iterations))
        finally:
            monitor.set_local_events(tool_id, code, 0)
            monitor.register_callback(tool_id, monitor.events.INSTRUCTION, None)
            monitor.free_tool_id(tool_id)
        self.assertEqual(dict(observed), {7: {3, 5, 8}, 9: {3, 5, 8}})

        report = run_loads(inspect.getsource(branch_and_loop), schemaVersion=2)
        self.assertEqual(report["status"], "CLASSIFIED", report)
        predicted = {use["line"]: {definition["line"] for definition in use["definitions"]}
                     for use in report["uses"] if use["name"] == "x"}
        self.assertEqual(predicted, dict(observed))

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

    def test_for_target_is_bound_only_on_iteration(self):
        report = observe(
            "    for x in initial:\n        y = x\n    return x\n"
        )
        self.assertEqual(report["status"], "CLASSIFIED", report)
        iterator, body, after = report["uses"]
        self.assertEqual(iterator["classification"], "UNIQUE_REACHING_DEFINITION")
        self.assertEqual(body["classification"], "UNIQUE_REACHING_DEFINITION")
        self.assertEqual(body["definitions"], [{"kind": "LOOP_TARGET", "line": 2, "column": 8}])
        self.assertEqual(after["classification"], "POSSIBLY_UNBOUND_LOCAL")
        self.assertEqual(after["definitions"], body["definitions"])

    def test_for_back_edge_does_not_reevaluate_iterable_expression(self):
        report = observe(
            "    for flag in flag:\n        if initial:\n            continue\n"
            "        x = flag\n        break\n    else:\n        x = initial\n    return x\n"
        )
        self.assertEqual(report["status"], "CLASSIFIED", report)
        reads = [use for use in report["uses"] if use["name"] == "flag"]
        self.assertEqual([use["definitions"][0]["kind"] for use in reads], ["PARAMETER", "LOOP_TARGET"])
        self.assertEqual([definition["line"] for definition in report["uses"][-1]["definitions"]], [5, 8])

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
