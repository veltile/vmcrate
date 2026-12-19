#!/usr/bin/env python3
"""Unit tests for scripts/check-test-inventory.py (unittest, standard library).

Run: python3 -I scripts/test-check-test-inventory.py
"""

import importlib.util
import os
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
_SPEC = importlib.util.spec_from_file_location(
    "check_test_inventory", os.path.join(_HERE, "check-test-inventory.py")
)
gate = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(gate)

HASH = "0123456789abcdef"

# A realistic two-target log slice (lib unit tests + one integration suite).
OK_LOG = f"""\
   Compiling vmcrate v0.1.0-beta.2
     Running unittests src/lib.rs (target/debug/deps/vmcrate-{HASH})
running 2 tests
test one ... ok
test two ... ok

test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s

     Running tests/cli.rs (target/debug/deps/cli-{HASH})
running 1 test
test three ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s
"""

OK_INVENTORY = f"""\
# vmcrate test inventory (fixture)
lib:vmcrate 2          # deps file name minus the -<16 hex> suffix
test:cli 1
"""


class OkTestCase(unittest.TestCase):
    def test_ok_log_passes(self):
        code, reasons = gate.check(OK_INVENTORY, OK_LOG, tag="macos-aarch64")
        self.assertEqual((code, reasons), (0, []))


class MissingTargetCase(unittest.TestCase):
    def test_required_target_missing_from_log(self):
        inventory = OK_INVENTORY + "test:guest_transport 3\n"
        code, reasons = gate.check(inventory, OK_LOG, tag="macos-aarch64")
        self.assertEqual(code, 1)
        self.assertEqual(reasons, ["missing target: test:guest_transport"])


class ZeroTestsCase(unittest.TestCase):
    def test_zero_tests_fails_even_with_minimum_zero_line(self):
        log = OK_LOG + f"""\
     Running unittests src/main.rs (target/debug/deps/vmcrate-{HASH})
running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
"""
        inventory = OK_INVENTORY + "bin:vmcrate 0\n"
        code, reasons = gate.check(inventory, log, tag="macos-aarch64")
        self.assertEqual(code, 1)
        self.assertEqual(reasons, ["zero tests: bin:vmcrate (expected at least 0)"])

    def test_zero_tests_registered_under_other_host_tag_is_not_required(self):
        log = OK_LOG + f"""\
     Running tests/macos_only.rs (target/debug/deps/macos_only-{HASH})
running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
"""
        inventory = OK_INVENTORY + "test:macos_only 1 macos-aarch64\n"
        code, reasons = gate.check(inventory, log, tag="linux-x86_64")
        self.assertEqual((code, reasons), (0, []))


class BelowMinimumCase(unittest.TestCase):
    def test_below_minimum(self):
        inventory = OK_INVENTORY.replace("lib:vmcrate 2", "lib:vmcrate 5")
        code, reasons = gate.check(inventory, OK_LOG, tag="macos-aarch64")
        self.assertEqual(code, 1)
        self.assertEqual(reasons, ["below minimum: lib:vmcrate (passed 2, minimum 5)"])


class FailedTargetCase(unittest.TestCase):
    def test_failed_result_line(self):
        log = OK_LOG.replace(
            "test result: ok. 1 passed; 0 failed",
            "test result: FAILED. 1 passed; 1 failed",
        )
        code, reasons = gate.check(OK_INVENTORY, log, tag="macos-aarch64")
        self.assertEqual(code, 1)
        self.assertEqual(reasons, ["failed target: test:cli"])


class UnregisteredTargetCase(unittest.TestCase):
    def test_log_target_not_listed_anywhere(self):
        log = OK_LOG + f"""\
     Running tests/new_suite.rs (target/debug/deps/new_suite-{HASH})
running 3 tests

test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s
"""
        code, reasons = gate.check(OK_INVENTORY, log, tag="macos-aarch64")
        self.assertEqual(code, 1)
        self.assertEqual(reasons, ["unregistered target: test:new_suite"])


class HostTagFilteringCase(unittest.TestCase):
    INVENTORY = OK_INVENTORY + "test:project_recovery 23 macos-aarch64\n"

    def test_tagged_target_required_only_on_matching_host(self):
        code, reasons = gate.check(self.INVENTORY, OK_LOG, tag="macos-aarch64")
        self.assertEqual(code, 1)
        self.assertEqual(reasons, ["missing target: test:project_recovery"])

    def test_tagged_target_not_required_on_other_host(self):
        code, reasons = gate.check(self.INVENTORY, OK_LOG, tag="linux-x86_64")
        self.assertEqual((code, reasons), (0, []))


class NamingCase(unittest.TestCase):
    def test_bin_name_and_doc_tests_and_build_dir_paths(self):
        log = f"""\
     Running unittests src/lib.rs (target/debug/build/guest-agent/6087c17f66ccb22c/out/guest_agent-6087c17f66ccb22c)
running 12 tests

test result: ok. 12 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running unittests src/main.rs (target/debug/build/guest-agent/1a217ed114815f2e/out/vmagent-1a217ed114815f2e)
running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

        Doc-tests micro-rpc
running 3 tests

test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.10s
"""
        inventory = "lib:guest_agent 12\nbin:vmagent 0 none\ndoc:micro-rpc 3\n"
        code, reasons = gate.check(inventory, log, tag="macos-aarch64")
        self.assertEqual((code, reasons), (0, []))

    def test_host_tag_from_uname_shape(self):
        import collections

        Linux = collections.namedtuple("uname", "sysname machine")
        self.assertEqual(gate.host_tag(Linux("Linux", "x86_64")), "linux-x86_64")
        self.assertEqual(gate.host_tag(Linux("Darwin", "arm64")), "macos-aarch64")
        self.assertEqual(gate.host_tag(Linux("Linux", "aarch64")), "linux-aarch64")


class InventoryErrorsCase(unittest.TestCase):
    def test_bad_inventory_line_fails_closed(self):
        code, reasons = gate.check("lib:vmcrate notanumber\n", OK_LOG, tag="macos-aarch64")
        self.assertEqual(code, 1)
        self.assertTrue(reasons and reasons[0].startswith("inventory error: line 1:"))

    def test_result_line_without_header_fails_closed(self):
        log = "test result: ok. 5 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.1s\n"
        code, reasons = gate.check(OK_INVENTORY, log, tag="macos-aarch64")
        self.assertEqual(code, 1)
        self.assertTrue(reasons[0].startswith("log error: line 1:"))

    def test_header_without_result_line_fails_closed(self):
        log = f"""\
     Running unittests src/lib.rs (target/debug/deps/vmcrate-{HASH})
running 2 tests

     Running tests/cli.rs (target/debug/deps/cli-{HASH})
running 1 test

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s
"""
        code, reasons = gate.check(OK_INVENTORY, log, tag="macos-aarch64")
        self.assertEqual(code, 1)
        self.assertEqual(reasons[0], "log error: line 1: no `test result:` line for target lib:vmcrate")


if __name__ == "__main__":
    unittest.main(verbosity=2)
