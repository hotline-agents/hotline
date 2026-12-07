from pathlib import Path
import tempfile
import textwrap
import unittest

import ci_native
from ci_native import Unsupported, missing, parse, selects, signals


def test_in(package, name, kind="lib"):
    return dict(package=package, kind=kind, binary=package, binary_id=package, name=name)


class Filterset(unittest.TestCase):
    def test_rules_combine_as_nextest_reads_them(self):
        rule = parse("not package(a) and (package(b) | package(c) & test(/^x::/))")
        self.assertFalse(selects(rule, test_in("a", "x::t")))
        self.assertTrue(selects(rule, test_in("b", "y::t")))
        self.assertTrue(selects(rule, test_in("c", "x::t")))
        self.assertFalse(selects(rule, test_in("c", "y::t")))

    def test_a_package_name_is_a_substring_unless_it_is_exact(self):
        self.assertTrue(selects(parse("package(core)"), test_in("hotline-core", "t")))
        self.assertFalse(selects(parse("package(=core)"), test_in("hotline-core", "t")))
        self.assertTrue(selects(parse("package(=core)"), test_in("core", "t")))

    def test_a_continued_regex_reads_as_one_alternation(self):
        rule = parse("kind(lib) & test(/^(a|b::c)::/)")
        self.assertTrue(selects(rule, test_in("p", "b::c::t")))
        self.assertFalse(selects(rule, test_in("p", "b::d::t")))
        self.assertFalse(selects(rule, test_in("p", "a::t", kind="test")))

    def test_a_predicate_this_check_cannot_evaluate_is_refused(self):
        for text in ("platform(host)", "deps(a)", "package(a"):
            with self.subTest(text=text):
                with self.assertRaises(Unsupported):
                    parse(text)


class Signals(unittest.TestCase):
    def test_each_kind_of_platform_contact_is_found(self):
        cases = {
            "file": "let _ = std::fs::read(path);",
            "process": "let child = Command::new(\"x\");",
            "socket": "let l = TcpListener::bind(addr);",
            "cfg": "#[cfg(windows)]\nfn a() {}",
            "keychain": "use keyring::Entry;",
            "environment": "let home = std::env::var(\"HOME\");",
            "shell": "let sh = \"/bin/sh\";",
        }
        for kind, code in cases.items():
            with self.subTest(kind=kind):
                self.assertIn(kind, signals(code))

    def test_comments_and_plain_test_cfg_carry_no_signal(self):
        self.assertEqual(signals("// std::fs::read\n/* Command::new */\n#[cfg(test)]\nmod tests {}"), [])


def write(root, files):
    for relative, text in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(text))


def tree(root, filterset, files):
    write(root, {
        ".config/nextest.toml": f'[profile.ci-native]\ndefault-filter = """{filterset}"""\n',
        "crates/core/Cargo.toml": '[package]\nname = "core"\n',
        **{f"crates/core/{name}": text for name, text in files.items()},
    })
    return root / ".config/nextest.toml"


class Coverage(unittest.TestCase):
    def check(self, filterset, files):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = tree(root, filterset, files)
            return [(crate, relative) for crate, relative, _, _ in missing(root, config)]

    FILES = {
        "src/lib.rs": "mod disk;\nmod pure;\n",
        "src/disk.rs": "fn read() { std::fs::read(\"x\"); }\n",
        "src/pure.rs": "fn add() {}\n",
    }

    def test_a_module_that_opens_a_file_must_be_selected(self):
        self.assertEqual(self.check("package(core) & not test(/^disk::/)", self.FILES), [("core", "src/disk.rs")])
        self.assertEqual(self.check("package(core) & not test(/^pure::/)", self.FILES), [])

    def test_a_crate_the_rules_never_name_is_found_out(self):
        self.assertEqual(self.check("package(other)", self.FILES), [("core", "src/disk.rs")])

    def test_a_module_left_out_while_pure_becomes_a_gap_when_it_gains_a_signal(self):
        files = dict(self.FILES, **{"src/pure.rs": "fn run() { Command::new(\"x\"); }\n"})
        self.assertEqual(self.check("package(core) & not test(/^pure::/)", files), [("core", "src/pure.rs")])

    def test_a_module_whose_tests_touch_a_file_selects_the_tests_beside_it(self):
        files = {
            "src/lib.rs": "mod unit;\n",
            "src/unit.rs": "fn add() {}\n",
            "src/unit/tests.rs": "fn t() { let d = tempfile::tempdir(); }\n",
            "src/unit/tests/more.rs": "fn t() {}\n",
        }
        # The fixture in unit::tests is shared by unit::tests::more through `use super::*`.
        self.assertEqual(self.check("package(core) & not test(/^unit::tests::more::/)", files),
                         [("core", "src/unit/tests.rs")])
        self.assertEqual(self.check("package(core) & not test(/^unit::/)", files), [("core", "src/unit/tests.rs")])
        self.assertEqual(self.check("package(core)", files), [])

    def test_a_test_that_calls_into_a_module_that_touches_the_platform_is_selected(self):
        # The Windows restore bug: tests that only called backup::hold failed
        # there, and none of their own text opened a file.
        files = {
            "src/lib.rs": "",
            "src/backup.rs": "pub fn hold() { std::fs::write(\"hold\", \"\"); }\n",
            "src/inbox.rs": "pub fn wake() {}\n",
            "src/inbox/tests.rs": "",
            "src/inbox/tests/pick_up.rs": "fn t() { crate::backup::hold(); }\n",
            "src/inbox/tests/quiet.rs": "fn t() { crate::inbox::wake(); }\n",
        }
        hold = "package(core) & not test(/^inbox::tests::pick_up::/)"
        self.assertEqual(self.check(hold, files), [("core", "src/inbox/tests/pick_up.rs")])
        quiet = "package(core) & not test(/^inbox::tests::quiet::/)"
        self.assertEqual(self.check(quiet, files), [])

    def test_a_module_naming_the_modules_it_sits_in_is_not_calling_out(self):
        files = {
            "src/lib.rs": "",
            "src/session.rs": "pub fn open() { std::fs::read(\"x\"); }\n",
            "src/session/face.rs": "",
            "src/session/face/tests.rs": "fn t() { crate::session::open(); }\n",
        }
        self.assertEqual(self.check("package(core) & not test(/^session::face::/)", files), [])

    def test_integration_test_files_and_fixtures(self):
        files = {
            "src/lib.rs": "",
            "tests/net.rs": "fn t() { UdpSocket::bind(a); }\n",
            "tests/fixtures/agent.rs": "fn t() { Command::new(\"x\"); }\n",
        }
        self.assertEqual(self.check("package(core) & kind(lib)", files), [("core", "tests/net.rs")])
        self.assertEqual(self.check("package(core)", files), [])

    def test_a_profile_without_a_default_filter_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "nextest.toml"
            config.write_text("[profile.ci-native]\nretries = 1\n")
            with self.assertRaises(SystemExit):
                ci_native.profile_filter(config)


if __name__ == "__main__":
    unittest.main()
