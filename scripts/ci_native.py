#!/usr/bin/env python3
"""Fail when the pull-request test selection leaves out code that touches the platform.

A pull request runs every test on Linux and the tests in `.config/nextest.toml`'s
`ci-native` profile on Windows and macOS. That profile's `default-filter` is a set
of rules (crates, test binaries and module paths). This script keeps the rules
honest: it reads the Rust sources for the signals below, works out which modules
carry one, and checks that the rules select each of them. A new module that opens
a file, starts a process or is compiled for one system only, and that no rule
selects, fails the Shared checks job until a rule names it.

Signals: files and paths, processes and the shell, sockets, the keychain, the
environment, and `cfg` on the operating system. A file carries a signal in its
own text or by naming (`crate::a::b`) another module that does, unless that
module is one it sits inside. A signal in a module selects the tests of that
module and the `tests` beside it; one in a test module also selects the test
modules below it, which share its fixtures. A module in doubt is in.

    python3 scripts/ci_native.py             check the profile (CI)
    python3 scripts/ci_native.py --required  list the modules a rule must select
"""
import argparse
import os
from pathlib import Path
import re
import sys
import tomllib

ROOT = Path(__file__).resolve().parent.parent
PROFILE = "ci-native"
# These tests run under `cargo test` in every job, whatever the profile (see
# .config/nextest.toml), so the profile leaves them out on purpose.
RUN_ELSEWHERE = {"hotline-contract"}

# Each signal is a reason a test could pass on one system and fail on another.
SIGNALS = {
    "file": r"\bstd::fs\b|\btokio::fs\b|\bfs::[a-z_]+\(|\bFile::(open|create|options)\b|\bOpenOptions\b"
            r"|\btempfile\b|\bTempDir\b|\btemp_dir\b|\bset_permissions\b|\bPermissionsExt\b|\bsymlink\w*\(|\bcanonicalize\b",
    "path": r"\bstd::path\b|\bPathBuf\b|\bPath::new\b|\bdirs::|\bhome_dir\b|\bdata_dir\b|\bcurrent_exe\b",
    "process": r"\bstd::process\b|\btokio::process\b|\bCommand::new\b|\bkill_on_drop\b|\bwaitpid\b|\blibc::|\bnix::",
    "shell": r"\"/bin/(ba)?sh\"|\"cmd(\.exe)?\"|\bpowershell\b|\"sh\"|\bSHELL\b|\bCOMSPEC\b",
    "socket": r"\bstd::net\b|\btokio::net\b|\bTcp(Listener|Stream)\b|\bUdpSocket\b|\bUnix(Listener|Stream|Datagram)\b"
              r"|\bSocketAddr\b|\bbind\(\"(127\.0\.0\.1|0\.0\.0\.0|\[::1\])",
    "keychain": r"\bkeyring\b|\bsecurity_framework\b|\bkeychain\b|\bwindows_sys\b|\bcore_foundation\b",
    "environment": r"\bstd::env::(var|vars|set_var|remove_var|current_dir|set_current_dir)\b|\benv::(var|set_var|remove_var)\b",
    "cfg": r"\bcfg!?\s*\(\s*(not\s*\(\s*)?(any\s*\(|all\s*\()?\s*(target_os|target_family|windows|unix|target_pointer_width)\b"
           r"|\bcfg_attr\s*\(\s*(windows|unix|target_os)",
}
SIGNAL_RES = {name: re.compile(pattern) for name, pattern in SIGNALS.items()}

COMMENTS = re.compile(r"/\*.*?\*/|//[^\n]*", re.S)


def signals(text):
    """The signals a source file carries, comments aside."""
    code = COMMENTS.sub("", text)
    return sorted(name for name, found in SIGNAL_RES.items() if found.search(code))


# --- The filterset: the subset of nextest's language the profile may use ----

TOKENS = re.compile(
    r"\s*(?:(?P<regex>/(?:\\.|[^/\\])*/)|(?P<word>[a-z_]+)\(|(?P<op>&&|\|\||[&|!()+])|(?P<text>[^()\s&|!+]+))"
)


class Unsupported(Exception):
    pass


def tokenize(text):
    pos, out = 0, []
    text = text.strip()
    while pos < len(text):
        found = TOKENS.match(text, pos)
        if not found or found.end() == pos:
            raise Unsupported(f"cannot read the filterset at: {text[pos:pos + 30]!r}")
        pos = found.end()
        for kind in ("regex", "word", "op", "text"):
            if found.group(kind) is not None:
                out.append((kind, found.group(kind)))
                break
    return out


def parse(text):
    """or < and < not < a term; `and`/`&`, `or`/`|`/`+`, `not`/`!`, parentheses."""
    tokens = tokenize(re.sub(r"\b(and|or|not)\b(?!\()", lambda m: {"and": "&", "or": "|", "not": "!"}[m.group(1)], text))
    at = 0

    def peek():
        return tokens[at] if at < len(tokens) else (None, None)

    def take():
        nonlocal at
        if at >= len(tokens):
            raise Unsupported("the filterset ends early")
        at += 1
        return tokens[at - 1]

    def either():
        left = both()
        while peek()[1] in {"|", "||", "+"}:
            take()
            left = ("or", left, both())
        return left

    def both():
        left = negated()
        while peek()[1] in {"&", "&&"}:
            take()
            left = ("and", left, negated())
        return left

    def negated():
        if peek()[1] == "!":
            take()
            return ("not", negated())
        return term()

    def term():
        kind, value = take()
        if value == "(":
            inner = either()
            if take()[1] != ")":
                raise Unsupported("a parenthesis is not closed")
            return inner
        if kind != "word":
            raise Unsupported(f"expected a predicate, found {value!r}")
        if value not in {"package", "kind", "binary", "binary_id", "test"}:
            raise Unsupported(f"the predicate {value}() is not one this check can evaluate")
        argument = take()
        if take()[1] != ")":
            raise Unsupported(f"{value}( is not closed")
        text = argument[1]
        if argument[0] == "regex":
            return (value, "regex", re.compile(text[1:-1]))
        if text.startswith("="):
            return (value, "equals", text[1:])
        return (value, "contains", text)

    tree = either()
    if at != len(tokens):
        raise Unsupported(f"unread filterset after {tokens[at][1]!r}")
    return tree


def selects(tree, test):
    """Whether the filterset runs `test`, a dict of package, kind, binary, binary_id and name."""
    if tree[0] == "and":
        return selects(tree[1], test) and selects(tree[2], test)
    if tree[0] == "or":
        return selects(tree[1], test) or selects(tree[2], test)
    if tree[0] == "not":
        return not selects(tree[1], test)
    predicate, how, argument = tree
    value = test["name" if predicate == "test" else predicate]
    if how == "regex":
        return argument.search(value) is not None
    if how == "equals":
        return value == argument
    return argument in value


# --- The source tree: which module each file is, and which tests it names ---

def crate_name(manifest):
    inside = False
    for line in manifest.read_text().splitlines():
        if line.strip().startswith("["):
            inside = line.strip() == "[package]"
        elif inside and (found := re.match(r'name\s*=\s*"([^"]+)"', line.strip())):
            return found.group(1)
    raise SystemExit(f"{manifest} names no package")


def module_path(relative):
    """`a/b.rs` and `a/b/mod.rs` are module `a::b`; the crate root is empty."""
    parts = list(relative.with_suffix("").parts)
    if parts and parts[-1] in {"mod", "lib", "main"}:
        parts.pop()
    return parts


def probes(crate, relative, crate_dir):
    """The tests a source file stands for.

    Its own module and the `tests` beside it. A file that is itself a test
    module also stands for the test modules below it: they share its fixtures
    through `use super::*`, so what it touches they touch.
    """
    kind, *rest = relative.parts
    if kind == "src":
        sub = Path(*rest)
        if rest[0] == "bin" or sub.name == "main.rs":
            name = sub.stem if rest[0] == "bin" and len(rest) > 1 else crate
            base = dict(package=crate, kind="bin", binary=name, binary_id=f"{crate}::bin/{name}")
            path = module_path(Path(*rest[2:])) if rest[0] == "bin" and len(rest) > 2 else []
        else:
            base = dict(package=crate, kind="lib", binary=crate, binary_id=crate)
            path = module_path(sub)
    else:  # tests/<name>.rs, or tests/<name>/<module>.rs inside the binary <name>
        sub = Path(*rest)
        binary = sub.parts[0] if len(sub.parts) > 1 else sub.stem
        base = dict(package=crate, kind="test", binary=binary, binary_id=f"{crate}::{binary}")
        path = module_path(Path(*sub.parts[1:])) if len(sub.parts) > 1 else []
    names = [[*path, "__probe"]]
    in_tests = any(part == "tests" or part.endswith("_tests") for part in path)
    if not in_tests:
        names.append([*path, "tests", "__probe"])
    elif relative.name != "mod.rs":
        below = (crate_dir / relative).with_suffix("")
        for child in sorted(below.rglob("*.rs")) if below.is_dir() else []:
            names.append([*path, *module_path(child.relative_to(below)), "__probe"])
    return [dict(base, name="::".join(name)) for name in names]



CRATE_PATH = re.compile(r"\bcrate::((?:[A-Za-z_]\w*::)*)(?:\{([^{}]*)\}|([A-Za-z_]\w*))")


def references(text):
    """The module paths a file names through `crate::`, each a tuple of segments."""
    found = set()
    for prefix, group, last in CRATE_PATH.findall(COMMENTS.sub("", text)):
        base = [part for part in prefix.split("::") if part]
        if group:
            for item in group.split(","):
                head = re.match(r"\s*([A-Za-z_]\w*(?:::[A-Za-z_]\w*)*)", item)
                found.add(tuple(base + (head.group(1).split("::") if head else [])))
        else:
            found.add(tuple(base + [last]))
    return found


def resolve(modules, path):
    """The deepest module a path reaches, the rest being items in it: (module path, file)."""
    for end in range(len(path), 0, -1):
        if path[:end] in modules:
            return path[:end], modules[path[:end]]
    return None, None


def required(root):
    """Every source file that touches the platform, itself or through a module it names.

    Returns (crate, path, signals, probes). A file that calls into another
    module that carries a signal (a test that calls `crate::backup::hold` runs
    the file system code in it) stands for the platform too, whatever its own
    text says.
    """
    sources = {}
    for manifest in sorted((root / "crates").glob("*/Cargo.toml")):
        crate_dir = manifest.parent
        crate = crate_name(manifest)
        if crate in RUN_ELSEWHERE:
            continue
        for tree in ("src", "tests"):
            for path in sorted((crate_dir / tree).rglob("*.rs")) if (crate_dir / tree).is_dir() else []:
                relative = path.relative_to(crate_dir)
                if "fixtures" in relative.parts:
                    continue
                sources[(crate, relative.as_posix())] = (crate_dir, relative, path.read_text(encoding="utf-8", errors="replace"))
    own = {key: signals(text) for key, (_, _, text) in sources.items()}
    modules = {}
    for (crate, name), (_, relative, _) in sources.items():
        if relative.parts[0] == "src":
            modules.setdefault(crate, {})[tuple(module_path(Path(*relative.parts[1:])))] = (crate, name)
    found = []
    for key, (crate_dir, relative, text) in sources.items():
        carried = list(own[key])
        if relative.parts[0] == "src":
            here = tuple(module_path(Path(*relative.parts[1:])))
            for path in sorted(references(text)):
                module, target = resolve(modules.get(key[0], {}), path)
                # A module naming its own parents is naming what it sits in, not
                # what it calls: `crate::session::` in a session test says only that.
                if target and target != key and here[:len(module)] != module and own[target] \
                        and "via " + target[1] not in carried:
                    carried.append("via " + target[1])
        if carried:
            found.append((key[0], key[1], carried, probes(key[0], relative, crate_dir)))
    return found


def profile_filter(config_path, profile=PROFILE):
    config = tomllib.loads(config_path.read_text())
    chosen = config.get("profile", {}).get(profile)
    if chosen is None:
        raise SystemExit(f"{config_path} has no [profile.{profile}]")
    if "default-filter" not in chosen:
        raise SystemExit(f"[profile.{profile}] sets no default-filter, so it would run every test")
    return chosen["default-filter"]


def missing(root, config_path):
    tree = parse(profile_filter(config_path))
    out = []
    for crate, relative, carried, tests in required(root):
        unselected = [t for t in tests if not selects(tree, t)]
        if unselected:
            out.append((crate, relative, carried, unselected))
    return out


def main():
    ask = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ask.add_argument("--required", action="store_true", help="list each module a signal requires, and stop")
    ask.add_argument("--root", type=Path, default=ROOT)
    args = ask.parse_args()
    if args.required:
        for crate, relative, carried, tests in required(args.root):
            print(f"{crate}\t{relative}\t{','.join(carried)}\t{tests[0]['name'].rsplit('::', 1)[0] or '-'}")
        return 0
    try:
        gaps = missing(args.root, args.root / ".config" / "nextest.toml")
    except Unsupported as why:
        print(f"ci_native: {why}", file=sys.stderr)
        return 2
    if not gaps:
        print(f"ci_native: [profile.{PROFILE}] selects every module that carries a platform signal")
        return 0
    print(f"ci_native: [profile.{PROFILE}] leaves out code that touches the platform. Add a rule to its "
          "default-filter in .config/nextest.toml for each module below:", file=sys.stderr)
    for crate, relative, carried, unselected in gaps:
        shown = unselected[0]["name"].rsplit("::", 1)[0] or "(crate root)"
        print(f"  {crate}  {relative}  [{', '.join(carried)}]  module {shown}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
