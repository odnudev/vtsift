#!/usr/bin/env python3
"""Plant 12 bugs in vtsift one at a time, and check the tests catch each.

A test that checks nothing passes just the same, so this checks the checks: each bug
must fail a test. A panic fails one, a loop is caught by a span past the bytes given
(or the time limit), and a wrong answer by the comparisons with vte. Once the code is
proved, the Rattle build will refuse a bug that panics or loops before any test runs.

Run from the repository root: python3 scripts/plant-bugs.py
Each file is put back as it was after each bug, whatever happens.
"""

import os
import re
import signal
import subprocess
import sys

# (file, what it breaks, the text, the bug)
BUGS = [
    ("src/lib.rs", "a missed CAN: CAN no longer cancels a sequence",
     "0x18 | 0x1a => (State::Ground, act(Act::Execute)),\n        0x1b => (State::Escape, act(Act::Begin)),",
     "0x1a => (State::Ground, act(Act::Execute)),\n        0x1b => (State::Escape, act(Act::Begin)),"),
    ("src/lib.rs", "a dropped state: ESC ] goes to the SOS, PM and APC state, not OSC",
     "0x5d => (State::OscString, act(Act::Keep)),",
     "0x5d => (State::SosPmApcString, act(Act::Keep)),"),
    ("src/lib.rs", "a raw 9C no longer ends a DCS body",
     "0x9c => (State::Ground, after(Before::Unhook, Act::Drop)),",
     "0x9c => (state, act(Act::Drop)),"),
    ("src/lib.rs", "an overlong UTF-8 form (E0 80 to E0 9F) is taken as a character",
     "State::Utf8E0 => utf8(byte, 0xa0, 0xbf, State::Utf8Last, Act::More),",
     "State::Utf8E0 => utf8(byte, 0x80, 0xbf, State::Utf8Last, Act::More),"),
    ("src/lib.rs", "DEL is carried out as a control, not printed",
     "0x00..=0x1a | 0x1c..=0x1f => (State::Ground, act(Act::Execute)),",
     "0x00..=0x1a | 0x1c..=0x1f | 0x7f => (State::Ground, act(Act::Execute)),"),
    ("src/scan.rs", "an index past the end: one byte too many kept of an OSC",
     "} else if self.nosc < OSC_CAPACITY {",
     "} else if self.nosc <= OSC_CAPACITY {"),
    ("src/scan.rs", "an index past the end: a third intermediate kept",
     "if self.ninter == MAX_INTERMEDIATES {",
     "if self.ninter > MAX_INTERMEDIATES {"),
    ("src/scan.rs", "a loop: feed reads the same byte for ever",
     "            self.byte(bytes[i], out);\n            i += 1;\n",
     "            self.byte(bytes[i], out);\n"),
    ("src/scan.rs", "ST is missed: a string goes on after ESC \\",
     "if b == b'\\\\' {",
     "if b == b'/' {"),
    ("src/scan.rs", "an OSC's buffer isn't emptied when the next OSC begins",
     "self.nosc = 0;\n",
     ""),
    ("src/scan.rs", "a C1 control in UTF-8 is reported as its last byte only",
     "let start = if in_char { self.char_at } else { at };",
     "let start = at;"),
    ("src/scan.rs", "the last tag character, U+E007F, is called visible",
     "u >= 0xe0000 && u <= 0xe007f",
     "u >= 0xe0000 && u <= 0xe007e"),
]

LIMIT = 120  # seconds for one build and test run; a normal one takes under 20


def run_tests():
    """Run the tests; return (finished, names of failed tests, output)."""
    proc = subprocess.Popen(
        ["cargo", "test", "--release", "--no-fail-fast"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        start_new_session=True,
    )
    try:
        out, _ = proc.communicate(timeout=LIMIT)
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)
        out, _ = proc.communicate()
        return False, [], out
    failed = re.findall(r"^test (\S+) \.\.\. FAILED", out, re.M)
    if proc.returncode != 0 and not failed:
        if "error[" in out:
            raise SystemExit("a planted bug doesn't build:\n" + out[-3000:])
        # A test process that died, killed or out of memory, caught it too.
        failed = re.findall(r"process didn't exit successfully: `\S*/deps/(\w+)-\w+", out)
        failed = [f"{name} (died)" for name in failed] or ["cargo test (exit status)"]
    return True, failed, out


def main():
    finished, failed, out = run_tests()
    if not finished or failed:
        raise SystemExit("the tests fail with no bug planted:\n" + out[-3000:])
    missed = 0
    for n, (path, what, old, new) in enumerate(BUGS, 1):
        with open(path) as f:
            text = f.read()
        if text.count(old) != 1:
            raise SystemExit(f"bug {n}: its text isn't in {path} exactly once")
        try:
            with open(path, "w") as f:
                f.write(text.replace(old, new))
            finished, failed, _ = run_tests()
        finally:
            with open(path, "w") as f:
                f.write(text)
        if not finished:
            result = f"caught: the tests ran past {LIMIT} s"
        elif failed:
            result = "caught by " + ", ".join(failed)
        else:
            result = "MISSED"
            missed += 1
        print(f"{n:2}. {what}\n    {result}", flush=True)
    print(f"\n{len(BUGS) - missed} of {len(BUGS)} caught")
    sys.exit(1 if missed else 0)


if __name__ == "__main__":
    main()
