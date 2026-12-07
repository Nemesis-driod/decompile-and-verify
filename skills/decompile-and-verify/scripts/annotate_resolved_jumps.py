#!/usr/bin/env python3
"""Resolve and annotate Ghidra's UNRECOVERED_JUMPTABLE placeholder, where it reproducibly can be.

0.5.0: real-world testing against a 14,124-function Delphi binary found this placeholder in roughly
1 in 6 functions (2,537 of 14,124). Reading several directly: in every case the instruction Ghidra
calls an "unrecovered jump table" is really a single indirect jump/call used for one specific purpose
-- Delphi's try/finally compiles a protected block's cleanup code followed by an indirect jump back to
resume normal execution, and Ghidra's switch-table analyzer, built for genuine multi-way dispatch,
fails on this single-target case ("Too many branches") and leaves behind an opaque placeholder.

The target address is frequently visible right there in the assignment, in one of two equally
reliable forms: a bare hex literal, or a reference to a symbol Ghidra already created at that exact
address (&DAT_xxx, &LAB_xxx, &FUN_xxx -- whichever kind of symbol Ghidra's own earlier passes happened
to leave there). A real character count across the same binary found these two forms cover 57.7% of
all occurrences (25.9% + 31.8%). The remaining cases -- a stack-relative address (&stack0xNNN, 34.3%)
or a copy from another variable (4.5%) -- are NOT safely resolvable this way: a stack slot's address is
not a fixed code location, and a copied value needs real data-flow tracing to resolve correctly, which
this script does not attempt. Those are left exactly as Ghidra produced them, unannotated, rather than
guessed at. A wrong label would be worse than an honest placeholder.

Usage: annotate_resolved_jumps.py <decompiled-folder-or-single-.c-file> [--write]
Without --write, reports what it would change (a dry run). With --write, rewrites files in place.
"""
import argparse
import re
import sys
from pathlib import Path

PLACEHOLDER = "UNRECOVERED_JUMPTABLE"

# A single assignment statement to the placeholder, capturing the right-hand side. Deliberately broad
# (any RHS up to the semicolon, not just a "(code *)"-prefixed one) so every real shape -- including a
# bare variable copy like "UNRECOVERED_JUMPTABLE = pcVar1;", confirmed on the real binary -- is counted
# as seen. RESOLVABLE_RE below, not this one, is what decides which shapes actually get transformed.
ASSIGN_RE = re.compile(r"(?P<indent>[ \t]*)" + PLACEHOLDER + r" = (?P<rhs>.+?);\r?\n")

# The two high-confidence right-hand-side shapes: a bare hex literal, or a reference to a symbol
# Ghidra already named at a specific address (DAT_/LAB_/FUN_ -- whichever it happened to pick).
RESOLVABLE_RE = re.compile(r"^\(code \*\)(?:0x)?(?:&(?:DAT_|LAB_|FUN_))?(?P<addr>[0-9a-fA-F]+)$")


def annotate(text):
    """Returns (new_text, resolved_count, skipped_count) for one function's decompiled C."""
    if PLACEHOLDER not in text:
        return text, 0, 0
    resolved = skipped = 0

    def repl(m):
        nonlocal resolved, skipped
        rhs = m.group("rhs").strip()
        rm = RESOLVABLE_RE.match(rhs)
        if not rm:
            skipped += 1
            return m.group(0)                                     # unresolvable shape: leave untouched
        resolved += 1
        addr = rm.group("addr").lower()
        comment = (f"{m.group('indent')}/* Likely a Delphi try/finally cleanup: this indirect jump "
                   f"resolves to a single fixed target, 0x{addr}, which Ghidra's switch-table analyzer "
                   f"could not recognize as such (a known limitation, not a real multi-way dispatch). "
                   f"decompile-and-verify resolved it from the assignment on the line above. */\n")
        return m.group(0) + comment

    new_text = ASSIGN_RE.sub(repl, text)
    return new_text, resolved, skipped


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target", help="a decompiled/ folder, or a single .c file")
    ap.add_argument("--write", action="store_true", help="rewrite files in place (default: dry run, report only)")
    args = ap.parse_args()

    target = Path(args.target)
    files = [target] if target.is_file() else sorted(target.glob("*.c"))
    if not files:
        print(f"RESULT: SETUP_ERROR\nno .c files found at {target}", file=sys.stderr)
        sys.exit(2)

    total_resolved = total_skipped = files_changed = 0
    for f in files:
        text = f.read_text(encoding="utf-8", errors="replace")
        new_text, resolved, skipped = annotate(text)
        total_resolved += resolved
        total_skipped += skipped
        if resolved and args.write:
            f.write_text(new_text, encoding="utf-8")
            files_changed += 1

    print(f"RESULT: OK\nfiles scanned={len(files)}")
    print(f"placeholders resolved and annotated={total_resolved}" + ("" if args.write else " (dry run; pass --write to apply)"))
    print(f"placeholders left unresolved (stack-relative or copied value; not safely resolvable here)={total_skipped}")
    if args.write:
        print(f"files changed={files_changed}")


if __name__ == "__main__":
    main()
