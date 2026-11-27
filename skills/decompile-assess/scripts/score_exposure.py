#!/usr/bin/env python3
"""Recoverability (exposure) report from a Ghidra export, triage results and an optional recovery ledger.

Usage: score_exposure.py [--functions functions.csv] --triage triage.json [--ledger ledger.csv] [--json out.json]

The Recoverability Index (RI) is a v0, uncalibrated communication device. The measurement that matters is
cost-to-recover: how many attempts / how much time an agent needed per function (see section 4 of SKILL.md).
Components, each 0..1 where 1 means "most exposed":
  S symbol exposure   share of real functions that carry meaningful names (or debug info / unobfuscated managed code)
  L legibility        share of functions that decompile cleanly, penalised by goto density
  X embedded secrets  secret-like strings, endpoints, build paths visible in the binary
  R agent recovery    share of attempted functions an agent recovered (matched or equivalent-tested), from the ledger
A component that was not measured is left out and the others are re-weighted; the output says which are missing and why.
Not measured: S without a function inventory (unless the build is managed or has debug info), L when decompilation was not
run (a ghidra_export.py --no-decompile inventory), R without a ledger. RI is rounded to a whole number first and the bands
(75 and above HIGH, 40 to 74 MEDIUM, below 40 LOW) apply to that rounded number. With fewer than 3 attempted functions R is
flagged as a low sample; with only X measured the index is flagged as not meaningful.
"""
import argparse
import csv
import io
import json
import math
import re
import signal
import sys

if hasattr(signal, "SIGPIPE"):
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

WEIGHTS = {"S": 0.2, "L": 0.2, "X": 0.2, "R": 0.4}
CRT = {"_start", "_init", "_fini", "entry", "frame_dummy", "register_tm_clones", "deregister_tm_clones",
       "__do_global_dtors_aux", "_dl_relocate_static_pie", "__libc_csu_init", "__libc_csu_fini"}
CRT_PATTERN = re.compile(r"^_(DT_)?(INIT|FINI)(_\d+)?$")
MIN_SAMPLE = 3                                   # attempted functions needed before a recovery RATE means much
RECOVERED = {"matched", "equivalent-tested"}
ATTEMPTED = RECOVERED | {"unverified", "skipped"}


def load_functions(path):
    with open(path, newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    real = [r for r in rows if r["is_thunk"] != "true" and r["name"] not in CRT and not CRT_PATTERN.match(r["name"])
            and int(r["instructions"]) >= 3]
    return rows, real


def symbol_exposure(real, tri):
    if tri.get("has_debug_info") or tri.get("kind") in ("dotnet", "java", "android", "python", "wasm"):
        short = tri.get("short_class_names_ratio", 0.0)
        return 1.0 - short, "managed/bytecode or debug info present" + (f"; {short:.0%} short (obfuscated) class names" if short else "")
    if not real:
        return None, "no function inventory: run ghidra_export.py (triage alone cannot tell how many functions carry names)"
    named = sum(1 for r in real if r["named"] == "true")
    return named / len(real), f"{named} of {len(real)} functions carry names"


def legibility(rows):
    attempted = [r for r in rows if r["decompile_status"] != "skipped"]       # skipped = ghidra_export.py --no-decompile
    if not attempted:
        return None, "decompilation was not run (inventory-only export); re-export without --no-decompile"
    ok = [r for r in attempted if r["decompile_status"] == "ok"]
    ok_ratio = len(ok) / len(attempted)
    lines = sum(int(r["c_lines"]) for r in ok) or 1
    gotos_per_100 = 100 * sum(int(r["gotos"]) for r in ok) / lines
    penalty = min(1.0, gotos_per_100 / 10)
    return ok_ratio * (1 - penalty), f"{len(ok)}/{len(attempted)} decompile cleanly, {gotos_per_100:.1f} gotos per 100 lines"


def secret_exposure(tri):
    f = tri.get("findings", {})
    has_secret, has_net, has_paths = bool(f.get("secret_like")), bool(f.get("urls") or f.get("ips")), bool(f.get("build_paths"))
    x = 0.6 * has_secret + 0.2 * has_net + 0.2 * has_paths
    parts = [f"{len(f.get('secret_like', []))} secret-like", f"{len(f.get('urls', []))} URLs", f"{len(f.get('ips', []))} IPs",
             f"{len(f.get('build_paths', []))} build paths"]
    return x, ", ".join(parts)


def number(value, what, line, path):
    try:
        result = float(value or 0)
    except ValueError:
        result = math.nan
    if not math.isfinite(result):
        sys.exit(f"ERROR: ledger {path} line {line}: {what} {value!r} is not a number. Fix it, or run ledger.py summary to see all invalid rows.")
    return result


def recovery(ledger_path, current_sha=""):
    """Recovery rate from the ledger. Rows verified against a different build are not evidence about this one."""
    try:
        with open(ledger_path, newline="", encoding="utf-8-sig") as f:
            text = f.read()
    except UnicodeDecodeError as e:
        sys.exit(f"ERROR: ledger {ledger_path} is not valid UTF-8 ({e.reason} at byte {e.start}). Excel's plain CSV format saves in the Windows code page; save the ledger as CSV UTF-8 (or re-save it as UTF-8) and try again.")
    reader = csv.DictReader(io.StringIO(text, newline=""))
    missing = {"address", "name", "status", "attempts"} - set(reader.fieldnames or [])
    if missing:
        sys.exit(f"ERROR: ledger {ledger_path} is missing column(s) {sorted(missing)}. "
                 "Expected: address,name,status,oracle,attempts,seconds,notes")
    listed = [(n, r) for n, r in enumerate(reader, 2) if r.get("status", "").strip() in ATTEMPTED]
    rows, other_build, unpinned = [], 0, 0
    for n, r in listed:
        pinned = (r.get("build_sha256") or "").strip().lower()
        if pinned and current_sha and pinned != current_sha.lower():
            other_build += 1
            continue
        unpinned += 0 if pinned else 1
        rows.append((n, r))
    if not rows:
        why = (f"all {other_build} attempted rows were verified against a different build" if other_build
               else "ledger has no attempted functions")
        return None, why, {}
    won = [(n, r) for n, r in rows if r["status"].strip() in RECOVERED]
    attempts = sum(int(number(r.get("attempts"), "attempts", n, ledger_path)) for n, r in rows)
    seconds = sum(number(r.get("seconds"), "seconds", n, ledger_path) for n, r in rows)
    stats = {"attempted": len(rows), "recovered": len(won), "attempts_total": attempts,
             "attempts_per_recovered": round(attempts / len(won), 1) if won else None, "seconds_total": seconds or None,
             "unverified": sum(1 for n, r in rows if r["status"].strip() == "unverified"),
             "evidence": {"rows_considered": len(rows), "pinned_to_this_build": len(rows) - unpinned, "unpinned": unpinned,
                          "other_build_excluded": other_build}}
    stats["low_sample"] = len(rows) < MIN_SAMPLE
    note = f"{len(won)} of {len(rows)} attempted functions recovered in {attempts} attempts"
    if stats["low_sample"]:
        note += f"; LOW SAMPLE: only {len(rows)} attempted, at least {MIN_SAMPLE} are needed for a rate that means much"
    return len(won) / len(rows), note, stats


def band(ri):
    return "HIGH" if ri >= 75 else "MEDIUM" if ri >= 40 else "LOW"


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--functions", help="functions.csv from ghidra_export.py (omit for managed builds)")
    ap.add_argument("--triage", required=True)
    ap.add_argument("--ledger")
    ap.add_argument("--json")
    args = ap.parse_args()
    try:
        rows, real = load_functions(args.functions) if args.functions else ([], [])
        tri = json.load(open(args.triage, encoding="utf-8"))
    except (OSError, KeyError, json.JSONDecodeError) as e:
        sys.exit(f"ERROR: could not read inputs ({e!r}). Run scripts/triage.py --json and scripts/ghidra_export.py first.")

    comp, notes, stats = {}, {}, {}
    s_value, notes["S"] = symbol_exposure(real, tri)
    if s_value is not None:
        comp["S"] = s_value
    if rows:
        l_value, notes["L"] = legibility(rows)
        if l_value is not None:
            comp["L"] = l_value
    comp["X"], notes["X"] = secret_exposure(tri)
    if args.ledger:
        r, notes["R"], stats = recovery(args.ledger, tri.get("sha256", ""))
        if r is not None:
            comp["R"] = r

    total_w = sum(WEIGHTS[k] for k in comp)
    ri_exact = 100 * sum(WEIGHTS[k] * v for k, v in comp.items()) / total_w
    ri = int(math.floor(ri_exact + 0.5))                      # the number we print is the number the bands apply to
    partial = set(comp) <= {"X"}
    inconclusive = bool(tri.get("protection_hints")) or (tri.get("high_entropy_block_ratio", 0) > 0.5 and tri.get("format") not in ("JAR", "APK", "ZIP"))

    print(f"== recoverability: {tri.get('file')} ==")
    for k, label in (("S", "symbol exposure"), ("L", "legibility"), ("X", "embedded secrets"), ("R", "agent recovery")):
        if k in comp:
            print(f"{k} {label:<17}: {comp[k]:.2f}  ({notes[k]})")
        else:
            why = notes.get(k) or ("no ledger" if k == "R" else "no functions.csv")
            print(f"{k} {label:<17}: not measured ({why}); RI uses the other components")
    print(f"RI (v0, uncalibrated): {ri}/100  band: {band(ri)}" + ("  (NOT MEANINGFUL: only embedded secrets were measured)" if partial else ""))
    if partial:
        print("WARNING: only X (embedded secrets) was measured, so this index is not meaningful. Run ghidra_export.py for S and L "
              "(a function inventory) and a recovery pass for R, then score again.")
    if inconclusive:
        print("WARNING: packer/protector markers or very high entropy found. The static surface is inconclusive; run the "
              "recovery test on the unpacked or in-memory image before drawing conclusions.")
    if stats:
        per = f" ({stats['attempts_per_recovered']} per recovered function)" if stats["attempts_per_recovered"] is not None else " (none recovered)"
        print(f"cost-to-recover    : {stats['attempts_total']} attempts for {stats['recovered']} recovered functions{per}"
              + (f", {stats['seconds_total']:.0f}s" if stats.get("seconds_total") else "")
              + (f"; {stats['unverified']} unverified" if stats.get("unverified") else ""))
        if stats.get("low_sample"):
            print(f"WARNING: only {stats['attempted']} attempted function(s). R is a rate over too few functions to be reliable; "
                  f"attempt at least {MIN_SAMPLE} before reading anything into it.")
    ev = stats.get("evidence") if stats else None
    if ev:
        line = f"evidence           : {ev['pinned_to_this_build']} of {ev['rows_considered']} ledger rows pinned to this build"
        if ev["unpinned"]:
            line += f"; {ev['unpinned']} not pinned (trusted as given)"
        if ev["other_build_excluded"]:
            line += f"; {ev['other_build_excluded']} excluded (verified against a different build)"
        print(line)
    elif args.ledger and "R" not in comp and notes.get("R", "").startswith("all "):
        print(f"WARNING: {notes['R']}; none of them count here.")
    if tri.get("scan_truncated"):
        print("WARNING: triage scanned only part of the file; secrets, URLs and strings beyond that part were not examined.")
    if tri.get("malformed"):
        print("WARNING: the file header is malformed or truncated, so the format was not identified.")
    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump({"file": tri.get("file"), "components": comp, "notes": notes, "ri": ri, "ri_exact": round(ri_exact, 2), "band": band(ri),
                       "partial": partial, "surface_inconclusive": inconclusive, "recovery": stats,
                       "scan_truncated": bool(tri.get("scan_truncated")), "malformed": bool(tri.get("malformed"))}, f, indent=2)
        print(f"json               : {args.json}")


if __name__ == "__main__":
    main()
