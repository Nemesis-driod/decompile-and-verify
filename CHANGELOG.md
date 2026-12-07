# Changelog

## 0.5.0

A different kind of round from the patch releases before it. this one came from deliberately pointing the skill at real, independently-verified software across
several languages and runtimes (native C, C++, Delphi, and .NET; genuine open-source targets,  Every finding was
reproduced against the real binary before being fixed, consistent with every prior round.

- `triage.py`: the `credential-assignment` secret scanner matched across the boundary between two
  genuinely unrelated extracted strings — a prompt label like `"Password: "` (ending its own string
  there) immediately followed by a different string that happened to start with "Password" was
  misread as an assigned value. Confirmed independently on three real, unrelated binaries (PostgreSQL's
  `psql`, and Unity's engine runtime twice). Now scanned per extracted string, which closes this off
  structurally rather than special-casing the specific bytes that happened to trigger it.
- `rank_functions.py`: "named" stopped being a useful signal at real-world scale. On a real
  9,504-function C++ binary, roughly 150 of 272 "named" functions were statically-linked Microsoft
  UCRT/STL internals and C++ exception-handling runtime plumbing, not application code; on a real
  Delphi binary, the equivalent noise was import-thunk and RTL-startup symbols. Extended the existing
  CRT-noise filter (previously ELF/GCC-only) with the MSVC/UCRT and Delphi/Borland equivalents,
  confirmed against both real binaries: 41 fewer rows in the ranked worklist on the C++ binary, with
  every genuine application/library function (checked directly) still present.
- `ghidra_export.py`: the default 30-second per-function decompile timeout misreported real,
  decompilable functions as `timeout`. The single largest function in two different real binaries
  (11,304 and 8,465 instructions) each decompiled correctly given more time — 157 and 36 seconds —
  but were reported as failures under the old default. A second pass now automatically retries
  whichever functions timed out, largest first, with a longer budget (180s default), capped at 5
  retries so a binary with many genuine timeouts can't make one export run unbounded. Confirmed on the
  real binary this was found on: 0 decompile failures with the new default, reproducibly `timeout`
  again with retrying explicitly disabled.
- `ghidra_export.py`, new `annotate_resolved_jumps.py`: Ghidra's `UNRECOVERED_JUMPTABLE` placeholder
  showed up in roughly 1 in 6 functions on a real Delphi binary (2,537 of 14,124) — reading several
  directly, almost always a `try`/`finally` cleanup's single fixed-target indirect jump, which
  Ghidra's switch-table analyzer isn't built to recognize as such. Now automatically resolved and
  annotated with the real target address, for the two confirmed-safe forms (a bare address, or a
  reference to a symbol Ghidra already named at that exact address) — a character count across the
  real binary found these cover 57.7% of all occurrences. A stack-relative address or a value copied
  from another variable is a different, not safely resolvable shape and is deliberately left exactly
  as Ghidra produced it rather than guessed at.
- Documentation: three real, reproduced operating notes added  —
  the decompiler-warning cluster heavy C++ virtual dispatch produces (and that it isn't a sign of a
  bad export), the `setsid nohup ... &` pattern needed for a large binary's analysis to survive a
  sandboxed environment's own command-time limit, and the out-of-tree build trap where an
  already-`./configure`d tree's Makefile keeps compiling the *original* location regardless of which
  copy you edit.
- 10 net new tests (216 in total), including real-binary checks that only run where the specific
  binary that motivated the fix is present, so the suite still passes everywhere else.

## 0.4.5

Fixed. A red build on GitHub's Linux runner, and a fifth review that re-tested the earlier fixes (some were only partly fixed) and added new findings. Each item was reproduced before it was fixed.
- CI: `test_double_arguments_and_return` failed on GitHub with `UC_ERR_INSN_INVALID`. I reproduced its exact signature by compiling the same function with `-march=x86-64-v3`: at that level gcc turns `x*n + 0.5` into `vfmadd213sd` (FMA), which Unicorn 2.1.4 (the latest release) does not implement, so the runner's compiler evidently defaults to such code. The tests and the sample's `build.sh` now pin `-march=x86-64` (the sample's binary hash is unchanged). Probing one instruction family at a time: SSE4, AVX, BMI, BMI2, POPCNT and LZCNT run; FMA, AVX2 and F16C do not, and no emulated CPU model changes that. The error hint now names the families and says how to rebuild the original.
- `verify_match.py`: `--func f --data on` compared whole data sections, so a correct `f` was rejected whenever the object also held `g`'s string, and per-function mode had no workable data check. With `--func`, only the data that function refers to is compared: each data relocation is followed to the bytes it points at (strings, constants, tables; x86-64 ELF).
- `verify_match.py`: objdump prints a placeholder for a call or tail call (`<f+0x10>`, or the name of whatever starts at the next address), so a candidate that only declares `g` did not match a target that defines it. The relocation's symbol now names the target.
- `verify_match.py`, `verify_run.py`: an unbalanced quote in `--cc` or `--original` raised a `ValueError`; it is now a setup error.
- `verify_emulated.py`: a division by zero on the default boundary case `(0, 0)` ended in `EMULATION_ERROR` with a misleading "Check --abi" hint. The hint is accurate, and `--skip-faulting` skips inputs on which the original faults and counts them.
- `verify_emulated.py`: `-0.0` and `+0.0` compared equal, so a candidate with the wrong sign of zero passed. They now differ (a tolerance ignores the sign).
- `verify_emulated.py`: NaN and the infinities were never tested, so a mutant that differed only on NaN passed. NaN, both infinities, subnormals and the extremes of double are boundary values now.
- `verify_emulated.py`: a Python candidate returning `None`, a list or NaN crashed the verifier with a traceback. Any wrong return type is a reported difference, and a float for an integer return type says to use `//` or `int()`.
- `verify_emulated.py`: found while testing: candidate source was imported through Python's bytecode cache, which keys on the file's modification time in whole seconds and its size, so a candidate rewritten within a second to the same length ran the previous version. The source is compiled from the file, and a helper module next to the candidate can be imported.
- `triage.py`: a zip whose "version needed" byte was corrupt raised `NotImplementedError`. Triage now gives a result whatever a parser raises, and a 900-file mutation fuzz is part of the tests.
- `ledger.py`: several simultaneous `add` calls silently lost rows (16 parallel adds kept 4, every one exiting 0). Writers now take a lock file next to the ledger (a stale lock from a killed writer is cleared), so all 16 rows survive and 40 simultaneous updates to one function accumulate to exactly 40 attempts.
- `ledger.py`: a UTF-8 BOM (Excel's "CSV UTF-8") was rejected with a misleading "missing column" message; a Windows-code-page file crashed with `UnicodeDecodeError` in `summary`, `check` and `add`; a semicolon-separated file got the same generic message; `add` into a missing folder raised `FileNotFoundError` and a touched empty file was rejected; a hidden `.DS_Store` in a pinned corpus folder made `check` report the corpus as changed (hidden files are now ignored, as `verify_run.py` ignores them; re-add a row if it pinned a corpus that contained hidden files); and `add` replaced a read-only ledger. Each now works or gives a clear message, and the scorer, report renderer and ranker accept a BOM and report a non-UTF-8 ledger clearly.
- 27 net new tests (196 in total), including a 900-file mutation fuzz of triage and a 16-process ledger concurrency test; the ELF emulation tests no longer depend on the compiler's default instruction set.

## 0.4.4

Fixed. A fourth review (items 16 to 25 of its list) covered the assessment skill and the docs. Each item was reproduced before it was fixed.
- `score_exposure.py`: an inventory-only export (`ghidra_export.py --no-decompile`) was scored as if legibility had been measured at zero. The same stripped binary went from RI 60 to RI 27 with no warning. Legibility is now left out when decompilation was not run, and the output says why.
- `score_exposure.py`: with no function inventory, symbol exposure was zero-filled and counted, so an unstripped binary scored from triage alone got `S 0.00`. It is now left out. If only embedded secrets were measured, the console line, the JSON (`partial`) and the report say that the index is not meaningful.
- `render_report.py`: untrusted strings (file name, client, tester, URLs, build paths, secret types, ledger notes, the engagement sheet) could inject Markdown into the client report: a hostile string closed its code span and produced a live link or raw HTML. Every untrusted string is now escaped or placed in a code span whose fence is longer than any run of backticks inside it, and the engagement sheet's fence cannot be closed from inside either.
- `render_report.py`: RESILIENCE-3 read "met within this budget" after one failed attempt, with no sample size. It now shows the sample size, says "inconclusive" below 3 attempted functions, and still counts a single recovery as evidence that the control is not met. `score_exposure.py` flags a low sample and the report repeats it.
- `score_exposure.py`, `render_report.py`: RI 74.6 was printed as 75 but banded MEDIUM, against the documented "75 and above HIGH". RI is now rounded first and the bands apply to the printed number (`ri_exact` keeps the decimals in the JSON).
- `score_exposure.py`: printed "(None per function)" when nothing was recovered, and its docstring cited `references/rubric.md`, which does not exist.
- Docs: the README and the real-PE example quoted 207 and 66 cases and 7 boundary cases; the generator had stopped emitting duplicates, so the code prints 205, 64 and 5. Corrected, and a test now ties the quoted numbers to the generator so they cannot drift again.
- Docs: `routes.md` recommended `marshal.load` on an untrusted `.pyc`; CPython's documentation says `marshal` is not secure against erroneous or maliciously constructed data. It now recommends `pycdas` or `pydisasm` (xdis, which parses the file with its own code), warns against unmarshalling or importing untrusted bytecode, and `verification.md` warns that importing an untrusted Python original runs its code.
- Docs: `work/symbols.csv` was listed as something the tools produce, but nothing writes it and its columns were not defined. It is now documented as a file you keep, with its columns, in `names-and-types.md`.
- CI: a `ghidra` job (informational) installs a Ghidra release checked against a pinned SHA-256 and runs the tests that execute the Java export script. The other jobs have no Ghidra, so they skip those tests.
- 19 new tests (169 in total). Tests now also check that every `references/*.md` file mentioned in the docs exists, and the regenerated sample report reflects the new wording.

## 0.4.3

Fixed. A third public review, run against real Ghidra, found these; each was reproduced before it was fixed.
- `verify_match.py`: a candidate whose only difference was a data constant or a string (`0.3f` for `0.2f`, `"WORLD"` for `"hello"`) reported `MATCH`, because only the instruction text was compared. The data sections (`.rodata*`, `.data*`, `.rdata`, `.bss*`: sizes, contents, relocations) are now compared for a whole object; with `--func` the MATCH line says that data was not compared, and `--data on` compares it.
- `verify_match.py`: the inline-assembly guard missed `__asm__ __volatile__`, `asm __volatile__` and `asm inline`. It now handles every qualifier spelling, ignores comments and strings, and also scans the preprocessed source (skipping system headers, which use `__asm__` themselves), so a macro cannot hide assembly. It remains a tripwire, not a security boundary.
- `ExportFunctions.java`: one very long function name (C++ templates) made the file name exceed the file-system limit and aborted the whole export with `RESULT: PARTIAL`. Names are now shortened with a hash, and a file that cannot be written is recorded as `write_failed` instead of stopping the export. `ghidra_export.py --decompile-timeout N` sets the per-function limit (it was fixed at 30 seconds and the wrapper never passed it); the summary records it.
- `rank_functions.py`: functions with `decompile_status` timeout, failed or write_failed vanished silently, and `NOTHING_LEFT` was printed (exit 0) when only they remained. They are now named in a NOTE; if only they remain the verdict is `UNDECOMPILED_LEFT` (exit 1) with the fix; `--include-undecompiled` ranks them for work from the disassembly.
- `verify_emulated.py`: the default boundary cases paired a 16-byte buffer with lengths such as 2147483646, so a correct `sum_bytes(p, n)` or `fill(buf, n, v)` produced `EMULATION_ERROR` with a misleading hint, or was blamed with `CANDIDATE_CRASH`. New argument types `len32` and `len64` (right after a `ptr`) generate a buffer and its length together, with empty, partial and full buffers. Without them the error now names the real cause. The skill's own example uses `ptr,len32`.
- `verify_trace.py`: identical traces with an optional key (an `event` on some ticks) failed with `TRACE_DIVERGES`, because a key missing from both sides counted as a difference. A key that only one trace ever logs was silently skipped; it is now named in a WARNING, `--strict` fails on it (`TRACE_KEYS_DIFFER`), and `--keys` makes keys a requirement.
- `triage.py`: Slack, Discord, Telegram and Teams webhook URLs were printed in full (their secret is in the path) and are now redacted in the console and the JSON; JSON-style credentials (`{"password":"..."}`) were not flagged and now are; a 192-byte ELF claiming a 70 TB section-name table raised `MemoryError` and is now reported as malformed; any text file with CR LF at bytes 2-3 was labelled Python bytecode (the marshalled code object is now checked); the WebAssembly route named `wasm-decompile`, which some wabt releases do not ship.
- `verify_run.py`: hidden files (`.gitkeep`, `.DS_Store`) counted as test cases and could satisfy `--min-inputs`; they are now ignored and the run says so.
- 36 new tests (150 in total), including live Ghidra tests for the long-name export and the decompile limit.

## 0.4.2

Fixed. A second public review and this project's own Windows CI found more input-handling gaps. Each was reproduced before it was fixed.
- `verify_emulated.py`: an ELF segment or PE section that declares file data beyond the end of the file was accepted and silently zero-filled, so the verifier could run against a memory image that was never in the binary. It is now rejected as truncated or corrupt (a range ending exactly at the end of the file is still fine).
- `verify_emulated.py`: `--ptr-len` above 256 raised a `ValueError` (`bytes(range(n))`). Pointer buffers of any size work, and buffers that cannot fit in the 1 MiB scratch area are a clear setup error.
- `verify_emulated.py`: `--candidate-timeout nan` and `inf` slipped past validation and raised from `Connection.poll()`. All numeric options are now finite and bounded, including `--max-insns` and `--show`.
- `verify_emulated.py`: values in a `--cases` file were not checked against their declared types, so a string, a float or `null` raised a `TypeError` and `true` or an out-of-range integer was accepted silently. Every value is now validated, with line-numbered messages.
- `triage.py`: `--scan-mib inf` raised an `OverflowError`; a file that cannot be read gave a traceback.
- Same weakness found by sweeping the other scripts: `verify_run.py --timeout nan` and `inf` raised; `ledger.py add --seconds nan` wrote `nan` into the ledger, which then poisoned every total; the scorer and the report renderer accepted non-finite ledger values; `ghidra_export.py` accepted a zero timeout.
- Tests: the colon-in-a-folder-name test cannot run on Windows (such folder names are illegal there), so it is skipped on Windows; drive-letter parsing is covered by its own test, which passes on Windows CI. 16 new tests (114 in total).

## 0.4.1

Fixed. Most of these came from a public review of the code; each was reproduced before it was fixed, and the Windows path bug was found by this project's own CI.
- `verify_run.py`: two programs that both timed out were reported as `EQUIVALENT_ON`. A timeout is now inconclusive (`INCONCLUSIVE`), a one-sided timeout is a difference, identical failures on every input are flagged, and `--strict` makes `--min-inputs` a requirement (`TOO_FEW_INPUTS`).
- `verify_emulated.py`: `--ret ptr` ended in a `KeyError` (now a clear error). A native candidate that crashed or looped took the verifier down with no verdict; the candidate now runs in its own process and the result is `CANDIDATE_CRASH` or `CANDIDATE_TIMEOUT`, and a Python candidate that raises is reported as a difference. Truncated or malformed ELF and PE files raised raw exceptions, and a tiny file declaring a huge segment could exhaust memory; the image is now built lazily and validated. `--candidate-py` failed on Windows paths because the drive-letter colon was treated as the separator. Negative or non-finite tolerances are rejected. Pairwise boundary combinations of the first three arguments are generated.
- `triage.py`: truncated or corrupt headers raised exceptions (now a result that says so). The 32 MiB scan limit was silent; it is now stated in the output and the JSON and adjustable with `--scan-mib`.
- `ghidra_export.py` and `ExportFunctions.java`: a run that died halfway could print `RESULT: OK`, and files from an earlier run in the same folder could pass for new output. Success now requires the completion marker (`summary.txt`, written last), `RESULT: PARTIAL` is reported otherwise, and old output is deleted first. The summary records the binary's sha256, and CSV fields are quoted when needed.
- `ledger.py`: writes are atomic and invalid values are reported with a line number instead of a traceback. Rows can be bound to the sha256 of the build, the verified candidate and the inputs, and `ledger.py check` reports rows that went stale. `rank_functions.py` and `score_exposure.py` ignore rows verified against a different build, and `render_report.py` shows how well the evidence is pinned.
- `verify_trace.py`: negative, NaN and infinite tolerances are rejected.
- `verify_match.py`: no longer leaves a temporary folder behind on every run.
- 38 new tests (98 in total).

Documented rather than changed: `verify_run.py` compares exit status and stdout only; the emulator's memory model is deliberately incomplete; boundary and random inputs cannot find a bug that needs one specific constant; trace replay cannot see state that was not recorded; the ranking weights are a starting guess; `decompile_status=ok` means Ghidra returned C, not that the C is correct.

Reported but not reproduced: that a negative tolerance crashes `math.isclose`. It ran without error, and negative values are now rejected up front anyway.

## 0.4.0

Added
- `verify_emulated.py`: differential check of ONE function inside the original binary, run under the Unicorn emulator (x86 and x86-64, ELF and PE; SysV, Win64, cdecl, stdcall and fastcall; C or Python candidates; boundary, random and file cases; pointer buffers compared). Verified on stripped x86-64 and 32-bit ELF functions and on a function from a real 32-bit Windows executable. Needs `pip install unicorn`.
- `verify_trace.py`: trace-replay oracle that reports the first diverging tick between an original and a port.
- `examples/real-pe` (one function of a real Windows executable verified against its original machine code) and a function-level step in `examples/sample`.
- 19 new tests (60 in total); CI installs Unicorn.

Changed
- `decompile-and-verify` now says to pin every claim to the build's sha256, to separate observed from inferred statements, and to commit only when the verdict improves.
- README: positioning against related projects (REA, Universal Modder, Melty, recompilation and emulation projects) and the five-oracle summary.
- `routes.md`: an optional "analysis providers" section.

## 0.3.0 (first public release)

Two skills, `decompile-and-verify` and `decompile-assess`, with scripts, tests, evals and examples.

Added
- `triage.py`: format, protector and secret triage (secret values and URL credentials redacted); detects ELF, PE (.NET), Mach-O, JAR, APK, DEX, WebAssembly, `.pyc`, Electron asar, IL2CPP metadata and PyInstaller bundles.
- `ghidra_export.py`: cross-platform Ghidra headless export (function inventory plus decompiled C), with a clear message when only a JRE is installed.
- `rank_functions.py`: cheapest-first worklist, ledger-aware, `--unnamed-only`.
- `verify_match.py` (matching oracle) and `verify_run.py` (differential oracle) with a fixed `RESULT:` vocabulary.
- `ledger.py`: tidy recovery ledger; attempts and seconds accumulate per function.
- `score_exposure.py` and `render_report.py`: Recoverability Index (v0, uncalibrated), cost to recover, and a report rendered only from measured data.
- `evals/`: three cases for `claude plugin eval` (with-and-without-skill ablation, one should-not-fire case).
- Examples: a toy licence check with measured artifacts and a sample report; a Python program decompiled with pycdc, with the measured differences.
- `references/ports-and-recompilation.md`: how static recompilers, translation layers and source ports work, the stub-and-trace loop, a compatibility ladder, and what each check proves.
- Claude Code plugin manifest, `AGENTS.md`, CI that runs the tests and validates both skills against the Agent Skills spec.

Verified in this release: native ELF and 32-bit PE through Ghidra 12.1.4; Java through jadx, CFR and Vineflower; Electron asar; PyInstaller extraction; WebAssembly through wabt; rizin. Not run: .NET, an APK, Mach-O, Unity IL2CPP, retro ROMs. See `skills/decompile-and-verify/references/routes.md`.
