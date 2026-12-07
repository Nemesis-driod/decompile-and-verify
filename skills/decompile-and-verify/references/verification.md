# Verification recipes

## Contents
- What each verdict proves
- Pin the target
- Matching
- Differential testing, whole program
- Differential testing, one function (emulated)
- Round trip
- Trace replay
- Whole-build match
- Keeping the oracle honest

## What each verdict proves

| Verdict | Proves | Does not prove |
|---|---|---|
| `MATCH` (matching) | your source compiles to the same instructions with that toolchain and, for a whole object, to the same data sections (constants, strings, tables) | that it is the author's source, or behaviour under another toolchain. With `--func`, data is not compared unless `--data on` |
| `EQUIVALENT_ON n` (`verify_run.py`) | same exit status and stdout on those n whole-program inputs | stderr, files written, network or other side effects, or any other input |
| `INCONCLUSIVE` (`verify_run.py`) | nothing: both programs timed out, or both failed identically on every input | equivalence in either direction |
| `EQUIVALENT_ON n cases` (`verify_emulated.py`) | the original function's machine code and your candidate agree on those n argument sets (return value and pointer buffers) | behaviour on other arguments, or side effects on memory you did not pass in |
| `TRACE_MATCH n ticks` | the port reproduced the recorded state tick by tick for that recorded input | other inputs, or state you did not record |
| rebuilt file's hash equals the original's | a matching build of the whole file | nothing else is needed; this is the strongest result |
| round trip passes | reader and writer agree with stock files | that new files load in the target program |
| `unverified` | nothing | |

## Pin the target

Record the sha256 of the exact binary in the log and in every report, and say which build a claim is about. `ledger.py add --build --candidate --corpus` (safe to run from several processes at once: writers take a lock file next to the ledger) stores the hashes of the build, the verified source and the inputs in the row, and `ledger.py check` reports rows that went stale: a candidate edited after verification, changed or missing inputs, or a row verified against a different build. `rank_functions.py` and `score_exposure.py` ignore rows from another build. A result for one build says nothing about the next release. Separate what you observed (read from the bytes, or seen when run) from what you inferred, and say which each statement is.

## Matching

Use the original compiler, version and flags (`--cc`). `verify_match.py` compares `objdump` output after normalising offsets, and then the data sections (`.rodata*`, `.data*`, `.rdata`, `.bss*`: sizes, contents and relocations), because a different literal (`0.3f` instead of `0.2f`, `"WORLD"` instead of `"hello"`) changes no instruction. With `--func` the object also holds other functions' data, so only the data THAT function refers to is compared: each data relocation (a string literal, a constant, a table) is followed to the bytes it points at, in order, and the bytes must be equal (x86-64 ELF objects; elsewhere the MATCH line says data was not compared, and `--data on` makes that a failure). A call or jump to another function is compared by the target's name from its relocation, not by objdump's placeholder address, so a candidate that only declares `g` matches a target that defines it; function names must match the target's, and relocation lines keep their symbol names, so call and data destinations are compared too. For retro targets prefer asm-differ or objdiff, which understand relocations and register differences. In linked executables, relocations and layout break byte comparison, so use differential testing there.

Read the diff, not just the percentage, and change one thing per attempt. Typical near-misses: signedness, loop form, evaluation order, integer width, a local that should be a parameter, struct field order.

## Differential testing, whole program

```bash
python3 scripts/verify_run.py --original ./orig --rewrite ./new --inputs inputs/ --mode stdin     # or: arg | arg-text   (Windows: python)
```

A timeout is not behaviour. If both programs time out on an input, that input is `INCONCLUSIVE`; if only one does, that is a difference. `--min-inputs` warns when there are few inputs, and `--strict` turns the warning into a failure (`TOO_FEW_INPUTS`) and rejects runs where both programs failed identically on every input.

Hidden files in the inputs folder (`.gitkeep`, `.DS_Store`) are not test cases.

Choose inputs on purpose: boundaries first (0, negative, maximum, empty, off-by-one around every comparison in the code), then random, then inputs from real usage. Do not derive every input from the decompiled code you are testing. Differential fuzzing (AFL++ or libFuzzer generating inputs, both implementations compared on each) finds what hand-picked inputs miss.

For a Python target, import the original and the rewrite as modules and compare function by function (`examples/python-bundle/diff_funcs.py` in the repository is a ready example). Importing runs a module's top-level code, so do this for an untrusted original only in a throwaway VM or container. For a shared library, call both through `ctypes` and compare.

## Differential testing, one function (emulated)

`ctypes` and `dlopen` refuse position-independent executables, and many functions cannot be run without the rest of the program. `verify_emulated.py` runs the original function's machine code in the Unicorn emulator, with your arguments, and compares it with a C shared library or a Python function:

```bash
pip install unicorn
python3 scripts/verify_emulated.py --binary app --address 0x1250 --args ptr --ret u32 \
    --candidate-lib cand.so --symbol fnv16 --image-base 0x100000
python3 scripts/verify_emulated.py --binary app.exe --address 0x00406af0 --args ptr --ret i32 --ptr-len 128 \
    --candidate-py recovered.py:validate_image_base --cases header_cases.jsonl
```

For a buffer plus its length (`sum_bytes(p, n)`), write `--args ptr,len32` (or `len64`): the buffer and its length are generated together, with empty, partial and full buffers. With plain `ptr,i32` a boundary length such as 2147483646 meets a 16-byte buffer, and a correct function then runs out of instructions or crashes; the error says so and points to `len32`.

Boundary values for every argument, pairwise combinations of the first three arguments' boundary values, and seeded random cases are generated for you. They do not find a bug that needs one specific constant (`x == 7 && y == 13`); `--cases` adds your own (JSON lines, `ptr` values as hex strings), which you need for functions that only do something interesting on structured input. Pointer arguments get a buffer of `--ptr-len` bytes and the buffer is compared after the call, so output buffers are checked.

Verified on: stripped x86-64 ELF functions (integer, pointer in, pointer out, double), a 32-bit ELF with cdecl, a function from a real 32-bit Windows executable, and hand-built PE32, PE32+ (Win64) and fastcall files. The emulator is Unicorn 2.1 (QEMU 5). In testing, SSE4, AVX (including 256-bit floating point), BMI, BMI2, POPCNT and LZCNT run, while **FMA (`vfmadd*`), AVX2 (256-bit integer) and F16C fail** with `UC_ERR_INSN_INVALID`, and no emulated CPU model changes that. Code built for x86-64-v3 (`-march=haswell`, `-march=native`, or a compiler whose default is v3) uses them freely: rebuild the original with `-march=x86-64` if you can, otherwise verify the function through the whole program with `verify_run.py`. Not supported: ARM, MIPS and other architectures, Mach-O, 32-bit floating-point arguments or returns (x87), stack-passed arguments beyond the registers on x86-64.

Floating point is compared exactly: `-0.0` is not `+0.0` (a tolerance ignores the sign of zero), and NaN, the infinities, subnormals and the largest and smallest doubles are among the boundary values, so a mutant that differs only on NaN is caught. A division such as `(0, 0)` makes the original fault; `--skip-faulting` skips inputs on which the ORIGINAL raises a CPU exception and counts them in the verdict line. A Python candidate must return a number (an int for an integer return type); `None`, a list, a string or a float for an integer function is reported as a difference. Candidate source is compiled from the file, never imported through Python's bytecode cache, so a file rewritten within a second runs as written.

The candidate runs in a separate process. A crash is reported as `CANDIDATE_CRASH`, an endless loop as `CANDIDATE_TIMEOUT` (`--candidate-timeout`), and a Python candidate that raises as a difference, instead of ending the verifier without a verdict. A pointer return type is not supported, because the emulated and the native address spaces differ.

A binary whose segment or section declares file data beyond the end of the file is rejected as truncated, and pointer buffers must fit in a 1 MiB scratch area (about 1 MiB divided by the number of pointer arguments each).

Limits: the function must be a leaf, or call only code inside the image. A call into an import or libc ends the run with `EMULATION_ERROR` and a hint. State that persists between calls (globals) is reset for every case, so stateful functions need a whole-program test.

## Round trip

For an unknown file format: collect several stock files and hex-dump the headers; form a hypothesis for header, record layout and compression; parse every stock file without errors; write a decoder whose output you can look at; write the encoder and prove decode, encode, decode against the original; only then write new files, and test one in the real program before converting in bulk. State the tolerance (exact bytes, or mean error for lossy data).

## Trace replay

For engine logic you port (simulators, trainers, recompiled games): record per-tick state from the original (positions, velocities, RNG seed, a frame hash) and from the port, driven by the same recorded input, then compare:

```bash
python3 scripts/verify_trace.py --original original.jsonl --rewrite port.jsonl --tolerance 1e-5 --ignore frame_time
```

It reports the first diverging tick and key. A key that neither trace logged on a tick (an optional event) is skipped on that tick; a key that only one trace ever logs is not compared and is named in a `WARNING`, and `--strict` turns that into `TRACE_KEYS_DIFFER`. `--keys` makes specific keys a requirement. Typical causes: an action applied one tick late, float32 constants (exact comparison fails, a small tolerance passes), hidden state (a buff that multiplies speed), a dropped or duplicated tick (reported as `TRACE_MISALIGNED`). Replays find what reading the code misses.

## Whole-build match

When you can rebuild the whole binary with the original toolchain, compare the rebuilt file's sha256 with the original's. Matching decompilation projects ship this check as their definition of done.

Copying an already-`./configure`d source tree to a new directory and editing a file there can silently do nothing: the generated `Makefile` bakes in an absolute path to the original tree from when `./configure` ran, so `make` keeps compiling the *original* location regardless of which copy you build from. Confirmed directly: a mutation built this way produced a byte-identical binary to the unmutated original, with no error, until the Makefile's own `TOP =` line was checked. Edit the source in place, build, copy the result out, then revert — don't edit a copy.

## Keeping the oracle honest

- Reject inline assembly and raw data directives (`verify_match.py` does, in every spelling and behind macros; it is a tripwire on the source, not a security boundary).
- Hold out inputs. Do not tune the rewrite on the whole test set.
- Make failures loud. The scripts print `RESULT:` with a fixed vocabulary: `MATCH`, `NOT_MATCH`, `BUILD_FAILED`, `REJECTED`, `EQUIVALENT_ON`, `DIFFERS`, `INCONCLUSIVE`, `TOO_FEW_INPUTS`, `EMULATION_ERROR`, `CANDIDATE_CRASH`, `CANDIDATE_TIMEOUT`, `TRACE_MATCH`, `TRACE_DIVERGES`, `TRACE_MISALIGNED`, `TRACE_KEYS_DIFFER`, `SETUP_ERROR`. The ranker adds `NOTHING_LEFT` (finished) and `UNDECOMPILED_LEFT` (only functions without decompiled C remain). Treat anything but a success as a failure.
- Limit output. The first 40 diff lines are enough; ask for more when you need them.
- Re-run the oracle after every cleanup or rename, and commit only when the verdict improves.
