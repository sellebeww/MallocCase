# Detection Capabilities & Honest Limitations

BUGBUSTER is designed to be technically honest about what its mechanisms can and cannot prove.

## 1. Explicit Memory Instrumentation (`BB_*`) vs. Raw `malloc`/`free`
- **Limitation**: `BB_MALLOC`, `BB_CALLOC`, `BB_REALLOC`, and `BB_FREE` only track allocations routed through those macros. Ordinary `malloc()`, `strdup()`, or allocations inside external libraries are **not** captured in the `BB_*` registry.
- **Mitigation**: In `sanitize` and `full` modes, AddressSanitizer (and LeakSanitizer where available) observes raw heap operations independently. BUGBUSTER clearly separates **Tracked Heap (`BB_*`)** metrics from **Sanitizer Findings**.

## 2. LeakSanitizer Availability (macOS ARM64 / Platform Differences)
- **Limitation**: On `arm64-apple-darwin` (Apple Silicon macOS) with Apple Clang, standalone `-fsanitize=leak` and `ASAN_OPTIONS=detect_leaks=1` are not supported by the platform runtime.
- **Mitigation**: `bugbuster doctor` probes the local toolchain dynamically and reports exact LSan support. On platforms without LSan, `tracked` and `full` modes still detect leaks among `BB_*`-tracked allocations (`SUSPECTED` leak candidates via `LEAK_SUMMARY`), while ASan/UBSan still detect spatial and temporal memory safety bugs (`CONFIRMED`).

## 3. Logical Call Stack vs. Physical Stack Memory
- **Limitation**: `-finstrument-functions` builds a **logical** function call tree (entry/exit order, parent-child edges, invocation counts, wall-clock duration). It does **not** measure physical stack frame byte consumption, register spills, or stack pointer offsets.
- **Mitigation**: Stack buffer overflows are detected via AddressSanitizer (`CONFIRMED`), while logical call depth and call sequences are presented separately under **Stack / Call Trace**.

## 4. `BB_FREE` Double-Free Handling in `tracked`/`full` vs. `sanitize`
- In `tracked` and `full` modes (`BB_INSTRUMENT_MEMORY` enabled), `BB_FREE` checks the tracked registry before calling `free()`. If a pointer was already freed or never tracked, `BB_FREE` emits a `MEMORY_WARNING` (`double_free` or `invalid_free`) and **skips** passing the bad pointer to `free()` so the target continues running and emits a complete trace.
- In `sanitize` mode (`BB_INSTRUMENT_MEMORY` disabled), `BB_*` expands to raw `malloc`/`free`, allowing AddressSanitizer to catch the raw double-free or invalid-free at the allocator level (`CONFIRMED`, terminating the target).

## 5. Symbol Resolution & Optimization
- Static functions may not appear in `dladdr()` unless `-Wl,-export_dynamic` (macOS) or `-rdynamic` (Linux) is passed at link time; BUGBUSTER passes the appropriate dynamic-export flag automatically when supported.
- Unresolved function addresses fall back cleanly to hexadecimal addresses (`0x...`).
- High-frequency function tracing is capped (`BB_MAX_FUNC_EVENTS`, default 100,000) to prevent unbounded log growth in tight loops or infinite recursion.

## 6. Path-Dependent Detection
- Dynamic analysis only observes code paths that actually execute during a run. Untaken branches containing bugs will not produce findings.
