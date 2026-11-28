# BUGBUSTER Implementation Plan

## Phase 1 — Workspace Inspection & Architecture
- Inspect OS, compiler (`clang`/`gcc`), `cmake`, `make`, ASan/UBSan/LSan, and `-finstrument-functions` support.
- Establish modular C17 architecture and document design + honest limitations.

## Phase 2 — Foundation
- Implement `CMakeLists.txt` and `Makefile`.
- Implement `utilities.c`, `compiler.c`, `process.c`, `event_store.c`, and `cli.c`.
- Support `doctor`, run-directory allocation (`.bugbuster/runs/run_NNN`), safe `fork`/`execvp` compilation & execution with timeouts.

## Phase 3 — Memory Forensics
- Implement `include/bb_runtime.h` and `src/runtime.c` (`BB_MALLOC`, `BB_CALLOC`, `BB_REALLOC`, `BB_FREE`).
- Implement `src/memory_tracker.c` for host-side allocation lifecycle reconstruction, leak detection, double-free/invalid-free warnings, realloc tracking, and heap statistics.

## Phase 4 — Function Tracing
- Implement `__cyg_profile_func_enter` and `__cyg_profile_func_exit` in `src/runtime.c` with reentrancy guard, `dladdr()` resolution, and event cap.
- Implement `src/function_tracer.c` for call stack simulation, parent-child call tree, invocation counts, and durations.

## Phase 5 — Bug Detection Engine
- Integrate ASan, UBSan, and LSan (when supported).
- Implement `src/analyzer.c` to parse sanitizer diagnostics into unified `bb_finding_t` structures with `CONFIRMED` / `SUSPECTED` / `INFORMATIONAL` confidence.

## Phase 6 — Causal Investigation Engine
- Implement `src/causal_engine.c` to correlate sanitizer reports, tracked allocations, memory warnings, process signals, and function call stacks into chronological evidence chains.

## Phase 7 — Report Generation
- Implement `src/report_generator.c` to emit `summary.json` and standalone interactive `report.html` (timeline, memory lifecycle, call tree, findings, heap summary, event inspector).
- Support `bugbuster report <run-directory>` regeneration.

## Phase 8 — Demonstration Laboratory
- Implement 7 documented demonstration programs in `examples/` and wire `bugbuster demos list` / `bugbuster demos run <name>`.

## Phase 9 — Testing & Final Audit
- Implement unit, integration, and regression test suites in `tests/`.
- Run full builds, tests, and demos; audit for leaks, UB, compiler warnings, and documentation accuracy.
