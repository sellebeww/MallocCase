# How BUGBUSTER Works

## 1. Dual-Layer Instrumentation

BUGBUSTER avoids the common pitfall of pretending explicit macros see everything or that sanitizers explain the full program story on their own. Instead, it separates evidence into two complementary layers:

### Layer 1: Explicit & Compiler Instrumentation (`libbb_runtime.a`)
- **Memory Forensics (`BB_MALLOC`, `BB_CALLOC`, `BB_REALLOC`, `BB_FREE`)**:
  Macros capture `__FILE__`, `__LINE__`, and `__func__` at the call site and route through `runtime.c`, which maintains a mutex-protected hash/linear registry of active and freed allocations and emits `ALLOCATION`, `REALLOCATION`, `DEALLOCATION`, `MEMORY_WARNING`, and `LEAK_SUMMARY` events to `events.jsonl`.
- **Function Tracing (`-finstrument-functions`)**:
  The compiler inserts calls to `__cyg_profile_func_enter` and `__cyg_profile_func_exit` on function boundaries. `runtime.c` uses a `_Thread_local` reentrancy guard, resolves symbol names via `dladdr()`, computes monotonic relative timestamps, and logs `FUNCTION_ENTER` and `FUNCTION_EXIT` events.

### Layer 2: Compiler Sanitizers (ASan, UBSan, LSan)
- **AddressSanitizer (ASan)** detects out-of-bounds heap/stack/global accesses, use-after-free, double-free, and invalid-free on raw pointers using shadow memory.
- **UndefinedBehaviorSanitizer (UBSan)** catches signed integer overflow, null pointer misuse, invalid shifts, division by zero, and alignment faults.
- **LeakSanitizer (LSan)** detects leaks across *all* heap allocations (including third-party/stdlib calls) on platforms where LSan is supported.

## 2. Finding Classification

Every finding emitted by BUGBUSTER carries an explicit confidence level:

- **CONFIRMED**: Directly reported by an authoritative runtime sanitizer (ASan, UBSan, LSan) or directly observed process termination (abnormal signal / timeout).
- **SUSPECTED**: Identified through explicit `BB_*` instrumentation (e.g., `BB_MALLOC` allocations still active at `RUN_END`, or `BB_FREE` double-free / invalid-free interception) or heuristic pattern matching.
- **INFORMATIONAL**: Execution telemetry and clean-run summaries without detected bugs.

## 3. Causal Investigation Engine

After execution finishes, `causal_engine.c` correlates the artifacts:
1. Parses `events.jsonl` into chronological events.
2. Reconstructs every tracked allocation's lifecycle and heap metrics.
3. Reconstructs the logical function call stack and parent-child call tree.
4. Parses `stderr.log` for ASan/UBSan/LSan reports, extracting addresses, stack frames, and auxiliary threads (such as where a UAF block was previously allocated and freed).
5. Matches sanitizer memory addresses and source locations against tracked `BB_*` allocations and function call intervals to build an ordered causal chronology for each finding.
