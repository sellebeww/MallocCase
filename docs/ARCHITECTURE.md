# BUGBUSTER Architecture

> "Every bug has a motive. Every memory leak has a suspect."

## 1. High-Level Overview

BUGBUSTER is split into two strictly separated execution domains:

1. **Instrumented Target Process (`libbb_runtime.a`)**:
   - Linked into the target C program under investigation.
   - Records explicit heap events (`BB_MALLOC`, `BB_CALLOC`, `BB_REALLOC`, `BB_FREE`) and compiler-instrumented function transitions (`__cyg_profile_func_enter`, `__cyg_profile_func_exit`) to a structured JSON Lines (`events.jsonl`) file.
   - Remains lightweight and crash-resilient via buffered `write(2)` I/O, reentrancy guards, mutex synchronization, and optional signal reporting.

2. **Host Investigation Engine (`bugbuster` CLI)**:
   - Compiles the target program safely using `fork()` + `execvp()` (never shell string interpolation) with flags selected for the chosen mode (`tracked`, `sanitize`, `full`).
   - Executes the target in an isolated child process with a configurable timeout watchdog and separate capture of `build.log`, `stdout.log`, `stderr.log`, and `events.jsonl`.
   - Reconstructs heap state (`memory_tracker.c`), logical function call trees (`function_tracer.c`), sanitizer findings (`analyzer.c`), and correlated causal timelines (`causal_engine.c`).
   - Emits `summary.json` and a self-contained interactive `report.html` (`report_generator.c`).

## 2. Module Responsibilities

| Header | Implementation | Responsibility |
| :--- | :--- | :--- |
| `include/bugbuster.h` | `src/main.c`, `src/cli.c`, `src/utilities.c` | Core types, CLI parsing, demo registry, path/time/JSON helpers |
| `include/bb_runtime.h` | `src/runtime.c` | Target-side `BB_*` macros, allocation registry, `-finstrument-functions` hooks |
| `include/bb_process.h` | `src/compiler.c`, `src/process.c` | Toolchain probing (`doctor`), safe compiler invocation, isolated execution with timeout |
| `include/bb_logger.h` | `src/event_store.c` | Host-side JSONL parser/serializer and in-memory event store |
| `include/bb_memory.h` | `src/memory_tracker.c` | Allocation lifecycle reconstruction, leak/double-free/realloc/heap analytics |
| `include/bb_tracer.h` | `src/function_tracer.c` | Logical call stack, parent-child call tree, invocation counts & timings |
| `include/bb_analyzer.h` | `src/analyzer.c`, `src/causal_engine.c` | ASan/UBSan/LSan diagnostic parsing, confidence classification, causal correlation |
| `include/bb_report.h` | `src/report_generator.c` | `summary.json` and standalone HTML/CSS/JS report generation |

## 3. Investigation Modes

- **`tracked`**: Compiles with `-finstrument-functions` (when supported) and `-DBB_INSTRUMENT_MEMORY`, linking `libbb_runtime.a`. Captures `BB_*` heap forensics, logical call trees, and controlled double-free/invalid-free warnings without crashing on `BB_FREE` misuse.
- **`sanitize`**: Compiles with `-fsanitize=address,undefined` (and `-fsanitize=leak` where supported) without `BB_INSTRUMENT_MEMORY` active (`BB_*` expands to standard `malloc`/`calloc`/`realloc`/`free`). Lets native compiler sanitizers detect raw memory errors and undefined behavior at hardware/shadow-memory level.
- **`full`**: Combines `tracked` (`-finstrument-functions` + `BB_INSTRUMENT_MEMORY`) with compiler sanitizers (`ASan` + `UBSan` + `LSan` when supported). Gives both rich chronological event logs and sanitizer-confirmed diagnostics for causal correlation.

## 4. Data Flow

```
Target C Source
   │
   ▼  (compiler.c: clang/gcc + flags + libbb_runtime.a)
Instrumented Binary
   │
   ▼  (process.c: isolated fork/execvp + timeout watchdog)
┌────────────────────────────────────────────────────────┐
│ Run Directory (.bugbuster/runs/run_NNN/)               │
│  ├─ build.log      (compiler stdout/stderr)            │
│  ├─ stdout.log     (target stdout)                     │
│  ├─ stderr.log     (target stderr + ASan/UBSan output) │
│  └─ events.jsonl   (structured runtime trace)          │
└────────────────────────────────────────────────────────┘
   │
   ▼  (event_store -> memory_tracker + function_tracer + analyzer -> causal_engine)
Correlated Case Model
   │
   ▼  (report_generator.c)
summary.json + report.html
```
