# MallocCase

**Memory debugging and runtime tracing for C.**

MallocCase combines tracked heap allocations, function traces, and compiler sanitizers in a single run. The `bugbuster` CLI generates an interactive HTML report and a JSON summary for C programs on macOS and Linux.

## Key Features

- **Memory Forensics (`BB_MALLOC`, `BB_CALLOC`, `BB_REALLOC`, `BB_FREE`)**:
  Records allocation ID, address, size, source file/line, function, timestamps, lifetime, reallocations, double-free/invalid-free warnings, and leak candidates.
- **Function Execution Tracing (`-finstrument-functions`)**:
  Captures entry/exit chronology, symbol names via `dladdr()`, call durations, invocation counts, and a reconstructed logical call tree.
- **Stack vs. Heap Separation**:
  Clearly distinguishes tracked `BB_*` heap forensics from logical function call traces and physical stack/heap sanitizer diagnostics.
- **Compiler Sanitizer Integration**:
  Integrates AddressSanitizer (ASan), UndefinedBehaviorSanitizer (UBSan), and LeakSanitizer (LSan where supported by the host toolchain).
- **Structured JSONL Event Logger**:
  Records `RUN_START`, `FUNCTION_ENTER`, `FUNCTION_EXIT`, `ALLOCATION`, `DEALLOCATION`, `REALLOCATION`, `MEMORY_WARNING`, `PROCESS_SIGNAL`, `LEAK_SUMMARY`, and `RUN_END` to `events.jsonl`.
- **Causal Investigation Engine**:
  Correlates sanitizer reports, tracked heap events, and call stacks into chronological chains with explicit `CONFIRMED`, `SUSPECTED`, or `INFORMATIONAL` confidence labels.
- **Standalone Interactive HTML Report**:
  Generates self-contained `report.html` + `summary.json` per isolated run directory (`.bugbuster/runs/run_NNN/`).

## Build & Test

```bash
make build
make test
```

Or with CMake directly:

```bash
cmake -S . -B build
cmake --build build -j4
ctest --test-dir build --output-on-failure
```

## Quick Start

Run these commands from the project directory after building.

```bash
./build/bugbuster doctor
./build/bugbuster demos run normal
./build/bugbuster run path/to/program.c --mode full
```

The terminal prints the run directory and its findings. Open the generated `report.html` to browse findings, tracked allocations, function calls, and a searchable event timeline. Each run has its own directory under `.bugbuster/runs/` by default. Use `--output <dir>` to choose a different location.

| Mode | What it records |
| --- | --- |
| `full` (default) | Available sanitizers, function tracing when supported, and allocations routed through `BB_*` |
| `sanitize` | Available compiler sanitizers for standard C code |
| `tracked` | `BB_*` allocations and function tracing when supported |

Include `bb_runtime.h` in your C file and use `BB_MALLOC`, `BB_CALLOC`, `BB_REALLOC`, and `BB_FREE` to enable allocation tracking in `tracked` or `full` mode. The compiler adds the include path automatically.

Use `--` to pass arguments to your program. For programs that read standard input, redirect a file or pipe data into BUGBUSTER. Runs are noninteractive, and the default execution timeout is 10 seconds.

```bash
./build/bugbuster run path/to/program.c --timeout 20 -- input.txt
./build/bugbuster run path/to/program.c < input.txt
./build/bugbuster run path/to/program.c --fail-on-findings
```

With `--fail-on-findings`, exit code `3` signals a confirmed or suspected finding, a timeout, a signal, or a nonzero target exit. By default, a completed investigation returns `0` after writing reports, even when the target fails. Build failures, execution harness failures, and report-writing failures return `1`. Invalid command-line arguments return `2`.

```bash
./build/bugbuster demos list
./build/bugbuster demos run memory-leak --mode tracked
./build/bugbuster report .bugbuster/runs/run_001
```

Report regeneration uses the original run metadata and logs. Keep those files with the run directory. Large HTML reports show a preview of the allocation, call, and event records. See `events.jsonl` for the recorded events.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [How It Works](docs/HOW_IT_WORKS.md)
- [Detection Limitations](docs/DETECTION_LIMITATIONS.md)
- [Implementation Plan](docs/IMPLEMENTATION_PLAN.md)
