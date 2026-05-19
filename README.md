# Delta Force Garena

> **⚠️ WARNING**: This project is **Windows-only** and targets Windows APIs, kernel drivers, and process injection. All development, building, and testing require a Windows environment with the Windows Driver Kit (WDK) installed. It cannot be built or run on macOS or Linux.

A DLL injection-based game modification framework targeting the Delta Force game client (Garena distribution). The project provides ESP (Extra-Sensory Perception) overlay, aimbot functionality, and multi-layer anti-detection evasion.

## 📋 Table of Contents

- [Features](#features)
- [Architecture](#architecture)
- [Technology Stack](#technology-stack)
- [Prerequisites](#prerequisites)
- [Building](#building)
- [Usage](#usage)
- [Configuration](#configuration)
- [Testing](#testing)
- [Project Structure](#project-structure)
- [CI/CD](#cicd)
- [Security Considerations](#security-considerations)
- [Known Issues](#known-issues)
- [Development Workflow](#development-workflow)

## ✨ Features

- **ESP Overlay** — Real-time entity visualization through walls
- **Aimbot** — Automated target acquisition with configurable settings
- **Wallhack** — Visibility manipulation
- **Multi-Layer Anti-Detection** — Three-tier evasion system (Basic, Standard, Aggressive)
- **Kernel Driver** — Ring-0 memory access with DSE bypass capabilities
- **Pattern Scanning** — Runtime signature-based offset resolution
- **Thread-Safe Entity Queue** — Lock-free concurrent data structures

## 🏗️ Architecture

```
+-------------------------------------------------+
|  TLS Callback (.CRT$XLB)                        |
|  └── Fast PEB.BeingDebugged check (pre-DllMain) |
+-------------------------------------------------+
                    |
+-------------------------------------------------+
|  DllMain                                        |
|  ├── Init(config)                               |
|  │   ├── HideThreadFromDebugger                 |
|  │   ├── Cache code hash                        |
|  │   └── Register DLL notification              |
|  ├── DSE bypass stub (if clean)                 |
|  ├── HackCore::Init()                           |
|  └── Spawn AntiDetectWorker thread              |
+-------------------------------------------------+
                    |
+-------------------------------------------------+
|  AntiDetectWorker (every ~16 ms)                |
|  ├── ApplyJitter()                              |
|  └── RunAllChecks() every ~300 ticks (~5 s)     |
|      ├── Level 1: Debugger checks               |
|      ├── Level 2: HW BP, Timing, Process scan   |
|      └── Level 3: Hook detect, Integrity, VM    |
+-------------------------------------------------+
```

### Anti-Detection Levels

| Level | Name | Checks |
|-------|------|--------|
| 1 | Basic | PEB.BeingDebugged, NtGlobalFlag, HeapFlags, DebugPort |
| 2 | Standard | + Hardware breakpoints, RDTSC/QPC timing, Anti-cheat process scan |
| 3 | Aggressive | + API hook detection, .text code integrity, VM/sandbox detection |

## 🛠️ Technology Stack

| Layer | Language | APIs / Frameworks |
|-------|----------|-------------------|
| Driver | C (Kernel) | WDK/DDK (`ntddk.h`, `MmCopyVirtualMemory`, `PsLookupProcessByProcessId`) |
| Payload | C++17 | Win32 API, NTAPI (`ntdll.dll`), Windows Threads, `<atomic>`, `<shared_mutex>` |
| Injector | Python 3 | `ctypes`, `subprocess`, standard library |
| Config | JSON | nlohmann/json (v3.11.3 vendored) |

## 📦 Prerequisites

- **Windows SDK**
- **MSVC** (Visual Studio 2019 or later) or MinGW-w64
- **CMake** 3.20+
- **Python** 3.8+ (for injector)
- **WDK** (only if `BUILD_DRIVER=ON`)

## 🔨 Building

### Configure

```powershell
# Developer PowerShell for VS
cmake -B build -S . -DBUILD_DRIVER=OFF -DBUILD_TESTS=ON -A x64
```

### Build

```powershell
cmake --build build --config Release
```

### Install

```powershell
cmake --install build --prefix dist
```

### Build Options

| Option | Default | Description |
|--------|---------|-------------|
| `BUILD_DRIVER` | `OFF` | Build the kernel driver (requires WDK environment) |
| `BUILD_TESTS` | `ON` | Build the GoogleTest-based unit tests |
| `ENABLE_SANITIZERS` | `OFF` | Enable AddressSanitizer / UBSan for tests |

## 🚀 Usage

### Python Injector

```powershell
cd injector
pip install -r requirements.txt
python inject.py
```

> **Note**: Run as Administrator. The injector requires elevated privileges to install services and open process handles.

### Manual Injection

1. Build the project to generate `delta_force.dll`
2. Copy the DLL and config files to the target machine
3. Run the injector script as Administrator
4. Verify injection via debug output or attached debugger

## ⚙️ Configuration

### `config/settings.json`

| Key | Type | Description |
|-----|------|-------------|
| `anti_detect_level` | int | Detection evasion aggressiveness (`0`=off, `1`=basic, `2`=standard, `3`=aggressive) |
| `process_name` | string | Target process name (default: `"DeltaForce.exe"`) |
| `features.esp_enabled` | bool | Toggle ESP overlay |
| `features.aimbot_enabled` | bool | Toggle aimbot |
| `features.wallhack` | bool | Toggle wallhack |
| `features.bypass_dse` | bool | Toggle Ring-3 DSE bypass stub |
| `features.hide_from_debugger` | bool | Toggle `NtSetInformationThread` hide |
| `features.enable_code_integrity` | bool | Toggle `.text` hash verification |
| `features.enable_timing_checks` | bool | Toggle RDTSC/QPC timing anomaly detection |
| `features.enable_vm_check` | bool | Toggle VM/sandbox process detection |
| `anti_cheat.extra_blacklist` | string[] | Additional process names to treat as hostile |
| `anti_cheat.auto_exit_on_detect` | bool | Exit process on detection (default: `false`) |
| `hooks.frame_skip_threshold_ms` | float | Frame timing budget (~16.67 ms for 60 FPS) |
| `hooks.polymorphic_seed_offset` | hex | Seed offset for jitter/randomization |
| `hooks.hook_jitter_range_ms` | [int, int] | Jitter range for hook timing |
| `shared_memory.name` | string | Named shared memory section for external sync |
| `shared_memory.size_bytes` | int | Size of shared memory buffer |
| `shared_memory.entity_queue_max` | int | Max entities in the lock-free queue |

### `config/signatures.json`

| Key | Type | Description |
|-----|------|-------------|
| `game_version` | string | Target game version identifier (`"auto"` for runtime detection) |
| `modules.*` | string[] | Arrays of IDA-style byte signatures with `?` wildcards |
| `offsets.*` | int | Static or cached memory offsets (default: `0`) |

## 🧪 Testing

Unit tests use **GoogleTest** (fetched automatically via CMake).

```powershell
cmake -B build -S . -DBUILD_TESTS=ON
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

### Test Coverage

- **Signature Parser** — Hex signature parsing, wildcard handling, mixed case, invalid tokens
- **Config Loader** — JSON parsing, missing-key defaults, validation
- **Thread Safety** — Concurrent read/write behavior of `shared_mutex`-protected entity queue

## 📁 Project Structure

```
delta-force-garena/
├── .github/
│   └── workflows/
│       └── build.yml          # CI: Windows MSVC build, Linux logic tests, Python lint
├── config/
│   ├── settings.json          # Feature toggles, anti-detect level, hooks, shared memory
│   ├── signatures.json        # Memory patterns (byte signatures) for game modules
│   └── cache.json             # Runtime offset cache
├── injector/
│   ├── inject.py              # Python injection orchestrator
│   ├── requirements.txt       # Python dependencies
│   └── setup.py               # Minimal setuptools entry point
├── src/
│   ├── driver/
│   │   └── delta_force_driver.c   # Kernel driver entry point, IOCTL handlers, DSE stub
│   ├── anti_detect.cpp/h      # Multi-layer anti-debug, anti-cheat evasion, integrity checks
│   ├── tls_callback.cpp       # TLS callback entry (runs before DllMain)
│   ├── hack_core.cpp/h        # Core cheat loop: render hook, entity queue, aimbot tick
│   ├── memory_utils.cpp/h     # Virtual memory R/W, pattern scanning, module enumeration
│   └── main.cpp               # DLL entry point (DllMain); reads config from JSON
├── tests/
│   ├── CMakeLists.txt         # GTest fetch + test targets
│   ├── test_signature_parser.cpp
│   ├── test_config_loader.cpp
│   └── test_thread_safety.cpp
├── third_party/
│   └── nlohmann/
│       └── json.hpp           # Vendored single-header JSON library (v3.11.3)
└── CMakeLists.txt             # Unified build: DLL + tests + install
```

## 🔄 CI/CD

GitHub Actions workflows (`.github/workflows/build.yml`) run on every push/PR:

1. **Windows MSVC** — Builds the DLL and runs tests on `windows-latest`
2. **Linux Logic Tests** — Compiles and runs portable tests on `ubuntu-latest`
3. **Python Check** — Runs `py_compile` and `pyflakes` on `injector/inject.py`

## 🔒 Security Considerations

1. **Kernel Driver Risks**: The driver operates at Ring 0. A bug will cause a BSOD.
2. **DSE Bypass**: Attempts to disable Driver Signature Enforcement. Will be flagged by AV/anti-cheat.
3. **Process Injection**: `CreateRemoteThread` + `LoadLibraryA` is a well-known malware technique. Windows Defender and EDR solutions will detect the injector.
4. **Privilege Requirements**: Installing a service and opening process handles requires Administrator privileges.
5. **Anti-Cheat Detection**: Running this against a protected game will likely result in an account ban.
6. **Anti-Detect Limitations**: 
   - Code integrity only hashes the host executable's `.text` section
   - Timing checks use heuristic thresholds that may false-positive
   - API hook detection only checks a small whitelist of `ntdll` exports
   - TLS callback is visible in the PE header

## ⚠️ Known Issues

- **Driver DSE bypass is inactive by default**: `ResolveMmVerifyCallbackFunction()` returns `NULL`, so the patch is skipped
- **Pattern scan requires live process**: Tests mock the parser but cannot test `VirtualQueryEx` iteration without a Windows runtime
- **Hardcoded fallback signatures**: If `config/signatures.json` is missing or malformed, `HackCore::Init()` falls back to a built-in list
- **No obfuscation**: The compiled DLL contains plaintext strings that are trivially detectable
- **Anti-detect worker is visible**: A dedicated thread running evasion checks is itself a detection vector

## 💻 Development Workflow

1. Edit C++ sources in `src/`
2. Build with CMake (`cmake -B build -S . && cmake --build build`)
3. Build the driver with WDK if modifying `src/driver/` (or use `BUILD_DRIVER=ON` in a WDK environment)
4. Copy `build/bin/Release/delta_force.dll` (and `DeltaForceDrv.sys` if applicable) to the target Windows machine
5. Run `python injector/inject.py` as Administrator
6. Verify injection via debug output or attached debugger

## 📝 Code Style

- **Naming**: Classes use `PascalCase`. Methods use `PascalCase`. Static member variables end with `_`
- **Headers**: Use `#pragma once` for include guards
- **Comments**: Sparse; most logic is self-explanatory. Comments in English
- **Error Handling**: Minimal in injected code (fail-silent). Driver returns proper NTSTATUS codes
- **Threading**: Detached `std::thread`s in `HackCore::Init()` and `DllMain`. Entity queue protected by `std::shared_mutex`

## 📄 License

This project is for **educational and research purposes only**. Use at your own risk.
