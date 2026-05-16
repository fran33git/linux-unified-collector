# linux-unified-collector

> High-performance Linux diagnostics and collector tool. Zero-fork architecture,
> JSON/text output, static binary — runs anywhere.

## Features

- 18+ data collection modules (system, security, performance, network)
- Zero-fork architecture for minimal system footprint
- Static binary — no runtime dependencies, deploy on any Linux
- Cross-compilation support: x86_64, ARM64, ARM32
- Output in JSON (glaze) and structured text
- MIT License

## Build

### Requirements

- CMake ≥ 3.20
- C++20 compiler (GCC ≥ 11, Clang ≥ 13)
- vcpkg (manifest mode)

### Quick start

```bash
cmake --preset native-release
cmake --build build/native-release
```

### Cross-compile (ARM64)

```bash
cmake --preset arm64-release
cmake --build build/arm64-release
```

## Dependencies

Managed via vcpkg manifest mode:

| Library | Purpose |
|---------|---------|
| spdlog | Logging |
| glaze | JSON serialization |
| CLI11 | Argument parsing |
| nlohmann-json | JSON manipulation |
| bshoshany-thread-pool | Thread pool |
| libarchive | Archive output |
| curl | HTTP transport |
| openssl | Crypto/TLS |
| GTest | Unit testing |

## License

MIT — see [LICENSE](LICENSE)