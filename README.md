# libbrp

A fast, multithreaded parser for BombSquad `.brp` replay files (BombSquad 1.7 protocols 24–37 and 1.8+ protocol 44 and newer), written in C and built as a shared library with a plain C API.

Replay files are a stream of Huffman-compressed records, each holding many small commands. Parsing a long replay in a scripting language is slow. `libbrp` does the heavy lifting natively and hands back compact, structured results that any language with a C FFI (Python `ctypes`, Rust, Go, etc.) can read directly.

## What it does

Given a `.brp` file (or a buffer in memory), `libbrp`:

1. Reads the header and frames the record table. Replays from BombSquad 1.7 (protocol 24–37) are first converted in memory to the modern stream layout, so everything below works the same for both.
2. Huffman-decodes the records and splits and parses their commands, in parallel across worker threads.
3. Scans the command stream for activities and checkpoints.
4. Walks the parsed commands to build per-frame timestamps, frame end offsets, cumulative times, and a seen-opcode bitmap.

Optionally, it can restrict parsing to a single activity, report progress through a shared struct, and be cancelled from another thread.

## Requirements

- A C99 compiler (`gcc` or `clang`)
- A POSIX system with pthreads (tested on Linux x86-64; built for Android/Termux aarch64)
- `make` (optional)

## Prebuilt binaries

Prebuilt libraries are attached to each [release](../../releases), built by GitHub Actions from the tagged source, with a `SHA256SUMS` file.

| File | Platform |
| --- | --- |
| `libbrp-android-arm64-v8a.so` | Android, 64-bit ARM (most phones, Termux) |
| `libbrp-android-x86_64.so` | Android, x86-64 |
| `libbrp-linux-x86_64.so` | Linux, x86-64 (glibc) |
| `libbrp-linux-aarch64.so` | Linux, 64-bit ARM (glibc) |

Download the one for your platform and rename it to `libbrp.so`. Verify it with:

```sh
sha256sum -c --ignore-missing SHA256SUMS
```

Only 64-bit targets are provided, because the struct layouts documented below assume 64-bit pointers. The Linux builds link against the glibc of GitHub's current Ubuntu runner, so on older distributions, build from source instead.

## Build

```sh
make
```

This produces `libbrp.so`. Or compile directly:

```sh
cc -O2 -fPIC -shared -pthread src/brp.c -o libbrp.so
```

### Android / Termux (aarch64)

Devices with 16 KB memory pages need the matching linker flag:

```sh
make android
```

which is equivalent to:

```sh
clang -O2 -fPIC -shared -pthread -Wl,-z,max-page-size=16384 src/brp.c -o libbrp.so
```

### Benchmark CLI

```sh
make bench
./brp_bench file.brp [threads] [iterations]
```

`./brp_bench --version` prints the library version.

The benchmark prints record and frame counts, per-stage timings, and the median total time over the given number of iterations (default 20). `threads` defaults to the number of online CPUs.

## Usage

### Entry points

| Function | Purpose |
| --- | --- |
| `brp_open(path, cap, nthreads, &err, has_sel, sid, off)` | Read a file (up to `cap` bytes, `0` for no cap) and run the full pipeline. Optionally select one activity by `(sid, off)`. |
| `brp_open_p(...)` | Same as `brp_open`, with a trailing `brp_prog *` for progress and cancellation. |
| `brp_open_x(path, cap, nthreads, &err)` | Decode, split and parse only, keeping per-command byte spans. Intended for exporting. |
| `brp_open_xp(...)` | Same as `brp_open_x`, with a trailing `brp_prog *`. |
| `brp_parse(buf, n, nthreads, &err)` | Run the full pipeline on a buffer already in memory. |
| `brp_parse_act(buf, n, nthreads, &err, sid, off)` | Same as `brp_parse`, selecting one activity. |
| `brp_parse_file(path, nthreads, &err, &buf)` | Read and parse a whole file. The caller frees `buf`. |
| `brp_close(R)` | Free a result from the `brp_open*` family, including its file buffer. |
| `brp_free(R)` | Free a result from the `brp_parse*` family. |
| `brp_ints(R, cmd)`, `brp_floats(R, cmd)`, `brp_bytes(R, cmd)` | Access the value payload of a parsed command. |
| `brp_sizeof(which)` | Size of an internal struct, so bindings can verify their layouts. |
| `brp_version()` | Library version string, for example `"1.0.0"`. |
| `brp_build()` | Build identifier string: version, API revision and build time. |

`nthreads <= 0` uses all online CPUs. On failure a function returns `NULL` and stores a code in `err`.

### Error codes

| Code | Meaning |
| --- | --- |
| `-1` | Not a `.brp` file (bad magic number) |
| `-2` | Unsupported protocol version (supported: 24–37 and 44+) |
| `-3` | Truncated header or record table |
| `-4` | Requested activity not found |
| `-5` | Damaged 1.7 replay (a record could not be converted) |
| `-10` | Cannot open file |
| `-11` | Cannot stat file |
| `-12` | Out of memory |
| `-20` | Cancelled through `brp_prog` |

### Progress and cancellation

`brp_prog` is a small struct with `phase`, `cancel`, `done` and `total`. Pass it to a `*_p` function. The parser updates it with relaxed atomic stores as it moves through its phases (read, index, decode, scan, ingest, done). Another thread can read it for a progress bar, or set `cancel` to a non-zero value to abort.

### Example (Python)

```python
import ctypes as c

lib = c.CDLL("./libbrp.so")
lib.brp_open_x.argtypes = [c.c_char_p, c.c_size_t, c.c_int, c.POINTER(c.c_int)]
lib.brp_open_x.restype = c.c_void_p
lib.brp_close.argtypes = [c.c_void_p]
lib.brp_close.restype = None

err = c.c_int(0)
res = lib.brp_open_x(b"replay.brp", 0, 0, c.byref(err))
if not res:
    raise RuntimeError(f"brp error {err.value}")
try:
    ...  # read fields through ctypes Structure definitions
finally:
    lib.brp_close(res)
```

Struct definitions (`brp_cmd`, `brp_act`, `brp_result`, `brp_prog`) are in `src/brp.c`. Bindings should mirror them exactly and compare against `brp_sizeof()` at load time:

| `which` | Struct | Size (64-bit) |
| --- | --- | --- |
| 0 | `brp_cmd` | 32 |
| 1 | `brp_act` | 48 |
| 2 | `brp_result` | 2320 |
| 3 | internal record | 72 |
| 4 | internal chunk | 144 |
| 5 | `brp_prog` | 24 |

## Project layout

```
libbrp/
├── src/brp.c                    library source (and benchmark CLI under -DBRP_MAIN)
├── .github/workflows/release.yml  builds and publishes release binaries
├── Makefile
├── LICENSE
└── README.md
```

## Limitations

- Supported protocols are 24–37 (BombSquad 1.7) and 44 and newer. Anything else returns error `-2`.
- For 1.7 replays, `version` reports the converted stream (`56`), and byte offsets (`hdr_end`, activity offsets, checkpoint offsets, `dn`) refer to that converted stream rather than the file on disk.
- Results are read-only views into memory owned by the library. Do not use them after `brp_close` or `brp_free`.
- The ABI is only checked through `brp_version()`, `brp_build()` and `brp_sizeof()`. Rebuild your bindings if the struct sizes change.

## License

Copyright (C) BroBordd

This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.

This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the [LICENSE](LICENSE) file for details.
