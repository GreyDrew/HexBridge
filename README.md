<p align="center">
  <img src="assets/readme/banner.svg" alt="HexBridge: hex editor and binary analysis toolkit" width="100%">
</p>

HexBridge is an open-source hex editor and binary analysis toolkit for developers and anyone inspecting binary files. A Rust engine powers both a Qt 6 desktop app and the `hxb-cli` command line tool.

[Features](#features) | [Build](#build) | [Command line](#command-line) | [Shortcuts](#shortcuts) | [Layout](#project-layout) | [Roadmap](#roadmap)

<img src="assets/readme/divider.svg" alt="" width="100%">

## Features

**Edit**

- Overwrite, insert, delete and fill bytes, with undo and redo.
- Open large files without loading them fully into memory.
- Work in tabs, with bookmarks, a data inspector and a per-tab read-only mode.

**Search and compare**

- Search hex (with wildcards), UTF-8, UTF-16LE or byte regex, and replace matches.
- Compare two files and create IPS, BPS or JSON patches.

**Analyze**

- View entropy, byte histograms and hashes (CRC-32, MD5, SHA-1, SHA-256, SHA-512).
- Extract strings and indicators such as URLs, IP addresses and registry keys.
- Decode common formats, including ELF, PE, Mach-O, PNG, JPEG and ZIP.
- Carve supported embedded files and export HTML or JSON reports.

**Reverse engineer**

- Disassemble x86 and x86-64 with Capstone.
- Describe structures with binary templates.
- Use the basic x86 assembler and YARA-style rule scanner for simple tasks.

HexBridge can help you examine suspicious files through static inspection. It is not an antivirus or a sandbox.

## Build

You need a recent stable Rust toolchain, CMake 3.20+, a C++17 compiler and Qt 6.5+ (Widgets). The first build needs network access to fetch dependencies.

**Windows (Visual Studio)**

```bat
cmake -S . -B build -DCMAKE_PREFIX_PATH="C:/Qt/6.x.x/msvc2022_64"
cmake --build build --config Release --parallel
```

The app is written to `build\ui_layer\Release\HexBridge.exe`.

**Linux and macOS**

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH=/path/to/Qt/6.x/<kit>
cmake --build build --parallel
```

On Linux, run `./build/ui_layer/HexBridge <file>`. For tests, run `ctest --test-dir build`. Platform notes are in [packaging/](packaging/README.md).

## Command line

```bash
hxb-cli info mystery.bin                  # format, entropy, byte statistics
hxb-cli dump firmware.bin -s 0x100 -l 64  # hex dump
hxb-cli find app.exe -u Password --all    # search (UTF-16)
hxb-cli strings app.exe -n 6              # strings with offsets
hxb-cli hash disk.img                     # file hashes
hxb-cli carve disk.img -o recovered/      # extract embedded files
hxb-cli diff old.bin new.bin              # differing byte ranges
hxb-cli patch game.bin 0x1f40 "90 90" -b  # patch with backup
```

Run `hxb-cli help <command>` for all options.

## Shortcuts

| Action | Shortcut |
| --- | --- |
| Open / Save / Close tab | `Ctrl+O` / `Ctrl+S` / `Ctrl+W` |
| Find / Replace | `Ctrl+F` / `Ctrl+H` |
| Go to offset | `Ctrl+G` (`Cmd+L` on macOS) |
| Insert or overwrite mode | `Insert` |
| Add bookmark | `Ctrl+B` |

## Project layout

```text
engine/       Rust core: editing, search, formats, analysis
core_engine/  cxx bridge between Rust and C++
cli/          hxb-cli
ui_layer/     Qt 6 interface
packaging/    platform packaging and notes
assets/       icons and README artwork
```

## Roadmap

Planned or under consideration, not yet available:

- Optional Keystone and libyara back ends
- ARM, ARM64 and MIPS support
- Regex replace
- A shared template library

<img src="assets/readme/divider.svg" alt="" width="100%">

## License

MIT, see [LICENSE](LICENSE).
