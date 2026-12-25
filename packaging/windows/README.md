# Windows

Requirements: Visual Studio 2022 (C++ workload), Rust (MSVC toolchain), CMake 3.20+
and Qt 6.5+ for MSVC.

```bat
cmake -S . -B build -DCMAKE_PREFIX_PATH="C:/Qt/6.x.x/msvc2022_64"
cmake --build build --config Release --parallel
powershell -ExecutionPolicy Bypass -File packaging\windows\collect.ps1 -QtBin C:\Qt\6.x.x\msvc2022_64\bin
```

`collect.ps1` puts `HexBridge.exe`, `hxb-cli.exe`, the licence and the Qt runtime in
`dist\HexBridge`. It does not create an installer. The application icon is embedded
from `ui_layer/resources/hexbridge.rc`.
