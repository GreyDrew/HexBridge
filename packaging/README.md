# Packaging notes

No installers are built yet. These are the files an installer will need.

| Platform | Contents |
| --- | --- |
| Linux | `linux/`: desktop entry and AppStream data, installed with the icons by `cmake --install` |
| macOS | `macos/Info.plist.in`: used automatically for the app bundle |
| Windows | [`windows/`](windows/README.md): build steps and a portable-folder script |

`hxb-cli` is copied next to `HexBridge` after every build, which is where
*Open in Terminal* looks for it.
