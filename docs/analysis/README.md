# RocketDock Compatibility Summary

AegisDock's `aegis-compat` crate provides **read-only** import of existing RocketDock layouts, shortcuts, and skins (`Settings.ini`, user registry entries, and `Background.ini` / `Separator.ini` nine-slice skin specs).

## Scope & Boundaries

- **Read-only import**: Importing never modifies, deletes, or overwrites an existing RocketDock installation or registry key.
- **No redistribution**: No third-party binaries, icons, skins, or decompiled artifacts are shipped in this repository or in release packages.
- **Original rendering**: All nine-slice compositing, magnification curves, and built-in themes (`Obsidian Monochrome`, `Graphite`, `Midnight`, `Frost`, `Mica`, `Liquid Glass`, `Slate`, `Shelf`, `Minimal`) are original implementations written in Rust and `tiny-skia`.
- **Trademark notice**: RocketDock is a trademark of its respective owner. AegisDock is an independent open-source project and is not affiliated with or endorsed by RocketDock.
