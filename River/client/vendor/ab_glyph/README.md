# River static font adapter

This is a local Apache-2.0 adaptation of [ab_glyph 0.2.33](https://github.com/alexheretic/ab-glyph/tree/91b8e46a772ee99fc05427eb9f45b4a8a7a674c3/glyph) for the Windows epaint 0.31.1 text path in River Full.5.
The upstream crate tarball has SHA-256 b197ad61b81eb8cd7e6feaab2e6c3bbca6c3a6f0ab37555c193658a7ff2bffe9.
Its license is included in LICENSE. See individual modified files for the River changes.

River uses the original font traits, scaling, glyph geometry, curve rasterization and arc wrapper.
The new adapter reads the default font instance, Unicode map, horizontal and vertical advances, legacy horizontal pair kerning and unhinted outlines through [skrifa](https://github.com/googlefonts/fontations) and its read-fonts re-export.
The parser binding, pen and package manifest are local. The std-only build omits no_std helpers and the old parser-specific modules.
This version is scoped to River. It does not offer variable-axis selection, SVG or embedded bitmap rendering. The existing epaint code uses vector outlines.
No network or profile data supplies fonts. Tests should cover a Windows font collection and all built-in proportional, monospace and symbol families.
