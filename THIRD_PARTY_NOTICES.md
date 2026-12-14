# Third-Party Notices & Attributions

The Rust Browser main project (`agent-control`, `browser-core`, `browser-ipc`, `browser-shell`, `engine-host`, `ml-filter`, `plugin-forge`, `userscript-engine`, `privacy-broker`, `credential-keepassxc`, and `servo-host`) is licensed under the **GNU Affero General Public License, Version 3 (`AGPL-3.0-only`)**. See [`LICENSE`](LICENSE) for the complete license text.

This document attributes all third-party Rust crates across both the root Cargo workspace (`Cargo.toml`) and the isolated Servo engine package (`engines/servo-host/Cargo.toml`), as well as major upstream engines, bundled assets, and runtime media/filter components.

> Generated deterministically from `cargo metadata --format-version 1` via `scripts/generate_notices.py` and verified by `scripts/check_licenses.py`.

## 1. SPDX License Summary

- **Root Workspace (`Cargo.toml`)**: 926 total resolved packages (40 unique SPDX expressions)
- **Isolated Servo Package (`engines/servo-host/Cargo.toml`)**: 1040 total resolved packages (49 unique SPDX expressions)
- **Deduplicated Third-Party Crate Versions**: 1348 packages

| SPDX License Expression | Root Workspace | `servo-host` | Unique Third-Party Crates |
|---|---:|---:|---:|
| `MIT OR Apache-2.0` | 382 | 415 | 503 |
| `MIT` | 176 | 172 | 247 |
| `Apache-2.0 OR MIT` | 103 | 106 | 141 |
| `MPL-2.0` | 10 | 102 | 106 |
| `MIT/Apache-2.0` | 46 | 47 | 62 |
| `Unicode-3.0` | 22 | 50 | 59 |
| `Apache-2.0` | 31 | 22 | 47 |
| `Apache-2.0 WITH LLVM-exception` | 29 | 1 | 30 |
| `BSD-3-Clause` | 12 | 20 | 21 |
| `Zlib OR Apache-2.0 OR MIT` | 19 | 12 | 19 |
| `Unlicense OR MIT` | 11 | 15 | 16 |
| `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | 15 | 5 | 15 |
| `Apache-2.0/MIT` | 7 | 2 | 8 |
| `MIT OR Apache-2.0 OR Zlib` | 6 | 7 | 7 |
| `BSD-2-Clause` | 5 | 5 | 5 |
| `ISC` | 3 | 4 | 4 |
| `Unlicense/MIT` | 4 | 3 | 4 |
| `Zlib` | 3 | 4 | 4 |
| `(MIT OR Apache-2.0) AND Unicode-3.0` | 2 | 2 | 3 |
| `Apache-2.0 OR ISC OR MIT` | 2 | 3 | 3 |
| `BSD-2-Clause OR MIT OR Apache-2.0` | 2 | 2 | 3 |
| `BSD-3-Clause OR Apache-2.0` | 2 | 3 | 3 |
| `Apache-2.0 OR MIT OR Zlib` | 2 | 2 | 2 |
| `BSD-2-Clause OR Apache-2.0 OR MIT` | 2 | 2 | 2 |
| `BSD-3-Clause OR MIT OR Apache-2.0` | 0 | 2 | 2 |
| `BSL-1.0` | 0 | 2 | 2 |
| `CC0-1.0 OR MIT-0 OR Apache-2.0` | 2 | 1 | 2 |
| `CDLA-Permissive-2.0` | 1 | 2 | 2 |
| `MIT / Apache-2.0` | 1 | 1 | 2 |
| `MIT OR Apache-2.0 OR BSD-1-Clause` | 2 | 1 | 2 |
| `MIT OR Apache-2.0 OR LGPL-2.1-or-later` | 2 | 2 | 2 |
| `MIT OR Zlib OR Apache-2.0` | 2 | 2 | 2 |
| `(Apache-2.0 OR MIT) AND BSD-3-Clause` | 1 | 1 | 1 |
| `(MIT OR Apache-2.0) AND Apache-2.0` | 1 | 1 | 1 |
| `(MIT OR Apache-2.0) AND NCSA` | 1 | 1 | 1 |
| `0BSD OR MIT OR Apache-2.0` | 1 | 1 | 1 |
| `AGPL-3.0-only` | 11 | 5 | 1 |
| `Apache-2.0 / MIT` | 1 | 1 | 1 |
| `Apache-2.0 AND ISC` | 1 | 1 | 1 |
| `Apache-2.0 AND MIT` | 0 | 1 | 1 |
| `Apache-2.0 OR BSL-1.0` | 1 | 1 | 1 |
| `Apache-2.0 OR GPL-2.0-only` | 1 | 0 | 1 |
| `BSD-3-Clause AND BSD-2-Clause` | 0 | 1 | 1 |
| `BSD-3-Clause AND MIT` | 0 | 1 | 1 |
| `BSD-3-Clause/MIT` | 0 | 1 | 1 |
| `CC0-1.0 OR Apache-2.0` | 1 | 1 | 1 |
| `ISC AND (Apache-2.0 OR ISC)` | 0 | 1 | 1 |
| `ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause AND (Apache-2.0 OR ISC OR MIT) AND (Apache-2.0 OR ISC OR MIT-0)` | 0 | 1 | 1 |
| `MIT OR Apache-2.0 OR MPL-2.0` | 0 | 1 | 1 |
| `MPL-2.0 AND BSD-3-Clause` | 0 | 1 | 1 |

## 2. Major Upstream Engines & Frameworks

| Component | Role | License | Upstream / Copyright |
|---|---|---|---|
| Servo (`servo 0.9.0`) | HTML/CSS/DOM/Layout/WebGPU rendering engine (`engines/servo-host`) | `MPL-2.0` | The Servo Project Developers — https://github.com/servo/servo |
| SpiderMonkey (`mozjs` / `mozjs_sys`) | ECMAScript / WebAssembly runtime inside Servo | `MPL-2.0` | Mozilla & The Servo Project Developers — https://github.com/servo/mozjs/ |
| WebRender (`webrender` / `webrender_api`) | GPU-accelerated 2D compositor used by Servo | `MPL-2.0` | Mozilla & Servo Developers — https://github.com/servo/webrender |
| GPUI (`gpui 0.3.0`, `gpui_platform`) | GPU-accelerated native desktop UI shell (`crates/browser-shell`) | `Apache-2.0` | Zed Industries — https://github.com/zed-industries/gpui |
| `adblock-rust` (`adblock`) | EasyList/uBO network, cosmetic CSS, and scriptlet filtering engine | `MPL-2.0` | Brave Software — https://github.com/brave/adblock-rust/ |
| `lol-html` (`lol_html`) | Streaming HTML rewriter for cosmetic element & `<a ping>` stripping | `BSD-3-Clause` | Cloudflare — https://github.com/cloudflare/lol-html |
| Hickory DNS (`hickory-resolver`) | DNS resolution & bounded CNAME uncloaking (`privacy-broker` Layer 0) | `MIT OR Apache-2.0` | Hickory DNS Contributors — https://github.com/hickory-dns/hickory-dns |
| `fst` | Finite State Transducer map for compact HaGeZi domain sinkhole lookups | `Unlicense/MIT` | Andrew Gallant (BurntSushi) — https://github.com/BurntSushi/fst |
| `surfman` | Cross-process OpenGL / `IOSurface` rendering surface bridge | `MIT OR Apache-2.0 OR MPL-2.0` | The Servo Project Developers — https://github.com/servo/surfman |
| `objc2` ecosystem | Safe Rust Objective-C / AppKit / CoreFoundation / `IOSurface` / QuartzCore bindings | `MIT` | Mads Marquart & contributors — https://github.com/madsmtm/objc2 |
| `ipc-channel` | Multi-process typed IPC transport (Mach ports on macOS, Unix sockets on Linux) | `MIT OR Apache-2.0` | The Servo Project Developers — https://github.com/servo/ipc-channel |

## 3. Non-Cargo Bundled Assets, Filter Lists & Runtime Components

The following non-Cargo open-source projects, rule catalogs, bundled asset stubs, wire protocol specifications, and system runtime plugins are integrated or referenced:

- **GStreamer & Plugins (`gstreamer`, `gst-plugins-base`, `gst-plugins-good`, `gst-plugins-bad`)** — *License:* `LGPL-2.1-or-later` (core/base/good/bad) with optional `GPL-2.0-or-later` plugins provided dynamically at runtime via Nix `GST_PLUGIN_SYSTEM_PATH_1_0` for Servo `media-gstreamer` HTML5 audio/video playback (`https://gstreamer.freedesktop.org/`).
- **HaGeZi DNS Blocklists** — *License:* `GPL-3.0` — Referenced format and baseline domain blocking fixture in `crates/privacy-broker` (`https://github.com/hagezi/dns-blocklists`).
- **EasyList / EasyPrivacy / uBlock Origin Filter Lists** — *License:* `CC-BY-SA-3.0` / `GPL-3.0` — Referenced filter syntax and baseline network/cosmetic rules evaluated by `adblock-rust` (`https://easylist.to/`, `https://github.com/uBlockOrigin/uAssets`).
- **ClearURLs Rule Catalog & Format** — *License:* `LGPL-3.0` — Referenced tracking query parameter and redirect-unwrapping rules implemented in `crates/privacy-broker/src/sanitizer.rs` (`https://github.com/ClearURLs/Rules`).
- **LocalCDN Bundled Libraries (`crates/privacy-broker/src/localcdn.rs`)** — Clean-room API-compatible local substitution bundles verified via SHA-256 Subresource Integrity (SRI):
  - **jQuery 3.7.1** API-compatible bundle — `MIT` (OpenJS Foundation)
  - **Bootstrap 5.3.3** CSS/JS bundle — `MIT` (The Bootstrap Authors)
  - **Font Awesome Free 6.5.1** CSS bundle — `SIL OFL 1.1` / `CC-BY-4.0` (icons/fonts) + `MIT` (CSS/code) (Fonticons, Inc.)
  - **Lodash 4.17.21** API-compatible bundle — `MIT` (OpenJS Foundation)
- **KeePassXC Browser Protocol Reference (`crates/credential-keepassxc`)** — *License:* `GPL-3.0` — Clean-room Rust DTOs and Unix-socket NaCl `crypto_box` client implementing the documented `keepassxc-browser` JSON protocol (`https://github.com/keepassxreboot/keepassxc`).

## 4. Complete Third-Party Cargo Crate Appendix

All **1348** third-party Cargo crate versions resolved across `Cargo.toml` and `engines/servo-host/Cargo.toml`:

| Crate | Version | SPDX License | Scope | Authors | Repository / Source |
|---|---|---|---|---|---|
| `accesskit` | `0.24.1` | `MIT OR Apache-2.0` | workspace | The AccessKit contributors | https://github.com/AccessKit/accesskit |
| `accesskit` | `0.25.2` | `MIT OR Apache-2.0` | servo-host | The AccessKit contributors | https://github.com/AccessKit/accesskit |
| `accesskit_consumer` | `0.38.0` | `MIT OR Apache-2.0` | workspace | The AccessKit contributors | https://github.com/AccessKit/accesskit |
| `accesskit_consumer` | `0.39.3` | `MIT OR Apache-2.0` | servo-host | The AccessKit contributors | https://github.com/AccessKit/accesskit |
| `accesskit_macos` | `0.26.3` | `MIT OR Apache-2.0` | workspace | The AccessKit contributors | https://github.com/AccessKit/accesskit |
| `accesskit_windows` | `0.34.0` | `MIT OR Apache-2.0` | workspace | The AccessKit contributors | https://github.com/AccessKit/accesskit |
| `adblock` | `0.13.7` | `MPL-2.0` | servo-host, workspace | Anton Lazarev <alazarev@brave.com>, Andrius Aucinas | https://github.com/brave/adblock-rust/ |
| `addr` | `0.15.6` | `MIT/Apache-2.0` | servo-host, workspace | rushmorem <rushmore@webenchanter.com> | https://github.com/addr-rs/addr |
| `addr2line` | `0.26.1` | `Apache-2.0 OR MIT` | workspace | — | https://github.com/gimli-rs/addr2line |
| `addr2line` | `0.27.1` | `Apache-2.0 OR MIT` | servo-host, workspace | — | https://github.com/gimli-rs/addr2line |
| `adler2` | `2.0.1` | `0BSD OR MIT OR Apache-2.0` | servo-host, workspace | Jonas Schievink <jonasschievink@gmail.com>, oyvindln <oyvindln@users.noreply.github.com> | https://github.com/oyvindln/adler2 |
| `aead` | `0.5.2` | `MIT OR Apache-2.0` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/traits |
| `aead` | `0.6.1` | `MIT OR Apache-2.0` | servo-host | RustCrypto Developers | https://github.com/RustCrypto/traits |
| `aes` | `0.8.4` | `MIT OR Apache-2.0` | workspace | RustCrypto Developers | https://github.com/RustCrypto/block-ciphers |
| `aes` | `0.9.2` | `MIT OR Apache-2.0` | servo-host | RustCrypto Developers | https://github.com/RustCrypto/block-ciphers |
| `aes` | `0.9.4` | `MIT OR Apache-2.0` | workspace | RustCrypto Developers | https://github.com/RustCrypto/block-ciphers |
| `aes-gcm` | `0.11.1` | `Apache-2.0 OR MIT` | servo-host | RustCrypto Developers | https://github.com/RustCrypto/AEADs |
| `aes-kw` | `0.3.1` | `MIT OR Apache-2.0` | servo-host | RustCrypto Developers | https://github.com/RustCrypto/key-wraps |
| `aho-corasick` | `1.1.5` | `Unlicense OR MIT` | servo-host, workspace | Andrew Gallant <jamslam@gmail.com> | https://github.com/BurntSushi/aho-corasick |
| `aligned` | `0.4.3` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/rust-embedded-community/aligned |
| `aligned-vec` | `0.6.4` | `MIT` | servo-host, workspace | sarah <> | https://github.com/sarah-ek/aligned-vec/ |
| `alloc-no-stdlib` | `3.0.0` | `BSD-3-Clause` | servo-host | Daniel Reiter Horn <danielrh@dropbox.com> | https://github.com/dropbox/rust-alloc-no-stdlib |
| `alloc-stdlib` | `0.3.0` | `BSD-3-Clause` | servo-host | Daniel Reiter Horn <danielrh@dropbox.com> | https://github.com/dropbox/rust-alloc-no-stdlib |
| `alloca` | `0.4.0` | `MIT` | workspace | Adel Prokurov <adel.prokurov@gmail.com>, StackOverflowExcept1on | https://github.com/playXE/alloca-rs |
| `allocator-api2` | `0.2.21` | `MIT OR Apache-2.0` | workspace | Zakarum <zaq.dev@icloud.com> | https://github.com/zakarumych/allocator-api2 |
| `allocator-api2` | `0.2.22` | `MIT OR Apache-2.0` | servo-host | Zakarum <zaq.dev@icloud.com> | https://github.com/zakarumych/allocator-api2 |
| `android_system_properties` | `0.1.7` | `MIT OR Apache-2.0` | servo-host, workspace | Nicolas Silva <nical@fastmail.com> | https://github.com/nical/android_system_properties |
| `anes` | `0.1.6` | `MIT OR Apache-2.0` | workspace | Robert Vojta <rvojta@me.com> | https://github.com/zrzka/anes-rs |
| `anstream` | `1.0.1` | `MIT OR Apache-2.0` | servo-host | — | https://github.com/rust-cli/anstyle.git |
| `anstyle` | `1.0.15` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/rust-cli/anstyle.git |
| `anstyle-parse` | `1.0.1` | `MIT OR Apache-2.0` | servo-host | — | https://github.com/rust-cli/anstyle.git |
| `anstyle-query` | `1.1.6` | `MIT OR Apache-2.0` | servo-host | — | https://github.com/rust-cli/anstyle.git |
| `anstyle-wincon` | `3.0.12` | `MIT OR Apache-2.0` | servo-host | — | https://github.com/rust-cli/anstyle.git |
| `anyhow` | `1.0.105` | `MIT OR Apache-2.0` | servo-host, workspace | David Tolnay <dtolnay@gmail.com> | https://github.com/dtolnay/anyhow |
| `app_units` | `0.7.8` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/app_units |
| `arbitrary` | `1.5.0` | `MIT OR Apache-2.0` | servo-host, workspace | The Rust-Fuzz Project Developers, Nick Fitzgerald <fitzgen@gmail.com>, Manish Goregaokar <manishsmail@gmail.com> (+3 more) | https://github.com/rust-fuzz/arbitrary/ |
| `arboard` | `3.7.0` | `MIT OR Apache-2.0` | servo-host | — | https://github.com/1Password/arboard |
| `arg_enum_proc_macro` | `0.3.4` | `MIT` | servo-host, workspace | Luca Barbato <lu_zero@gentoo.org> | https://github.com/lu-zero/arg_enum_proc_macro |
| `argon2` | `0.6.0` | `MIT OR Apache-2.0` | servo-host | RustCrypto Developers | https://github.com/RustCrypto/password-hashes |
| `array-const-fn-init` | `0.1.1` | `MIT/Apache-2.0` | servo-host, workspace | Harald Hoyer <harald@redhat.com> | https://github.com/haraldh/array-const-fn-init |
| `arrayref` | `0.3.9` | `BSD-2-Clause` | servo-host, workspace | David Roundy <roundyd@physics.oregonstate.edu> | https://github.com/droundy/arrayref |
| `arraystring` | `0.3.0` | `MIT OR Apache-2.0` | servo-host | Paulo Cabral Sanz <paulosanz@poli.ufrj.br> | https://github.com/paulocsanz/arraystring |
| `arrayvec` | `0.7.9` | `MIT OR Apache-2.0` | servo-host, workspace | bluss | https://github.com/bluss/arrayvec |
| `as-slice` | `0.2.1` | `MIT OR Apache-2.0` | servo-host, workspace | Jorge Aparicio <jorge@japaric.io>, Emil Fresk <emil.fresk@gmail.com> | https://github.com/japaric/as-slice |
| `ash` | `0.38.0+1.3.281` | `MIT OR Apache-2.0` | servo-host, workspace | Maik Klein <maikklein@googlemail.com>, Benjamin Saunders <ben.e.saunders@gmail.com>, Marijn Suijten <marijn@traverseresearch.nl> | https://github.com/ash-rs/ash |
| `ashpd` | `0.14.3` | `MIT` | workspace | Bilal Elmoussaoui <bil.elmoussaoui@gmail.com> | https://github.com/bilelmoussaoui/ashpd |
| `asn1-rs` | `0.7.2` | `MIT OR Apache-2.0` | servo-host, workspace | Pierre Chifflier <chifflier@wzdftpd.net> | https://github.com/rusticata/asn1-rs.git |
| `asn1-rs-derive` | `0.6.0` | `MIT OR Apache-2.0` | servo-host, workspace | Pierre Chifflier <chifflier@wzdftpd.net> | https://github.com/rusticata/asn1-rs.git |
| `asn1-rs-impl` | `0.2.0` | `MIT/Apache-2.0` | servo-host, workspace | Pierre Chifflier <chifflier@wzdftpd.net> | https://github.com/rusticata/asn1-rs.git |
| `async-broadcast` | `0.7.2` | `MIT OR Apache-2.0` | servo-host | Stjepan Glavina <stjepang@gmail.com>, Yoshua Wuyts <yoshuawuyts@gmail.com>, Zeeshan Ali Khan <zeeshanak@gnome.org> | https://github.com/smol-rs/async-broadcast |
| `async-channel` | `2.5.0` | `Apache-2.0 OR MIT` | servo-host, workspace | Stjepan Glavina <stjepang@gmail.com> | https://github.com/smol-rs/async-channel |
| `async-compression` | `0.4.54` | `MIT OR Apache-2.0` | servo-host | Wim Looman <wim@nemo157.com>, Allen Bui <fairingrey@gmail.com> | https://github.com/Nullus157/async-compression |
| `async-executor` | `1.14.1` | `Apache-2.0 OR MIT` | servo-host, workspace | Stjepan Glavina <stjepang@gmail.com>, John Nunley <dev@notgull.net> | https://github.com/smol-rs/async-executor |
| `async-fs` | `2.3.0` | `Apache-2.0 OR MIT` | workspace | Stjepan Glavina <stjepang@gmail.com> | https://github.com/smol-rs/async-fs |
| `async-io` | `2.6.0` | `Apache-2.0 OR MIT` | servo-host, workspace | Stjepan Glavina <stjepang@gmail.com> | https://github.com/smol-rs/async-io |
| `async-lock` | `3.5.0` | `Apache-2.0 OR MIT` | servo-host, workspace | Stjepan Glavina <stjepang@gmail.com> | https://github.com/smol-rs/async-lock |
| `async-net` | `2.0.0` | `Apache-2.0 OR MIT` | workspace | Stjepan Glavina <stjepang@gmail.com> | https://github.com/smol-rs/async-net |
| `async-process` | `2.6.0` | `Apache-2.0 OR MIT` | servo-host, workspace | Stjepan Glavina <stjepang@gmail.com> | https://github.com/smol-rs/async-process |
| `async-recursion` | `1.2.0` | `MIT OR Apache-2.0` | servo-host | Robert Usher <266585+dcchut@users.noreply.github.com> | https://github.com/dcchut/async-recursion |
| `async-signal` | `0.2.15` | `Apache-2.0 OR MIT` | servo-host, workspace | John Nunley <dev@notgull.net> | https://github.com/smol-rs/async-signal |
| `async-task` | `4.8.0` | `Apache-2.0 OR MIT` | servo-host, workspace | Stjepan Glavina <stjepang@gmail.com> | https://github.com/smol-rs/async-task |
| `async-trait` | `0.1.92` | `MIT OR Apache-2.0` | servo-host, workspace | David Tolnay <dtolnay@gmail.com> | https://github.com/dtolnay/async-trait |
| `async-tungstenite` | `0.35.0` | `MIT` | servo-host | Sebastian Dröge <sebastian@centricular.com> | https://github.com/sdroege/async-tungstenite |
| `atomic` | `0.5.3` | `Apache-2.0/MIT` | workspace | Amanieu d'Antras <amanieu@gmail.com> | https://github.com/Amanieu/atomic-rs |
| `atomic-waker` | `1.1.2` | `Apache-2.0 OR MIT` | servo-host, workspace | Stjepan Glavina <stjepang@gmail.com>, Contributors to futures-rs | https://github.com/smol-rs/atomic-waker |
| `atomic_refcell` | `0.1.14` | `Apache-2.0 OR MIT` | servo-host | Bobby Holley <bobbyholley@gmail.com> | https://github.com/mozilla/atomic_refcell |
| `authenticator` | `0.5.0` | `MPL-2.0` | workspace | Dana Keeler <dkeeler@mozilla.com>, J.C. Jones <jc@mozilla.com>, John Schanck <jschanck@mozilla.com> (+3 more) | https://github.com/mozilla/authenticator-rs/ |
| `autocfg` | `1.5.1` | `Apache-2.0 OR MIT` | servo-host, workspace | Josh Stone <cuviper@gmail.com> | https://github.com/cuviper/autocfg |
| `av-scenechange` | `0.14.1` | `MIT` | servo-host, workspace | Josh Holmer <jholmer.in@gmail.com> | https://github.com/rust-av/av-scenechange |
| `av1-grain` | `0.2.5` | `BSD-2-Clause` | servo-host, workspace | — | https://github.com/rust-av/av1-grain |
| `avif-serialize` | `0.8.9` | `BSD-3-Clause` | servo-host, workspace | Kornel Lesiński <kornel@geekhood.net> | https://github.com/kornelski/avif-serialize |
| `aws-lc-rs` | `1.20.0` | `ISC AND (Apache-2.0 OR ISC)` | servo-host | AWS-LibCrypto | https://github.com/aws/aws-lc-rs |
| `aws-lc-sys` | `0.48.0` | `ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause AND (Apache-2.0 OR ISC OR MIT) AND (Apache-2.0 OR ISC OR MIT-0)` | servo-host | AWS-LC | https://github.com/aws/aws-lc-rs |
| `backtrace` | `0.3.77` | `MIT OR Apache-2.0` | servo-host, workspace | The Rust Project Developers | https://github.com/rust-lang/backtrace-rs |
| `base16ct` | `0.2.0` | `Apache-2.0 OR MIT` | workspace | RustCrypto Developers | https://github.com/RustCrypto/formats/tree/master/base16ct |
| `base16ct` | `1.0.0` | `Apache-2.0 OR MIT` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/formats |
| `base32` | `0.5.1` | `MIT OR Apache-2.0` | workspace | Andreas Ots <qrpth@qrpth.eu>, Tim Dumol <tim@timdumol.com>, Dave Grantham <dwg@linuxprogrammer.org> | https://github.com/andreasots/base32 |
| `base64` | `0.21.7` | `MIT OR Apache-2.0` | workspace | Alice Maz <alice@alicemaz.com>, Marshall Pierce <marshall@mpierce.org> | https://github.com/marshallpierce/rust-base64 |
| `base64` | `0.22.1` | `MIT OR Apache-2.0` | servo-host, workspace | Marshall Pierce <marshall@mpierce.org> | https://github.com/marshallpierce/rust-base64 |
| `base64` | `0.23.1` | `MIT OR Apache-2.0` | servo-host, workspace | Marshall Pierce <marshall@mpierce.org> | https://github.com/marshallpierce/rust-base64 |
| `base64ct` | `1.8.3` | `Apache-2.0 OR MIT` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/formats |
| `bincode` | `1.3.3` | `MIT` | servo-host | Ty Overby <ty@pre-alpha.com>, Francesco Mazzoli <f@mazzo.li>, David Tolnay <dtolnay@gmail.com> (+1 more) | https://github.com/servo/bincode |
| `bindgen` | `0.72.1` | `BSD-3-Clause` | servo-host | Jyun-Yan You <jyyou.tw@gmail.com>, Emilio Cobos Álvarez <emilio@crisal.io>, Nick Fitzgerald <fitzgen@gmail.com> (+1 more) | https://github.com/rust-lang/rust-bindgen |
| `bit-set` | `0.11.1` | `Apache-2.0 OR MIT` | servo-host, workspace | Alexis Beingessner <a.beingessner@gmail.com> | https://github.com/contain-rs/bit-vec |
| `bit-vec` | `0.10.2` | `Apache-2.0 OR MIT` | servo-host, workspace | Alexis Beingessner <a.beingessner@gmail.com> | https://github.com/contain-rs/bit-vec |
| `bit-vec` | `0.9.1` | `Apache-2.0 OR MIT` | servo-host, workspace | Alexis Beingessner <a.beingessner@gmail.com> | https://github.com/contain-rs/bit-vec |
| `bit_field` | `0.10.4` | `MIT OR Apache-2.0` | servo-host, workspace | Philipp Oppermann <dev@phil-opp.com> | https://github.com/phil-opp/rust-bit-field |
| `bitflags` | `1.3.2` | `MIT/Apache-2.0` | servo-host, workspace | The Rust Project Developers | https://github.com/bitflags/bitflags |
| `bitflags` | `2.13.2` | `MIT OR Apache-2.0` | servo-host, workspace | The Rust Project Developers | https://github.com/bitflags/bitflags |
| `bitstream-io` | `4.10.0` | `MIT/Apache-2.0` | servo-host, workspace | Brian Langenberger <bjl@usa.net> | https://github.com/tuffy/bitstream-io |
| `blake2` | `0.11.0` | `MIT OR Apache-2.0` | servo-host | RustCrypto Developers | https://github.com/RustCrypto/hashes |
| `block-buffer` | `0.10.4` | `MIT OR Apache-2.0` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/utils |
| `block-buffer` | `0.12.2` | `MIT OR Apache-2.0` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/utils |
| `block-padding` | `0.3.3` | `MIT OR Apache-2.0` | workspace | RustCrypto Developers | https://github.com/RustCrypto/utils |
| `block-padding` | `0.4.2` | `MIT OR Apache-2.0` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/utils |
| `block2` | `0.5.1` | `MIT` | workspace | Steven Sheldon, Mads Marquart <mads@marquart.dk> | https://github.com/madsmtm/objc2 |
| `block2` | `0.6.2` | `MIT` | servo-host, workspace | Mads Marquart <mads@marquart.dk> | https://github.com/madsmtm/objc2 |
| `blocking` | `1.7.0` | `Apache-2.0 OR MIT` | servo-host, workspace | — | https://github.com/smol-rs/blocking |
| `borsh` | `1.9.0` | `MIT OR Apache-2.0` | workspace | Near Inc <hello@near.org> | https://github.com/near/borsh-rs |
| `borsh-derive` | `1.9.0` | `Apache-2.0` | workspace | Near Inc <hello@nearprotocol.com> | https://github.com/near/borsh-rs |
| `brotli` | `9.1.5` | `BSD-3-Clause AND MIT` | servo-host | Daniel Reiter Horn <danielrh@dropbox.com>, The Brotli Authors | https://github.com/dropbox/rust-brotli |
| `brotli-decompressor` | `6.4.2` | `BSD-3-Clause/MIT` | servo-host | Daniel Reiter Horn <danielrh@dropbox.com>, The Brotli Authors | https://github.com/dropbox/rust-brotli-decompressor |
| `bs58` | `0.5.1` | `MIT/Apache-2.0` | servo-host | — | https://github.com/Nullus157/bs58-rs |
| `buf-read-ext` | `0.4.0` | `MIT OR Apache-2.0` | servo-host | Mike Dilger <mike@optcomp.nz> | https://github.com/mikedilger/buf-read-ext |
| `build-parallel` | `0.1.2` | `MIT/Apache-2.0` | servo-host | Jeff Muizelaar <jrmuizel@gmail.com> | https://github.com/jrmuizel/build-parallel |
| `built` | `0.8.1` | `MIT` | servo-host, workspace | Lukas Lueg <lukas.lueg@gmail.com> | https://github.com/lukaslueg/built |
| `bumpalo` | `3.20.4` | `MIT OR Apache-2.0` | servo-host, workspace | Nick Fitzgerald <fitzgen@gmail.com> | https://github.com/fitzgen/bumpalo |
| `byte-slice-cast` | `1.2.3` | `MIT` | servo-host | Sebastian Dröge <sebastian@centricular.com> | https://github.com/sdroege/bytes-num-slice-cast |
| `bytecount` | `0.6.9` | `Apache-2.0/MIT` | workspace | Andre Bogus <bogusandre@gmail.de>, Joshua Landau <joshua@landau.ws> | https://github.com/llogiq/bytecount |
| `bytemuck` | `1.25.2` | `Zlib OR Apache-2.0 OR MIT` | servo-host, workspace | Lokathor <zefria@gmail.com> | https://github.com/Lokathor/bytemuck |
| `bytemuck_derive` | `1.12.1` | `Zlib OR Apache-2.0 OR MIT` | servo-host, workspace | Lokathor <zefria@gmail.com> | https://github.com/Lokathor/bytemuck |
| `byteorder` | `1.5.1` | `Unlicense OR MIT` | servo-host, workspace | Andrew Gallant <jamslam@gmail.com> | https://github.com/BurntSushi/byteorder |
| `byteorder-lite` | `0.1.0` | `Unlicense OR MIT` | servo-host, workspace | — | https://github.com/image-rs/byteorder-lite |
| `bytes` | `1.12.2` | `MIT` | servo-host, workspace | Carl Lerche <me@carllerche.com>, Sean McArthur <sean@seanmonstar.com> | https://github.com/tokio-rs/bytes |
| `c-enum` | `0.2.3` | `MIT OR Apache-2.0` | workspace | Sean Lynch <sean@lynches.ca> | https://github.com/Phantomical/c-enum.git |
| `calendrical_calculations` | `0.2.4` | `Apache-2.0` | servo-host | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `calloop` | `0.14.5` | `MIT` | workspace | Elinor Berger <elinor@safaradeg.net> | https://github.com/Smithay/calloop |
| `cast` | `0.3.0` | `MIT OR Apache-2.0` | workspace | Jorge Aparicio <jorge@japaric.io> | https://github.com/japaric/cast.rs |
| `castaway` | `0.2.4` | `MIT` | workspace | Stephen M. Coakley <me@stephencoakley.com> | https://github.com/sagebind/castaway |
| `cbc` | `0.1.2` | `MIT OR Apache-2.0` | workspace | RustCrypto Developers | https://github.com/RustCrypto/block-modes |
| `cbc` | `0.2.1` | `MIT OR Apache-2.0` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/block-modes |
| `cbindgen` | `0.28.0` | `MPL-2.0` | workspace | Emilio Cobos Álvarez <emilio@crisal.io>, Jeff Muizelaar <jmuizelaar@mozilla.com>, Kartikaya Gupta <kats@mozilla.com> (+1 more) | https://github.com/mozilla/cbindgen |
| `cbindgen` | `0.29.4` | `MPL-2.0` | servo-host | Emilio Cobos Álvarez <emilio@crisal.io>, Jeff Muizelaar <jmuizelaar@mozilla.com>, Kartikaya Gupta <kats@mozilla.com> (+1 more) | https://github.com/mozilla/cbindgen |
| `cc` | `1.14.0` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/rust-lang/cc-rs |
| `cdm-host` | `0.1.0` | `AGPL-3.0-only` | workspace | — | — |
| `cexpr` | `0.6.0` | `Apache-2.0/MIT` | servo-host | Jethro Beekman <jethro@jbeekman.nl> | https://github.com/jethrogb/rust-cexpr |
| `cfg-expr` | `0.20.11` | `MIT OR Apache-2.0` | servo-host | Embark <opensource@embark-studios.com>, Jake Shadle <jake.shadle@embark-studios.com> | https://github.com/EmbarkStudios/cfg-expr |
| `cfg-if` | `1.0.5` | `MIT OR Apache-2.0` | servo-host, workspace | Alex Crichton <alex@alexcrichton.com> | https://github.com/rust-lang/cfg-if |
| `cfg_aliases` | `0.2.2` | `MIT` | servo-host, workspace | Zicklag <zicklag@katharostech.com> | https://github.com/katharostech/cfg_aliases |
| `cgl` | `0.3.2` | `MIT / Apache-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/cgl-rs |
| `chacha20` | `0.10.2` | `MIT OR Apache-2.0` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/stream-ciphers |
| `chacha20poly1305` | `0.11.0` | `Apache-2.0 OR MIT` | servo-host | RustCrypto Developers | https://github.com/RustCrypto/AEADs |
| `chardetng` | `1.0.0` | `Apache-2.0 OR MIT` | servo-host | Henri Sivonen <hsivonen@hsivonen.fi> | https://github.com/hsivonen/chardetng |
| `chrono` | `0.4.46` | `MIT OR Apache-2.0` | servo-host | — | https://github.com/chronotope/chrono |
| `ciborium` | `0.2.2` | `Apache-2.0` | workspace | Nathaniel McCallum <npmccallum@profian.com> | https://github.com/enarx/ciborium |
| `ciborium-io` | `0.2.2` | `Apache-2.0` | workspace | Nathaniel McCallum <npmccallum@profian.com> | https://github.com/enarx/ciborium |
| `ciborium-ll` | `0.2.2` | `Apache-2.0` | workspace | Nathaniel McCallum <npmccallum@profian.com> | https://github.com/enarx/ciborium |
| `cipher` | `0.4.4` | `MIT OR Apache-2.0` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/traits |
| `cipher` | `0.5.2` | `MIT OR Apache-2.0` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/traits |
| `clang-sys` | `1.9.1` | `Apache-2.0` | servo-host | Kyle Mayes <kyle@mayeses.com> | https://github.com/KyleMayes/clang-sys |
| `clap` | `4.6.10` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/clap-rs/clap |
| `clap_builder` | `4.6.10` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/clap-rs/clap |
| `clap_lex` | `1.1.2` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/clap-rs/clap |
| `clipboard-win` | `5.5.0` | `BSL-1.0` | servo-host | Douman <douman@gmx.se> | https://github.com/DoumanAsh/clipboard-win |
| `cmake` | `0.1.58` | `MIT OR Apache-2.0` | servo-host | Alex Crichton <alex@alexcrichton.com> | https://github.com/rust-lang/cmake-rs |
| `cmov` | `0.5.4` | `Apache-2.0 OR MIT` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/utils |
| `cobs` | `0.3.0` | `MIT OR Apache-2.0` | servo-host, workspace | Allen Welkie <>, James Munns <james@onevariable.com> | https://github.com/jamesmunns/cobs.rs |
| `codespan-reporting` | `0.13.1` | `Apache-2.0` | servo-host, workspace | Brendan Zabarauskas <bjzaba@yahoo.com.au> | https://github.com/brendanzab/codespan |
| `color` | `0.3.3` | `Apache-2.0 OR MIT` | servo-host | — | https://github.com/linebender/color |
| `color_quant` | `1.1.0` | `MIT` | servo-host, workspace | nwin <nwin@users.noreply.github.com> | https://github.com/image-rs/color_quant.git |
| `colorchoice` | `1.0.6` | `MIT OR Apache-2.0` | servo-host | — | https://github.com/rust-cli/anstyle.git |
| `combine` | `4.6.10` | `MIT` | servo-host, workspace | Markus Westerlind <marwes91@gmail.com> | https://github.com/Marwes/combine |
| `compact_str` | `0.10.0` | `MIT` | workspace | Parker Timmerman <parker@parkertimmerman.com> | https://github.com/ParkMyCar/compact_str |
| `compression-codecs` | `0.4.49` | `MIT OR Apache-2.0` | servo-host | Wim Looman <wim@nemo157.com>, Allen Bui <fairingrey@gmail.com> | https://github.com/Nullus157/async-compression |
| `compression-core` | `0.4.34` | `MIT OR Apache-2.0` | servo-host | Wim Looman <wim@nemo157.com>, Allen Bui <fairingrey@gmail.com> | https://github.com/Nullus157/async-compression |
| `concurrent-queue` | `2.5.0` | `Apache-2.0 OR MIT` | servo-host, workspace | Stjepan Glavina <stjepang@gmail.com>, Taiki Endo <te316e89@gmail.com>, John Nunley <dev@notgull.net> | https://github.com/smol-rs/concurrent-queue |
| `console_error_panic_hook` | `0.1.7` | `Apache-2.0/MIT` | workspace | Nick Fitzgerald <fitzgen@gmail.com> | https://github.com/rustwasm/console_error_panic_hook |
| `const-oid` | `0.10.3` | `Apache-2.0 OR MIT` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/formats |
| `const-oid` | `0.9.6` | `Apache-2.0 OR MIT` | workspace | RustCrypto Developers | https://github.com/RustCrypto/formats/tree/master/const-oid |
| `constant_time_eq` | `0.4.2` | `CC0-1.0 OR MIT-0 OR Apache-2.0` | workspace | Cesar Eduardo Barros <cesarb@cesarb.eti.br> | https://github.com/cesarb/constant_time_eq |
| `content-security-policy` | `0.9.0` | `MIT OR Apache-2.0` | servo-host | Michael Howell <michael@notriddle.com> | https://github.com/rust-ammonia/rust-content-security-policy |
| `convert_case` | `0.10.0` | `MIT` | workspace | rutrum <dave@rutrum.net> | https://github.com/rutrum/convert-case |
| `convert_case` | `0.11.0` | `MIT` | workspace | rutrum <dave@rutrum.net> | https://github.com/rutrum/convert-case |
| `cookie` | `0.16.2` | `MIT OR Apache-2.0` | servo-host | Sergio Benitez <sb@sergio.bz>, Alex Crichton <alex@alexcrichton.com> | https://github.com/SergioBenitez/cookie-rs |
| `cookie` | `0.18.4` | `MIT OR Apache-2.0` | servo-host | Sergio Benitez <sb@sergio.bz>, Alex Crichton <alex@alexcrichton.com> | https://github.com/SergioBenitez/cookie-rs |
| `core-foundation` | `0.10.1` | `MIT OR Apache-2.0` | servo-host, workspace | The Servo Project Developers | https://github.com/servo/core-foundation-rs |
| `core-foundation` | `0.9.4` | `MIT OR Apache-2.0` | servo-host, workspace | The Servo Project Developers | https://github.com/servo/core-foundation-rs |
| `core-foundation-sys` | `0.8.7` | `MIT OR Apache-2.0` | servo-host, workspace | The Servo Project Developers | https://github.com/servo/core-foundation-rs |
| `core-graphics` | `0.23.2` | `MIT OR Apache-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/core-foundation-rs |
| `core-graphics` | `0.24.0` | `MIT OR Apache-2.0` | workspace | The Servo Project Developers | https://github.com/servo/core-foundation-rs |
| `core-graphics-types` | `0.1.3` | `MIT OR Apache-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/core-foundation-rs |
| `core-graphics-types` | `0.2.0` | `MIT OR Apache-2.0` | workspace | The Servo Project Developers | https://github.com/servo/core-foundation-rs |
| `core-text` | `20.1.0` | `MIT OR Apache-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/core-foundation-rs |
| `core-text` | `21.0.0` | `MIT OR Apache-2.0` | workspace | The Servo Project Developers | https://github.com/servo/core-foundation-rs |
| `core_detect` | `1.0.0` | `MIT/Apache-2.0` | servo-host, workspace | Thom Chiovoloni <chiovolonit@gmail.com> | https://github.com/thomcc/core_detect |
| `core_maths` | `0.1.1` | `MIT` | servo-host, workspace | Robert Bastian <me@robertbastian.dev | https://github.com/robertbastian/core_maths |
| `coset` | `0.4.2` | `Apache-2.0` | workspace | David Drysdale <drysdale@google.com>, Paul Crowley <paulcrowley@google.com> | https://github.com/google/coset |
| `cosmic-text` | `0.19.0` | `MIT OR Apache-2.0` | workspace | Jeremy Soller <jeremy@system76.com> | https://github.com/pop-os/cosmic-text |
| `cow-utils` | `0.1.3` | `MIT` | workspace | Ingvar Stepanyan <me@rreverser.com> | https://github.com/RReverser/cow-utils-rs |
| `cpp_demangle` | `0.5.1` | `MIT OR Apache-2.0` | workspace | Nick Fitzgerald <fitzgen@gmail.com>, Jim Blandy <jimb@red-bean.com>, Kyle Huey <khuey@kylehuey.com> | https://github.com/gimli-rs/cpp_demangle |
| `cpubits` | `0.1.1` | `MIT OR Apache-2.0` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/utils |
| `cpufeatures` | `0.2.17` | `MIT OR Apache-2.0` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/utils |
| `cpufeatures` | `0.3.2` | `MIT OR Apache-2.0` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/utils |
| `cranelift-assembler-x64` | `0.138.1` | `Apache-2.0 WITH LLVM-exception` | workspace | — | https://crates.io/crates/cranelift-assembler-x64 |
| `cranelift-assembler-x64-meta` | `0.138.1` | `Apache-2.0 WITH LLVM-exception` | workspace | — | https://crates.io/crates/cranelift-assembler-x64-meta |
| `cranelift-bforest` | `0.138.1` | `Apache-2.0 WITH LLVM-exception` | workspace | The Cranelift Project Developers | https://github.com/bytecodealliance/wasmtime |
| `cranelift-bitset` | `0.138.1` | `Apache-2.0 WITH LLVM-exception` | workspace | The Cranelift Project Developers | https://github.com/bytecodealliance/wasmtime |
| `cranelift-codegen` | `0.138.1` | `Apache-2.0 WITH LLVM-exception` | workspace | The Cranelift Project Developers | https://github.com/bytecodealliance/wasmtime |
| `cranelift-codegen-meta` | `0.138.1` | `Apache-2.0 WITH LLVM-exception` | workspace | The Cranelift Project Developers | https://github.com/bytecodealliance/wasmtime |
| `cranelift-codegen-shared` | `0.138.1` | `Apache-2.0 WITH LLVM-exception` | workspace | The Cranelift Project Developers | https://github.com/bytecodealliance/wasmtime |
| `cranelift-control` | `0.138.1` | `Apache-2.0 WITH LLVM-exception` | workspace | The Cranelift Project Developers | https://github.com/bytecodealliance/wasmtime |
| `cranelift-entity` | `0.138.1` | `Apache-2.0 WITH LLVM-exception` | workspace | The Cranelift Project Developers | https://github.com/bytecodealliance/wasmtime |
| `cranelift-frontend` | `0.138.1` | `Apache-2.0 WITH LLVM-exception` | workspace | The Cranelift Project Developers | https://github.com/bytecodealliance/wasmtime |
| `cranelift-isle` | `0.138.1` | `Apache-2.0 WITH LLVM-exception` | workspace | The Cranelift Project Developers | https://github.com/bytecodealliance/wasmtime/tree/main/cranelift/isle |
| `cranelift-native` | `0.138.1` | `Apache-2.0 WITH LLVM-exception` | workspace | The Cranelift Project Developers | https://github.com/bytecodealliance/wasmtime |
| `cranelift-srcgen` | `0.138.1` | `Apache-2.0 WITH LLVM-exception` | workspace | The Wasmtime Project Developers | https://github.com/bytecodealliance/wasmtime |
| `crc32fast` | `1.5.6` | `MIT OR Apache-2.0` | servo-host, workspace | Sam Rijs <srijs@airpost.net>, Alex Crichton <alex@alexcrichton.com> | https://github.com/srijs/rust-crc32fast |
| `criterion` | `0.8.2` | `Apache-2.0 OR MIT` | workspace | Jorge Aparicio <japaricious@gmail.com>, Brook Heisler <brookheisler@gmail.com> | https://github.com/criterion-rs/criterion.rs |
| `criterion-plot` | `0.8.2` | `Apache-2.0 OR MIT` | workspace | Jorge Aparicio <japaricious@gmail.com>, Brook Heisler <brookheisler@gmail.com> | https://github.com/criterion-rs/criterion.rs |
| `critical-section` | `1.2.0` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/rust-embedded/critical-section |
| `crossbeam-channel` | `0.5.17` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/crossbeam-rs/crossbeam |
| `crossbeam-deque` | `0.8.8` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/crossbeam-rs/crossbeam |
| `crossbeam-epoch` | `0.9.21` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/crossbeam-rs/crossbeam |
| `crossbeam-queue` | `0.3.14` | `MIT OR Apache-2.0` | workspace | — | https://github.com/crossbeam-rs/crossbeam |
| `crossbeam-utils` | `0.8.23` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/crossbeam-rs/crossbeam |
| `crunchy` | `0.2.4` | `MIT` | servo-host, workspace | Eira Fransham <jackefransham@gmail.com> | https://github.com/eira-fransham/crunchy |
| `crypto-bigint` | `0.5.5` | `Apache-2.0 OR MIT` | workspace | RustCrypto Developers | https://github.com/RustCrypto/crypto-bigint |
| `crypto-bigint` | `0.7.12` | `Apache-2.0 OR MIT` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/crypto-bigint |
| `crypto-common` | `0.1.7` | `MIT OR Apache-2.0` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/traits |
| `crypto-common` | `0.2.2` | `MIT OR Apache-2.0` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/traits |
| `crypto-primes` | `0.7.2` | `Apache-2.0 OR MIT` | servo-host | — | https://github.com/entropyxyz/crypto-primes |
| `crypto_box` | `0.9.1` | `Apache-2.0 OR MIT` | workspace | RustCrypto Developers | https://github.com/RustCrypto/nacl-compat/tree/master/crypto_box |
| `crypto_secretbox` | `0.1.1` | `Apache-2.0 OR MIT` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/nacl-compat/tree/master/crypto_secretbox |
| `cshake` | `0.2.1` | `MIT OR Apache-2.0` | servo-host | RustCrypto Developers | https://github.com/RustCrypto/XOFs |
| `cssparser` | `0.36.0` | `MPL-2.0` | servo-host, workspace | Simon Sapin <simon.sapin@exyr.org> | https://github.com/servo/rust-cssparser |
| `cssparser` | `0.38.0` | `MPL-2.0` | servo-host | Simon Sapin <simon.sapin@exyr.org> | https://github.com/servo/rust-cssparser |
| `cssparser-macros` | `0.6.1` | `MPL-2.0` | servo-host, workspace | Simon Sapin <simon.sapin@exyr.org> | https://github.com/servo/rust-cssparser |
| `cssparser-macros` | `0.7.1` | `MPL-2.0` | servo-host | Simon Sapin <simon.sapin@exyr.org> | https://github.com/servo/rust-cssparser |
| `ctor` | `1.0.14` | `Apache-2.0 OR MIT` | workspace | Matt Mastracci <matthew@mastracci.com> | https://github.com/mmastrac/linktime |
| `ctr` | `0.10.1` | `MIT OR Apache-2.0` | servo-host | RustCrypto Developers | https://github.com/RustCrypto/block-modes |
| `ctutils` | `0.4.9` | `Apache-2.0 OR MIT` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/utils |
| `curve25519-dalek` | `4.1.3` | `BSD-3-Clause` | workspace | Isis Lovecruft <isis@patternsinthevoid.net>, Henry de Valence <hdevalence@hdevalence.ca> | https://github.com/dalek-cryptography/curve25519-dalek/tree/main/curve25519-dalek |
| `curve25519-dalek` | `5.1.0` | `BSD-3-Clause` | servo-host, workspace | Isis Lovecruft <isis@patternsinthevoid.net>, Henry de Valence <hdevalence@hdevalence.ca> | https://github.com/dalek-cryptography/curve25519-dalek/tree/main/curve25519-dalek |
| `curve25519-dalek-derive` | `0.1.1` | `MIT/Apache-2.0` | servo-host, workspace | — | https://github.com/dalek-cryptography/curve25519-dalek |
| `darling` | `0.20.11` | `MIT` | servo-host | Ted Driggs <ted.driggs@outlook.com> | https://github.com/TedDriggs/darling |
| `darling` | `0.24.1` | `MIT` | servo-host | Ted Driggs <ted.driggs@outlook.com> | https://github.com/TedDriggs/darling |
| `darling_core` | `0.20.11` | `MIT` | servo-host | Ted Driggs <ted.driggs@outlook.com> | https://github.com/TedDriggs/darling |
| `darling_core` | `0.24.1` | `MIT` | servo-host | Ted Driggs <ted.driggs@outlook.com> | https://github.com/TedDriggs/darling |
| `darling_macro` | `0.20.11` | `MIT` | servo-host | Ted Driggs <ted.driggs@outlook.com> | https://github.com/TedDriggs/darling |
| `darling_macro` | `0.24.1` | `MIT` | servo-host | Ted Driggs <ted.driggs@outlook.com> | https://github.com/TedDriggs/darling |
| `data-encoding` | `2.11.1` | `MIT` | servo-host, workspace | — | https://github.com/ia0/data-encoding |
| `data-url` | `0.3.2` | `MIT OR Apache-2.0` | servo-host, workspace | Simon Sapin <simon.sapin@exyr.org> | https://github.com/servo/rust-url |
| `dbl` | `0.5.0` | `MIT OR Apache-2.0` | servo-host | RustCrypto Developers | https://github.com/RustCrypto/utils |
| `der` | `0.7.10` | `Apache-2.0 OR MIT` | workspace | RustCrypto Developers | https://github.com/RustCrypto/formats/tree/master/der |
| `der` | `0.8.3` | `Apache-2.0 OR MIT` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/formats |
| `der-parser` | `10.0.0` | `MIT OR Apache-2.0` | servo-host, workspace | Pierre Chifflier <chifflier@wzdftpd.net> | https://github.com/rusticata/der-parser.git |
| `deranged` | `0.5.9` | `MIT OR Apache-2.0` | servo-host, workspace | Jacob Pratt <jacob@jhpratt.dev> | https://github.com/jhpratt/deranged |
| `derive_more` | `2.1.1` | `MIT` | servo-host, workspace | Jelte Fennema <github-tech@jeltef.nl> | https://github.com/JelteF/derive_more |
| `derive_more-impl` | `2.1.1` | `MIT` | servo-host, workspace | Jelte Fennema <github-tech@jeltef.nl> | https://github.com/JelteF/derive_more |
| `devd-rs` | `0.3.6` | `Unlicense/MIT` | workspace | Val Packett <val@packett.cool> | https://codeberg.org/valpackett/devd-rs |
| `digest` | `0.10.7` | `MIT OR Apache-2.0` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/traits |
| `digest` | `0.11.3` | `MIT OR Apache-2.0` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/traits |
| `diplomat` | `0.14.0` | `MIT OR Apache-2.0` | servo-host | Shadaj Laddad <shadaj@users.noreply.github.com>, Manish Goregaokar <manishsmail@gmail.com>, Quinn Okabayashi <QnnOkabayashi@users.noreply.github.com> | https://github.com/rust-diplomat/diplomat |
| `diplomat-runtime` | `0.14.0` | `MIT OR Apache-2.0` | servo-host | Shadaj Laddad <shadaj@users.noreply.github.com>, Manish Goregaokar <manishsmail@gmail.com>, Quinn Okabayashi <QnnOkabayashi@users.noreply.github.com> | https://github.com/rust-diplomat/diplomat |
| `diplomat_core` | `0.14.0` | `MIT OR Apache-2.0` | servo-host | Shadaj Laddad <shadaj@users.noreply.github.com>, Manish Goregaokar <manishsmail@gmail.com>, Quinn Okabayashi <QnnOkabayashi@users.noreply.github.com> | https://github.com/rust-diplomat/diplomat |
| `dirs` | `6.0.0` | `MIT OR Apache-2.0` | workspace | Simon Ochsenreither <simon@ochsenreither.de> | https://github.com/soc/dirs-rs |
| `dirs-sys` | `0.5.0` | `MIT OR Apache-2.0` | workspace | Simon Ochsenreither <simon@ochsenreither.de> | https://github.com/dirs-dev/dirs-sys-rs |
| `dispatch2` | `0.3.1` | `Zlib OR Apache-2.0 OR MIT` | servo-host, workspace | Mads Marquart <mads@marquart.dk>, Mary <mary@mary.zone> | https://github.com/madsmtm/objc2 |
| `displaydoc` | `0.2.7` | `MIT OR Apache-2.0` | servo-host, workspace | Jane Lusby <jlusby@yaah.dev> | https://github.com/yaahc/displaydoc |
| `dlib` | `0.5.3` | `MIT` | servo-host, workspace | Elinor Berger <elinor@safaradeg.net> | https://github.com/elinorbgr/dlib |
| `document-features` | `0.2.12` | `MIT OR Apache-2.0` | servo-host, workspace | Slint Developers <info@slint.dev> | https://github.com/slint-ui/document-features |
| `downcast-rs` | `1.2.1` | `MIT/Apache-2.0` | servo-host | Ashish Myles <marcianx@gmail.com>, Runji Wang <wangrunji0408@163.com> | https://github.com/marcianx/downcast-rs |
| `dpi` | `0.1.2` | `Apache-2.0 AND MIT` | servo-host | — | https://github.com/rust-windowing/winit |
| `dtoa` | `1.0.11` | `MIT OR Apache-2.0` | servo-host, workspace | David Tolnay <dtolnay@gmail.com> | https://github.com/dtolnay/dtoa |
| `dtoa-short` | `0.3.5` | `MPL-2.0` | servo-host, workspace | Xidorn Quan <me@upsuper.org> | https://github.com/upsuper/dtoa-short |
| `dunce` | `1.0.5` | `CC0-1.0 OR MIT-0 OR Apache-2.0` | servo-host, workspace | Kornel <kornel@geekhood.net> | https://gitlab.com/kornelski/dunce |
| `dwrote` | `0.11.5` | `MPL-2.0` | servo-host, workspace | The Servo Project Developers, Vladimir Vukicevic <vladimir@pobox.com> | https://github.com/servo/dwrote-rs |
| `dyn-clone` | `1.0.20` | `MIT OR Apache-2.0` | servo-host, workspace | David Tolnay <dtolnay@gmail.com> | https://github.com/dtolnay/dyn-clone |
| `ecdsa` | `0.16.9` | `Apache-2.0 OR MIT` | workspace | RustCrypto Developers | https://github.com/RustCrypto/signatures/tree/master/ecdsa |
| `ecdsa` | `0.17.1` | `Apache-2.0 OR MIT` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/signatures |
| `ed25519` | `3.0.0` | `Apache-2.0 OR MIT` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/signatures |
| `ed25519-dalek` | `3.0.0` | `BSD-3-Clause` | servo-host, workspace | isis lovecruft <isis@patternsinthevoid.net>, Tony Arcieri <bascule@gmail.com>, Michael Rosenberg <michael@mrosenberg.pub> | https://github.com/dalek-cryptography/curve25519-dalek/tree/main/ed25519-dalek |
| `ed448` | `0.5.0` | `Apache-2.0 OR MIT` | servo-host | RustCrypto Developers | https://github.com/RustCrypto/signatures |
| `ed448-goldilocks` | `0.14.0-pre.15` | `Apache-2.0 OR MIT` | servo-host | RustCrypto Developers | https://github.com/RustCrypto/elliptic-curves/tree/master/ed448-goldilocks |
| `either` | `1.19.0` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/rayon-rs/either |
| `elliptic-curve` | `0.13.8` | `Apache-2.0 OR MIT` | workspace | RustCrypto Developers | https://github.com/RustCrypto/traits/tree/master/elliptic-curve |
| `elliptic-curve` | `0.14.3` | `Apache-2.0 OR MIT` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/traits |
| `embed-resource` | `3.0.12` | `MIT` | workspace | наб <nabijaczleweli@nabijaczleweli.xyz>, Cat Plus Plus <piotrlegnica@piotrl.pl>, Liigo <liigo@qq.com> (+28 more) | https://github.com/nabijaczleweli/rust-embed-resource |
| `embedded-io` | `0.4.0` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/embassy-rs/embedded-io |
| `embedded-io` | `0.6.1` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/rust-embedded/embedded-hal |
| `encoding_c` | `0.9.8` | `Apache-2.0 OR MIT` | servo-host | Henri Sivonen <hsivonen@hsivonen.fi> | https://github.com/hsivonen/encoding_c |
| `encoding_c_mem` | `0.2.6` | `Apache-2.0 OR MIT` | servo-host | Henri Sivonen <hsivonen@hsivonen.fi> | https://github.com/hsivonen/encoding_c_mem |
| `encoding_rs` | `0.8.44` | `(Apache-2.0 OR MIT) AND BSD-3-Clause` | servo-host, workspace | Henri Sivonen <hsivonen@hsivonen.fi> | https://github.com/hsivonen/encoding_rs |
| `endi` | `1.1.1` | `MIT` | servo-host, workspace | Zeeshan Ali Khan <zeenix@gmail.com> | https://github.com/zeenix/endi |
| `enumflags2` | `0.7.12` | `MIT OR Apache-2.0` | servo-host | maik klein <maikklein@googlemail.com>, Maja Kądziołka <maya@compilercrim.es> | https://github.com/meithecatte/enumflags2 |
| `enumflags2_derive` | `0.7.12` | `MIT OR Apache-2.0` | servo-host | maik klein <maikklein@googlemail.com>, Maja Kądziołka <maya@compilercrim.es> | https://github.com/meithecatte/enumflags2 |
| `enumn` | `0.1.14` | `MIT OR Apache-2.0` | servo-host, workspace | David Tolnay <dtolnay@gmail.com> | https://github.com/dtolnay/enumn |
| `env_filter` | `2.1.0` | `MIT OR Apache-2.0` | servo-host | — | https://github.com/rust-cli/env_logger |
| `env_logger` | `0.11.13` | `MIT OR Apache-2.0` | servo-host | — | https://github.com/rust-cli/env_logger |
| `equator` | `0.4.2` | `MIT` | servo-host, workspace | sarah <> | https://github.com/sarah-ek/equator/ |
| `equator-macro` | `0.4.2` | `MIT` | servo-host, workspace | sarah <> | https://github.com/sarah-ek/equator/ |
| `equivalent` | `1.0.3` | `Apache-2.0 OR MIT` | servo-host, workspace | — | https://github.com/indexmap-rs/equivalent |
| `errno` | `0.3.15` | `MIT OR Apache-2.0` | servo-host, workspace | Chris Wong <lambda.fairy@gmail.com>, Dan Gohman <dev@sunfishcode.online> | https://github.com/lambda-fairy/rust-errno |
| `error-code` | `3.4.0` | `BSL-1.0` | servo-host | Douman <douman@gmx.se> | https://github.com/DoumanAsh/error-code |
| `etagere` | `0.2.15` | `MIT/Apache-2.0` | servo-host, workspace | Nicolas Silva <nical@fastmail.com> | https://github.com/nical/etagere |
| `euclid` | `0.22.14` | `MIT OR Apache-2.0` | servo-host, workspace | The Servo Project Developers | https://github.com/servo/euclid |
| `event-listener` | `5.4.2` | `Apache-2.0 OR MIT` | servo-host, workspace | Stjepan Glavina <stjepang@gmail.com>, John Nunley <dev@notgull.net> | https://github.com/smol-rs/event-listener |
| `event-listener-strategy` | `0.5.4` | `Apache-2.0 OR MIT` | servo-host, workspace | John Nunley <dev@notgull.net> | https://github.com/smol-rs/event-listener-strategy |
| `exr` | `1.74.3` | `BSD-3-Clause` | servo-host, workspace | johannesvollmer <contact@johannesvollmer.com> | https://github.com/johannesvollmer/exrs |
| `fallible-iterator` | `0.3.0` | `MIT/Apache-2.0` | servo-host, workspace | Steven Fackler <sfackler@gmail.com> | https://github.com/sfackler/rust-fallible-iterator |
| `fallible-streaming-iterator` | `0.1.9` | `MIT/Apache-2.0` | servo-host, workspace | Steven Fackler <sfackler@gmail.com> | https://github.com/sfackler/fallible-streaming-iterator |
| `fastrand` | `2.5.0` | `Apache-2.0 OR MIT` | servo-host, workspace | Stjepan Glavina <stjepang@gmail.com> | https://github.com/smol-rs/fastrand |
| `fax` | `0.2.7` | `MIT` | servo-host, workspace | Sebastian K <s3bk@protonmail.com> | https://github.com/pdf-rs/fax |
| `fdeflate` | `0.3.7` | `MIT OR Apache-2.0` | servo-host, workspace | The image-rs Developers | https://github.com/image-rs/fdeflate |
| `fearless_simd` | `0.4.1` | `Apache-2.0 OR MIT` | servo-host | Raph Levien <raph.levien@gmail.com> | https://github.com/linebender/fearless_simd |
| `ff` | `0.13.1` | `MIT/Apache-2.0` | workspace | Sean Bowe <ewillbefull@gmail.com>, Jack Grigg <thestr4d@gmail.com> | https://github.com/zkcrypto/ff |
| `ff` | `0.14.0` | `MIT/Apache-2.0` | servo-host, workspace | Sean Bowe <ewillbefull@gmail.com>, Jack Grigg <thestr4d@gmail.com> | https://github.com/zkcrypto/ff |
| `fft-convolver` | `0.4.0` | `MIT` | servo-host | Stephan Eckes <stephan@neodsp.com> | https://github.com/neodsp/fft-convolver |
| `fiat-crypto` | `0.2.9` | `MIT OR Apache-2.0 OR BSD-1-Clause` | workspace | Fiat Crypto library authors <jgross@mit.edu> | https://github.com/mit-plv/fiat-crypto |
| `fiat-crypto` | `0.3.0` | `MIT OR Apache-2.0 OR BSD-1-Clause` | servo-host, workspace | Fiat Crypto library authors <jgross@mit.edu> | https://github.com/mit-plv/fiat-crypto |
| `filetime` | `0.2.30` | `MIT/Apache-2.0` | servo-host | Alex Crichton <alex@alexcrichton.com> | https://github.com/alexcrichton/filetime |
| `find-msvc-tools` | `0.1.18` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/rust-lang/cc-rs |
| `fixed_decimal` | `0.7.3` | `Unicode-3.0` | servo-host | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `fixedbitset` | `0.5.9` | `MIT OR Apache-2.0` | servo-host, workspace | bluss | https://github.com/petgraph/fixedbitset |
| `flatbuffers` | `25.12.19` | `Apache-2.0` | servo-host, workspace | Robert Winslow <hello@rwinslow.com>, FlatBuffers Maintainers | https://github.com/google/flatbuffers |
| `flate2` | `1.1.11` | `MIT OR Apache-2.0` | servo-host, workspace | Alex Crichton <alex@alexcrichton.com>, Josh Triplett <josh@joshtriplett.org> | https://github.com/rust-lang/flate2-rs |
| `float-cmp` | `0.9.0` | `MIT` | servo-host, workspace | Mike Dilger <mike@mikedilger.com> | https://github.com/mikedilger/float-cmp |
| `float-ord` | `0.3.2` | `MIT / Apache-2.0` | workspace | Michael Howell <michael@notriddle.com> | https://github.com/notriddle/rust-float-ord |
| `flume` | `0.12.0` | `Apache-2.0/MIT` | workspace | Joshua Barretto <joshua.s.barretto@gmail.com> | https://github.com/zesterer/flume |
| `fnv` | `1.0.7` | `Apache-2.0 / MIT` | servo-host, workspace | Alex Crichton <alex@alexcrichton.com> | https://github.com/servo/rust-fnv |
| `foldhash` | `0.1.5` | `Zlib` | servo-host | Orson Peters <orsonpeters@gmail.com> | https://github.com/orlp/foldhash |
| `foldhash` | `0.2.0` | `Zlib` | servo-host, workspace | Orson Peters <orsonpeters@gmail.com> | https://github.com/orlp/foldhash |
| `font-types` | `0.11.3` | `MIT OR Apache-2.0` | workspace | — | https://github.com/googlefonts/fontations |
| `font-types` | `0.12.7` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/googlefonts/fontations |
| `fontconfig-parser` | `0.5.9` | `MIT` | servo-host, workspace | — | https://github.com/Riey/fontconfig-parser |
| `fontdb` | `0.23.0` | `MIT` | workspace | Yevhenii Reizner <razrfalcon@gmail.com> | https://github.com/RazrFalcon/fontdb |
| `fontdb` | `0.24.0` | `MIT` | servo-host, workspace | Yevhenii Reizner <razrfalcon@gmail.com> | https://github.com/RazrFalcon/fontdb |
| `fontsan` | `0.8.0` | `BSD-3-Clause` | servo-host | The Servo Project Developers | https://github.com/servo/fontsan |
| `foreign-types` | `0.5.0` | `MIT/Apache-2.0` | servo-host, workspace | Steven Fackler <sfackler@gmail.com> | https://github.com/sfackler/foreign-types |
| `foreign-types-macros` | `0.2.4` | `MIT/Apache-2.0` | servo-host, workspace | Steven Fackler <sfackler@gmail.com> | https://github.com/sfackler/foreign-types |
| `foreign-types-shared` | `0.3.1` | `MIT/Apache-2.0` | servo-host, workspace | Steven Fackler <sfackler@gmail.com> | https://github.com/sfackler/foreign-types |
| `form_urlencoded` | `1.2.3` | `MIT OR Apache-2.0` | servo-host, workspace | The rust-url developers | https://github.com/servo/rust-url |
| `freetype` | `0.8.0` | `MIT OR Apache-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/rust-freetype |
| `freetype-sys` | `0.20.1` | `MIT` | workspace | Coeuvre <coeuvre@gmail.com> | https://github.com/PistonDevelopers/freetype-sys.git |
| `freetype-sys` | `0.23.0` | `MIT` | servo-host | Coeuvre <coeuvre@gmail.com> | https://github.com/PistonDevelopers/freetype-sys.git |
| `fst` | `0.4.7` | `Unlicense/MIT` | servo-host, workspace | Andrew Gallant <jamslam@gmail.com> | https://github.com/BurntSushi/fst |
| `futures` | `0.3.34` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/rust-lang/futures-rs |
| `futures-channel` | `0.3.34` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/rust-lang/futures-rs |
| `futures-concurrency` | `7.7.1` | `MIT OR Apache-2.0` | workspace | Yoshua Wuyts <yoshuawuyts@gmail.com> | https://github.com/yoshuawuyts/futures-concurrency |
| `futures-core` | `0.3.34` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/rust-lang/futures-rs |
| `futures-executor` | `0.3.34` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/rust-lang/futures-rs |
| `futures-io` | `0.3.34` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/rust-lang/futures-rs |
| `futures-lite` | `2.7.0` | `Apache-2.0 OR MIT` | servo-host, workspace | Stjepan Glavina <stjepang@gmail.com>, Contributors to futures-rs | https://github.com/smol-rs/futures-lite |
| `futures-macro` | `0.3.34` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/rust-lang/futures-rs |
| `futures-sink` | `0.3.34` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/rust-lang/futures-rs |
| `futures-task` | `0.3.34` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/rust-lang/futures-rs |
| `futures-util` | `0.3.34` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/rust-lang/futures-rs |
| `gaol` | `0.2.1` | `MIT/Apache-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/gaol |
| `generic-array` | `0.14.7` | `MIT` | servo-host, workspace | Bartłomiej Kamiński <fizyk20@gmail.com>, Aaron Trent <novacrazy@gmail.com> | https://github.com/fizyk20/generic-array.git |
| `gethostname` | `1.1.0` | `Apache-2.0` | servo-host | Sebastian Wiesner <sebastian@swsnr.de> | https://codeberg.org/swsnr/gethostname.rs.git |
| `getrandom` | `0.2.17` | `MIT OR Apache-2.0` | servo-host, workspace | The Rand Project Developers | https://github.com/rust-random/getrandom |
| `getrandom` | `0.3.4` | `MIT OR Apache-2.0` | servo-host, workspace | The Rand Project Developers | https://github.com/rust-random/getrandom |
| `getrandom` | `0.4.4` | `MIT OR Apache-2.0` | servo-host, workspace | The Rand Project Developers | https://github.com/rust-random/getrandom |
| `ghash` | `0.6.0` | `Apache-2.0 OR MIT` | servo-host | RustCrypto Developers | https://github.com/RustCrypto/universal-hashes |
| `gif` | `0.14.2` | `MIT OR Apache-2.0` | servo-host, workspace | The image-rs Developers | https://github.com/image-rs/image-gif |
| `gimli` | `0.33.0` | `MIT OR Apache-2.0` | workspace | — | https://github.com/gimli-rs/gimli |
| `gimli` | `0.34.1` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/gimli-rs/gimli |
| `gio-sys` | `0.22.11` | `MIT` | servo-host | The gtk-rs Project Developers | https://github.com/gtk-rs/gtk-rs-core |
| `gl_generator` | `0.14.0` | `Apache-2.0` | servo-host, workspace | Brendan Zabarauskas <bjzaba@yahoo.com.au>, Corey Richardson, Arseny Kapoulkine | https://github.com/brendanzab/gl-rs/ |
| `gleam` | `0.15.1` | `MIT OR Apache-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/gleam |
| `glib` | `0.22.11` | `MIT` | servo-host | The gtk-rs Project Developers | https://github.com/gtk-rs/gtk-rs-core |
| `glib-macros` | `0.22.11` | `MIT` | servo-host | The gtk-rs Project Developers | https://github.com/gtk-rs/gtk-rs-core |
| `glib-sys` | `0.22.11` | `MIT` | servo-host | The gtk-rs Project Developers | https://github.com/gtk-rs/gtk-rs-core |
| `glifo` | `0.3.0` | `Apache-2.0 OR MIT` | servo-host | — | https://github.com/linebender/vello |
| `glob` | `0.3.4` | `MIT OR Apache-2.0` | servo-host | The Rust Project Developers | https://github.com/rust-lang/glob |
| `glow` | `0.17.0` | `MIT OR Apache-2.0 OR Zlib` | servo-host | Joshua Groves <josh@joshgroves.com>, Dzmitry Malyshau <kvarkus@gmail.com> | https://github.com/grovesNL/glow |
| `glow` | `0.18.0` | `MIT OR Apache-2.0 OR Zlib` | servo-host, workspace | Joshua Groves <josh@joshgroves.com>, Dzmitry Malyshau <kvarkus@gmail.com> | https://github.com/grovesNL/glow |
| `glslopt` | `0.1.14` | `MIT` | servo-host | Jamie Nicol <jnicol@mozilla.com> | https://github.com/jamienicol/glslopt-rs |
| `glutin_wgl_sys` | `0.6.1` | `Apache-2.0` | servo-host, workspace | Kirill Chibisov <contact@kchibisov.com> | https://github.com/rust-windowing/glutin |
| `gobject-sys` | `0.22.9` | `MIT` | servo-host | The gtk-rs Project Developers | https://github.com/gtk-rs/gtk-rs-core |
| `gpu-allocator` | `0.28.0` | `MIT OR Apache-2.0` | servo-host, workspace | Traverse Research <opensource@traverseresearch.nl> | https://github.com/Traverse-Research/gpu-allocator |
| `gpui` | `0.3.0` | `Apache-2.0` | workspace | — | https://github.com/zed-industries/gpui |
| `gpui-macros` | `0.3.0` | `Apache-2.0` | workspace | — | https://github.com/zed-industries/gpui |
| `gpui_bench_metrics` | `0.3.0` | `Apache-2.0` | workspace | — | https://github.com/zed-industries/gpui |
| `gpui_derive_refineable` | `0.3.0` | `Apache-2.0` | workspace | — | https://github.com/zed-industries/gpui |
| `gpui_http_client` | `0.3.0` | `Apache-2.0` | workspace | — | https://github.com/zed-industries/gpui |
| `gpui_platform` | `0.3.0` | `Apache-2.0` | workspace | — | https://github.com/zed-industries/gpui |
| `gpui_platform_apple` | `0.3.0` | `Apache-2.0` | workspace | — | https://github.com/zed-industries/gpui |
| `gpui_platform_ios` | `0.3.0` | `Apache-2.0` | workspace | — | https://github.com/zed-industries/gpui |
| `gpui_platform_linux` | `0.3.0` | `Apache-2.0` | workspace | — | https://github.com/zed-industries/gpui |
| `gpui_platform_macos` | `0.3.0` | `Apache-2.0` | workspace | — | https://github.com/zed-industries/gpui |
| `gpui_platform_web` | `0.3.0` | `Apache-2.0` | workspace | — | https://github.com/zed-industries/gpui |
| `gpui_platform_windows` | `0.3.0` | `Apache-2.0` | workspace | — | https://github.com/zed-industries/gpui |
| `gpui_refineable` | `0.3.0` | `Apache-2.0` | workspace | — | https://github.com/zed-industries/gpui |
| `gpui_renderer_d3d11` | `0.3.0` | `Apache-2.0` | workspace | — | https://github.com/zed-industries/gpui |
| `gpui_renderer_wgpu` | `0.3.0` | `Apache-2.0` | workspace | — | https://github.com/zed-industries/gpui |
| `gpui_scheduler` | `0.3.0` | `Apache-2.0` | workspace | — | https://github.com/zed-industries/gpui |
| `gpui_shared_string` | `0.3.0` | `Apache-2.0` | workspace | — | https://github.com/zed-industries/gpui |
| `gpui_sum_tree` | `0.3.0` | `Apache-2.0` | workspace | — | https://github.com/zed-industries/gpui |
| `gpui_util` | `0.3.0` | `Apache-2.0` | workspace | — | https://github.com/zed-industries/gpui |
| `group` | `0.13.0` | `MIT/Apache-2.0` | workspace | Sean Bowe <ewillbefull@gmail.com>, Jack Grigg <jack@z.cash> | https://github.com/zkcrypto/group |
| `group` | `0.14.0` | `MIT/Apache-2.0` | servo-host, workspace | Sean Bowe <ewillbefull@gmail.com>, Jack Grigg <jack@z.cash> | https://github.com/zkcrypto/group |
| `gstreamer` | `0.25.4` | `MIT OR Apache-2.0` | servo-host | Sebastian Dröge <sebastian@centricular.com> | https://gitlab.freedesktop.org/gstreamer/gstreamer-rs |
| `gstreamer-app` | `0.25.2` | `MIT OR Apache-2.0` | servo-host | Sebastian Dröge <sebastian@centricular.com> | https://gitlab.freedesktop.org/gstreamer/gstreamer-rs |
| `gstreamer-app-sys` | `0.25.4` | `MIT` | servo-host | Sebastian Dröge <sebastian@centricular.com> | https://gitlab.freedesktop.org/gstreamer/gstreamer-rs |
| `gstreamer-audio` | `0.25.4` | `MIT OR Apache-2.0` | servo-host | Sebastian Dröge <sebastian@centricular.com> | https://gitlab.freedesktop.org/gstreamer/gstreamer-rs |
| `gstreamer-audio-sys` | `0.25.4` | `MIT` | servo-host | Sebastian Dröge <sebastian@centricular.com> | https://gitlab.freedesktop.org/gstreamer/gstreamer-rs |
| `gstreamer-base` | `0.25.4` | `MIT OR Apache-2.0` | servo-host | Sebastian Dröge <sebastian@centricular.com> | https://gitlab.freedesktop.org/gstreamer/gstreamer-rs |
| `gstreamer-base-sys` | `0.25.4` | `MIT` | servo-host | Sebastian Dröge <sebastian@centricular.com> | https://gitlab.freedesktop.org/gstreamer/gstreamer-rs |
| `gstreamer-gl` | `0.25.4` | `MIT OR Apache-2.0` | servo-host | Sebastian Dröge <sebastian@centricular.com>, Víctor M. Jáquez L. <vjaquez@igalia.com> | https://gitlab.freedesktop.org/gstreamer/gstreamer-rs |
| `gstreamer-gl-egl` | `0.25.0` | `MIT OR Apache-2.0` | servo-host | Sebastian Dröge <sebastian@centricular.com>, Víctor M. Jáquez L. <vjaquez@igalia.com> | https://gitlab.freedesktop.org/gstreamer/gstreamer-rs |
| `gstreamer-gl-egl-sys` | `0.25.4` | `MIT` | servo-host | Sebastian Dröge <sebastian@centricular.com> | https://gitlab.freedesktop.org/gstreamer/gstreamer-rs |
| `gstreamer-gl-sys` | `0.25.4` | `MIT` | servo-host | Sebastian Dröge <sebastian@centricular.com>, Víctor Manuel Jáquez Leal <vjaquez@igalia.com> | https://gitlab.freedesktop.org/gstreamer/gstreamer-rs |
| `gstreamer-play` | `0.25.0` | `MIT OR Apache-2.0` | servo-host | Sebastian Dröge <sebastian@centricular.com> | https://gitlab.freedesktop.org/gstreamer/gstreamer-rs |
| `gstreamer-play-sys` | `0.25.4` | `MIT` | servo-host | Sebastian Dröge <sebastian@centricular.com> | https://gitlab.freedesktop.org/gstreamer/gstreamer-rs |
| `gstreamer-sdp` | `0.25.3` | `MIT OR Apache-2.0` | servo-host | Mathieu Duponchelle <mathieu@centricular.com>, Sebastian Dröge <sebastian@centricular.com> | https://gitlab.freedesktop.org/gstreamer/gstreamer-rs |
| `gstreamer-sdp-sys` | `0.25.4` | `MIT` | servo-host | Mathieu Duponchelle <mathieu@centricular.com>, Sebastian Dröge <sebastian@centricular.com> | https://gitlab.freedesktop.org/gstreamer/gstreamer-rs |
| `gstreamer-sys` | `0.25.4` | `MIT` | servo-host | Sebastian Dröge <sebastian@centricular.com> | https://gitlab.freedesktop.org/gstreamer/gstreamer-rs |
| `gstreamer-video` | `0.25.4` | `MIT OR Apache-2.0` | servo-host | Sebastian Dröge <sebastian@centricular.com> | https://gitlab.freedesktop.org/gstreamer/gstreamer-rs |
| `gstreamer-video-sys` | `0.25.4` | `MIT` | servo-host | Sebastian Dröge <sebastian@centricular.com> | https://gitlab.freedesktop.org/gstreamer/gstreamer-rs |
| `gstreamer-webrtc` | `0.25.4` | `MIT OR Apache-2.0` | servo-host | Sebastian Dröge <sebastian@centricular.com> | https://gitlab.freedesktop.org/gstreamer/gstreamer-rs |
| `gstreamer-webrtc-sys` | `0.25.4` | `MIT` | servo-host | Sebastian Dröge <sebastian@centricular.com> | https://gitlab.freedesktop.org/gstreamer/gstreamer-rs |
| `guillotiere` | `0.7.0` | `MIT/Apache-2.0` | servo-host | Nicolas Silva <nical@fastmail.com> | https://github.com/nical/guillotiere |
| `h2` | `0.4.21` | `MIT` | servo-host, workspace | Carl Lerche <me@carllerche.com>, Sean McArthur <sean@seanmonstar.com> | https://github.com/hyperium/h2 |
| `h3` | `0.0.9` | `MIT` | servo-host, workspace | Sean McArthur <sean@seanmonstar.com>, Jean-Christophe BEGUE <jc.begue@pm.me> | https://github.com/hyperium/h3 |
| `h3-quinn` | `0.0.12` | `MIT` | servo-host, workspace | Jean-Christophe BEGUE <jc.begue@pm.me> | https://github.com/hyperium/h3 |
| `half` | `1.8.3` | `MIT OR Apache-2.0` | workspace | Kathryn Long <squeeself@gmail.com> | https://github.com/starkat99/half-rs |
| `half` | `2.7.1` | `MIT OR Apache-2.0` | servo-host, workspace | Kathryn Long <squeeself@gmail.com> | https://github.com/VoidStarKat/half-rs |
| `harfrust` | `0.12.0` | `MIT` | workspace | — | https://github.com/harfbuzz/harfrust |
| `harfrust` | `0.15.0` | `MIT` | servo-host | — | https://github.com/harfbuzz/harfrust |
| `harfrust` | `0.5.2` | `MIT` | workspace | — | https://github.com/harfbuzz/harfrust |
| `hash2curve` | `0.14.0` | `Apache-2.0 OR MIT` | servo-host | RustCrypto Developers | https://github.com/RustCrypto/elliptic-curves |
| `hash32` | `0.3.1` | `MIT OR Apache-2.0` | workspace | Jorge Aparicio <jorge@japaric.io> | https://github.com/japaric/hash32 |
| `hashbrown` | `0.12.3` | `MIT OR Apache-2.0` | servo-host | Amanieu d'Antras <amanieu@gmail.com> | https://github.com/rust-lang/hashbrown |
| `hashbrown` | `0.15.5` | `MIT OR Apache-2.0` | servo-host | Amanieu d'Antras <amanieu@gmail.com> | https://github.com/rust-lang/hashbrown |
| `hashbrown` | `0.16.1` | `MIT OR Apache-2.0` | servo-host, workspace | Amanieu d'Antras <amanieu@gmail.com> | https://github.com/rust-lang/hashbrown |
| `hashbrown` | `0.17.2` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/rust-lang/hashbrown |
| `hashlink` | `0.11.1` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/djc/hashlink |
| `headers` | `0.4.2` | `MIT` | servo-host | Sean McArthur <sean@seanmonstar.com> | https://github.com/hyperium/headers |
| `headers-core` | `0.3.0` | `MIT` | servo-host | Sean McArthur <sean@seanmonstar.com> | https://github.com/hyperium/headers |
| `heapless` | `0.9.4` | `MIT OR Apache-2.0` | workspace | Jorge Aparicio <jorge@japaric.io>, Per Lindgren <per.lindgren@ltu.se>, Emil Fresk <emil.fresk@gmail.com> | https://github.com/rust-embedded/heapless |
| `heck` | `0.4.1` | `MIT OR Apache-2.0` | servo-host, workspace | Without Boats <woboats@gmail.com> | https://github.com/withoutboats/heck |
| `heck` | `0.5.0` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/withoutboats/heck |
| `hermit-abi` | `0.5.3` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/hermit-os/hermit-rs |
| `hex` | `0.4.3` | `MIT OR Apache-2.0` | servo-host, workspace | KokaKiwi <kokakiwi@kokakiwi.net> | https://github.com/KokaKiwi/rust-hex |
| `hickory-net` | `0.26.4` | `MIT OR Apache-2.0` | servo-host, workspace | The contributors to Hickory DNS | https://github.com/hickory-dns/hickory-dns |
| `hickory-proto` | `0.26.4` | `MIT OR Apache-2.0` | servo-host, workspace | The contributors to Hickory DNS | https://github.com/hickory-dns/hickory-dns |
| `hickory-resolver` | `0.26.4` | `MIT OR Apache-2.0` | servo-host, workspace | The contributors to Hickory DNS | https://github.com/hickory-dns/hickory-dns |
| `hkdf` | `0.12.4` | `MIT OR Apache-2.0` | workspace | RustCrypto Developers | https://github.com/RustCrypto/KDFs/ |
| `hkdf` | `0.13.0` | `MIT OR Apache-2.0` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/KDFs/ |
| `hmac` | `0.12.1` | `MIT OR Apache-2.0` | workspace | RustCrypto Developers | https://github.com/RustCrypto/MACs |
| `hmac` | `0.13.0` | `MIT OR Apache-2.0` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/MACs |
| `html5ever` | `0.40.1` | `MIT OR Apache-2.0` | servo-host | The html5ever Project Developers | https://github.com/servo/html5ever |
| `httlib-huffman` | `0.3.4` | `MIT` | servo-host, workspace | Kristijan Sedlak <xpepermint@gmail.com> | https://github.com/xpepermint/httlib-rs |
| `http` | `1.6.0` | `MIT OR Apache-2.0` | servo-host, workspace | Alex Crichton <alex@alexcrichton.com>, Carl Lerche <me@carllerche.com>, Sean McArthur <sean@seanmonstar.com> | https://github.com/hyperium/http |
| `http-body` | `1.1.0` | `MIT` | servo-host, workspace | Carl Lerche <me@carllerche.com>, Lucio Franco <luciofranco14@gmail.com>, Sean McArthur <sean@seanmonstar.com> | https://github.com/hyperium/http-body |
| `http-body-util` | `0.1.5` | `MIT` | servo-host, workspace | Carl Lerche <me@carllerche.com>, Lucio Franco <luciofranco14@gmail.com>, Sean McArthur <sean@seanmonstar.com> | https://github.com/hyperium/http-body |
| `httparse` | `1.10.1` | `MIT OR Apache-2.0` | servo-host, workspace | Sean McArthur <sean@seanmonstar.com> | https://github.com/seanmonstar/httparse |
| `httpdate` | `1.0.3` | `MIT OR Apache-2.0` | servo-host | Pyfisch <pyfisch@posteo.org> | https://github.com/pyfisch/httpdate |
| `hybrid-array` | `0.4.16` | `MIT OR Apache-2.0` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/hybrid-array |
| `hyper` | `1.13.1` | `MIT` | servo-host, workspace | Sean McArthur <sean@seanmonstar.com> | https://github.com/hyperium/hyper |
| `hyper-rustls` | `0.27.10` | `Apache-2.0 OR ISC OR MIT` | servo-host | — | https://github.com/rustls/hyper-rustls |
| `hyper-util` | `0.1.22` | `MIT` | servo-host, workspace | Sean McArthur <sean@seanmonstar.com> | https://github.com/hyperium/hyper-util |
| `iana-time-zone` | `0.1.65` | `MIT OR Apache-2.0` | servo-host | Andrew Straw <strawman@astraw.com>, René Kijewski <rene.kijewski@fu-berlin.de>, Ryan Lopopolo <rjl@hyperbo.la> | https://github.com/strawlab/iana-time-zone |
| `iana-time-zone-haiku` | `0.1.2` | `MIT OR Apache-2.0` | servo-host | René Kijewski <crates.io@k6i.de> | https://github.com/strawlab/iana-time-zone |
| `ico` | `0.6.0` | `MIT` | servo-host | Matthew D. Steele <mdsteele@alum.mit.edu> | https://github.com/mdsteele/rust-ico |
| `icu_calendar` | `2.1.1` | `Unicode-3.0` | servo-host | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `icu_calendar_data` | `2.1.1` | `Unicode-3.0` | servo-host | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `icu_capi` | `2.1.2` | `Unicode-3.0` | servo-host | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `icu_casemap` | `2.1.1` | `Unicode-3.0` | servo-host | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `icu_casemap_data` | `2.1.1` | `Unicode-3.0` | servo-host | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `icu_collator` | `2.1.2` | `Unicode-3.0` | servo-host | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `icu_collator_data` | `2.1.1` | `Unicode-3.0` | servo-host | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `icu_collections` | `2.1.1` | `Unicode-3.0` | servo-host | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `icu_collections` | `2.4.0` | `Unicode-3.0` | workspace | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `icu_datetime` | `2.1.1` | `Unicode-3.0` | servo-host | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `icu_datetime_data` | `2.1.2` | `Unicode-3.0` | servo-host | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `icu_decimal` | `2.1.1` | `Unicode-3.0` | servo-host | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `icu_decimal_data` | `2.1.1` | `Unicode-3.0` | servo-host | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `icu_experimental` | `0.4.0` | `Unicode-3.0` | servo-host | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `icu_experimental_data` | `0.4.1` | `Unicode-3.0` | servo-host | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `icu_list` | `2.1.1` | `Unicode-3.0` | servo-host | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `icu_list_data` | `2.1.1` | `Unicode-3.0` | servo-host | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `icu_locale` | `2.1.1` | `Unicode-3.0` | servo-host | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `icu_locale_core` | `2.4.0` | `Unicode-3.0` | servo-host, workspace | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `icu_locale_data` | `2.1.2` | `Unicode-3.0` | servo-host | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `icu_locale_fallback` | `2.4.0` | `Unicode-3.0` | workspace | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `icu_locale_fallback_data` | `2.4.0` | `Unicode-3.0` | workspace | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `icu_normalizer` | `2.1.1` | `Unicode-3.0` | servo-host | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `icu_normalizer` | `2.4.0` | `Unicode-3.0` | workspace | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `icu_normalizer_data` | `2.1.1` | `Unicode-3.0` | servo-host | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `icu_normalizer_data` | `2.4.0` | `Unicode-3.0` | workspace | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `icu_pattern` | `0.4.2` | `Unicode-3.0` | servo-host | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `icu_plurals` | `2.1.1` | `Unicode-3.0` | servo-host | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `icu_plurals_data` | `2.1.1` | `Unicode-3.0` | servo-host | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `icu_properties` | `2.1.2` | `Unicode-3.0` | servo-host | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `icu_properties` | `2.4.0` | `Unicode-3.0` | workspace | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `icu_properties_data` | `2.1.2` | `Unicode-3.0` | servo-host | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `icu_properties_data` | `2.4.0` | `Unicode-3.0` | workspace | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `icu_provider` | `2.4.0` | `Unicode-3.0` | servo-host, workspace | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `icu_provider_adapters` | `2.1.1` | `Unicode-3.0` | servo-host | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `icu_segmenter` | `2.1.2` | `Unicode-3.0` | servo-host | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `icu_segmenter` | `2.4.0` | `Unicode-3.0` | workspace | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `icu_segmenter_data` | `2.1.1` | `Unicode-3.0` | servo-host | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `icu_segmenter_data` | `2.4.0` | `Unicode-3.0` | workspace | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `icu_time` | `2.1.1` | `Unicode-3.0` | servo-host | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `icu_time_data` | `2.1.1` | `Unicode-3.0` | servo-host | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `id-arena` | `2.3.0` | `MIT/Apache-2.0` | workspace | Nick Fitzgerald <fitzgen@gmail.com>, Aleksey Kladov <aleksey.kladov@gmail.com> | https://github.com/fitzgen/id-arena |
| `ident_case` | `1.0.1` | `MIT/Apache-2.0` | servo-host | Ted Driggs <ted.driggs@outlook.com> | https://github.com/TedDriggs/ident_case |
| `idna` | `1.1.0` | `MIT OR Apache-2.0` | servo-host, workspace | The rust-url developers | https://github.com/servo/rust-url/ |
| `idna_adapter` | `1.2.1` | `Apache-2.0 OR MIT` | servo-host | The rust-url developers | https://github.com/hsivonen/idna_adapter |
| `idna_adapter` | `1.2.2` | `Apache-2.0 OR MIT` | workspace | The rust-url developers | https://github.com/hsivonen/idna_adapter |
| `image` | `0.25.10` | `MIT OR Apache-2.0` | servo-host, workspace | The image-rs Developers | https://github.com/image-rs/image |
| `image-webp` | `0.2.5` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/image-rs/image-webp |
| `imagesize` | `0.15.0` | `MIT` | servo-host, workspace | Maid Dog <maiddogsrl@gmail.com> | https://github.com/Roughsketch/imagesize |
| `imgref` | `1.12.3` | `CC0-1.0 OR Apache-2.0` | servo-host, workspace | Kornel Lesiński <kornel@geekhood.net> | https://github.com/kornelski/imgref |
| `imsz` | `0.4.1` | `MIT` | servo-host | Paulo Scardine <paulo@scardine.com.br>, Mathias Panzenböck <grosser.meister.morti@gmx.net> | https://github.com/panzi/imsz |
| `indexmap` | `1.9.3` | `Apache-2.0 OR MIT` | servo-host | — | https://github.com/bluss/indexmap |
| `indexmap` | `2.15.0` | `Apache-2.0 OR MIT` | servo-host, workspace | — | https://github.com/indexmap-rs/indexmap |
| `inout` | `0.1.4` | `MIT OR Apache-2.0` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/utils |
| `inout` | `0.2.6` | `MIT OR Apache-2.0` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/utils |
| `interpolate_name` | `0.2.4` | `MIT` | servo-host, workspace | Luca Barbato <lu_zero@gentoo.org> | https://github.com/lu-zero/interpolate_name |
| `inventory` | `0.3.25` | `MIT OR Apache-2.0` | servo-host, workspace | David Tolnay <dtolnay@gmail.com> | https://github.com/dtolnay/inventory |
| `ipc-channel` | `0.23.2` | `MIT OR Apache-2.0` | servo-host, workspace | The Servo Project Developers | https://github.com/servo/ipc-channel |
| `ipconfig` | `0.3.5` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/liranringel/ipconfig |
| `ipnet` | `2.12.3` | `MIT OR Apache-2.0` | servo-host, workspace | Kris Price <kris@krisprice.nz> | https://github.com/krisprice/ipnet |
| `is_terminal_polyfill` | `1.70.2` | `MIT OR Apache-2.0` | servo-host | — | https://github.com/polyfill-rs/is_terminal_polyfill |
| `itertools` | `0.13.0` | `MIT OR Apache-2.0` | servo-host, workspace | bluss | https://github.com/rust-itertools/itertools |
| `itertools` | `0.14.0` | `MIT OR Apache-2.0` | servo-host, workspace | bluss | https://github.com/rust-itertools/itertools |
| `itertools` | `0.15.0` | `MIT OR Apache-2.0` | servo-host | bluss | https://github.com/rust-itertools/itertools |
| `itoa` | `1.0.19` | `MIT OR Apache-2.0` | servo-host, workspace | David Tolnay <dtolnay@gmail.com> | https://github.com/dtolnay/itoa |
| `ixdtf` | `0.6.7` | `Unicode-3.0` | servo-host | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `jiff` | `0.2.46` | `Unlicense OR MIT` | servo-host, workspace | Andrew Gallant <jamslam@gmail.com> | https://github.com/BurntSushi/jiff |
| `jiff` | `1.1.1` | `Unlicense OR MIT` | servo-host | Andrew Gallant <jamslam@gmail.com> | https://github.com/BurntSushi/jiff |
| `jiff-core` | `0.1.8` | `Unlicense OR MIT` | servo-host, workspace | Andrew Gallant <jamslam@gmail.com> | https://github.com/BurntSushi/jiff |
| `jiff-core` | `1.1.1` | `Unlicense OR MIT` | servo-host | Andrew Gallant <jamslam@gmail.com> | https://github.com/BurntSushi/jiff |
| `jiff-static` | `0.2.46` | `Unlicense OR MIT` | servo-host, workspace | Andrew Gallant <jamslam@gmail.com> | https://github.com/BurntSushi/jiff |
| `jiff-static` | `1.1.1` | `Unlicense OR MIT` | servo-host | Andrew Gallant <jamslam@gmail.com> | https://github.com/BurntSushi/jiff |
| `jiff-tzdb` | `0.1.10` | `Unlicense OR MIT` | servo-host, workspace | Andrew Gallant <jamslam@gmail.com> | https://github.com/BurntSushi/jiff |
| `jiff-tzdb` | `1.0.0` | `Unlicense OR MIT` | servo-host | Andrew Gallant <jamslam@gmail.com> | https://github.com/BurntSushi/jiff |
| `jiff-tzdb-platform` | `0.1.3` | `Unlicense OR MIT` | servo-host, workspace | Andrew Gallant <jamslam@gmail.com> | https://github.com/BurntSushi/jiff |
| `jiff-tzdb-platform` | `1.0.0` | `Unlicense OR MIT` | servo-host | Andrew Gallant <jamslam@gmail.com> | https://github.com/BurntSushi/jiff |
| `jni` | `0.22.4` | `MIT OR Apache-2.0` | servo-host, workspace | jni team | https://github.com/jni-rs/jni-rs |
| `jni-macros` | `0.22.4` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/jni-rs/jni-rs |
| `jni-sys` | `0.3.1` | `MIT OR Apache-2.0` | servo-host, workspace | Steven Fackler <sfackler@gmail.com> | https://github.com/jni-rs/jni-sys |
| `jni-sys` | `0.4.1` | `MIT OR Apache-2.0` | servo-host, workspace | Steven Fackler <sfackler@gmail.com>, Robert Bragg <robert@sixbynine.org> | https://github.com/jni-rs/jni-sys |
| `jni-sys-macros` | `0.4.1` | `MIT OR Apache-2.0` | servo-host, workspace | Robert Bragg <robert@sixbynine.org> | https://github.com/jni-rs/jni-sys |
| `jobserver` | `0.1.35` | `MIT OR Apache-2.0` | servo-host, workspace | Alex Crichton <alex@alexcrichton.com> | https://github.com/rust-lang/jobserver-rs |
| `js-sys` | `0.3.107` | `MIT OR Apache-2.0` | servo-host, workspace | The wasm-bindgen Developers | https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/js-sys |
| `k12` | `0.5.1` | `Apache-2.0 OR MIT` | servo-host | RustCrypto Developers | https://github.com/RustCrypto/XOFs |
| `keccak` | `0.2.2` | `Apache-2.0 OR MIT` | servo-host | RustCrypto Developers | https://github.com/RustCrypto/sponges |
| `keccak` | `0.2.3` | `Apache-2.0 OR MIT` | workspace | RustCrypto Developers | https://github.com/RustCrypto/sponges |
| `kem` | `0.3.0` | `Apache-2.0 OR MIT` | servo-host | RustCrypto Developers | https://github.com/RustCrypto/traits |
| `keyboard-types` | `0.8.3` | `MIT OR Apache-2.0` | servo-host | Pyfisch <pyfisch@posteo.org> | https://github.com/rust-windowing/keyboard-types |
| `khronos-egl` | `6.0.0` | `MIT/Apache-2.0` | servo-host, workspace | Timothée Haudebourg <author@haudebourg.net>, Sean Kerr <sean@metatomic.io> | https://github.com/timothee-haudebourg/khronos-egl |
| `khronos_api` | `3.1.0` | `Apache-2.0` | servo-host, workspace | Brendan Zabarauskas <bjzaba@yahoo.com.au>, Corey Richardson, Arseny Kapoulkine (+1 more) | https://github.com/brendanzab/gl-rs/ |
| `kstring` | `2.0.2` | `MIT OR Apache-2.0` | servo-host | Ed Page <eopage@gmail.com> | https://github.com/cobalt-org/kstring |
| `kurbo` | `0.13.1` | `Apache-2.0 OR MIT` | servo-host, workspace | — | https://github.com/linebender/kurbo |
| `lazy_static` | `1.5.1` | `MIT OR Apache-2.0` | servo-host, workspace | Marvin Löbel <loebel.marvin@gmail.com> | https://github.com/rust-lang-nursery/lazy-static.rs |
| `leb128fmt` | `0.1.0` | `MIT OR Apache-2.0` | workspace | Bryant Luk <code@bryantluk.com> | https://github.com/bluk/leb128fmt |
| `lebe` | `0.5.3` | `BSD-3-Clause` | servo-host, workspace | johannesvollmer <contact@johannesvollmer.com> | https://github.com/johannesvollmer/lebe |
| `libc` | `0.2.191` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/rust-lang/libc |
| `libfuzzer-sys` | `0.4.13` | `(MIT OR Apache-2.0) AND NCSA` | servo-host, workspace | The rust-fuzz Project Developers | https://github.com/rust-fuzz/libfuzzer |
| `libloading` | `0.8.9` | `ISC` | servo-host, workspace | Simonas Kazlauskas <libloading@kazlauskas.me> | https://github.com/nagisa/rust_libloading/ |
| `libloading` | `0.9.1` | `ISC` | servo-host | Simonas Kazlauskas <libloading@kazlauskas.me> | https://github.com/nagisa/rust_libloading/ |
| `libm` | `0.2.16` | `MIT` | servo-host, workspace | Alex Crichton <alex@alexcrichton.com>, Amanieu d'Antras <amanieu@gmail.com>, Jorge Aparicio <japaricious@gmail.com> (+1 more) | https://github.com/rust-lang/compiler-builtins |
| `libredox` | `0.1.25` | `MIT` | workspace | 4lDO2 <4lDO2@protonmail.com> | https://gitlab.redox-os.org/redox-os/libredox.git |
| `libsqlite3-sys` | `0.36.0` | `MIT` | servo-host, workspace | The rusqlite developers | https://github.com/rusqlite/rusqlite |
| `libudev` | `0.2.0` | `MIT` | workspace | David Cuddeback <david.cuddeback@gmail.com> | https://github.com/dcuddeback/libudev-rs |
| `libudev-sys` | `0.1.4` | `MIT` | workspace | David Cuddeback <david.cuddeback@gmail.com> | https://github.com/dcuddeback/libudev-sys |
| `libz-sys` | `1.1.33` | `MIT OR Apache-2.0` | servo-host | Alex Crichton <alex@alexcrichton.com>, Josh Triplett <josh@joshtriplett.org>, Sebastian Thiel <sebastian.thiel@icloud.com> | https://github.com/rust-lang/libz-sys |
| `linebender_resource_handle` | `0.1.1` | `Apache-2.0 OR MIT` | servo-host, workspace | — | https://github.com/linebender/raw_resource_handle |
| `link-section` | `0.19.4` | `Apache-2.0 OR MIT` | workspace | Matt Mastracci <matthew@mastracci.com> | https://github.com/mmastrac/linktime |
| `linktime-proc-macro` | `0.2.3` | `Apache-2.0 OR MIT` | workspace | Matt Mastracci <matthew@mastracci.com> | https://github.com/mmastrac/linktime |
| `linux-raw-sys` | `0.12.1` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | servo-host, workspace | Dan Gohman <dev@sunfishcode.online> | https://github.com/sunfishcode/linux-raw-sys |
| `litemap` | `0.8.3` | `Unicode-3.0` | servo-host, workspace | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `litrs` | `1.1.0` | `MIT OR Apache-2.0` | servo-host, workspace | Lukas Kalbertodt <lukas.kalbertodt@gmail.com> | https://github.com/LukasKalbertodt/litrs |
| `lock_api` | `0.4.14` | `MIT OR Apache-2.0` | servo-host, workspace | Amanieu d'Antras <amanieu@gmail.com> | https://github.com/Amanieu/parking_lot |
| `log` | `0.4.35` | `MIT OR Apache-2.0` | servo-host, workspace | The Rust Project Developers | https://github.com/rust-lang/log |
| `lol_html` | `3.0.3` | `BSD-3-Clause` | servo-host, workspace | Ivan Nikulin <inikulin@cloudflare.com, ifaaan@gmail.com> | https://github.com/cloudflare/lol-html |
| `loop9` | `0.1.5` | `MIT` | servo-host, workspace | Kornel <kornel@geekhood.net> | https://gitlab.com/kornelski/loop9.git |
| `lru-slab` | `0.1.3` | `MIT OR Apache-2.0 OR Zlib` | servo-host, workspace | Benjamin Saunders <ben.e.saunders@gmail.com> | https://github.com/Ralith/lru-slab |
| `lyon_geom` | `1.0.20` | `MIT OR Apache-2.0` | workspace | Nicolas Silva <nical@fastmail.com> | https://github.com/nical/lyon |
| `lyon_path` | `1.0.19` | `MIT OR Apache-2.0` | workspace | Nicolas Silva <nical@fastmail.com> | https://github.com/nical/lyon |
| `mac-notification-sys` | `0.6.16` | `MIT/Apache-2.0` | workspace | Felix Döring <development@felixdoering.com>, Hendrik Sollich <hendrik@hoodie.de> | https://github.com/h4llow3En/mac-notification-sys |
| `mach2` | `0.6.0` | `BSD-2-Clause OR MIT OR Apache-2.0` | workspace | — | https://github.com/JohnTitor/mach2 |
| `mach2` | `0.7.0` | `BSD-2-Clause OR MIT OR Apache-2.0` | servo-host | — | https://github.com/JohnTitor/mach2 |
| `mach2` | `0.8.1` | `BSD-2-Clause OR MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/JohnTitor/mach2 |
| `macro_rules_attribute` | `0.2.3` | `Apache-2.0 OR MIT OR Zlib` | servo-host, workspace | Daniel Henry-Mantilla <daniel.henry.mantilla@gmail.com> | https://github.com/danielhenrymantilla/macro_rules_attribute-rs |
| `macro_rules_attribute-proc_macro` | `0.2.3` | `Apache-2.0 OR MIT OR Zlib` | servo-host, workspace | Daniel Henry-Mantilla <daniel.henry.mantilla@gmail.com> | https://github.com/danielhenrymantilla/macro_rules_attribute-rs |
| `malloc_buf` | `0.0.6` | `MIT` | servo-host | Steven Sheldon | https://github.com/SSheldon/malloc_buf |
| `malloc_size_of_derive` | `0.1.3` | `MIT OR Apache-2.0` | servo-host | The Servo Project Developers | https://github.com/bholley/malloc_size_of_derive |
| `markup5ever` | `0.40.0` | `MIT OR Apache-2.0` | servo-host | The html5ever Project Developers | https://github.com/servo/html5ever |
| `matchers` | `0.2.0` | `MIT` | servo-host, workspace | Eliza Weisman <eliza@buoyant.io> | https://github.com/hawkw/matchers |
| `maybe-rayon` | `0.1.1` | `MIT` | servo-host, workspace | — | https://github.com/shssoichiro/maybe-rayon |
| `md-5` | `0.11.0` | `MIT OR Apache-2.0` | workspace | RustCrypto Developers | https://github.com/RustCrypto/hashes |
| `memchr` | `2.8.4` | `Unlicense OR MIT` | servo-host, workspace | Andrew Gallant <jamslam@gmail.com>, bluss | https://github.com/BurntSushi/memchr |
| `memfd` | `0.6.6` | `MIT OR Apache-2.0` | workspace | Luca Bruno <lucab@lucabruno.net>, Simonas Kazlauskas <memfd@kazlauskas.me> | https://github.com/lucab/memfd-rs |
| `memmap2` | `0.9.12` | `MIT OR Apache-2.0` | servo-host, workspace | Dan Burkert <dan@danburkert.com>, Yevhenii Reizner <razrfalcon@gmail.com>, The Contributors | https://github.com/RazrFalcon/memmap2-rs |
| `memoffset` | `0.8.0` | `MIT` | workspace | Gilad Naaman <gilad.naaman@gmail.com> | https://github.com/Gilnaa/memoffset |
| `memoffset` | `0.9.1` | `MIT` | servo-host, workspace | Gilad Naaman <gilad.naaman@gmail.com> | https://github.com/Gilnaa/memoffset |
| `mime` | `0.3.18` | `MIT OR Apache-2.0` | servo-host, workspace | Sean McArthur <sean@seanmonstar.com> | https://github.com/hyperium/mime |
| `mime_guess` | `2.0.5` | `MIT` | servo-host | Austin Bonander <austin.bonander@gmail.com> | https://github.com/abonander/mime_guess |
| `minimal-lexical` | `0.2.1` | `MIT/Apache-2.0` | servo-host, workspace | Alex Huszagh <ahuszagh@gmail.com> | https://github.com/Alexhuszagh/minimal-lexical |
| `miniz_oxide` | `0.8.9` | `MIT OR Zlib OR Apache-2.0` | servo-host, workspace | Frommi <daniil.liferenko@gmail.com>, oyvindln <oyvindln@users.noreply.github.com>, Rich Geldreich richgel99@gmail.com | https://github.com/Frommi/miniz_oxide/tree/master/miniz_oxide |
| `miniz_oxide` | `0.9.1` | `MIT OR Zlib OR Apache-2.0` | servo-host, workspace | Frommi <daniil.liferenko@gmail.com>, oyvindln <oyvindln@users.noreply.github.com>, Rich Geldreich richgel99@gmail.com | https://github.com/Frommi/miniz_oxide/tree/master/miniz_oxide |
| `mio` | `1.2.6` | `MIT` | servo-host, workspace | Carl Lerche <me@carllerche.com>, Thomas de Zeeuw <thomasdezeeuw@gmail.com>, Tokio Contributors <team@tokio.rs> | https://github.com/tokio-rs/mio |
| `ml-dsa` | `0.1.3` | `Apache-2.0 OR MIT` | servo-host, workspace | — | https://github.com/RustCrypto/signatures |
| `ml-kem` | `0.3.7` | `Apache-2.0 OR MIT` | servo-host | — | https://github.com/RustCrypto/KEMs |
| `module-lattice` | `0.2.7` | `Apache-2.0 OR MIT` | servo-host, workspace | — | https://github.com/RustCrypto/KEMs |
| `moka` | `0.12.16` | `(MIT OR Apache-2.0) AND Apache-2.0` | servo-host, workspace | — | https://github.com/moka-rs/moka |
| `moxcms` | `0.8.2` | `BSD-3-Clause OR Apache-2.0` | servo-host, workspace | Radzivon Bartoshyk | https://github.com/awxkee/moxcms.git |
| `mozangle` | `0.7.1` | `BSD-3-Clause` | servo-host | The ANGLE Project Authors, The Servo Project Developers | https://github.com/servo/mozangle |
| `mozjs` | `0.28.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/mozjs/ |
| `mozjs_collator_glue` | `153.8.0` | `MPL-2.0` | servo-host | — | https://github.com/servo/mozjs |
| `mozjs_icu_collator` | `153.8.0` | `Unicode-3.0` | servo-host | The ICU4X Project Developers | https://github.com/servo/mozjs |
| `mozjs_icu_collator_data` | `153.8.0` | `Unicode-3.0` | servo-host | The ICU4X Project Developers | https://github.com/servo/mozjs |
| `mozjs_icu_collections` | `153.8.0` | `Unicode-3.0` | servo-host | The ICU4X Project Developers | https://github.com/servo/mozjs |
| `mozjs_icu_normalizer` | `153.8.0` | `Unicode-3.0` | servo-host | The ICU4X Project Developers | https://github.com/servo/mozjs |
| `mozjs_icu_normalizer_data` | `153.8.0` | `Unicode-3.0` | servo-host | The ICU4X Project Developers | https://github.com/servo/mozjs |
| `mozjs_locale_glue` | `153.8.0` | `MPL-2.0` | servo-host | — | https://github.com/servo/mozjs |
| `mozjs_normalizer_glue` | `153.8.0` | `MPL-2.0` | servo-host | — | https://github.com/servo/mozjs |
| `mozjs_properties_glue` | `153.8.0` | `MPL-2.0` | servo-host | — | https://github.com/servo/mozjs |
| `mozjs_sys` | `153.8.0-0` | `MPL-2.0` | servo-host | Mozilla, The Servo Project Developers | https://github.com/servo/mozjs/ |
| `mozjs_unicode_bidi_ffi` | `153.8.0` | `MPL-2.0` | servo-host | Jonathan Kew <jkew@mozilla.com> | https://github.com/servo/mozjs |
| `mozjs_utf16_iter` | `153.8.0` | `Apache-2.0 OR MIT` | servo-host | Henri Sivonen <hsivonen@hsivonen.fi> | https://github.com/servo/mozjs |
| `mozjs_utf8_iter` | `153.8.0` | `Apache-2.0 OR MIT` | servo-host | Henri Sivonen <hsivonen@hsivonen.fi> | https://github.com/servo/mozjs |
| `muldiv` | `1.0.1` | `MIT` | servo-host | Sebastian Dröge <sebastian@centricular.com> | https://github.com/sdroege/rust-muldiv |
| `multiversion` | `0.8.1` | `MIT OR Apache-2.0` | servo-host, workspace | Caleb Zulawski <caleb.zulawski@gmail.com> | https://github.com/calebzulawski/multiversion |
| `multiversion` | `0.9.2` | `MIT OR Apache-2.0` | servo-host | Caleb Zulawski <caleb.zulawski@gmail.com> | https://github.com/calebzulawski/multiversion |
| `multiversion-macros` | `0.8.1` | `MIT OR Apache-2.0` | servo-host, workspace | Caleb Zulawski <caleb.zulawski@gmail.com> | https://github.com/calebzulawski/multiversion |
| `multiversion-macros` | `0.9.2` | `MIT OR Apache-2.0` | servo-host | Caleb Zulawski <caleb.zulawski@gmail.com> | https://github.com/calebzulawski/multiversion |
| `multiversion_no_op` | `1.0.0` | `Apache-2.0 OR MIT` | servo-host, workspace | Henri Sivonen <hsivonen@hsivonen.fi> | https://github.com/hsivonen/multiversion_no_op |
| `naga` | `31.0.1` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/gfx-rs/wgpu |
| `naga-types` | `31.0.1` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/gfx-rs/wgpu |
| `ndk-context` | `0.1.1` | `MIT OR Apache-2.0` | servo-host, workspace | The Rust Windowing contributors | https://github.com/rust-windowing/android-ndk-rs |
| `ndk-sys` | `0.6.0+11769913` | `MIT OR Apache-2.0` | servo-host, workspace | The Rust Windowing contributors | https://github.com/rust-mobile/ndk |
| `new_debug_unreachable` | `1.0.6` | `MIT` | servo-host, workspace | Matt Brubeck <mbrubeck@limpet.net>, Jonathan Reem <jonathan.reem@gmail.com> | https://github.com/mbrubeck/rust-debug-unreachable |
| `no_std_io2` | `0.9.4` | `Apache-2.0 OR MIT` | servo-host, workspace | — | https://github.com/wcampbell0x2a/no-std-io2 |
| `nom` | `7.1.3` | `MIT` | servo-host, workspace | contact@geoffroycouprie.com | https://github.com/Geal/nom |
| `nom` | `8.0.0` | `MIT` | servo-host, workspace | contact@geoffroycouprie.com | https://github.com/rust-bakery/nom |
| `nom-language` | `0.1.0` | `MIT` | servo-host | contact@geoffroycouprie.com | https://github.com/rust-bakery/nom |
| `nom-rfc8288` | `0.4.0` | `MIT OR Apache-2.0` | servo-host | — | https://github.com/mishazharov/nom-rfc8288 |
| `nonmax` | `0.5.5` | `MIT OR Apache-2.0` | workspace | Lucien Greathouse <me@lpghatguy.com> | https://github.com/LPGhatguy/nonmax |
| `noop_proc_macro` | `0.3.0` | `MIT` | servo-host, workspace | Luca Barbato <lu_zero@gentoo.org> | https://github.com/lu-zero/noop_proc_macro |
| `notify-rust` | `4.19.0` | `MIT OR Apache-2.0` | workspace | Hendrik Sollich <hendrik@hoodie.de> | https://github.com/hoodie/notify-rust |
| `ntapi` | `0.4.3` | `Apache-2.0 OR MIT` | workspace | MSxDOS <melcodos@gmail.com> | https://github.com/MSxDOS/ntapi |
| `nu-ansi-term` | `0.50.3` | `MIT` | servo-host, workspace | ogham@bsago.me, Ryan Scheel (Havvy) <ryan.havvy@gmail.com>, Josh Triplett <josh@joshtriplett.org> (+1 more) | https://github.com/nushell/nu-ansi-term |
| `num` | `0.4.3` | `MIT OR Apache-2.0` | workspace | The Rust Project Developers | https://github.com/rust-num/num |
| `num-bigint` | `0.4.8` | `MIT OR Apache-2.0` | servo-host, workspace | The Rust Project Developers | https://github.com/rust-num/num-bigint |
| `num-bigint` | `0.5.1` | `MIT OR Apache-2.0` | workspace | — | https://github.com/rust-num/num-bigint |
| `num-bigint-dig` | `0.9.1` | `MIT/Apache-2.0` | workspace | dignifiedquire <dignifiedquire@gmail.com>, The Rust Project Developers | https://github.com/dignifiedquire/num-bigint |
| `num-complex` | `0.4.6` | `MIT OR Apache-2.0` | servo-host, workspace | The Rust Project Developers | https://github.com/rust-num/num-complex |
| `num-conv` | `0.2.2` | `MIT OR Apache-2.0` | servo-host, workspace | Jacob Pratt <jacob@jhpratt.dev> | https://github.com/jhpratt/num-conv |
| `num-derive` | `0.4.2` | `MIT OR Apache-2.0` | servo-host, workspace | The Rust Project Developers | https://github.com/rust-num/num-derive |
| `num-integer` | `0.1.47` | `MIT OR Apache-2.0` | servo-host, workspace | The Rust Project Developers | https://github.com/rust-num/num-integer |
| `num-iter` | `0.1.46` | `MIT OR Apache-2.0` | workspace | The Rust Project Developers | https://github.com/rust-num/num-iter |
| `num-rational` | `0.4.2` | `MIT OR Apache-2.0` | servo-host, workspace | The Rust Project Developers | https://github.com/rust-num/num-rational |
| `num-traits` | `0.2.19` | `MIT OR Apache-2.0` | servo-host, workspace | The Rust Project Developers | https://github.com/rust-num/num-traits |
| `num_cpus` | `1.17.0` | `MIT OR Apache-2.0` | servo-host, workspace | Sean McArthur <sean@seanmonstar.com> | https://github.com/seanmonstar/num_cpus |
| `num_enum` | `0.7.6` | `BSD-3-Clause OR MIT OR Apache-2.0` | servo-host | Daniel Wagner-Hall <dawagner@gmail.com>, Daniel Henry-Mantilla <daniel.henry.mantilla@gmail.com>, Vincent Esche <regexident@gmail.com> | https://github.com/illicitonion/num_enum |
| `num_enum_derive` | `0.7.6` | `BSD-3-Clause OR MIT OR Apache-2.0` | servo-host | Daniel Wagner-Hall <dawagner@gmail.com>, Daniel Henry-Mantilla <daniel.henry.mantilla@gmail.com>, Vincent Esche <regexident@gmail.com> | https://github.com/illicitonion/num_enum |
| `num_threads` | `0.1.8` | `MIT OR Apache-2.0` | servo-host | Jacob Pratt <open-source@jhpratt.dev> | https://github.com/jhpratt/num_threads |
| `objc` | `0.2.7` | `MIT` | servo-host | Steven Sheldon | http://github.com/SSheldon/rust-objc |
| `objc-sys` | `0.3.5` | `MIT` | workspace | Mads Marquart <mads@marquart.dk> | https://github.com/madsmtm/objc2 |
| `objc2` | `0.5.3` | `MIT` | workspace | Steven Sheldon, Mads Marquart <mads@marquart.dk> | https://github.com/madsmtm/objc2 |
| `objc2` | `0.6.5` | `MIT` | servo-host, workspace | Mads Marquart <mads@marquart.dk> | https://github.com/madsmtm/objc2 |
| `objc2-app-kit` | `0.2.2` | `MIT` | workspace | — | https://github.com/madsmtm/objc2 |
| `objc2-app-kit` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | servo-host, workspace | — | https://github.com/madsmtm/objc2 |
| `objc2-cloud-kit` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | workspace | — | https://github.com/madsmtm/objc2 |
| `objc2-core-data` | `0.2.2` | `MIT` | workspace | — | https://github.com/madsmtm/objc2 |
| `objc2-core-data` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | workspace | — | https://github.com/madsmtm/objc2 |
| `objc2-core-foundation` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | servo-host, workspace | — | https://github.com/madsmtm/objc2 |
| `objc2-core-graphics` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | servo-host, workspace | — | https://github.com/madsmtm/objc2 |
| `objc2-core-image` | `0.2.2` | `MIT` | workspace | — | https://github.com/madsmtm/objc2 |
| `objc2-core-image` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | workspace | — | https://github.com/madsmtm/objc2 |
| `objc2-core-text` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | servo-host, workspace | — | https://github.com/madsmtm/objc2 |
| `objc2-core-video` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | servo-host, workspace | — | https://github.com/madsmtm/objc2 |
| `objc2-encode` | `4.1.0` | `MIT` | servo-host, workspace | Mads Marquart <mads@marquart.dk> | https://github.com/madsmtm/objc2 |
| `objc2-foundation` | `0.2.2` | `MIT` | workspace | — | https://github.com/madsmtm/objc2 |
| `objc2-foundation` | `0.3.2` | `MIT` | servo-host, workspace | — | https://github.com/madsmtm/objc2 |
| `objc2-io-surface` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | servo-host, workspace | — | https://github.com/madsmtm/objc2 |
| `objc2-metal` | `0.2.2` | `MIT` | workspace | — | https://github.com/madsmtm/objc2 |
| `objc2-metal` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | servo-host, workspace | — | https://github.com/madsmtm/objc2 |
| `objc2-quartz-core` | `0.2.2` | `MIT` | workspace | — | https://github.com/madsmtm/objc2 |
| `objc2-quartz-core` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | servo-host, workspace | — | https://github.com/madsmtm/objc2 |
| `objc2-security` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | workspace | — | https://github.com/madsmtm/objc2 |
| `objc2-ui-kit` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | workspace | — | https://github.com/madsmtm/objc2 |
| `objc2-uniform-type-identifiers` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | workspace | — | https://github.com/madsmtm/objc2 |
| `objc2-user-notifications` | `0.3.2` | `Zlib OR Apache-2.0 OR MIT` | workspace | — | https://github.com/madsmtm/objc2 |
| `object` | `0.40.0` | `Apache-2.0 OR MIT` | servo-host, workspace | — | https://github.com/gimli-rs/object |
| `ocb3` | `0.2.0` | `Apache-2.0 OR MIT` | servo-host | RustCrypto Developers | https://github.com/RustCrypto/AEADs |
| `octets` | `0.3.7` | `BSD-2-Clause` | servo-host, workspace | Alessandro Ghedini <alessandro@ghedini.me> | https://github.com/cloudflare/quiche |
| `ohos-deviceinfo` | `0.1.0` | `Apache-2.0` | servo-host | — | https://github.com/openharmony-rs/ohos-deviceinfo |
| `ohos-deviceinfo-sys` | `0.1.8` | `Apache-2.0` | servo-host | — | https://github.com/openharmony-rs/ohos-sys |
| `ohos-media-sys` | `0.1.2` | `Apache-2.0` | servo-host | — | https://github.com/openharmony-rs/ohos-sys |
| `ohos-pasteboard` | `0.1.0` | `Apache-2.0` | servo-host | The ohos-pasteboard contributors | https://github.com/openharmony-rs/ohos-pasteboard |
| `ohos-pasteboard-sys` | `0.1.6` | `Apache-2.0` | servo-host | — | https://github.com/openharmony-rs/ohos-sys |
| `ohos-sys-opaque-types` | `0.1.12` | `Apache-2.0` | servo-host | — | https://github.com/openharmony-rs/ohos-sys |
| `ohos-window-sys` | `0.1.8` | `Apache-2.0` | servo-host | — | https://github.com/openharmony-rs/ohos-sys |
| `oid-registry` | `0.8.1` | `MIT OR Apache-2.0` | servo-host, workspace | Pierre Chifflier <chifflier@wzdftpd.net> | https://github.com/rusticata/oid-registry.git |
| `once_cell` | `1.21.4` | `MIT OR Apache-2.0` | servo-host, workspace | Aleksey Kladov <aleksey.kladov@gmail.com> | https://github.com/matklad/once_cell |
| `once_cell_polyfill` | `1.70.2` | `MIT OR Apache-2.0` | servo-host | — | https://github.com/polyfill-rs/once_cell_polyfill |
| `oo7` | `0.7.3` | `MIT` | workspace | Bilal Elmoussaoui, Sophie Herold, Maximiliano Sandoval | https://github.com/linux-credentials/oo7 |
| `oorandom` | `11.1.5` | `MIT` | workspace | Simon Heath <icefox@dreamquest.io> | https://hg.sr.ht/~icefox/oorandom |
| `opaque-debug` | `0.3.1` | `MIT OR Apache-2.0` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/utils |
| `openssl-probe` | `0.2.2` | `MIT OR Apache-2.0` | servo-host, workspace | Alex Crichton <alex@alexcrichton.com> | https://github.com/rustls/openssl-probe |
| `openxr` | `0.21.1` | `MIT OR Apache-2.0` | servo-host | Benjamin Saunders <ben.e.saunders@gmail.com> | https://github.com/Ralith/openxrs |
| `openxr-sys` | `0.13.1` | `MIT OR Apache-2.0` | servo-host | Benjamin Saunders <ben.e.saunders@gmail.com> | https://github.com/Ralith/openxrs |
| `option-ext` | `0.2.0` | `MPL-2.0` | workspace | Simon Ochsenreither <simon@ochsenreither.de> | https://github.com/soc/option-ext.git |
| `option-operations` | `0.6.1` | `MIT/Apache-2.0` | servo-host | François Laignel <fengalin@free.fr> | https://github.com/fengalin/option-operations |
| `ordered-channel` | `1.2.0` | `MIT OR Apache-2.0` | servo-host | — | https://gitlab.com/kornelski/ordered-channel |
| `ordered-float` | `5.4.0` | `MIT` | servo-host | Jonathan Reem <jonathan.reem@gmail.com>, Matt Brubeck <mbrubeck@limpet.net> | https://github.com/reem/rust-ordered-float |
| `ordered-float` | `5.5.1` | `MIT` | workspace | Jonathan Reem <jonathan.reem@gmail.com>, Matt Brubeck <mbrubeck@limpet.net> | https://github.com/reem/rust-ordered-float |
| `ordered-stream` | `0.2.0` | `MIT OR Apache-2.0` | servo-host, workspace | Daniel De Graaf <code@danieldg.net>, Zeeshan Ali Khan <zeeshanak@gnome.org> | https://github.com/danieldg/ordered-stream |
| `os_pipe` | `1.2.4` | `MIT` | servo-host | Jack O'Connor | https://github.com/oconnor663/os_pipe.rs |
| `oxc_allocator` | `0.162.0` | `MIT` | workspace | Boshen <boshenc@gmail.com>, Oxc contributors | https://github.com/oxc-project/oxc |
| `oxc_ast` | `0.162.0` | `MIT` | workspace | Boshen <boshenc@gmail.com>, Oxc contributors | https://github.com/oxc-project/oxc |
| `oxc_ast_macros` | `0.162.0` | `MIT` | workspace | Boshen <boshenc@gmail.com>, Oxc contributors | https://github.com/oxc-project/oxc |
| `oxc_ast_visit` | `0.162.0` | `MIT` | workspace | Boshen <boshenc@gmail.com>, Oxc contributors | https://github.com/oxc-project/oxc |
| `oxc_data_structures` | `0.162.0` | `MIT` | workspace | Boshen <boshenc@gmail.com>, Oxc contributors | https://github.com/oxc-project/oxc |
| `oxc_diagnostics` | `0.162.0` | `MIT` | workspace | Boshen <boshenc@gmail.com>, Oxc contributors | https://github.com/oxc-project/oxc |
| `oxc_ecmascript` | `0.162.0` | `MIT` | workspace | Boshen <boshenc@gmail.com>, Oxc contributors | https://github.com/oxc-project/oxc |
| `oxc_estree` | `0.162.0` | `MIT` | workspace | Boshen <boshenc@gmail.com>, Oxc contributors | https://github.com/oxc-project/oxc |
| `oxc_index` | `5.0.1` | `MIT` | workspace | Boshen <boshenc@gmail.com> | https://github.com/oxc-project/oxc-index-vec |
| `oxc_parser` | `0.162.0` | `MIT` | workspace | Boshen <boshenc@gmail.com>, Oxc contributors | https://github.com/oxc-project/oxc |
| `oxc_regular_expression` | `0.162.0` | `MIT` | workspace | Boshen <boshenc@gmail.com>, Oxc contributors | https://github.com/oxc-project/oxc |
| `oxc_span` | `0.162.0` | `MIT` | workspace | Boshen <boshenc@gmail.com>, Oxc contributors | https://github.com/oxc-project/oxc |
| `oxc_str` | `0.162.0` | `MIT` | workspace | Boshen <boshenc@gmail.com>, Oxc contributors | https://github.com/oxc-project/oxc |
| `oxc_syntax` | `0.162.0` | `MIT` | workspace | Boshen <boshenc@gmail.com>, Oxc contributors | https://github.com/oxc-project/oxc |
| `p256` | `0.13.2` | `Apache-2.0 OR MIT` | workspace | RustCrypto Developers | https://github.com/RustCrypto/elliptic-curves/tree/master/p256 |
| `p256` | `0.14.0` | `Apache-2.0 OR MIT` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/elliptic-curves |
| `p384` | `0.14.0` | `Apache-2.0 OR MIT` | servo-host, workspace | RustCrypto Developers, Frank Denis <github@pureftpd.org> | https://github.com/RustCrypto/elliptic-curves |
| `p521` | `0.14.1` | `Apache-2.0 OR MIT` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/elliptic-curves |
| `page_size` | `0.6.0` | `MIT/Apache-2.0` | workspace | Philip Woods <elzairthesorcerer@gmail.com> | https://github.com/Elzair/page_size_rs |
| `parking` | `2.2.1` | `Apache-2.0 OR MIT` | servo-host, workspace | Stjepan Glavina <stjepang@gmail.com>, The Rust Project Developers | https://github.com/smol-rs/parking |
| `parking_lot` | `0.12.5` | `MIT OR Apache-2.0` | servo-host, workspace | Amanieu d'Antras <amanieu@gmail.com> | https://github.com/Amanieu/parking_lot |
| `parking_lot_core` | `0.9.12` | `MIT OR Apache-2.0` | servo-host, workspace | Amanieu d'Antras <amanieu@gmail.com> | https://github.com/Amanieu/parking_lot |
| `passkey-authenticator` | `0.6.1` | `MIT OR Apache-2.0` | workspace | 1Password | https://github.com/1Password/passkey-rs |
| `passkey-client` | `0.6.1` | `MIT OR Apache-2.0` | workspace | 1Password | https://github.com/1Password/passkey-rs |
| `passkey-crypto` | `0.1.2` | `MIT OR Apache-2.0` | workspace | 1Password | https://github.com/1Password/passkey-rs |
| `passkey-types` | `0.6.1` | `MIT OR Apache-2.0` | workspace | 1Password | https://github.com/1Password/passkey-rs |
| `password-hash` | `0.6.1` | `MIT OR Apache-2.0` | servo-host | RustCrypto Developers | https://github.com/RustCrypto/traits |
| `paste` | `1.0.15` | `MIT OR Apache-2.0` | servo-host, workspace | David Tolnay <dtolnay@gmail.com> | https://github.com/dtolnay/paste |
| `pastey` | `0.1.1` | `MIT OR Apache-2.0` | servo-host, workspace | Aditya Kumar <git@adityais.dev>, David Tolnay <dtolnay@gmail.com> | https://github.com/as1100k/pastey |
| `pastey` | `0.2.3` | `MIT OR Apache-2.0` | servo-host, workspace | Aditya Kumar <git@adityais.dev>, David Tolnay <dtolnay@gmail.com> | https://github.com/as1100k/pastey |
| `pathfinder_geometry` | `0.5.1` | `MIT/Apache-2.0` | workspace | Patrick Walton <pcwalton@mimiga.net> | https://github.com/servo/pathfinder |
| `pathfinder_simd` | `0.5.7` | `MIT OR Apache-2.0` | workspace | Patrick Walton <pcwalton@mimiga.net> | https://github.com/servo/pathfinder |
| `pbkdf2` | `0.13.0` | `MIT OR Apache-2.0` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/password-hashes |
| `peek-poke` | `0.3.0` | `MIT/Apache-2.0` | servo-host | Dan Glastonbury <dan.glastonbury@gmail.com> | https://github.com/servo/webrender |
| `peek-poke-derive` | `0.3.0` | `MIT OR Apache-2.0` | servo-host | Dan Glastonbury <dan.glastonbury@gmail.com> | https://github.com/servo/webrender |
| `pem` | `3.0.6` | `MIT` | servo-host, workspace | Jonathan Creekmore <jonathan@thecreekmores.org> | https://github.com/jcreekmore/pem-rs.git |
| `pem` | `4.0.0` | `MIT` | workspace | Jonathan Creekmore <jonathan@thecreekmores.org> | https://github.com/jcreekmore/pem-rs.git |
| `pem` | `4.0.1` | `MIT` | servo-host | Jonathan Creekmore <jonathan@thecreekmores.org> | https://github.com/jcreekmore/pem-rs.git |
| `pem-rfc7468` | `1.0.0` | `Apache-2.0 OR MIT` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/formats |
| `peniko` | `0.6.1` | `Apache-2.0 OR MIT` | servo-host | — | https://github.com/linebender/peniko |
| `percent-encoding` | `2.3.2` | `MIT OR Apache-2.0` | servo-host, workspace | The rust-url developers | https://github.com/servo/rust-url/ |
| `perf-event-data` | `0.1.8` | `MIT OR Apache-2.0` | workspace | Sean Lynch <sean@lynches.ca> | https://github.com/Phantomical/perf-event-data.git |
| `perf-event-open-sys2` | `5.0.6` | `MIT OR Apache-2.0` | workspace | Sean Lynch <sean@lynches.ca>, Jim Blandy <jimb@red-bean.com> | https://github.com/Phantomical/perf-event.git |
| `perf-event2` | `0.7.4` | `MIT OR Apache-2.0` | workspace | Sean Lynch <sean@lynches.ca>, Jim Blandy <jimb@red-bean.com> | https://github.com/Phantomical/perf-event.git |
| `petgraph` | `0.8.3` | `MIT OR Apache-2.0` | servo-host | bluss, mitchmindtree | https://github.com/petgraph/petgraph |
| `phc` | `0.6.1` | `Apache-2.0 OR MIT` | servo-host | RustCrypto Developers | https://github.com/RustCrypto/formats |
| `phf` | `0.13.1` | `MIT` | servo-host, workspace | Steven Fackler <sfackler@gmail.com> | https://github.com/rust-phf/rust-phf |
| `phf` | `0.14.0` | `MIT` | servo-host, workspace | Steven Fackler <sfackler@gmail.com> | https://github.com/rust-phf/rust-phf |
| `phf_codegen` | `0.13.1` | `MIT` | servo-host, workspace | Steven Fackler <sfackler@gmail.com> | https://github.com/rust-phf/rust-phf |
| `phf_codegen` | `0.14.0` | `MIT` | servo-host | Steven Fackler <sfackler@gmail.com> | https://github.com/rust-phf/rust-phf |
| `phf_generator` | `0.13.1` | `MIT` | servo-host, workspace | Steven Fackler <sfackler@gmail.com> | https://github.com/rust-phf/rust-phf |
| `phf_generator` | `0.14.0` | `MIT` | servo-host, workspace | Steven Fackler <sfackler@gmail.com> | https://github.com/rust-phf/rust-phf |
| `phf_macros` | `0.13.1` | `MIT` | servo-host, workspace | Steven Fackler <sfackler@gmail.com> | https://github.com/rust-phf/rust-phf |
| `phf_macros` | `0.14.0` | `MIT` | servo-host, workspace | Steven Fackler <sfackler@gmail.com> | https://github.com/rust-phf/rust-phf |
| `phf_shared` | `0.13.1` | `MIT` | servo-host, workspace | Steven Fackler <sfackler@gmail.com> | https://github.com/rust-phf/rust-phf |
| `phf_shared` | `0.14.0` | `MIT` | servo-host, workspace | Steven Fackler <sfackler@gmail.com> | https://github.com/rust-phf/rust-phf |
| `pico-args` | `0.5.0` | `MIT` | servo-host, workspace | Yevhenii Reizner <razrfalcon@gmail.com> | https://github.com/RazrFalcon/pico-args |
| `pin-project` | `1.2.0` | `Apache-2.0 OR MIT` | servo-host, workspace | — | https://github.com/taiki-e/pin-project |
| `pin-project-internal` | `1.2.0` | `Apache-2.0 OR MIT` | servo-host, workspace | — | https://github.com/taiki-e/pin-project |
| `pin-project-lite` | `0.2.19` | `Apache-2.0 OR MIT` | servo-host, workspace | — | https://github.com/taiki-e/pin-project-lite |
| `piper` | `0.2.5` | `MIT OR Apache-2.0` | servo-host, workspace | Stjepan Glavina <stjepang@gmail.com>, John Nunley <dev@notgull.net> | https://github.com/smol-rs/piper |
| `pkcs1` | `0.8.0` | `Apache-2.0 OR MIT` | servo-host | RustCrypto Developers | https://github.com/RustCrypto/formats |
| `pkcs8` | `0.10.2` | `Apache-2.0 OR MIT` | workspace | RustCrypto Developers | https://github.com/RustCrypto/formats/tree/master/pkcs8 |
| `pkcs8` | `0.11.0` | `Apache-2.0 OR MIT` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/formats |
| `pkg-config` | `0.3.34` | `MIT OR Apache-2.0` | servo-host, workspace | Alex Crichton <alex@alexcrichton.com> | https://github.com/rust-lang/pkg-config-rs |
| `plane-split` | `0.18.0` | `MPL-2.0` | servo-host | Dzmitry Malyshau <kvark@mozilla.com> | https://github.com/servo/plane-split |
| `plotters` | `0.3.7` | `MIT` | workspace | Hao Hou <haohou302@gmail.com> | https://github.com/plotters-rs/plotters |
| `plotters-backend` | `0.3.7` | `MIT` | workspace | Hao Hou <haohou302@gmail.com> | https://github.com/plotters-rs/plotters |
| `plotters-svg` | `0.3.7` | `MIT` | workspace | Hao Hou <haohou302@gmail.com> | https://github.com/plotters-rs/plotters.git |
| `png` | `0.18.1` | `MIT OR Apache-2.0` | servo-host, workspace | The image-rs Developers | https://github.com/image-rs/image-png |
| `polling` | `3.12.0` | `Apache-2.0 OR MIT` | servo-host, workspace | Stjepan Glavina <stjepang@gmail.com>, John Nunley <dev@notgull.net> | https://github.com/smol-rs/polling |
| `pollster` | `0.2.5` | `Apache-2.0/MIT` | workspace | Joshua Barretto <joshua.s.barretto@gmail.com> | https://github.com/zesterer/pollster |
| `pollster` | `0.4.0` | `Apache-2.0/MIT` | workspace | Joshua Barretto <joshua.s.barretto@gmail.com> | https://github.com/zesterer/pollster |
| `poly1305` | `0.8.0` | `Apache-2.0 OR MIT` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/universal-hashes |
| `poly1305` | `0.9.1` | `Apache-2.0 OR MIT` | servo-host | RustCrypto Developers | https://github.com/RustCrypto/universal-hashes |
| `polycool` | `0.4.0` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/linebender/kurbo |
| `polyval` | `0.7.3` | `Apache-2.0 OR MIT` | servo-host | RustCrypto Developers | https://github.com/RustCrypto/universal-hashes |
| `portable-atomic` | `1.15.0` | `Apache-2.0 OR MIT` | servo-host, workspace | — | https://github.com/taiki-e/portable-atomic |
| `portable-atomic-util` | `0.2.8` | `Apache-2.0 OR MIT` | servo-host, workspace | — | https://github.com/taiki-e/portable-atomic-util |
| `postage` | `0.5.0` | `MIT` | workspace | Austin Jones <implAustin@gmail.com> | https://github.com/austinjones/postage-rs |
| `postcard` | `1.2.0` | `MIT OR Apache-2.0` | servo-host, workspace | James Munns <james@onevariable.com> | https://github.com/jamesmunns/postcard |
| `potential_utf` | `0.1.6` | `Unicode-3.0` | servo-host, workspace | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `powerfmt` | `0.2.1` | `MIT OR Apache-2.0` | servo-host, workspace | Jacob Pratt <jacob@jhpratt.dev> | https://github.com/jhpratt/powerfmt |
| `ppv-lite86` | `0.2.21` | `MIT OR Apache-2.0` | servo-host, workspace | The CryptoCorrosion Contributors | https://github.com/cryptocorrosion/cryptocorrosion |
| `precomputed-hash` | `0.1.1` | `MIT` | servo-host, workspace | Emilio Cobos Álvarez <emilio@crisal.io> | https://github.com/emilio/precomputed-hash |
| `prefix-trie` | `0.10.2` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/tiborschneider/prefix-trie |
| `presser` | `0.3.1` | `MIT OR Apache-2.0` | servo-host, workspace | Embark <opensource@embark-studios.com>, Gray Olson <gray@grayolson.com | https://github.com/EmbarkStudios/presser |
| `prettyplease` | `0.2.37` | `MIT OR Apache-2.0` | servo-host | David Tolnay <dtolnay@gmail.com> | https://github.com/dtolnay/prettyplease |
| `primal-check` | `0.3.4` | `MIT OR Apache-2.0` | servo-host | Huon Wilson <dbau.pp@gmail.com> | https://github.com/huonw/primal |
| `primefield` | `0.14.0` | `Apache-2.0 OR MIT` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/elliptic-curves |
| `primeorder` | `0.13.6` | `Apache-2.0 OR MIT` | workspace | RustCrypto Developers | https://github.com/RustCrypto/elliptic-curves/tree/master/primeorder |
| `primeorder` | `0.14.0` | `Apache-2.0 OR MIT` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/elliptic-curves |
| `proc-macro-crate` | `3.5.0` | `MIT OR Apache-2.0` | servo-host, workspace | Bastian Köcher <git@kchr.de> | https://github.com/bkchr/proc-macro-crate |
| `proc-macro2` | `1.0.107` | `MIT OR Apache-2.0` | servo-host, workspace | David Tolnay <dtolnay@gmail.com>, Alex Crichton <alex@alexcrichton.com> | https://github.com/dtolnay/proc-macro2 |
| `profiling` | `1.0.18` | `MIT OR Apache-2.0` | servo-host, workspace | Philip Degarmo <aclysma@gmail.com> | https://github.com/aclysma/profiling |
| `profiling-procmacros` | `1.0.18` | `MIT OR Apache-2.0` | servo-host, workspace | Philip Degarmo <aclysma@gmail.com> | https://github.com/aclysma/profiling |
| `proptest` | `1.12.0` | `MIT OR Apache-2.0` | workspace | Jason Lingle | https://github.com/proptest-rs/proptest |
| `proptest-macro` | `0.6.0` | `MIT OR Apache-2.0` | workspace | The Proptest Developers | https://github.com/proptest-rs/proptest |
| `psl` | `2.1.277` | `MIT/Apache-2.0` | workspace | rushmorem <rushmore@webenchanter.com> | https://github.com/addr-rs/psl |
| `psl` | `2.1.279` | `MIT/Apache-2.0` | servo-host | rushmorem <rushmore@webenchanter.com> | https://github.com/addr-rs/psl |
| `psl-types` | `2.0.11` | `MIT/Apache-2.0` | servo-host, workspace | rushmorem <rushmore@webenchanter.com> | https://github.com/addr-rs/psl-types |
| `public-suffix` | `0.2.0` | `MIT OR Apache-2.0` | workspace | 1Password | https://github.com/1Password/passkey-rs |
| `pulley-interpreter` | `51.0.1` | `Apache-2.0 WITH LLVM-exception` | workspace | The Pulley Project Developers | https://github.com/bytecodealliance/wasmtime/tree/main/pulley |
| `pulley-macros` | `51.0.1` | `Apache-2.0 WITH LLVM-exception` | workspace | — | https://github.com/bytecodealliance/wasmtime/tree/main/pulley/macros |
| `pxfm` | `0.2.1` | `BSD-3-Clause OR Apache-2.0` | servo-host, workspace | Radzivon Bartoshyk | https://github.com/awxkee/pxfm |
| `qoi` | `0.4.1` | `MIT/Apache-2.0` | workspace | Ivan Smirnov <rust@ivan.smirnov.ie> | https://github.com/aldanor/qoi-rust |
| `quick-error` | `1.2.3` | `MIT/Apache-2.0` | workspace | Paul Colomiets <paul@colomiets.name>, Colin Kiegel <kiegel@gmx.de> | http://github.com/tailhook/quick-error |
| `quick-error` | `2.0.1` | `MIT/Apache-2.0` | servo-host, workspace | Paul Colomiets <paul@colomiets.name>, Colin Kiegel <kiegel@gmx.de> | http://github.com/tailhook/quick-error |
| `quick-xml` | `0.41.0` | `MIT` | servo-host, workspace | — | https://github.com/tafia/quick-xml |
| `quick_cache` | `0.7.0` | `MIT` | servo-host | Arthur Silva <arthurprs@gmail.com> | https://github.com/arthurprs/quick-cache |
| `quinn` | `0.11.12` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/quinn-rs/quinn |
| `quinn-proto` | `0.11.19` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/quinn-rs/quinn |
| `quinn-udp` | `0.5.16` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/quinn-rs/quinn |
| `quote` | `1.0.47` | `MIT OR Apache-2.0` | servo-host, workspace | David Tolnay <dtolnay@gmail.com> | https://github.com/dtolnay/quote |
| `r-efi` | `5.3.0` | `MIT OR Apache-2.0 OR LGPL-2.1-or-later` | servo-host, workspace | — | https://github.com/r-efi/r-efi |
| `r-efi` | `7.2.0` | `MIT OR Apache-2.0 OR LGPL-2.1-or-later` | servo-host, workspace | — | https://github.com/r-efi/r-efi |
| `rand` | `0.10.5` | `MIT OR Apache-2.0` | servo-host, workspace | The Rand Project Developers, The Rust Project Developers | https://github.com/rust-random/rand |
| `rand` | `0.8.8` | `MIT OR Apache-2.0` | servo-host, workspace | The Rand Project Developers, The Rust Project Developers | https://github.com/rust-random/rand |
| `rand` | `0.9.5` | `MIT OR Apache-2.0` | servo-host, workspace | The Rand Project Developers, The Rust Project Developers | https://github.com/rust-random/rand |
| `rand_chacha` | `0.3.1` | `MIT OR Apache-2.0` | workspace | The Rand Project Developers, The Rust Project Developers, The CryptoCorrosion Contributors | https://github.com/rust-random/rand |
| `rand_chacha` | `0.9.0` | `MIT OR Apache-2.0` | servo-host, workspace | The Rand Project Developers, The Rust Project Developers, The CryptoCorrosion Contributors | https://github.com/rust-random/rand |
| `rand_core` | `0.10.1` | `MIT OR Apache-2.0` | servo-host, workspace | The Rand Project Developers | https://github.com/rust-random/rand_core |
| `rand_core` | `0.6.4` | `MIT OR Apache-2.0` | servo-host, workspace | The Rand Project Developers, The Rust Project Developers | https://github.com/rust-random/rand |
| `rand_core` | `0.9.5` | `MIT OR Apache-2.0` | servo-host, workspace | The Rand Project Developers, The Rust Project Developers | https://github.com/rust-random/rand |
| `rand_pcg` | `0.10.3` | `MIT OR Apache-2.0` | servo-host, workspace | The Rand Project Developers | https://github.com/rust-random/rngs |
| `rand_xorshift` | `0.5.0` | `MIT OR Apache-2.0` | workspace | The Rand Project Developers, The Rust Project Developers | https://github.com/rust-random/rngs |
| `range-alloc` | `0.1.5` | `MIT OR Apache-2.0` | servo-host, workspace | the gfx-rs Developers | https://github.com/gfx-rs/range-alloc |
| `rangemap` | `1.9.0` | `MIT/Apache-2.0` | workspace | Jeff Parsons <jeff@parsons.io> | https://github.com/jeffparsons/rangemap |
| `rav1e` | `0.8.1` | `BSD-2-Clause` | servo-host, workspace | Thomas Daede <tdaede@xiph.org> | https://github.com/xiph/rav1e/ |
| `ravif` | `0.13.0` | `BSD-3-Clause` | servo-host, workspace | Kornel Lesiński <kornel@geekhood.net> | https://github.com/kornelski/cavif-rs |
| `raw-window-handle` | `0.6.2` | `MIT OR Apache-2.0 OR Zlib` | servo-host, workspace | Osspial <osspial@gmail.com> | https://github.com/rust-windowing/raw-window-handle |
| `raw-window-metal` | `1.1.0` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/rust-windowing/raw-window-metal |
| `rayon` | `1.12.0` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/rayon-rs/rayon |
| `rayon-core` | `1.13.0` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/rayon-rs/rayon |
| `rcgen` | `0.14.12` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/rustls/rcgen |
| `read-fonts` | `0.37.0` | `MIT OR Apache-2.0` | workspace | — | https://github.com/googlefonts/fontations |
| `read-fonts` | `0.41.0` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/googlefonts/fontations |
| `read-fonts` | `0.46.0` | `MIT OR Apache-2.0` | servo-host | — | https://github.com/googlefonts/fontations |
| `realfft` | `3.5.1` | `MIT` | servo-host | HEnquist <henrik.enquist@gmail.com> | https://github.com/HEnquist/realfft |
| `redox_syscall` | `0.5.18` | `MIT` | servo-host, workspace | Jeremy Soller <jackpot51@gmail.com> | https://gitlab.redox-os.org/redox-os/syscall |
| `redox_users` | `0.5.3` | `MIT` | workspace | Jose Narvaez <goyox86@gmail.com>, Wesley Hershberger <mggmugginsmc@gmail.com> | https://gitlab.redox-os.org/redox-os/users |
| `ref-cast` | `1.0.27` | `MIT OR Apache-2.0` | servo-host, workspace | David Tolnay <dtolnay@gmail.com> | https://github.com/dtolnay/ref-cast |
| `ref-cast-impl` | `1.0.27` | `MIT OR Apache-2.0` | servo-host, workspace | David Tolnay <dtolnay@gmail.com> | https://github.com/dtolnay/ref-cast |
| `regalloc2` | `0.15.4` | `Apache-2.0 WITH LLVM-exception` | workspace | Chris Fallin <chris@cfallin.org>, Mozilla SpiderMonkey Developers | https://github.com/bytecodealliance/regalloc2 |
| `regex` | `1.13.2` | `MIT OR Apache-2.0` | servo-host, workspace | The Rust Project Developers, Andrew Gallant <jamslam@gmail.com> | https://github.com/rust-lang/regex |
| `regex-automata` | `0.4.19` | `MIT OR Apache-2.0` | servo-host, workspace | The Rust Project Developers, Andrew Gallant <jamslam@gmail.com> | https://github.com/rust-lang/regex |
| `regex-syntax` | `0.8.12` | `MIT OR Apache-2.0` | servo-host, workspace | The Rust Project Developers, Andrew Gallant <jamslam@gmail.com> | https://github.com/rust-lang/regex |
| `renderdoc-sys` | `1.1.0` | `MIT OR Apache-2.0` | workspace | Eyal Kalderon <ebkalderon@gmail.com> | https://github.com/ebkalderon/renderdoc-rs |
| `resolv-conf` | `0.7.6` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/hickory-dns/resolv-conf |
| `resvg` | `0.49.0` | `Apache-2.0 OR MIT` | workspace | — | https://github.com/linebender/resvg |
| `resvg` | `0.50.0` | `Apache-2.0 OR MIT` | servo-host | — | https://github.com/linebender/resvg |
| `rfc6979` | `0.4.0` | `Apache-2.0 OR MIT` | workspace | RustCrypto Developers | https://github.com/RustCrypto/signatures/tree/master/rfc6979 |
| `rfc6979` | `0.6.0` | `Apache-2.0 OR MIT` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/signatures |
| `rgb` | `0.8.53` | `MIT` | servo-host, workspace | Kornel Lesiński <kornel@geekhood.net>, James Forster <james.forsterer@gmail.com> | https://github.com/kornelski/rust-rgb |
| `ring` | `0.17.14` | `Apache-2.0 AND ISC` | servo-host, workspace | — | https://github.com/briansmith/ring |
| `roxmltree` | `0.21.3` | `MIT OR Apache-2.0` | servo-host, workspace | Yevhenii Reizner <razrfalcon@gmail.com> | https://github.com/RazrFalcon/roxmltree |
| `rsa` | `0.10.0` | `MIT OR Apache-2.0` | servo-host | RustCrypto Developers, dignifiedquire <dignifiedquire@gmail.com> | https://github.com/RustCrypto/RSA |
| `rsqlite-vfs` | `0.1.1` | `MIT` | servo-host, workspace | — | https://crates.io/crates/rsqlite-vfs |
| `rtsan-standalone` | `0.3.0` | `Apache-2.0` | servo-host | Stephan Eckes <stephan@neodsp.com> | https://github.com/realtime-sanitizer/rtsan-standalone-rs |
| `rtsan-standalone-macros` | `0.3.0` | `Apache-2.0` | servo-host | Stephan Eckes <stephan@neodsp.com> | https://github.com/realtime-sanitizer/rtsan-standalone-rs |
| `rtsan-standalone-sys` | `0.3.0` | `Apache-2.0` | servo-host | Stephan Eckes <stephan@neodsp.com> | https://github.com/realtime-sanitizer/rtsan-standalone-rs |
| `runloop` | `0.1.0` | `MPL-2.0` | workspace | Tim Taubert <tim@timtaubert.de> | https://github.com/ttaubert/rust-runloop/ |
| `rusqlite` | `0.38.0` | `MIT` | servo-host, workspace | The rusqlite developers | https://github.com/rusqlite/rusqlite |
| `rustc-demangle` | `0.1.28` | `MIT/Apache-2.0` | servo-host, workspace | Alex Crichton <alex@alexcrichton.com> | https://github.com/rust-lang/rustc-demangle |
| `rustc-hash` | `1.1.0` | `Apache-2.0/MIT` | servo-host, workspace | The Rust Project Developers | https://github.com/rust-lang-nursery/rustc-hash |
| `rustc-hash` | `2.1.4` | `Apache-2.0 OR MIT` | servo-host, workspace | The Rust Project Developers | https://github.com/rust-lang/rustc-hash |
| `rustc_version` | `0.4.1` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/djc/rustc-version-rs |
| `rustfft` | `6.4.1` | `MIT OR Apache-2.0` | servo-host | Allen Welkie <allen.welkie at gmail>, Elliott Mahler <join.together at gmail> | https://github.com/ejmahler/RustFFT |
| `rusticata-macros` | `4.1.0` | `MIT/Apache-2.0` | servo-host, workspace | Pierre Chifflier <chifflier@wzdftpd.net> | https://github.com/rusticata/rusticata-macros.git |
| `rustix` | `1.1.6` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | servo-host, workspace | Dan Gohman <dev@sunfishcode.online>, Jakub Konka <kubkon@jakubkonka.com> | https://github.com/bytecodealliance/rustix |
| `rustls` | `0.23.49` | `Apache-2.0 OR ISC OR MIT` | servo-host, workspace | — | https://github.com/rustls/rustls |
| `rustls-native-certs` | `0.8.5` | `Apache-2.0 OR ISC OR MIT` | servo-host, workspace | — | https://github.com/rustls/rustls-native-certs |
| `rustls-pki-types` | `1.16.0` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/rustls/pki-types |
| `rustls-platform-verifier` | `0.7.1` | `MIT OR Apache-2.0` | servo-host | — | https://github.com/rustls/rustls-platform-verifier |
| `rustls-platform-verifier-android` | `0.2.0` | `MIT OR Apache-2.0` | servo-host | — | https://github.com/rustls/rustls-platform-verifier |
| `rustls-webpki` | `0.103.17` | `ISC` | servo-host, workspace | — | https://github.com/rustls/webpki |
| `rustversion` | `1.0.23` | `MIT OR Apache-2.0` | servo-host, workspace | David Tolnay <dtolnay@gmail.com> | https://github.com/dtolnay/rustversion |
| `rusty-fork` | `0.3.1` | `MIT/Apache-2.0` | workspace | Jason Lingle | https://github.com/altsysrq/rusty-fork |
| `ryu` | `1.0.23` | `Apache-2.0 OR BSL-1.0` | servo-host, workspace | David Tolnay <dtolnay@gmail.com> | https://github.com/dtolnay/ryu |
| `salsa20` | `0.10.2` | `MIT OR Apache-2.0` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/stream-ciphers |
| `same-file` | `1.0.6` | `Unlicense/MIT` | servo-host, workspace | Andrew Gallant <jamslam@gmail.com> | https://github.com/BurntSushi/same-file |
| `schannel` | `0.1.31` | `MIT` | servo-host, workspace | Steven Fackler <sfackler@gmail.com>, Steffen Butzer <steffen.butzer@outlook.com> | https://github.com/steffengy/schannel-rs |
| `schemars` | `0.9.0` | `MIT` | servo-host | Graham Esau <gesau@hotmail.co.uk> | https://github.com/GREsau/schemars |
| `schemars` | `1.2.3` | `MIT` | servo-host, workspace | Graham Esau <gesau@hotmail.co.uk> | https://github.com/GREsau/schemars |
| `schemars_derive` | `1.2.3` | `MIT` | workspace | Graham Esau <gesau@hotmail.co.uk> | https://github.com/GREsau/schemars |
| `scoped-tls` | `1.0.1` | `MIT/Apache-2.0` | servo-host | Alex Crichton <alex@alexcrichton.com> | https://github.com/alexcrichton/scoped-tls |
| `scopeguard` | `1.2.0` | `MIT OR Apache-2.0` | servo-host, workspace | bluss | https://github.com/bluss/scopeguard |
| `sea-query` | `1.0.2` | `MIT OR Apache-2.0` | servo-host | Chris Tsang <chris.2y3@outlook.com>, Billy Chan <ccw.billy.123@gmail.com>, Ivan Krivosheev <py.krivosheev@gmail.com> | https://github.com/SeaQL/sea-query |
| `sea-query-derive` | `1.0.0` | `MIT OR Apache-2.0` | servo-host | Follpvosten <wolfi@karpador.xyz>, Rene Leveille <rene@nestingsafe.com> | https://github.com/SeaQL/sea-query |
| `sea-query-rusqlite` | `0.8.0` | `MIT OR Apache-2.0` | servo-host | Ivan Krivosheev <py.krivosheev@gmail.com> | https://github.com/SeaQL/sea-query |
| `seahash` | `4.1.0` | `MIT` | servo-host, workspace | ticki <ticki@users.noreply.github.com>, Tom Almeida <tom@tommoa.me> | https://gitlab.redox-os.org/redox-os/seahash |
| `sec1` | `0.7.3` | `Apache-2.0 OR MIT` | workspace | RustCrypto Developers | https://github.com/RustCrypto/formats/tree/master/sec1 |
| `sec1` | `0.8.1` | `Apache-2.0 OR MIT` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/formats |
| `security-framework` | `3.7.0` | `MIT OR Apache-2.0` | servo-host, workspace | Steven Fackler <sfackler@gmail.com>, Kornel <kornel@geekhood.net> | https://github.com/kornelski/rust-security-framework |
| `security-framework-sys` | `2.17.0` | `MIT OR Apache-2.0` | servo-host, workspace | Steven Fackler <sfackler@gmail.com>, Kornel <kornel@geekhood.net> | https://github.com/kornelski/rust-security-framework |
| `selectors` | `0.37.0` | `MPL-2.0` | servo-host, workspace | The Servo Project Developers | https://github.com/servo/stylo |
| `selectors` | `0.44.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/stylo |
| `self_cell` | `1.3.0` | `Apache-2.0 OR GPL-2.0-only` | workspace | Lukas Bergdoll <lukas.bergdoll@gmail.com> | https://github.com/Voultapher/self_cell |
| `semver` | `1.0.28` | `MIT OR Apache-2.0` | servo-host, workspace | David Tolnay <dtolnay@gmail.com> | https://github.com/dtolnay/semver |
| `seq-macro` | `0.3.6` | `MIT OR Apache-2.0` | workspace | David Tolnay <dtolnay@gmail.com> | https://github.com/dtolnay/seq-macro |
| `serde` | `1.0.230` | `MIT OR Apache-2.0` | servo-host, workspace | Erick Tryzelaar <erick.tryzelaar@gmail.com>, David Tolnay <dtolnay@gmail.com> | https://github.com/serde-rs/serde |
| `serde_bytes` | `0.11.19` | `MIT OR Apache-2.0` | servo-host, workspace | David Tolnay <dtolnay@gmail.com> | https://github.com/serde-rs/bytes |
| `serde_cbor` | `0.11.2` | `MIT/Apache-2.0` | workspace | Pyfisch <pyfisch@posteo.org>, Steven Fackler <sfackler@gmail.com> | https://github.com/pyfisch/cbor |
| `serde_core` | `1.0.230` | `MIT OR Apache-2.0` | servo-host, workspace | Erick Tryzelaar <erick.tryzelaar@gmail.com>, David Tolnay <dtolnay@gmail.com> | https://github.com/serde-rs/serde |
| `serde_derive` | `1.0.230` | `MIT OR Apache-2.0` | servo-host, workspace | Erick Tryzelaar <erick.tryzelaar@gmail.com>, David Tolnay <dtolnay@gmail.com> | https://github.com/serde-rs/serde |
| `serde_derive_internals` | `0.30.0` | `MIT OR Apache-2.0` | workspace | Erick Tryzelaar <erick.tryzelaar@gmail.com>, David Tolnay <dtolnay@gmail.com> | https://github.com/serde-rs/serde |
| `serde_json` | `1.0.157` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/serde-rs/json |
| `serde_repr` | `0.1.21` | `MIT OR Apache-2.0` | servo-host, workspace | David Tolnay <dtolnay@gmail.com> | https://github.com/dtolnay/serde-repr |
| `serde_spanned` | `0.6.9` | `MIT OR Apache-2.0` | workspace | — | https://github.com/toml-rs/toml |
| `serde_spanned` | `1.1.3` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/toml-rs/toml |
| `serde_urlencoded` | `0.7.1` | `MIT/Apache-2.0` | servo-host, workspace | Anthony Ramine <n.oxyde@gmail.com> | https://github.com/nox/serde_urlencoded |
| `serde_with` | `3.25.0` | `MIT OR Apache-2.0` | servo-host | Jonas Bushart, Marcin Kaźmierczak | https://github.com/jonasbb/serde_with/ |
| `serde_with_macros` | `3.25.0` | `MIT OR Apache-2.0` | servo-host | Jonas Bushart | https://github.com/jonasbb/serde_with/ |
| `serdect` | `0.4.3` | `Apache-2.0 OR MIT` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/formats |
| `servo` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-allocator` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-background-hang-monitor` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-background-hang-monitor-api` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-base` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-canvas` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-canvas-traits` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-config` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-config-macro` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-constellation` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-constellation-traits` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-default-resources` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-deny-public-fields` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-devtools` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-devtools-traits` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-dom-struct` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-embedder-traits` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-fonts` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-fonts-traits` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-geometry` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-hyper-serde` | `0.9.0` | `MIT OR Apache-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-jstraceable-derive` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-layout` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-layout-api` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-malloc-size-of` | `0.9.0` | `MIT OR Apache-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-media` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-media-audio` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-media-derive` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-media-dummy` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-media-gstreamer` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-media-gstreamer-render` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-media-gstreamer-render-android` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-media-gstreamer-render-unix` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-media-ohos` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-media-player` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-media-streams` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-media-thread` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-media-traits` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-media-webrtc` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-metrics` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-net` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-net-traits` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-paint` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-paint-api` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-pixels` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-profile` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-profile-traits` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-script` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-script-bindings` | `0.9.0` | `MPL-2.0 AND BSD-3-Clause` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-script-traits` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-script-webcrypto` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-script-webgpu` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-speech-traits` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-storage` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-storage-traits` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-timers` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-tracing` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-url` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-wakelock` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-webgl` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-webgpu` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-webgpu-traits` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-webrtc` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-webvtt` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-webxr` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-webxr-api` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo-xpath` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `servo_arc` | `0.4.3` | `MIT OR Apache-2.0` | servo-host, workspace | The Servo Project Developers | https://github.com/servo/stylo |
| `servo_arc` | `0.7.0` | `MIT OR Apache-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/stylo |
| `sha1` | `0.10.7` | `MIT OR Apache-2.0` | servo-host | RustCrypto Developers | https://github.com/RustCrypto/hashes |
| `sha1` | `0.11.0` | `MIT OR Apache-2.0` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/hashes |
| `sha1_smol` | `1.0.1` | `BSD-3-Clause` | servo-host, workspace | Armin Ronacher <armin.ronacher@active-4.com> | https://github.com/mitsuhiko/sha1-smol |
| `sha2` | `0.10.9` | `MIT OR Apache-2.0` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/hashes |
| `sha2` | `0.11.3` | `MIT OR Apache-2.0` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/hashes |
| `sha3` | `0.12.0` | `MIT OR Apache-2.0` | servo-host | RustCrypto Developers | https://github.com/RustCrypto/hashes |
| `shake` | `0.1.0` | `MIT OR Apache-2.0` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/XOFs |
| `sharded-slab` | `0.1.7` | `MIT` | servo-host, workspace | Eliza Weisman <eliza@buoyant.io> | https://github.com/hawkw/sharded-slab |
| `shlex` | `1.3.0` | `MIT OR Apache-2.0` | servo-host | comex <comexk@gmail.com>, Fenhl <fenhl@fenhl.net>, Adrian Taylor <adetaylor@chromium.org> (+3 more) | https://github.com/comex/rust-shlex |
| `shlex` | `2.0.1` | `MIT OR Apache-2.0` | servo-host, workspace | comex <comexk@gmail.com>, Fenhl <fenhl@fenhl.net>, Adrian Taylor <adetaylor@chromium.org> (+3 more) | https://github.com/comex/rust-shlex |
| `signal-hook-registry` | `1.4.9` | `MIT OR Apache-2.0` | servo-host, workspace | Michal 'vorner' Vaner <vorner@vorner.cz>, Masaki Hara <ackie.h.gmai@gmail.com> | https://github.com/vorner/signal-hook |
| `signature` | `2.2.0` | `Apache-2.0 OR MIT` | workspace | RustCrypto Developers | https://github.com/RustCrypto/traits/tree/master/signature |
| `signature` | `3.0.0` | `Apache-2.0 OR MIT` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/traits |
| `simd-adler32` | `0.3.10` | `MIT` | servo-host, workspace | Marvin Countryman <me@maar.vin> | https://github.com/mcountryman/simd-adler32 |
| `simd_cesu8` | `1.2.1` | `Apache-2.0 OR MIT` | servo-host, workspace | Sean C. Roach <me@seancroach.dev> | https://github.com/seancroach/simd_cesu8 |
| `simd_helpers` | `0.1.1` | `MIT` | servo-host, workspace | Luca Barbato <lu_zero@gentoo.org> | https://github.com/lu-zero/simd_helpers |
| `simdutf8` | `0.1.5` | `MIT OR Apache-2.0` | servo-host, workspace | Hans Kratz <hans@appfour.com> | https://github.com/rusticstuff/simdutf8 |
| `simplecss` | `0.2.2` | `Apache-2.0 OR MIT` | servo-host, workspace | — | https://github.com/linebender/simplecss |
| `siphasher` | `1.0.5` | `MIT OR Apache-2.0` | servo-host, workspace | Frank Denis <github@pureftpd.org> | https://github.com/jedisct1/rust-siphash |
| `skrifa` | `0.40.0` | `MIT OR Apache-2.0` | workspace | — | https://github.com/googlefonts/fontations |
| `skrifa` | `0.44.0` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/googlefonts/fontations |
| `skrifa` | `0.49.0` | `MIT OR Apache-2.0` | servo-host | — | https://github.com/googlefonts/fontations |
| `slab` | `0.4.12` | `MIT` | servo-host, workspace | Carl Lerche <me@carllerche.com> | https://github.com/tokio-rs/slab |
| `slotmap` | `1.1.1` | `Zlib` | servo-host, workspace | Orson Peters <orsonpeters@gmail.com> | https://github.com/orlp/slotmap |
| `smallbitvec` | `2.6.1` | `MIT OR Apache-2.0` | servo-host | Matt Brubeck <mbrubeck@limpet.net> | https://github.com/servo/smallbitvec |
| `smallvec` | `1.16.6` | `MIT OR Apache-2.0` | servo-host, workspace | The Servo Project Developers | https://github.com/smallvec/smallvec |
| `smawk` | `0.3.3` | `MIT` | workspace | Martin Geisler <martin@geisler.net> | https://github.com/mgeisler/smawk |
| `smol` | `2.0.2` | `Apache-2.0 OR MIT` | workspace | Stjepan Glavina <stjepang@gmail.com> | https://github.com/smol-rs/smol |
| `smol_str` | `0.3.7` | `MIT OR Apache-2.0` | workspace | Aleksey Kladov <aleksey.kladov@gmail.com>, Lukas Wirth <lukastw97@gmail.com> | https://github.com/rust-lang/rust-analyzer/tree/master/lib/smol_str |
| `socket2` | `0.6.7` | `MIT OR Apache-2.0` | servo-host, workspace | Alex Crichton <alex@alexcrichton.com>, Thomas de Zeeuw <thomasdezeeuw@gmail.com> | https://github.com/rust-lang/socket2 |
| `speexdsp-resampler` | `0.1.0` | `BSD-3-Clause` | servo-host | Luca Barbato <lu_zero@gentoo.org> | https://github.com/rust-av/speexdsp-rs |
| `spin` | `0.10.1` | `MIT` | workspace | Mathijs van de Nes <git@mathijs.vd-nes.nl>, John Ericson <git@JohnEricson.me>, Joshua Barretto <joshua.s.barretto@gmail.com> | https://github.com/mvdnes/spin-rs.git |
| `spin` | `0.9.9` | `MIT` | workspace | Mathijs van de Nes <git@mathijs.vd-nes.nl>, John Ericson <git@JohnEricson.me>, Joshua Barretto <joshua.s.barretto@gmail.com> | https://github.com/mvdnes/spin-rs.git |
| `spirv` | `0.4.0+sdk-1.4.341.0` | `Apache-2.0` | servo-host, workspace | Lei Zhang <antiagainst@gmail.com> | https://github.com/gfx-rs/rspirv |
| `spki` | `0.7.3` | `Apache-2.0 OR MIT` | workspace | RustCrypto Developers | https://github.com/RustCrypto/formats/tree/master/spki |
| `spki` | `0.8.1` | `Apache-2.0 OR MIT` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/formats |
| `sponge-cursor` | `0.1.0` | `MIT OR Apache-2.0` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/utils |
| `sqlite-wasm-rs` | `0.5.5` | `MIT` | servo-host, workspace | Spxg <unsafe@outlook.es> | https://github.com/Spxg/sqlite-wasm-rs |
| `stable_deref_trait` | `1.2.1` | `MIT OR Apache-2.0` | servo-host, workspace | Robert Grosse <n210241048576@gmail.com> | https://github.com/storyyeller/stable_deref_trait |
| `static_assertions` | `1.1.0` | `MIT OR Apache-2.0` | servo-host, workspace | Nikolai Vazquez | https://github.com/nvzqz/static-assertions-rs |
| `strck` | `1.0.0` | `MIT` | servo-host | Quinn Okabayashi <quinnokabayashi@gmail.com> | https://github.com/QnnOkabayashi/strck |
| `strength_reduce` | `0.2.4` | `MIT OR Apache-2.0` | servo-host | Elliott Mahler <join.together@gmail.com> | http://github.com/ejmahler/strength_reduce |
| `strict-num` | `0.1.1` | `MIT` | servo-host, workspace | Yevhenii Reizner <razrfalcon@gmail.com> | https://github.com/RazrFalcon/strict-num |
| `string_cache` | `0.11.0` | `MIT OR Apache-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/string-cache |
| `string_cache_codegen` | `0.11.2` | `MIT OR Apache-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/string-cache |
| `strsim` | `0.11.1` | `MIT` | servo-host | Danny Guo <danny@dannyguo.com>, maxbachmann <oss@maxbachmann.de> | https://github.com/rapidfuzz/strsim-rs |
| `strum` | `0.27.2` | `MIT` | workspace | Peter Glotfelty <peter.glotfelty@microsoft.com> | https://github.com/Peternator7/strum |
| `strum` | `0.28.0` | `MIT` | servo-host, workspace | Peter Glotfelty <peter.glotfelty@microsoft.com> | https://github.com/Peternator7/strum |
| `strum_macros` | `0.27.2` | `MIT` | workspace | Peter Glotfelty <peter.glotfelty@microsoft.com> | https://github.com/Peternator7/strum |
| `strum_macros` | `0.28.0` | `MIT` | servo-host, workspace | Peter Glotfelty <peter.glotfelty@microsoft.com> | https://github.com/Peternator7/strum |
| `stylo` | `0.26.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/stylo |
| `stylo_atoms` | `0.26.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/stylo |
| `stylo_derive` | `0.26.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/stylo |
| `stylo_dom` | `0.26.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/stylo |
| `stylo_malloc_size_of` | `0.26.0` | `MIT OR Apache-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/stylo |
| `stylo_static_prefs` | `0.26.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/stylo |
| `stylo_traits` | `0.26.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/stylo |
| `subtle` | `2.6.1` | `BSD-3-Clause` | servo-host, workspace | Isis Lovecruft <isis@patternsinthevoid.net>, Henry de Valence <hdevalence@hdevalence.ca> | https://github.com/dalek-cryptography/subtle |
| `surfman` | `0.14.0` | `MIT OR Apache-2.0 OR MPL-2.0` | servo-host | Patrick Walton <pcwalton@mimiga.net>, Emilio Cobos Álvarez <emilio@crisal.io>, The Servo Project Developers | https://github.com/servo/surfman |
| `svg_fmt` | `0.4.5` | `MIT/Apache-2.0` | servo-host, workspace | Nicolas Silva <nical@fastmail.com> | https://github.com/nical/rust_debug |
| `svgtypes` | `0.16.2` | `Apache-2.0 OR MIT` | servo-host, workspace | — | https://github.com/linebender/svgtypes |
| `swapper` | `0.1.0` | `MPL-2.0` | servo-host | ajeffrey@mozilla.com | https://github.com/asajeffrey/swapper |
| `swash` | `0.2.10` | `Apache-2.0 OR MIT` | workspace | Chad Brokaw <cbrokaw@gmail.com> | https://github.com/dfrg/swash |
| `syn` | `2.0.119` | `MIT OR Apache-2.0` | servo-host, workspace | David Tolnay <dtolnay@gmail.com> | https://github.com/dtolnay/syn |
| `syn` | `3.0.10` | `MIT OR Apache-2.0` | servo-host, workspace | David Tolnay <dtolnay@gmail.com> | https://github.com/dtolnay/syn |
| `sync_wrapper` | `1.0.3` | `Apache-2.0` | servo-host | Actyx AG <developer@actyx.io> | https://github.com/Actyx/sync_wrapper |
| `synstructure` | `0.13.2` | `MIT` | servo-host, workspace | Nika Layzell <nika@thelayzells.com> | https://github.com/mystor/synstructure |
| `synstructure` | `0.14.0` | `MIT` | servo-host, workspace | Nika Layzell <nika@thelayzells.com> | https://github.com/mystor/synstructure |
| `sys-locale` | `0.3.2` | `MIT OR Apache-2.0` | servo-host, workspace | 1Password | https://github.com/1Password/sys-locale |
| `sysinfo` | `0.31.4` | `MIT` | workspace | Guillaume Gomez <guillaume1.gomez@gmail.com> | https://github.com/GuillaumeGomez/sysinfo |
| `system-configuration` | `0.8.0` | `MIT OR Apache-2.0` | servo-host, workspace | Mullvad VPN | https://github.com/mullvad/system-configuration-rs |
| `system-configuration-sys` | `0.6.0` | `MIT OR Apache-2.0` | servo-host, workspace | Mullvad VPN | https://github.com/mullvad/system-configuration-rs |
| `system-deps` | `9.0.1` | `MIT OR Apache-2.0` | servo-host | Guillaume Desmottes <guillaume.desmottes@collabora.com>, Josh Triplett <josh@joshtriplett.org> | https://github.com/gdesmott/system-deps |
| `taffy` | `0.16.1` | `MIT` | servo-host, workspace | Alice Cecile <alice.i.cecile@gmail.com>, Johnathan Kelley <jkelleyrtp@gmail.com>, Nico Burns <nico@nicoburns.com> | https://github.com/DioxusLabs/taffy |
| `tagptr` | `0.2.0` | `MIT/Apache-2.0` | servo-host, workspace | Oliver Giersch | https://github.com/oliver-giersch/tagptr.git |
| `tar` | `0.4.46` | `MIT OR Apache-2.0` | servo-host | Alex Crichton <alex@alexcrichton.com> | https://github.com/composefs/tar-rs |
| `target-features` | `0.1.6` | `MIT OR Apache-2.0` | servo-host, workspace | Caleb Zulawski <caleb.zulawski@gmail.com> | https://github.com/calebzulawski/target-features |
| `target-lexicon` | `0.13.5` | `Apache-2.0 WITH LLVM-exception` | servo-host | Dan Gohman <sunfish@mozilla.com> | https://github.com/bytecodealliance/target-lexicon |
| `target-lexicon` | `0.13.6` | `Apache-2.0 WITH LLVM-exception` | workspace | Dan Gohman <sunfish@mozilla.com> | https://github.com/bytecodealliance/target-lexicon |
| `tauri-winrt-notification` | `0.8.1` | `MIT OR Apache-2.0` | workspace | allenbenz, Tauri Programme within The Commons Conservancy | https://github.com/tauri-apps/winrt-notification |
| `tempfile` | `3.27.0` | `MIT OR Apache-2.0` | servo-host, workspace | Steven Allen <steven@stebalien.com>, The Rust Project Developers, Ashley Mannix <ashleymannix@live.com.au> (+1 more) | https://github.com/Stebalien/tempfile |
| `tendril` | `0.5.1` | `MIT OR Apache-2.0` | servo-host | Keegan McAllister <mcallister.keegan@gmail.com>, Simon Sapin <simon.sapin@exyr.org>, Chris Morgan <me@chrismorgan.info> | https://github.com/servo/html5ever |
| `termcolor` | `1.4.1` | `Unlicense OR MIT` | workspace | Andrew Gallant <jamslam@gmail.com> | https://github.com/BurntSushi/termcolor |
| `textwrap` | `0.16.4` | `MIT` | workspace | — | https://github.com/mgeisler/textwrap |
| `thin-vec` | `0.2.21` | `MIT OR Apache-2.0` | servo-host | Aria Beingessner <a.beingessner@gmail.com> | https://github.com/mozilla/thin-vec |
| `thiserror` | `1.0.69` | `MIT OR Apache-2.0` | servo-host, workspace | David Tolnay <dtolnay@gmail.com> | https://github.com/dtolnay/thiserror |
| `thiserror` | `2.0.21` | `MIT OR Apache-2.0` | servo-host, workspace | David Tolnay <dtolnay@gmail.com> | https://github.com/dtolnay/thiserror |
| `thiserror-impl` | `1.0.69` | `MIT OR Apache-2.0` | servo-host, workspace | David Tolnay <dtolnay@gmail.com> | https://github.com/dtolnay/thiserror |
| `thiserror-impl` | `2.0.21` | `MIT OR Apache-2.0` | servo-host, workspace | David Tolnay <dtolnay@gmail.com> | https://github.com/dtolnay/thiserror |
| `thread_local` | `1.1.10` | `MIT OR Apache-2.0` | servo-host, workspace | Amanieu d'Antras <amanieu@gmail.com> | https://github.com/Amanieu/thread_local-rs |
| `tiff` | `0.11.3` | `MIT` | servo-host, workspace | The image-rs Developers | https://github.com/image-rs/image-tiff |
| `time` | `0.3.55` | `MIT OR Apache-2.0` | servo-host, workspace | Jacob Pratt <open-source@jhpratt.dev>, Time contributors | https://github.com/time-rs/time |
| `time-core` | `0.1.9` | `MIT OR Apache-2.0` | servo-host, workspace | Jacob Pratt <open-source@jhpratt.dev>, Time contributors | https://github.com/time-rs/time |
| `time-macros` | `0.2.32` | `MIT OR Apache-2.0` | servo-host, workspace | Jacob Pratt <open-source@jhpratt.dev>, Time contributors | https://github.com/time-rs/time |
| `tiny-skia` | `0.12.0` | `BSD-3-Clause` | servo-host, workspace | Yevhenii Reizner <razrfalcon@gmail.com> | https://github.com/linebender/tiny-skia |
| `tiny-skia-path` | `0.12.0` | `BSD-3-Clause` | servo-host, workspace | Yevhenii Reizner <razrfalcon@gmail.com> | https://github.com/linebender/tiny-skia/tree/master/path |
| `tinystr` | `0.8.5` | `Unicode-3.0` | servo-host, workspace | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `tinytemplate` | `1.2.1` | `Apache-2.0 OR MIT` | workspace | Brook Heisler <brookheisler@gmail.com> | https://github.com/bheisler/TinyTemplate |
| `tinyvec` | `1.13.3` | `Zlib OR Apache-2.0 OR MIT` | servo-host, workspace | Lokathor <zefria@gmail.com> | https://github.com/Lokathor/tinyvec |
| `to_shmem` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/stylo |
| `to_shmem_derive` | `0.3.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/stylo |
| `tokio` | `1.54.2` | `MIT` | servo-host, workspace | Tokio Contributors <team@tokio.rs> | https://github.com/tokio-rs/tokio |
| `tokio-macros` | `2.7.2` | `MIT` | servo-host, workspace | Tokio Contributors <team@tokio.rs> | https://github.com/tokio-rs/tokio |
| `tokio-rustls` | `0.26.6` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/rustls/tokio-rustls |
| `tokio-stream` | `0.1.19` | `MIT` | servo-host | Tokio Contributors <team@tokio.rs> | https://github.com/tokio-rs/tokio |
| `tokio-tungstenite` | `0.30.0` | `MIT` | workspace | Daniel Abramov <dabramov@snapview.de>, Alexey Galakhov <agalakhov@snapview.de> | https://github.com/snapview/tokio-tungstenite |
| `tokio-util` | `0.7.20` | `MIT` | servo-host, workspace | Tokio Contributors <team@tokio.rs> | https://github.com/tokio-rs/tokio |
| `toml` | `0.8.23` | `MIT OR Apache-2.0` | workspace | — | https://github.com/toml-rs/toml |
| `toml` | `0.9.12+spec-1.1.0` | `MIT OR Apache-2.0` | servo-host | — | https://github.com/toml-rs/toml |
| `toml` | `1.2.3+spec-1.1.0` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/toml-rs/toml |
| `toml_datetime` | `0.6.11` | `MIT OR Apache-2.0` | workspace | — | https://github.com/toml-rs/toml |
| `toml_datetime` | `0.7.5+spec-1.1.0` | `MIT OR Apache-2.0` | servo-host | — | https://github.com/toml-rs/toml |
| `toml_datetime` | `1.1.3+spec-1.1.0` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/toml-rs/toml |
| `toml_edit` | `0.22.27` | `MIT OR Apache-2.0` | workspace | — | https://github.com/toml-rs/toml |
| `toml_edit` | `0.25.21+spec-1.1.0` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/toml-rs/toml |
| `toml_parser` | `1.1.7+spec-1.1.0` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/toml-rs/toml |
| `toml_write` | `0.1.2` | `MIT OR Apache-2.0` | workspace | — | https://github.com/toml-rs/toml |
| `toml_writer` | `1.2.0+spec-1.1.0` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/toml-rs/toml |
| `topological-sort` | `0.1.0` | `MIT OR Apache-2.0` | servo-host | gifnksm <makoto.nksm+github@gmail.com> | https://github.com/gifnksm/topological-sort-rs |
| `totp-rs` | `6.0.0` | `MIT` | workspace | Cleo Rebert <cleo.rebert@gmail.com> | https://github.com/constantoine/totp-rs |
| `tower` | `0.5.3` | `MIT` | servo-host | Tower Maintainers <team@tower-rs.com> | https://github.com/tower-rs/tower |
| `tower-layer` | `0.3.3` | `MIT` | servo-host | Tower Maintainers <team@tower-rs.com> | https://github.com/tower-rs/tower |
| `tower-service` | `0.3.3` | `MIT` | servo-host | Tower Maintainers <team@tower-rs.com> | https://github.com/tower-rs/tower |
| `tracing` | `0.1.44` | `MIT` | servo-host, workspace | Eliza Weisman <eliza@buoyant.io>, Tokio Contributors <team@tokio.rs> | https://github.com/tokio-rs/tracing |
| `tracing-attributes` | `0.1.32` | `MIT` | servo-host, workspace | Tokio Contributors <team@tokio.rs>, Eliza Weisman <eliza@buoyant.io>, David Barsky <dbarsky@amazon.com> | https://github.com/tokio-rs/tracing |
| `tracing-core` | `0.1.37` | `MIT` | servo-host, workspace | Tokio Contributors <team@tokio.rs> | https://github.com/tokio-rs/tracing |
| `tracing-log` | `0.2.0` | `MIT` | servo-host, workspace | Tokio Contributors <team@tokio.rs> | https://github.com/tokio-rs/tracing |
| `tracing-subscriber` | `0.3.23` | `MIT` | servo-host, workspace | Eliza Weisman <eliza@buoyant.io>, David Barsky <me@davidbarsky.com>, Tokio Contributors <team@tokio.rs> | https://github.com/tokio-rs/tracing |
| `tracy-rs` | `0.1.2` | `MPL-2.0` | servo-host | Glenn Watson <git@intuitionlibrary.com> | https://crates.io/crates/tracy-rs |
| `trait-set` | `0.5.0` | `MIT` | servo-host | Igor Aleksanov <popzxc@yandex.ru> | https://github.com/popzxc/trait-set |
| `transpose` | `0.2.3` | `MIT OR Apache-2.0` | servo-host | Elliott Mahler <join.together@gmail.com> | https://github.com/ejmahler/transpose |
| `tree_magic_mini` | `3.2.2` | `MIT` | servo-host | Matt Brubeck <mbrubeck@limpet.net>, Allison Hancock <aahancoc@umich.edu> | https://github.com/mbrubeck/tree_magic/ |
| `try-lock` | `0.2.5` | `MIT` | servo-host, workspace | Sean McArthur <sean@seanmonstar.com> | https://github.com/seanmonstar/try-lock |
| `ttf-parser` | `0.25.1` | `MIT OR Apache-2.0` | workspace | Caleb Maclennan <caleb@alerque.com>, Laurenz Stampfl <laurenz.stampfl@gmail.com>, Yevhenii Reizner <razrfalcon@gmail.com> (+1 more) | https://github.com/harfbuzz/ttf-parser |
| `tungstenite` | `0.30.0` | `MIT OR Apache-2.0` | servo-host, workspace | Alexey Galakhov, Daniel Abramov | https://github.com/snapview/tungstenite-rs |
| `typenum` | `1.20.1` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/paholg/typenum |
| `udmf` | `0.1.1` | `Apache-2.0` | servo-host | — | https://github.com/openharmony-rs/udmf |
| `udmf-sys` | `0.1.5` | `Apache-2.0` | servo-host | — | https://github.com/openharmony-rs/ohos-sys |
| `uds_windows` | `1.2.1` | `MIT` | servo-host, workspace | Azure IoT Edge Devs, Harald Hoyer <harald@redhat.com> | https://github.com/haraldh/rust_uds_windows |
| `uluru` | `3.1.0` | `MPL-2.0` | servo-host | The Servo Project Developers, Matt Brubeck <mbrubeck@limpet.net> | https://github.com/servo/uluru |
| `unarray` | `0.1.4` | `MIT OR Apache-2.0` | workspace | — | https://github.com/cameron1024/unarray |
| `unic-char-property` | `0.9.0` | `MIT/Apache-2.0` | servo-host | The UNIC Project Developers | https://github.com/open-i18n/rust-unic/ |
| `unic-char-range` | `0.9.0` | `MIT/Apache-2.0` | servo-host | The UNIC Project Developers | https://github.com/open-i18n/rust-unic/ |
| `unic-common` | `0.9.0` | `MIT/Apache-2.0` | servo-host | The UNIC Project Developers | https://github.com/open-i18n/rust-unic/ |
| `unic-ucd-ident` | `0.9.0` | `MIT/Apache-2.0` | servo-host | The UNIC Project Developers | https://github.com/open-i18n/rust-unic/ |
| `unic-ucd-version` | `0.9.0` | `MIT/Apache-2.0` | servo-host | The UNIC Project Developers | https://github.com/open-i18n/rust-unic/ |
| `unicase` | `2.10.0` | `MIT OR Apache-2.0` | servo-host | Sean McArthur <sean@seanmonstar.com> | https://github.com/seanmonstar/unicase |
| `unicode-bidi` | `0.3.18` | `MIT OR Apache-2.0` | servo-host, workspace | The Servo Project Developers | https://github.com/servo/unicode-bidi |
| `unicode-id-start` | `1.5.0` | `(MIT OR Apache-2.0) AND Unicode-3.0` | workspace | David Tolnay <dtolnay@gmail.com>, Boshen <boshenc@gmail.com> | https://github.com/Boshen/unicode-id-start |
| `unicode-ident` | `1.0.27` | `(MIT OR Apache-2.0) AND Unicode-3.0` | servo-host, workspace | David Tolnay <dtolnay@gmail.com> | https://github.com/dtolnay/unicode-ident |
| `unicode-linebreak` | `0.1.5` | `Apache-2.0` | workspace | Axel Forsman <axelsfor@gmail.com> | https://github.com/axelf4/unicode-linebreak |
| `unicode-properties` | `0.1.3` | `MIT/Apache-2.0` | workspace | Charles Lew <crlf0710@gmail.com>, Manish Goregaokar <manishsmail@gmail.com> | https://github.com/unicode-rs/unicode-properties |
| `unicode-properties` | `0.1.5` | `(MIT OR Apache-2.0) AND Unicode-3.0` | servo-host | Charles Lew <crlf0710@gmail.com>, Manish Goregaokar <manishsmail@gmail.com> | https://github.com/unicode-rs/unicode-properties |
| `unicode-script` | `0.5.9` | `MIT OR Apache-2.0` | servo-host, workspace | Manish Goregaokar <manishsmail@gmail.com> | https://github.com/unicode-rs/unicode-script |
| `unicode-segmentation` | `1.14.0` | `MIT OR Apache-2.0` | servo-host, workspace | kwantam <kwantam@gmail.com>, Manish Goregaokar <manishsmail@gmail.com> | https://github.com/unicode-rs/unicode-segmentation |
| `unicode-vo` | `0.1.0` | `MIT/Apache-2.0` | servo-host, workspace | Evgeniy Reizner <razrfalcon@gmail.com> | https://github.com/RazrFalcon/unicode-vo |
| `unicode-width` | `0.2.3` | `MIT OR Apache-2.0` | servo-host, workspace | kwantam <kwantam@gmail.com>, Manish Goregaokar <manishsmail@gmail.com> | https://github.com/unicode-rs/unicode-width |
| `unicode_categories` | `0.1.1` | `MIT OR Apache-2.0` | servo-host | Sean Gillespie <sean@swgillespie.me> | https://github.com/swgillespie/unicode-categories |
| `universal-hash` | `0.5.1` | `MIT OR Apache-2.0` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/traits |
| `universal-hash` | `0.6.1` | `MIT OR Apache-2.0` | servo-host | RustCrypto Developers | https://github.com/RustCrypto/traits |
| `untrusted` | `0.9.0` | `ISC` | servo-host, workspace | Brian Smith <brian@briansmith.org> | https://github.com/briansmith/untrusted |
| `url` | `2.5.9` | `MIT OR Apache-2.0` | servo-host, workspace | The rust-url developers | https://github.com/servo/rust-url |
| `urlpattern` | `0.3.0` | `MIT` | servo-host | the Deno authors, crowlKats <crowlkats@toaxl.com> | https://github.com/denoland/rust-urlpattern |
| `usvg` | `0.49.0` | `Apache-2.0 OR MIT` | workspace | — | https://github.com/linebender/resvg |
| `usvg` | `0.50.0` | `Apache-2.0 OR MIT` | servo-host | — | https://github.com/linebender/resvg |
| `utf16_iter` | `1.1.0` | `Apache-2.0 OR MIT` | servo-host | Henri Sivonen <hsivonen@hsivonen.fi> | https://github.com/hsivonen/utf16_iter |
| `utf8_iter` | `1.1.0` | `Apache-2.0 OR MIT` | servo-host, workspace | Henri Sivonen <hsivonen@hsivonen.fi> | https://github.com/hsivonen/utf8_iter |
| `utf8parse` | `0.2.2` | `Apache-2.0 OR MIT` | servo-host | Joe Wilm <joe@jwilm.com>, Christian Duerr <contact@christianduerr.com> | https://github.com/alacritty/vte |
| `utf_types` | `1.0.0` | `Apache-2.0 OR MIT` | servo-host, workspace | Henri Sivonen <hsivonen@hsivonen.fi> | https://github.com/hsivonen/utf_types |
| `uuid` | `1.26.1` | `Apache-2.0 OR MIT` | servo-host | Ashley Mannix<ashleymannix@live.com.au>, Dylan DPC<dylan.dpc@gmail.com>, Hunar Roop Kahlon<hunar.roop@gmail.com> | https://github.com/uuid-rs/uuid |
| `uuid` | `1.29.3` | `Apache-2.0 OR MIT` | workspace | — | https://github.com/uuid-rs/uuid |
| `v_frame` | `0.3.9` | `BSD-2-Clause` | servo-host, workspace | Luca Barbato <lu_zero@gentoo.org> | https://github.com/rust-av/v_frame |
| `valuable` | `0.1.1` | `MIT` | servo-host, workspace | — | https://github.com/tokio-rs/valuable |
| `vcpkg` | `0.2.15` | `MIT/Apache-2.0` | servo-host, workspace | Jim McGrath <jimmc2@gmail.com> | https://github.com/mcgoo/vcpkg-rs |
| `vedro` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `vedro-types` | `0.9.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/servo |
| `vello_common` | `0.2.0` | `Apache-2.0 OR MIT` | servo-host | — | https://github.com/linebender/vello |
| `vello_cpu` | `0.2.0` | `Apache-2.0 OR MIT` | servo-host | — | https://github.com/linebender/vello |
| `version-compare` | `0.2.1` | `MIT` | servo-host | Tim Visee <3a4fb3964f@sinenomine.email> | https://gitlab.com/timvisee/version-compare |
| `version_check` | `0.9.5` | `MIT/Apache-2.0` | servo-host, workspace | Sergio Benitez <sb@sergio.bz> | https://github.com/SergioBenitez/version_check |
| `void` | `1.0.2` | `MIT` | servo-host | Jonathan Reem <jonathan.reem@gmail.com> | https://github.com/reem/rust-void.git |
| `vswhom` | `0.1.0` | `MIT` | workspace | nabijaczleweli <nabijaczleweli@gmail.com> | https://github.com/nabijaczleweli/vswhom.rs |
| `vswhom-sys` | `0.1.3` | `MIT` | workspace | наб <nabijaczleweli@nabijaczleweli.xyz>, forrestsmithfb <forrest.smith@fb.com> | https://github.com/nabijaczleweli/vswhom-sys.rs |
| `wait-timeout` | `0.2.1` | `MIT/Apache-2.0` | workspace | Alex Crichton <alex@alexcrichton.com> | https://github.com/alexcrichton/wait-timeout |
| `waker-fn` | `1.2.0` | `Apache-2.0 OR MIT` | workspace | Stjepan Glavina <stjepang@gmail.com> | https://github.com/smol-rs/waker-fn |
| `walkdir` | `2.5.1` | `Unlicense/MIT` | servo-host, workspace | Andrew Gallant <jamslam@gmail.com> | https://github.com/BurntSushi/walkdir |
| `want` | `0.3.2` | `MIT` | servo-host, workspace | Sean McArthur <sean@seanmonstar.com> | https://github.com/seanmonstar/want |
| `warp` | `0.4.4` | `MIT` | servo-host | Sean McArthur <sean@seanmonstar.com> | https://github.com/seanmonstar/warp |
| `wasi` | `0.11.1+wasi-snapshot-preview1` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | servo-host, workspace | The Cranelift Project Developers | https://github.com/bytecodealliance/wasi |
| `wasip2` | `1.0.4+wasi-0.2.12` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | servo-host, workspace | — | https://github.com/bytecodealliance/wasi-rs |
| `wasm-bindgen` | `0.2.130` | `MIT OR Apache-2.0` | servo-host, workspace | The wasm-bindgen Developers | https://github.com/wasm-bindgen/wasm-bindgen |
| `wasm-bindgen-futures` | `0.4.80` | `MIT OR Apache-2.0` | workspace | The wasm-bindgen Developers | https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/futures |
| `wasm-bindgen-macro` | `0.2.130` | `MIT OR Apache-2.0` | servo-host, workspace | The wasm-bindgen Developers | https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/macro |
| `wasm-bindgen-macro-support` | `0.2.130` | `MIT OR Apache-2.0` | servo-host, workspace | The wasm-bindgen Developers | https://github.com/wasm-bindgen/wasm-bindgen/tree/main/crates/macro-support |
| `wasm-bindgen-shared` | `0.2.130` | `MIT OR Apache-2.0` | servo-host, workspace | The wasm-bindgen Developers | https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/shared |
| `wasm-encoder` | `0.263.0` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | workspace | Nick Fitzgerald <fitzgen@gmail.com> | https://github.com/bytecodealliance/wasm-tools/tree/main/crates/wasm-encoder |
| `wasm-encoder` | `0.264.0` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | workspace | Nick Fitzgerald <fitzgen@gmail.com> | https://github.com/bytecodealliance/wasm-tools/tree/main/crates/wasm-encoder |
| `wasm-metadata` | `0.263.0` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | workspace | — | https://github.com/bytecodealliance/wasm-tools/tree/main/crates/wasm-metadata |
| `wasm_thread` | `0.3.3` | `Apache-2.0 OR MIT` | workspace | Jurgis Balciunas <chemicstry@gmail.com> | https://github.com/chemicstry/wasm_thread |
| `wasmparser` | `0.263.0` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | workspace | Yury Delendik <ydelendik@mozilla.com> | https://github.com/bytecodealliance/wasm-tools/tree/main/crates/wasmparser |
| `wasmparser` | `0.264.0` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | workspace | Yury Delendik <ydelendik@mozilla.com> | https://github.com/bytecodealliance/wasm-tools/tree/main/crates/wasmparser |
| `wasmprinter` | `0.263.0` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | workspace | Alex Crichton <alex@alexcrichton.com> | https://github.com/bytecodealliance/wasm-tools/tree/main/crates/wasmprinter |
| `wasmtime` | `51.0.1` | `Apache-2.0 WITH LLVM-exception` | workspace | The Wasmtime Project Developers | https://github.com/bytecodealliance/wasmtime |
| `wasmtime-environ` | `51.0.1` | `Apache-2.0 WITH LLVM-exception` | workspace | The Wasmtime Project Developers | https://github.com/bytecodealliance/wasmtime |
| `wasmtime-internal-component-macro` | `51.0.1` | `Apache-2.0 WITH LLVM-exception` | workspace | The Wasmtime Project Developers | https://github.com/bytecodealliance/wasmtime |
| `wasmtime-internal-component-util` | `51.0.1` | `Apache-2.0 WITH LLVM-exception` | workspace | The Wasmtime Project Developers | https://github.com/bytecodealliance/wasmtime |
| `wasmtime-internal-core` | `51.0.1` | `Apache-2.0 WITH LLVM-exception` | workspace | The Wasmtime Project Developers | https://crates.io/crates/wasmtime-internal-core |
| `wasmtime-internal-cranelift` | `51.0.1` | `Apache-2.0 WITH LLVM-exception` | workspace | The Wasmtime Project Developers | https://github.com/bytecodealliance/wasmtime |
| `wasmtime-internal-fiber` | `51.0.1` | `Apache-2.0 WITH LLVM-exception` | workspace | The Wasmtime Project Developers | https://github.com/bytecodealliance/wasmtime |
| `wasmtime-internal-jit-debug` | `51.0.1` | `Apache-2.0 WITH LLVM-exception` | workspace | The Wasmtime Project Developers | https://github.com/bytecodealliance/wasmtime |
| `wasmtime-internal-jit-icache-coherence` | `51.0.1` | `Apache-2.0 WITH LLVM-exception` | workspace | The Wasmtime Project Developers | https://github.com/bytecodealliance/wasmtime |
| `wasmtime-internal-unwinder` | `51.0.1` | `Apache-2.0 WITH LLVM-exception` | workspace | The Wasmtime Project Developers | https://github.com/bytecodealliance/wasmtime |
| `wasmtime-internal-versioned-export-macros` | `51.0.1` | `Apache-2.0 WITH LLVM-exception` | workspace | The Wasmtime Project Developers | https://github.com/bytecodealliance/wasmtime |
| `wasmtime-internal-wit-bindgen` | `51.0.1` | `Apache-2.0 WITH LLVM-exception` | workspace | The Wasmtime Project Developers | https://github.com/bytecodealliance/wasmtime |
| `wast` | `264.0.0` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | workspace | Alex Crichton <alex@alexcrichton.com> | https://github.com/bytecodealliance/wasm-tools/tree/main/crates/wast |
| `wat` | `1.264.0` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | workspace | Alex Crichton <alex@alexcrichton.com> | https://github.com/bytecodealliance/wasm-tools/tree/main/crates/wat |
| `wayland-backend` | `0.3.17` | `MIT` | servo-host | Elinor Berger <elinor@safaradeg.net> | https://github.com/smithay/wayland-rs |
| `wayland-client` | `0.31.15` | `MIT` | servo-host | Elinor Berger <elinor@safaradeg.net> | https://github.com/smithay/wayland-rs |
| `wayland-protocols` | `0.32.13` | `MIT` | servo-host | Elinor Berger <elinor@safaradeg.net> | https://github.com/smithay/wayland-rs |
| `wayland-protocols-wlr` | `0.3.12` | `MIT` | servo-host | Elinor Berger <elinor@safaradeg.net> | https://github.com/smithay/wayland-rs |
| `wayland-scanner` | `0.31.11` | `MIT` | servo-host | Elinor Berger <elinor@safaradeg.net> | https://github.com/smithay/wayland-rs |
| `wayland-sys` | `0.31.11` | `MIT` | servo-host, workspace | Elinor Berger <elinor@safaradeg.net> | https://github.com/smithay/wayland-rs |
| `web-sys` | `0.3.107` | `MIT OR Apache-2.0` | servo-host, workspace | The wasm-bindgen Developers | https://github.com/wasm-bindgen/wasm-bindgen/tree/master/crates/web-sys |
| `web-time` | `1.1.0` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/daxpedda/web-time |
| `web_atoms` | `0.3.0` | `MIT OR Apache-2.0` | servo-host | The html5ever Project Developers | https://github.com/servo/html5ever |
| `webdriver` | `0.54.0` | `MPL-2.0` | servo-host | Mozilla | https://hg.mozilla.org/mozilla-central/file/tip/testing/webdriver |
| `webpki-root-certs` | `1.0.12` | `CDLA-Permissive-2.0` | servo-host | — | https://github.com/rustls/webpki-roots |
| `webpki-roots` | `1.0.12` | `CDLA-Permissive-2.0` | servo-host, workspace | — | https://github.com/rustls/webpki-roots |
| `webrender` | `0.70.1` | `MPL-2.0` | servo-host | Glenn Watson <gw@intuitionlibrary.com> | https://github.com/servo/webrender |
| `webrender_api` | `0.70.0` | `MPL-2.0` | servo-host | Glenn Watson <gw@intuitionlibrary.com> | https://github.com/servo/webrender |
| `webrender_build` | `0.70.0` | `MPL-2.0` | servo-host | The Servo Project Developers | https://github.com/servo/webrender |
| `weezl` | `0.1.12` | `MIT OR Apache-2.0` | servo-host, workspace | The image-rs Developers | https://github.com/image-rs/weezl |
| `wgpu` | `31.0.1` | `MIT OR Apache-2.0` | workspace | — | https://github.com/gfx-rs/wgpu |
| `wgpu-core` | `31.0.1` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/gfx-rs/wgpu |
| `wgpu-core-deps-apple` | `31.0.1` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/gfx-rs/wgpu |
| `wgpu-core-deps-emscripten` | `31.0.1` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/gfx-rs/wgpu |
| `wgpu-core-deps-linux-android-bsd` | `31.0.1` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/gfx-rs/wgpu |
| `wgpu-core-deps-wasm` | `31.0.1` | `MIT OR Apache-2.0` | workspace | — | https://github.com/gfx-rs/wgpu |
| `wgpu-core-deps-windows` | `31.0.1` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/gfx-rs/wgpu |
| `wgpu-core-remote` | `31.0.1` | `MIT OR Apache-2.0` | servo-host | — | https://github.com/gfx-rs/wgpu |
| `wgpu-core-remote-types` | `31.0.1` | `MIT OR Apache-2.0` | servo-host | — | https://github.com/gfx-rs/wgpu |
| `wgpu-hal` | `31.0.1` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/gfx-rs/wgpu |
| `wgpu-naga-bridge` | `31.0.1` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/gfx-rs/wgpu |
| `wgpu-sync` | `31.0.1` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/gfx-rs/wgpu |
| `wgpu-types` | `31.0.1` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/gfx-rs/wgpu |
| `which` | `8.0.7` | `MIT` | workspace | Harry Fei <tiziyuanfang@gmail.com>, Jacob Kiesel <jake@bitcrafters.co> | https://github.com/harryfei/which-rs.git |
| `widestring` | `1.2.1` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/VoidStarKat/widestring-rs |
| `winapi` | `0.3.9` | `MIT/Apache-2.0` | servo-host, workspace | Peter Atashian <retep998@gmail.com> | https://github.com/retep998/winapi-rs |
| `winapi-i686-pc-windows-gnu` | `0.4.0` | `MIT/Apache-2.0` | servo-host, workspace | Peter Atashian <retep998@gmail.com> | https://github.com/retep998/winapi-rs |
| `winapi-util` | `0.1.11` | `Unlicense OR MIT` | servo-host, workspace | Andrew Gallant <jamslam@gmail.com> | https://github.com/BurntSushi/winapi-util |
| `winapi-x86_64-pc-windows-gnu` | `0.4.0` | `MIT/Apache-2.0` | servo-host, workspace | Peter Atashian <retep998@gmail.com> | https://github.com/retep998/winapi-rs |
| `windows` | `0.57.0` | `MIT OR Apache-2.0` | workspace | Microsoft | https://github.com/microsoft/windows-rs |
| `windows` | `0.61.3` | `MIT OR Apache-2.0` | workspace | Microsoft | https://github.com/microsoft/windows-rs |
| `windows` | `0.62.2` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/microsoft/windows-rs |
| `windows-capture` | `1.5.0` | `MIT` | workspace | NiiightmareXD | https://github.com/NiiightmareXD/windows-capture |
| `windows-collections` | `0.2.0` | `MIT OR Apache-2.0` | workspace | — | https://github.com/microsoft/windows-rs |
| `windows-collections` | `0.3.2` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/microsoft/windows-rs |
| `windows-core` | `0.57.0` | `MIT OR Apache-2.0` | workspace | Microsoft | https://github.com/microsoft/windows-rs |
| `windows-core` | `0.61.2` | `MIT OR Apache-2.0` | workspace | Microsoft | https://github.com/microsoft/windows-rs |
| `windows-core` | `0.62.2` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/microsoft/windows-rs |
| `windows-future` | `0.2.1` | `MIT OR Apache-2.0` | workspace | — | https://github.com/microsoft/windows-rs |
| `windows-future` | `0.3.2` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/microsoft/windows-rs |
| `windows-implement` | `0.57.0` | `MIT OR Apache-2.0` | workspace | Microsoft | https://github.com/microsoft/windows-rs |
| `windows-implement` | `0.60.2` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/microsoft/windows-rs |
| `windows-interface` | `0.57.0` | `MIT OR Apache-2.0` | workspace | Microsoft | https://github.com/microsoft/windows-rs |
| `windows-interface` | `0.59.3` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/microsoft/windows-rs |
| `windows-link` | `0.1.3` | `MIT OR Apache-2.0` | workspace | Microsoft | https://github.com/microsoft/windows-rs |
| `windows-link` | `0.101.0` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/microsoft/windows-rs |
| `windows-link` | `0.2.1` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/microsoft/windows-rs |
| `windows-numerics` | `0.2.0` | `MIT OR Apache-2.0` | workspace | — | https://github.com/microsoft/windows-rs |
| `windows-numerics` | `0.3.1` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/microsoft/windows-rs |
| `windows-registry` | `0.101.0` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/microsoft/windows-rs |
| `windows-registry` | `0.6.1` | `MIT OR Apache-2.0` | workspace | — | https://github.com/microsoft/windows-rs |
| `windows-result` | `0.1.2` | `MIT OR Apache-2.0` | workspace | Microsoft | https://github.com/microsoft/windows-rs |
| `windows-result` | `0.101.0` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/microsoft/windows-rs |
| `windows-result` | `0.3.4` | `MIT OR Apache-2.0` | workspace | Microsoft | https://github.com/microsoft/windows-rs |
| `windows-result` | `0.4.1` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/microsoft/windows-rs |
| `windows-strings` | `0.101.0` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/microsoft/windows-rs |
| `windows-strings` | `0.4.2` | `MIT OR Apache-2.0` | workspace | Microsoft | https://github.com/microsoft/windows-rs |
| `windows-strings` | `0.5.1` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/microsoft/windows-rs |
| `windows-sys` | `0.101.0` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/microsoft/windows-rs |
| `windows-sys` | `0.52.0` | `MIT OR Apache-2.0` | servo-host, workspace | Microsoft | https://github.com/microsoft/windows-rs |
| `windows-sys` | `0.61.2` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/microsoft/windows-rs |
| `windows-targets` | `0.52.6` | `MIT OR Apache-2.0` | servo-host, workspace | Microsoft | https://github.com/microsoft/windows-rs |
| `windows-threading` | `0.1.0` | `MIT OR Apache-2.0` | workspace | Microsoft | https://github.com/microsoft/windows-rs |
| `windows-threading` | `0.2.1` | `MIT OR Apache-2.0` | servo-host, workspace | — | https://github.com/microsoft/windows-rs |
| `windows-version` | `0.1.7` | `MIT OR Apache-2.0` | workspace | — | https://github.com/microsoft/windows-rs |
| `windows_aarch64_gnullvm` | `0.52.6` | `MIT OR Apache-2.0` | servo-host, workspace | Microsoft | https://github.com/microsoft/windows-rs |
| `windows_aarch64_msvc` | `0.52.6` | `MIT OR Apache-2.0` | servo-host, workspace | Microsoft | https://github.com/microsoft/windows-rs |
| `windows_i686_gnu` | `0.52.6` | `MIT OR Apache-2.0` | servo-host, workspace | Microsoft | https://github.com/microsoft/windows-rs |
| `windows_i686_gnullvm` | `0.52.6` | `MIT OR Apache-2.0` | servo-host, workspace | Microsoft | https://github.com/microsoft/windows-rs |
| `windows_i686_msvc` | `0.52.6` | `MIT OR Apache-2.0` | servo-host, workspace | Microsoft | https://github.com/microsoft/windows-rs |
| `windows_x86_64_gnu` | `0.52.6` | `MIT OR Apache-2.0` | servo-host, workspace | Microsoft | https://github.com/microsoft/windows-rs |
| `windows_x86_64_gnullvm` | `0.52.6` | `MIT OR Apache-2.0` | servo-host, workspace | Microsoft | https://github.com/microsoft/windows-rs |
| `windows_x86_64_msvc` | `0.52.6` | `MIT OR Apache-2.0` | servo-host, workspace | Microsoft | https://github.com/microsoft/windows-rs |
| `winnow` | `0.7.15` | `MIT` | servo-host, workspace | — | https://github.com/winnow-rs/winnow |
| `winnow` | `1.0.5` | `MIT` | servo-host, workspace | — | https://github.com/winnow-rs/winnow |
| `winreg` | `0.56.0` | `MIT` | workspace | Igor Shaula <gentoo90@gmail.com> | https://github.com/gentoo90/winreg-rs |
| `wio` | `0.2.2` | `MIT/Apache-2.0` | servo-host, workspace | Peter Atashian <retep998@gmail.com> | https://github.com/retep998/wio-rs |
| `wit-bindgen` | `0.57.1` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | servo-host, workspace | Alex Crichton <alex@alexcrichton.com> | https://github.com/bytecodealliance/wit-bindgen |
| `wit-component` | `0.263.0` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | workspace | Peter Huene <peter@huene.dev> | https://github.com/bytecodealliance/wasm-tools/tree/main/crates/wit-component |
| `wit-parser` | `0.263.0` | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | workspace | Alex Crichton <alex@alexcrichton.com> | https://github.com/bytecodealliance/wasm-tools/tree/main/crates/wit-parser |
| `wl-clipboard-rs` | `0.9.5` | `MIT OR Apache-2.0` | servo-host | Ivan Molodetskikh <yalterz@gmail.com> | https://github.com/YaLTeR/wl-clipboard-rs |
| `wnaf` | `0.14.1` | `Apache-2.0 OR MIT` | servo-host, workspace | RustCrypto Developers | https://github.com/RustCrypto/elliptic-curves |
| `wr_glyph_rasterizer` | `0.70.1` | `MPL-2.0` | servo-host | The Mozilla Project Developers | https://crates.io/crates/wr_glyph_rasterizer |
| `wr_malloc_size_of` | `0.2.2` | `MIT OR Apache-2.0` | servo-host | The Servo Project Developers | https://crates.io/crates/wr_malloc_size_of |
| `write16` | `1.0.0` | `Apache-2.0 OR MIT` | servo-host | — | https://github.com/hsivonen/write16 |
| `writeable` | `0.6.4` | `Unicode-3.0` | servo-host, workspace | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `wtransport` | `0.7.2` | `MIT OR Apache-2.0` | servo-host, workspace | Biagio Festa | https://github.com/BiagioFesta/wtransport |
| `wtransport-proto` | `0.7.2` | `MIT OR Apache-2.0` | servo-host, workspace | Biagio Festa | https://github.com/BiagioFesta/wtransport |
| `wuff` | `0.2.10` | `MIT` | servo-host | Nico Burns <nico@nicoburns.com> | https://github.com/nicoburns/wuff |
| `wuff-capi` | `0.2.0` | `MIT` | servo-host | Nico Burns <nico@nicoburns.com> | https://github.com/nicoburns/wuff |
| `x-wing` | `0.1.1` | `Apache-2.0 OR MIT` | servo-host | — | https://github.com/RustCrypto/KEMs/tree/master/x-wing |
| `x11` | `2.21.0` | `MIT` | workspace | daggerbot <daggerbot@gmail.com>, Erle Pereira <erle@erlepereira.com>, AltF02 <contact@altf2.dev> | https://github.com/AltF02/x11-rs.git |
| `x11-dl` | `2.21.0` | `MIT` | servo-host | daggerbot <daggerbot@gmail.com>, Erle Pereira <erle@erlepereira.com>, AltF02 <contact@altf2.dev> | https://github.com/AltF02/x11-rs.git |
| `x11rb` | `0.13.2` | `MIT OR Apache-2.0` | servo-host | Uli Schlachter <psychon@znc.in>, Eduardo Sánchez Muñoz <eduardosm-dev@e64.io>, notgull <jtnunley01@gmail.com> | https://github.com/psychon/x11rb |
| `x11rb-protocol` | `0.13.2` | `MIT OR Apache-2.0` | servo-host | Uli Schlachter <psychon@znc.in>, Eduardo Sánchez Muñoz <eduardosm-dev@e64.io>, notgull <jtnunley01@gmail.com> | https://github.com/psychon/x11rb |
| `x25519-dalek` | `3.0.0` | `BSD-3-Clause` | servo-host | Isis Lovecruft <isis@patternsinthevoid.net>, DebugSteven <debugsteven@gmail.com>, Henry de Valence <hdevalence@hdevalence.ca> | https://github.com/dalek-cryptography/curve25519-dalek/tree/main/x25519-dalek |
| `x448` | `0.14.0-pre.12` | `Apache-2.0 OR MIT` | servo-host | RustCrypto Developers | https://github.com/RustCrypto/elliptic-curves/tree/master/x448 |
| `x509-parser` | `0.18.1` | `MIT OR Apache-2.0` | servo-host, workspace | Pierre Chifflier <chifflier@wzdftpd.net> | https://github.com/rusticata/x509-parser.git |
| `xattr` | `1.7.0` | `MIT OR Apache-2.0` | servo-host | Steven Allen <steven@stebalien.com> | https://github.com/Stebalien/xattr |
| `xcb` | `1.7.1` | `MIT` | workspace | Remi Thebault <remi.thebault@gmail.com> | https://github.com/rust-x-bindings/rust-xcb |
| `xml` | `1.4.0` | `MIT` | servo-host | Vladimir Matveev <vmatveev@citrine.cc>, Kornel (https://github.com/kornelski) | https://github.com/kornelski/xml-rs |
| `xml-rs` | `0.8.29` | `MIT` | servo-host, workspace | Vladimir Matveev <vmatveev@citrine.cc> | https://github.com/kornelski/xml-rs |
| `xml5ever` | `0.40.0` | `MIT OR Apache-2.0` | servo-host | The xml5ever project developers | https://github.com/servo/html5ever |
| `xmlwriter` | `0.1.0` | `MIT` | servo-host, workspace | Evgeniy Reizner <razrfalcon@gmail.com> | https://github.com/RazrFalcon/xmlwriter |
| `y4m` | `0.8.0` | `MIT` | servo-host, workspace | Kagami Hiiragi <kagami@genshiken.org> | https://github.com/image-rs/y4m.git |
| `yasna` | `0.6.0` | `MIT OR Apache-2.0` | servo-host, workspace | Masaki Hara <ackie.h.gmai@gmail.com> | https://github.com/qnighy/yasna.rs |
| `yazi` | `0.2.2` | `Apache-2.0 OR MIT` | workspace | Chad Brokaw <cbrokaw@gmail.com> | https://github.com/dfrg/yazi |
| `yeslogic-fontconfig-sys` | `6.0.2` | `MIT` | servo-host, workspace | Austin Bonander <austin.bonander@gmail.com>, The Servo Project Developers, YesLogic Pty. Ltd. <info@yeslogic.com> | https://github.com/yeslogic/fontconfig-rs |
| `yoke` | `0.8.4` | `Unicode-3.0` | servo-host, workspace | Manish Goregaokar <manishsmail@gmail.com> | https://github.com/unicode-org/icu4x |
| `yoke-derive` | `0.8.4` | `Unicode-3.0` | servo-host, workspace | Manish Goregaokar <manishsmail@gmail.com> | https://github.com/unicode-org/icu4x |
| `yuv` | `0.8.22` | `BSD-3-Clause OR Apache-2.0` | servo-host | Radzivon Bartoshyk | https://github.com/awxkee/yuvutils-rs |
| `zbus` | `5.19.0` | `MIT` | servo-host | Zeeshan Ali Khan <zeeshanak@gnome.org> | https://github.com/z-galaxy/zbus/ |
| `zbus` | `6.6.0` | `MIT` | workspace | Zeeshan Ali Khan <zeeshanak@gnome.org> | https://github.com/z-galaxy/zbus/ |
| `zbus_macros` | `5.19.0` | `MIT` | servo-host | Marc-André Lureau <marcandre.lureau@redhat.com>, Zeeshan Ali Khan <zeeshanak@gnome.org> | https://github.com/z-galaxy/zbus/ |
| `zbus_macros` | `6.6.0` | `MIT` | workspace | Marc-André Lureau <marcandre.lureau@redhat.com>, Zeeshan Ali Khan <zeeshanak@gnome.org> | https://github.com/z-galaxy/zbus/ |
| `zbus_names` | `4.3.5` | `MIT` | servo-host | Zeeshan Ali Khan <zeeshanak@gnome.org> | https://github.com/z-galaxy/zbus/ |
| `zbus_utils` | `6.2.0` | `MIT` | workspace | Zeeshan Ali Khan <zeeshanak@gnome.org>, turbocooler <turbocooler@cocaine.ninja> | https://github.com/z-galaxy/zbus/ |
| `zcheapstr` | `1.4.0` | `MIT` | servo-host, workspace | Zeeshan Ali Khan <zeeshanak@gnome.org> | https://github.com/z-galaxy/zcheapstr/ |
| `zed-font-kit` | `0.3.0` | `MIT OR Apache-2.0` | workspace | Patrick Walton <pcwalton@mimiga.net> | https://github.com/servo/font-kit |
| `zed-scap` | `0.3.0` | `MIT` | workspace | Siddharth <siddharth99c@gmail.com>, Pranav <pranav2000joglekar@gmail.com> | https://github.com/helmerapp/scap |
| `zeitstempel` | `0.2.2` | `MPL-2.0` | servo-host | Jan-Erik Rediger <jrediger@mozilla.com> | https://github.com/badboy/zeitstempel |
| `zeno` | `0.3.3` | `Apache-2.0 OR MIT` | workspace | Chad Brokaw <cbrokaw@gmail.com> | https://github.com/dfrg/zeno |
| `zerocopy` | `0.8.66` | `BSD-2-Clause OR Apache-2.0 OR MIT` | servo-host, workspace | — | https://github.com/google/zerocopy |
| `zerocopy-derive` | `0.8.66` | `BSD-2-Clause OR Apache-2.0 OR MIT` | servo-host, workspace | — | https://github.com/google/zerocopy |
| `zerofrom` | `0.1.8` | `Unicode-3.0` | servo-host, workspace | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `zerofrom-derive` | `0.1.8` | `Unicode-3.0` | servo-host, workspace | Manish Goregaokar <manishsmail@gmail.com> | https://github.com/unicode-org/icu4x |
| `zeroize` | `1.9.2` | `Apache-2.0 OR MIT` | servo-host, workspace | The RustCrypto Project Developers | https://github.com/RustCrypto/utils |
| `zeroize_derive` | `1.5.0` | `Apache-2.0 OR MIT` | servo-host, workspace | The RustCrypto Project Developers | https://github.com/RustCrypto/utils |
| `zerotrie` | `0.2.5` | `Unicode-3.0` | servo-host, workspace | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `zerovec` | `0.11.9` | `Unicode-3.0` | servo-host, workspace | The ICU4X Project Developers | https://github.com/unicode-org/icu4x |
| `zerovec-derive` | `0.11.7` | `Unicode-3.0` | servo-host, workspace | Manish Goregaokar <manishsmail@gmail.com> | https://github.com/unicode-org/icu4x |
| `zgvariant` | `2.0.0` | `MIT` | workspace | Zeeshan Ali Khan <zeeshanak@gnome.org> | https://github.com/z-galaxy/zgvariant/ |
| `zgvariant_derive` | `2.0.0` | `MIT` | workspace | Zeeshan Ali Khan <zeeshanak@gnome.org> | https://github.com/z-galaxy/zgvariant/ |
| `zlib-rs` | `0.6.9` | `Zlib` | servo-host, workspace | — | https://github.com/trifectatechfoundation/zlib-rs |
| `zmij` | `1.0.23` | `MIT` | servo-host, workspace | David Tolnay <dtolnay@gmail.com> | https://github.com/dtolnay/zmij |
| `zmij_ecma` | `1.0.23` | `MIT` | workspace | David Tolnay <dtolnay@gmail.com>, magic-akari <akari.ccino@gmail.com> | https://github.com/magic-akari/zmij_ecma |
| `zocket` | `0.2.1` | `MIT` | workspace | Zeeshan Ali Khan <zeenix@gmail.com> | https://github.com/z-galaxy/zocket |
| `zruntime` | `0.2.5` | `MIT` | workspace | Zeeshan Ali Khan <zeeshanak@gnome.org> | https://github.com/z-galaxy/zruntime |
| `zstd` | `0.14.5` | `BSD-3-Clause` | servo-host | Alexandre Bury <alexandre.bury@gmail.com> | https://github.com/gyscos/zstd-rs |
| `zstd-safe` | `8.4.0` | `BSD-3-Clause` | servo-host | Alexandre Bury <alexandre.bury@gmail.com> | https://github.com/gyscos/zstd-rs |
| `zstd-sys` | `2.2.0+zstd.1.6.0` | `BSD-3-Clause AND BSD-2-Clause` | servo-host | Alexandre Bury <alexandre.bury@gmail.com> | https://github.com/gyscos/zstd-rs |
| `zune-core` | `0.5.4` | `MIT OR Apache-2.0 OR Zlib` | servo-host, workspace | — | https://github.com/etemesi254/zune-image |
| `zune-inflate` | `0.2.54` | `MIT OR Apache-2.0 OR Zlib` | servo-host, workspace | — | https://github.com/etemesi254/zune-image/tree/main/zune-inflate |
| `zune-jpeg` | `0.5.15` | `MIT OR Apache-2.0 OR Zlib` | servo-host, workspace | caleb <etemesicaleb@gmail.com> | https://github.com/etemesi254/zune-image/tree/dev/crates/zune-jpeg |
| `zvariant` | `5.15.1` | `MIT` | servo-host | Zeeshan Ali Khan <zeeshanak@gnome.org> | https://github.com/z-galaxy/zbus/ |
| `zvariant_derive` | `5.15.1` | `MIT` | servo-host | Zeeshan Ali Khan <zeeshanak@gnome.org> | https://github.com/z-galaxy/zbus/ |
| `zvariant_utils` | `4.2.0` | `MIT` | servo-host | Zeeshan Ali Khan <zeeshanak@gnome.org>, turbocooler <turbocooler@cocaine.ninja> | https://github.com/z-galaxy/zbus/ |
