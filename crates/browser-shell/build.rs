//! Captures build-time GStreamer plugin/scanner paths (e.g. Nix devShell) so launching
//! `RustinetExplorer.app` outside `nix develop` (or under `env -i`) still discovers codecs
//! cleanly after checking `<app>/Contents/PlugIns/gstreamer-1.0`.

use std::path::Path;

fn main() {
    println!("cargo:rerun-if-env-changed=GST_PLUGIN_SYSTEM_PATH_1_0");
    println!("cargo:rerun-if-env-changed=GST_PLUGIN_SCANNER_1_0");

    if let Ok(path) = std::env::var("GST_PLUGIN_SYSTEM_PATH_1_0") {
        let trimmed = path.trim();
        if !trimmed.is_empty() {
            println!("cargo:rustc-env=BUILD_GST_PLUGIN_PATH={trimmed}");
            if std::env::var("GST_PLUGIN_SCANNER_1_0").is_err() {
                for dir in trimmed.split(':') {
                    // Nix layout: `<prefix>/lib/gstreamer-1.0` -> `<prefix>/libexec/gstreamer-1.0/gst-plugin-scanner`
                    if let Some(prefix) = Path::new(dir).parent().and_then(Path::parent) {
                        let scanner = prefix.join("libexec/gstreamer-1.0/gst-plugin-scanner");
                        if scanner.is_file() {
                            println!("cargo:rustc-env=BUILD_GST_PLUGIN_SCANNER={}", scanner.display());
                            break;
                        }
                    }
                }
            }
        }
    }

    if let Ok(scanner) = std::env::var("GST_PLUGIN_SCANNER_1_0") {
        let trimmed = scanner.trim();
        if !trimmed.is_empty() {
            println!("cargo:rustc-env=BUILD_GST_PLUGIN_SCANNER={trimmed}");
        }
    }
}
