{
  description = "Profile C+ Rust Browser — Servo-first, GPUI shell, privacy-native";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    fenix = {
      url = "github:nix-community/fenix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = { self, nixpkgs, fenix }:
    let
      systems = [ "aarch64-darwin" "x86_64-darwin" "x86_64-linux" "aarch64-linux" ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f system nixpkgs.legacyPackages.${system});
    in
    {
      devShells = forAllSystems (system: pkgs:
        let
          isDarwin = pkgs.stdenv.hostPlatform.isDarwin;
          isLinux = pkgs.stdenv.hostPlatform.isLinux;

          rustToolchain = fenix.packages.${system}.stable.withComponents [
            "clippy"
            "rustc"
            "rustfmt"
          ];

          commonPackages = with pkgs; [
            rustToolchain
            cargo
            pkg-config
            cmake
            llvmPackages.libclang
          ];

          linuxPackages = with pkgs; [
            wayland
            libxkbcommon
            vulkan-loader
            fontconfig
            freetype
            libxcb
            openssl
            # Provides libudev.pc, required by the `authenticator` (WebAuthn/FIDO2 HID) crate on Linux.
            systemd
          ];

          gstreamerPackages = (with pkgs.gst_all_1; [
            gstreamer
            gst-plugins-base
            gst-plugins-good
            gst-plugins-bad
            gst-plugins-ugly
            gst-libav
          ]) ++ [
            pkgs.libnice
            pkgs.dav1d
          ];

          gstreamerPluginPath = pkgs.lib.makeSearchPath "lib/gstreamer-1.0" (
            map pkgs.lib.getLib gstreamerPackages
          );

          darwinShellHook = ''
            # Preserve Xcode's Metal compiler (xcrun metal / metallib) required by gpui_platform_apple
            if [ -d "/Applications/Xcode.app/Contents/Developer" ]; then
              export DEVELOPER_DIR="/Applications/Xcode.app/Contents/Developer"
              export SDKROOT="$(/usr/bin/xcrun --sdk macosx --show-sdk-path 2>/dev/null || true)"
            fi
            export PATH="/usr/bin:$PATH"
            export LIBCLANG_PATH="${pkgs.llvmPackages.libclang.lib}/lib"
            export CARGO_HTTP_MULTIPLEXING=false
            export GST_PLUGIN_SYSTEM_PATH_1_0="${gstreamerPluginPath}"
          '';

          linuxShellHook = ''
            export LIBCLANG_PATH="${pkgs.llvmPackages.libclang.lib}/lib"
            export LD_LIBRARY_PATH="${pkgs.lib.makeLibraryPath (linuxPackages ++ gstreamerPackages)}:$LD_LIBRARY_PATH"
            export GST_PLUGIN_SYSTEM_PATH_1_0="${gstreamerPluginPath}"
          '';
        in
        {
          default = pkgs.mkShell {
            name = "rust-browser-dev";
            packages = commonPackages
              ++ gstreamerPackages
              ++ pkgs.lib.optionals isLinux linuxPackages;
            shellHook = if isDarwin then darwinShellHook else linuxShellHook;
          };

          servo-media = pkgs.mkShell {
            name = "rust-browser-servo-media";
            packages = commonPackages
              ++ gstreamerPackages
              ++ pkgs.lib.optionals isLinux linuxPackages;
            shellHook = if isDarwin then darwinShellHook else linuxShellHook;
          };
        });
    };
}
