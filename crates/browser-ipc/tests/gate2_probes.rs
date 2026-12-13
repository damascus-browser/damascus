#[cfg(target_os = "macos")]
mod macos_probes {
    use browser_core::{CompositingPath, RenderedFrameMeta, RgbaColor, TabId};
    use browser_ipc::mach_surface::{
        MachSurfaceReceiver, MachSurfaceSender, PIXEL_FORMAT_32BGRA, SharedIosurface,
    };
    use browser_ipc::sandbox::{SandboxConfig, apply_renderer_sandbox};
    use std::fs::{self, File};
    use std::io::ErrorKind;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::Duration;
    use uuid::Uuid;

    #[test]
    fn shared_iosurface_zero_and_extreme_sizes_do_not_panic_or_overflow() {
        // 0x0 clamps safely to 1x1.
        let s0 = SharedIosurface::new_bgra(0, 0).expect("0x0 clamps to 1x1");
        assert_eq!(s0.width(), 1);
        assert_eq!(s0.height(), 1);
        assert_eq!(s0.pixel_format(), PIXEL_FORMAT_32BGRA);
        assert!(!s0.is_in_use());

        // Extreme dimensions must either return Err cleanly or preserve sane non-wrapped dimensions (never panic/overflow).
        assert!(SharedIosurface::new_bgra(u32::MAX, u32::MAX).is_err());
        assert!(SharedIosurface::new_bgra(1_000_000, 1_000_000).is_err());
        if let Ok(s_wide) = SharedIosurface::new_bgra(u32::MAX, 1) {
            eprintln!(
                "PROBE SharedIosurface::new_bgra(u32::MAX, 1) -> width={}, height={}, bytes_per_row={}",
                s_wide.width(),
                s_wide.height(),
                s_wide.bytes_per_row()
            );
            assert_eq!(s_wide.width(), u32::MAX as usize);
        }
    }

    #[test]
    fn shared_iosurface_is_in_use_and_locks_under_multithreaded_contention() {
        let receiver = MachSurfaceReceiver::bind().expect("bind receiver");
        let sender = MachSurfaceSender::connect(receiver.service_name()).expect("connect sender");
        let surface = SharedIosurface::new_bgra(128, 64).expect("create 128x64 IOSurface");

        let stop = Arc::new(AtomicBool::new(false));
        let mut threads = Vec::new();

        // 4 threads hammer `is_in_use()` + `with_locked_pixels`
        for _ in 0..4 {
            let s = surface.clone();
            let flag = Arc::clone(&stop);
            threads.push(thread::spawn(move || {
                while !flag.load(Ordering::Acquire) {
                    let _ = s.is_in_use();
                    s.with_locked_pixels(|px, _| {
                        assert_eq!(px.len() % 16, 0);
                    })
                    .expect("ro lock under contention");
                }
            }));
        }

        // 2 threads hammer `with_locked_pixels_mut`
        for tid in 0..2u8 {
            let s = surface.clone();
            let flag = Arc::clone(&stop);
            threads.push(thread::spawn(move || {
                while !flag.load(Ordering::Acquire) {
                    s.with_locked_pixels_mut(|px, _| {
                        px[0] = tid;
                        px[3] = 0xFF;
                    })
                    .expect("rw lock under contention");
                }
            }));
        }

        // 1 thread toggles `increment_use_count` / `decrement_use_count`
        {
            let s = surface.clone();
            let flag = Arc::clone(&stop);
            threads.push(thread::spawn(move || {
                while !flag.load(Ordering::Acquire) {
                    s.as_ref_cf().increment_use_count();
                    assert!(s.is_in_use());
                    s.as_ref_cf().decrement_use_count();
                }
            }));
        }

        // Main thread sends frames over Mach port concurrently
        for i in 0..20u64 {
            let meta = RenderedFrameMeta {
                tab_id: TabId::new(),
                frame_id: i,
                physical_width: 128,
                physical_height: 64,
                scale_factor: 2.0,
                background: RgbaColor::DARK_BG,
                y_flipped: false,
                compositing_path: CompositingPath::MacOsIosurfaceZeroCopy,
            };
            sender.send_surface(meta, &surface).expect("send frame");
            let rec = receiver
                .recv_timeout(Some(Duration::from_secs(2)))
                .expect("recv")
                .expect("frame");
            assert_eq!(rec.meta.frame_id, i);
        }

        stop.store(true, Ordering::Release);
        for t in threads {
            t.join().expect("contention thread clean exit");
        }
        // After use counts balanced, surface is no longer in use.
        assert!(!surface.is_in_use());
    }

    #[test]
    fn sandbox_rejects_symlink_pointing_to_sbpl_injection_target() {
        let base = std::env::temp_dir().join(format!("rb-symlink-probe-{}", Uuid::new_v4()));
        fs::create_dir_all(&base).unwrap();
        let bad_target = base.join("bad\"(dir)");
        fs::create_dir_all(&bad_target).unwrap();
        let link_path = base.join("clean_link");
        std::os::unix::fs::symlink(&bad_target, &link_path).unwrap();

        let cfg = SandboxConfig {
            container_dir: Some(link_path.clone()),
            proxy_port: None,
            devtools_port: None,
            extra_read_paths: Vec::new(),
        };
        let err = apply_renderer_sandbox(&cfg).expect_err("symlink to bad SBPL target must fail");
        assert!(
            err.to_string().contains("forbidden character"),
            "unexpected error: {err:#}"
        );

        let extra_cfg = SandboxConfig {
            container_dir: None,
            proxy_port: None,
            devtools_port: None,
            extra_read_paths: vec![link_path],
        };
        let err2 = apply_renderer_sandbox(&extra_cfg)
            .expect_err("extra_read_paths symlink to bad SBPL target must fail");
        assert!(
            err2.to_string().contains("forbidden character"),
            "unexpected error: {err2:#}"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn seatbelt_allows_only_configured_proxy_port_and_blocks_other_localhost_and_home_files() {
        // Run actual `sandbox_init` enforcement inside an isolated child invocation of this test
        // binary so we never irreversibly sandbox the test runner process.
        if let Ok(ports) = std::env::var("RB_GATE2_SANDBOX_CHILD_PORTS") {
            let mut it = ports.split(':');
            let allowed_port: u16 = it.next().unwrap().parse().unwrap();
            let forbidden_port: u16 = it.next().unwrap().parse().unwrap();
            let home_canary_path = PathBuf::from(std::env::var("RB_GATE2_HOME_CANARY").unwrap());
            let container_dir = PathBuf::from(std::env::var("RB_GATE2_CONTAINER_DIR").unwrap());

            let cfg = SandboxConfig {
                container_dir: Some(container_dir.clone()),
                proxy_port: Some(allowed_port),
                devtools_port: None,
                extra_read_paths: Vec::new(),
            };
            apply_renderer_sandbox(&cfg).expect("apply_renderer_sandbox in child");

            // 1. Allowed proxy port on 127.0.0.1 succeeds.
            let allowed_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), allowed_port);
            TcpStream::connect_timeout(&allowed_addr, Duration::from_secs(2))
                .expect("sandbox must allow configured proxy_port");

            // 2. Different localhost port MUST be blocked with EPERM/EACCES.
            let forbidden_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), forbidden_port);
            let err_other_port = TcpStream::connect_timeout(&forbidden_addr, Duration::from_secs(2))
                .expect_err("sandbox must block arbitrary localhost ports != proxy_port");
            assert!(
                err_other_port.kind() == ErrorKind::PermissionDenied
                    || matches!(err_other_port.raw_os_error(), Some(libc::EPERM | libc::EACCES)),
                "expected EPERM/EACCES on non-proxy localhost port, got {err_other_port:?}"
            );

            // 3. External 1.1.1.1:443 blocked.
            let ext_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443);
            let err_ext = TcpStream::connect_timeout(&ext_addr, Duration::from_secs(2))
                .expect_err("sandbox must block 1.1.1.1:443");
            assert!(
                err_ext.kind() == ErrorKind::PermissionDenied
                    || matches!(err_ext.raw_os_error(), Some(libc::EPERM | libc::EACCES)),
                "expected EPERM/EACCES on 1.1.1.1:443, got {err_ext:?}"
            );

            // 4. Arbitrary file in $HOME MUST be blocked.
            let err_home = File::open(&home_canary_path)
                .expect_err("sandbox must block reading arbitrary files in $HOME");
            assert!(
                err_home.kind() == ErrorKind::PermissionDenied
                    || matches!(err_home.raw_os_error(), Some(libc::EPERM | libc::EACCES)),
                "expected EPERM/EACCES reading $HOME file, got {err_home:?}"
            );

            // 5. /etc/passwd MUST be blocked.
            let err_passwd = File::open("/etc/passwd").expect_err("sandbox must block /etc/passwd");
            assert!(
                err_passwd.kind() == ErrorKind::PermissionDenied
                    || matches!(err_passwd.raw_os_error(), Some(libc::EPERM | libc::EACCES)),
                "expected EPERM/EACCES reading /etc/passwd, got {err_passwd:?}"
            );

            // 6. Writing inside container_dir succeeds, while writing outside fails.
            let inside = container_dir.join("ok.txt");
            fs::write(&inside, b"ok").expect("write inside container_dir");
            assert_eq!(fs::read(&inside).unwrap(), b"ok");

            let outside = PathBuf::from(format!("/tmp/rb-outside-{}", std::process::id()));
            let err_write = fs::write(&outside, b"no").expect_err("write outside container_dir");
            assert!(
                err_write.kind() == ErrorKind::PermissionDenied
                    || matches!(err_write.raw_os_error(), Some(libc::EPERM | libc::EACCES)),
                "expected EPERM/EACCES writing outside container_dir, got {err_write:?}"
            );
            return;
        }

        let allowed_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let forbidden_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let allowed_port = allowed_listener.local_addr().unwrap().port();
        let forbidden_port = forbidden_listener.local_addr().unwrap().port();

        let home_dir = std::env::var_os("HOME")
            .filter(|h| !h.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let home_canary = home_dir.join(format!(".rb-gate2-read-canary-{}", Uuid::new_v4()));
        fs::write(&home_canary, b"secret-home-data").unwrap();

        let container_dir =
            std::env::temp_dir().join(format!("rb-gate2-container-{}", Uuid::new_v4()));
        fs::create_dir_all(&container_dir).unwrap();

        let exe = std::env::current_exe().unwrap();
        let out = Command::new(exe)
            .args([
                "--exact",
                "macos_probes::seatbelt_allows_only_configured_proxy_port_and_blocks_other_localhost_and_home_files",
                "--nocapture",
            ])
            .env(
                "RB_GATE2_SANDBOX_CHILD_PORTS",
                format!("{allowed_port}:{forbidden_port}"),
            )
            .env("RB_GATE2_HOME_CANARY", &home_canary)
            .env("RB_GATE2_CONTAINER_DIR", &container_dir)
            .output()
            .expect("spawn sandbox child test");

        let _ = fs::remove_file(&home_canary);
        let _ = fs::remove_dir_all(&container_dir);
        drop(allowed_listener);
        drop(forbidden_listener);

        assert!(
            out.status.success(),
            "sandbox child probe failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
