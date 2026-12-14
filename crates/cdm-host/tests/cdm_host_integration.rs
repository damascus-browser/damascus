//! End-to-end integration tests for `cdm-host` (ClearKey CENC AES-128-CTR, JWK validation,
//! Widevine `CDM_10/11` fail-closed loader, hardened `0700`/`0600` Unix-socket IPC daemon with
//! peer-UID check, malformed-frame survival, per-client session isolation, authenticated shutdown,
//! honest `network_isolated` telemetry, and live zero-network sandbox enforcement).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64_STD;
use cdm_host::{
    CLEARKEY_KEY_SYSTEM, CdmError, CdmIpcClient, CdmIpcServer, CdmRequest, CdmResponse, CdmService,
    ClearKeyCdm, InitDataType, KeyStatus, SessionType, SubsampleEntry, WIDEVINE_CDM_FILENAME,
    WIDEVINE_KEY_SYSTEM, build_cdm_sandbox_config, build_clearkey_cenc_pssh, encode_b64url,
    key_id_to_hex, parse_init_data, probe_installed_widevine, validate_module_path,
};
use std::path::PathBuf;
use std::process::Command;
use tokio::io::AsyncWriteExt;
use tokio::net::UnixStream;

/// NIST SP 800-38A Appendix F.5.1 AES-128-CTR known-answer test vector.
const NIST_KEY: [u8; 16] = [
    0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c,
];
const NIST_IV_16: [u8; 16] = [
    0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff,
];
const NIST_PLAINTEXT: [u8; 64] = [
    0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
    0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51,
    0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11, 0xe5, 0xfb, 0xc1, 0x19, 0x1a, 0x0a, 0x52, 0xef,
    0xf6, 0x9f, 0x24, 0x45, 0xdf, 0x4f, 0x9b, 0x17, 0xad, 0x2b, 0x41, 0x7b, 0xe6, 0x6c, 0x37, 0x10,
];
const NIST_CIPHERTEXT: [u8; 64] = [
    0x87, 0x4d, 0x61, 0x91, 0xb6, 0x20, 0xe3, 0x26, 0x1b, 0xef, 0x68, 0x64, 0x99, 0x0d, 0xb6, 0xce,
    0x98, 0x06, 0xf6, 0x6b, 0x79, 0x70, 0xfd, 0xff, 0x86, 0x17, 0x18, 0x7b, 0xb9, 0xff, 0xfd, 0xff,
    0x5a, 0xe4, 0xdf, 0x3e, 0xdb, 0xd5, 0xd3, 0x5e, 0x5b, 0x4f, 0x09, 0x02, 0x0d, 0xb0, 0x3e, 0xab,
    0x1e, 0x03, 0x1d, 0xda, 0x2f, 0xbe, 0x03, 0xd1, 0x79, 0x21, 0x70, 0xa0, 0xf3, 0x00, 0x9c, 0xee,
];

fn make_private_socket_path(tmp: &tempfile::TempDir, name: &str) -> PathBuf {
    let dir = tmp.path().join("sockdir");
    std::fs::create_dir(&dir).expect("create sockdir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    dir.join(name)
}

#[test]
fn clearkey_end_to_end_cenc_aes128_ctr_decryption_nist_kat() {
    let mut cdm = ClearKeyCdm::new();
    let kid: [u8; 16] = [
        0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0,
        0x01,
    ];
    let pssh = build_clearkey_cenc_pssh(&[kid]);

    let created = cdm
        .create_session(SessionType::Temporary, InitDataType::Cenc, &pssh)
        .expect("create cenc ClearKey session");
    assert_eq!(created.key_ids, vec![kid]);

    let req_json: serde_json::Value =
        serde_json::from_slice(&created.license_request_json).expect("valid license JSON");
    assert_eq!(req_json["type"], "temporary");
    assert_eq!(req_json["kids"][0], encode_b64url(&kid));

    assert_eq!(
        cdm.key_statuses(&created.session_id).unwrap(),
        vec![(kid, KeyStatus::StatusPending)]
    );
    assert!(matches!(
        cdm.decrypt_sample(&created.session_id, &kid, &NIST_IV_16, &NIST_CIPHERTEXT, &[]),
        Err(CdmError::KeyNotFound { .. })
    ));

    let jwk = serde_json::json!({
        "keys": [{
            "kty": "oct",
            "kid": encode_b64url(&kid),
            "k": encode_b64url(&NIST_KEY),
        }],
        "type": "temporary"
    });
    let statuses = cdm
        .update_session(&created.session_id, jwk.to_string().as_bytes())
        .expect("update session with JWK");
    assert_eq!(statuses, vec![(kid, KeyStatus::Usable)]);

    let plaintext = cdm
        .decrypt_sample(&created.session_id, &kid, &NIST_IV_16, &NIST_CIPHERTEXT, &[])
        .expect("decrypt NIST AES-128-CTR vector");
    assert_eq!(plaintext.as_slice(), &NIST_PLAINTEXT);

    cdm.close_session(&created.session_id).expect("close");
    assert_eq!(
        cdm.key_statuses(&created.session_id).unwrap(),
        vec![(kid, KeyStatus::Released)]
    );
    assert!(matches!(
        cdm.decrypt_sample(&created.session_id, &kid, &NIST_IV_16, &NIST_CIPHERTEXT, &[]),
        Err(CdmError::SessionClosed(_))
    ));
}

#[test]
fn clearkey_rejects_malformed_jwk_initdata_iv_and_subsamples() {
    let mut cdm = ClearKeyCdm::new();
    let kid = [0x42u8; 16];

    assert!(parse_init_data(InitDataType::Cenc, b"not-a-pssh").is_err());
    assert!(parse_init_data(InitDataType::KeyIds, br#"{"kids":[]}"#).is_err());
    assert!(parse_init_data(InitDataType::Webm, &[0u8; 15]).is_err());

    let session = cdm
        .create_session(SessionType::Temporary, InitDataType::Webm, &kid)
        .expect("webm session");

    for bad_jwk in [
        b"".as_slice(),
        b"{not json",
        br#"{"keys":[]}"#,
        br#"{"keys":[{"kty":"EC","kid":"QkJCQkJCQkJCQkJCQkJCQg","k":"QkJCQkJCQkJCQkJCQkJCQg"}]}"#,
        br#"{"keys":[{"kty":"oct","kid":"short","k":"QkJCQkJCQkJCQkJCQkJCQg"}]}"#,
        br#"{"keys":[{"kty":"oct","kid":"QkJCQkJCQkJCQkJCQkJCQg==","k":"QkJCQkJCQkJCQkJCQkJCQg"}]}"#,
    ] {
        assert!(
            matches!(
                cdm.update_session(&session.session_id, bad_jwk),
                Err(CdmError::InvalidJwk(_))
            ),
            "expected InvalidJwk for {:?}",
            String::from_utf8_lossy(bad_jwk)
        );
    }

    let good_jwk = serde_json::json!({
        "keys": [{
            "kty": "oct",
            "kid": encode_b64url(&kid),
            "k": encode_b64url(&NIST_KEY),
        }]
    });
    cdm.update_session(&session.session_id, good_jwk.to_string().as_bytes())
        .expect("valid JWK");

    assert!(matches!(
        cdm.decrypt_sample(&session.session_id, &kid, &[0u8; 12], &[1, 2, 3, 4], &[]),
        Err(CdmError::InvalidIvLength { actual: 12, .. })
    ));

    let bad_subs = vec![SubsampleEntry {
        clear_bytes: 2,
        cipher_bytes: 10,
    }];
    assert!(matches!(
        cdm.decrypt_sample(&session.session_id, &kid, &[0u8; 8], &[1, 2, 3, 4], &bad_subs),
        Err(CdmError::InvalidSubsampleLayout(_))
    ));
}

#[test]
fn widevine_loader_fails_closed_when_missing_or_unsafe() {
    let absent = vec![PathBuf::from("/nonexistent/damascus/widevine/libwidevinecdm.dylib")];
    let err = probe_installed_widevine(&absent).expect_err("absent Widevine must fail closed");
    assert!(matches!(err, CdmError::ModuleNotInstalled { .. }));

    assert!(matches!(
        validate_module_path(&PathBuf::from("relative/libwidevinecdm.dylib"), true),
        Err(CdmError::UnsafeModulePath { .. })
    ));
    assert!(matches!(
        validate_module_path(&PathBuf::from("/tmp/not_widevine.dylib"), true),
        Err(CdmError::UnsafeModulePath { .. })
    ));

    let mut svc = CdmService::new(absent, false);
    let (caps, shutdown) = svc.handle_request(CdmRequest::QueryCapabilities);
    assert!(!shutdown);
    match caps {
        CdmResponse::Capabilities {
            key_systems,
            sandbox_enforced,
            network_isolated,
        } => {
            assert!(!sandbox_enforced);
            assert!(!network_isolated);
            let ck = key_systems
                .iter()
                .find(|k| k.key_system == CLEARKEY_KEY_SYSTEM)
                .expect("ClearKey capability");
            assert!(ck.installed);

            let wv = key_systems
                .iter()
                .find(|k| k.key_system == WIDEVINE_KEY_SYSTEM)
                .expect("Widevine capability");
            assert!(!wv.installed);
            assert_eq!(wv.status_code.as_deref(), Some("MODULE_NOT_INSTALLED"));
        }
        other => panic!("unexpected capabilities response: {other:?}"),
    }

    let (wv_resp, _) = svc.handle_request(CdmRequest::CreateSession {
        key_system: WIDEVINE_KEY_SYSTEM.to_owned(),
        session_type: SessionType::Temporary,
        init_data_type: InitDataType::Cenc,
        init_data_b64: B64_STD.encode(b"dummy"),
    });
    match wv_resp {
        CdmResponse::Error { code, .. } => assert_eq!(code, "MODULE_NOT_INSTALLED"),
        other => panic!("expected MODULE_NOT_INSTALLED, got {other:?}"),
    }

    let tmp = tempfile::tempdir().expect("tempdir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let private_dir = tmp.path().join("cdm");
        std::fs::create_dir(&private_dir).unwrap();
        std::fs::set_permissions(&private_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let fake_lib = private_dir.join(WIDEVINE_CDM_FILENAME);
        std::fs::write(&fake_lib, b"not-a-valid-macho-or-elf-library").unwrap();
        std::fs::set_permissions(&fake_lib, std::fs::Permissions::from_mode(0o600)).unwrap();

        let load_err = probe_installed_widevine(&[fake_lib]).expect_err("corrupt dylib must fail");
        assert!(matches!(load_err, CdmError::ModuleLoadFailed { .. }));
    }
}

#[test]
fn capabilities_network_isolated_tracks_actual_sandbox_state() {
    let mut unsandboxed = CdmService::new(vec![], false);
    let (resp_off, _) = unsandboxed.handle_request(CdmRequest::QueryCapabilities);
    assert!(matches!(
        resp_off,
        CdmResponse::Capabilities {
            sandbox_enforced: false,
            network_isolated: false,
            ..
        }
    ));

    let mut sandboxed = CdmService::new(vec![], true);
    let (resp_on, _) = sandboxed.handle_request(CdmRequest::QueryCapabilities);
    assert!(matches!(
        resp_on,
        CdmResponse::Capabilities {
            sandbox_enforced: true,
            network_isolated: true,
            ..
        }
    ));
}

#[cfg(unix)]
#[tokio::test]
async fn ipc_rejects_loose_parent_dir_without_mutating_mode() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().expect("tempdir");
    let loose_dir = tmp.path().join("loose");
    std::fs::create_dir(&loose_dir).unwrap();
    std::fs::set_permissions(&loose_dir, std::fs::Permissions::from_mode(0o755)).unwrap();

    let sock_path = loose_dir.join("cdm-host.sock");
    let err = CdmIpcServer::bind(&sock_path, CdmService::new(vec![], false))
        .err()
        .expect("bind in 0755 dir must fail closed");
    assert!(matches!(err, CdmError::Ipc(_)));

    // Verify bind did NOT mutate the pre-existing directory's permissions!
    let mode_after = std::fs::metadata(&loose_dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode_after, 0o755, "bind must never chmod pre-existing dirs");

    // Also verify bind refuses to unlink a non-socket regular file in a 0700 dir.
    let private_sock = make_private_socket_path(&tmp, "regular-file");
    std::fs::write(&private_sock, b"do-not-delete").unwrap();
    let err = CdmIpcServer::bind(&private_sock, CdmService::new(vec![], false))
        .err()
        .expect("bind must refuse to unlink a non-socket file");
    assert!(matches!(err, CdmError::Ipc(_)));
    assert!(private_sock.exists(), "regular file must remain intact");
}

#[tokio::test]
async fn ipc_daemon_0600_socket_full_clearkey_roundtrip() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let sock_path = make_private_socket_path(&tmp, "cdm-host.sock");

    let svc = CdmService::new(vec![], false);
    let server = CdmIpcServer::bind(&sock_path, svc).expect("bind CdmIpcServer");
    let token = server.shutdown_token().to_owned();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "CDM Unix socket must enforce 0600 permissions");
    }

    let server_task = tokio::spawn(async move { server.run_until_shutdown().await });

    let mut client = CdmIpcClient::connect(&sock_path)
        .await
        .expect("connect CdmIpcClient");

    // 1. QueryCapabilities (unsandboxed in-process test -> network_isolated == false)
    let caps = client.query_capabilities().await.expect("query caps");
    assert!(matches!(
        caps,
        CdmResponse::Capabilities {
            sandbox_enforced: false,
            network_isolated: false,
            ..
        }
    ));

    // 2. CreateSession with W3C keyids initData
    let kid = [0x99u8; 16];
    let keyids_json = serde_json::json!({ "kids": [encode_b64url(&kid)] }).to_string();
    let created = client
        .call(&CdmRequest::CreateSession {
            key_system: CLEARKEY_KEY_SYSTEM.to_owned(),
            session_type: SessionType::Temporary,
            init_data_type: InitDataType::KeyIds,
            init_data_b64: B64_STD.encode(keyids_json.as_bytes()),
        })
        .await
        .expect("create session");

    let session_id = match created {
        CdmResponse::SessionCreated {
            session_id,
            license_request_b64,
            key_ids_hex,
        } => {
            assert_eq!(key_ids_hex, vec![key_id_to_hex(&kid)]);
            let req_bytes = B64_STD.decode(&license_request_b64).expect("decode b64");
            let req_val: serde_json::Value = serde_json::from_slice(&req_bytes).unwrap();
            assert_eq!(req_val["kids"][0], encode_b64url(&kid));
            session_id
        }
        other => panic!("expected SessionCreated, got {other:?}"),
    };

    // 3. UpdateSession with NIST key JWK
    let jwk = serde_json::json!({
        "keys": [{
            "kty": "oct",
            "kid": encode_b64url(&kid),
            "k": encode_b64url(&NIST_KEY),
        }]
    })
    .to_string();
    let updated = client
        .call(&CdmRequest::UpdateSession {
            session_id: session_id.clone(),
            response_b64: B64_STD.encode(jwk.as_bytes()),
        })
        .await
        .expect("update session");
    match updated {
        CdmResponse::SessionUpdated { key_statuses, .. } => {
            assert_eq!(key_statuses.len(), 1);
            assert_eq!(key_statuses[0].status, KeyStatus::Usable);
        }
        other => panic!("expected SessionUpdated, got {other:?}"),
    }

    // 4. DecryptSample over IPC -> exact NIST SP 800-38A plaintext
    let decrypted = client
        .call(&CdmRequest::DecryptSample {
            session_id: session_id.clone(),
            key_id_b64: B64_STD.encode(kid),
            iv_b64: B64_STD.encode(NIST_IV_16),
            ciphertext_b64: B64_STD.encode(NIST_CIPHERTEXT),
            subsamples: vec![],
        })
        .await
        .expect("decrypt sample over IPC");
    match decrypted {
        CdmResponse::SampleDecrypted { plaintext_b64 } => {
            let pt = B64_STD.decode(&plaintext_b64).expect("decode plaintext");
            assert_eq!(pt.as_slice(), &NIST_PLAINTEXT);
        }
        other => panic!("expected SampleDecrypted, got {other:?}"),
    }

    // 5. CloseSession + Authenticated Shutdown
    let closed = client
        .call(&CdmRequest::CloseSession { session_id })
        .await
        .expect("close session");
    assert!(matches!(closed, CdmResponse::SessionClosed { .. }));

    let ack = client.shutdown_with_token(&token).await.expect("shutdown");
    assert!(matches!(ack, CdmResponse::ShutdownAck));

    server_task
        .await
        .expect("server join")
        .expect("server exited cleanly");
    assert!(!sock_path.exists(), "socket file should be removed on Drop");
}

#[tokio::test]
async fn ipc_survives_malformed_frames_isolates_sessions_and_gates_shutdown() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let sock_path = make_private_socket_path(&tmp, "cdm-hardened.sock");

    let server = CdmIpcServer::bind(&sock_path, CdmService::new(vec![], false)).expect("bind");
    let token = server.shutdown_token().to_owned();
    let server_task = tokio::spawn(async move { server.run_until_shutdown().await });

    // 1. Rogue client sends invalid frame magic; daemon must close ONLY that client and stay up.
    {
        let mut rogue = UnixStream::connect(&sock_path).await.expect("connect rogue");
        rogue.write_all(b"NOPE\x00\x00\x00\x04junk").await.unwrap();
        rogue.flush().await.unwrap();
    }

    // 2. Client A connects and creates a ClearKey session, staying connected.
    let mut client_a = CdmIpcClient::connect(&sock_path).await.expect("connect A");
    let kid = [0x77u8; 16];
    let created_a = client_a
        .call(&CdmRequest::CreateSession {
            key_system: CLEARKEY_KEY_SYSTEM.to_owned(),
            session_type: SessionType::Temporary,
            init_data_type: InitDataType::Webm,
            init_data_b64: B64_STD.encode(kid),
        })
        .await
        .expect("client A create session");
    let session_a = match created_a {
        CdmResponse::SessionCreated { session_id, .. } => session_id,
        other => panic!("expected SessionCreated, got {other:?}"),
    };

    // 3. Client B connects CONCURRENTLY while Client A is still open.
    let mut client_b = CdmIpcClient::connect(&sock_path).await.expect("connect B");

    // Client B must NOT be able to touch Client A's session (per-client isolation).
    let hijack = client_b
        .call(&CdmRequest::CloseSession {
            session_id: session_a.clone(),
        })
        .await
        .expect("client B close attempt");
    match hijack {
        CdmResponse::Error { code, .. } => assert_eq!(code, "SESSION_NOT_FOUND"),
        other => panic!("expected SESSION_NOT_FOUND for cross-client access, got {other:?}"),
    }

    // Client B cannot shut down the daemon without the parent-only control token.
    let unauth_none = client_b
        .call(&CdmRequest::Shutdown {
            control_token: None,
        })
        .await
        .expect("unauth shutdown");
    assert!(matches!(
        unauth_none,
        CdmResponse::Error { ref code, .. } if code == "UNAUTHORIZED"
    ));

    let unauth_wrong = client_b
        .shutdown_with_token("wrong-token")
        .await
        .expect("wrong-token shutdown");
    assert!(matches!(
        unauth_wrong,
        CdmResponse::Error { ref code, .. } if code == "UNAUTHORIZED"
    ));

    // Client A's session is still alive and unaffected.
    let close_a = client_a
        .call(&CdmRequest::CloseSession {
            session_id: session_a,
        })
        .await
        .expect("client A close own session");
    assert!(matches!(close_a, CdmResponse::SessionClosed { .. }));

    // 4. Parent shuts down cleanly with the valid control token.
    let ack = client_a
        .shutdown_with_token(&token)
        .await
        .expect("authorized shutdown");
    assert!(matches!(ack, CdmResponse::ShutdownAck));

    server_task
        .await
        .expect("server join")
        .expect("server exit ok");
}

#[test]
fn cdm_sandbox_config_is_strictly_zero_network_and_zero_write() {
    let cfg_none = build_cdm_sandbox_config(None);
    assert!(cfg_none.container_dir.is_none());
    assert!(cfg_none.proxy_port.is_none());
    assert!(cfg_none.devtools_port.is_none());
    assert!(cfg_none.extra_read_paths.is_empty());

    let module_path = PathBuf::from("/opt/damascus/cdm/libwidevinecdm.dylib");
    let cfg_wv = build_cdm_sandbox_config(Some(&module_path));
    assert!(cfg_wv.container_dir.is_none());
    assert!(cfg_wv.proxy_port.is_none());
    assert!(cfg_wv.devtools_port.is_none());
    assert_eq!(cfg_wv.extra_read_paths, vec![module_path]);
}

#[test]
fn cdm_host_binary_probe_and_sandbox_self_test() {
    let bin = env!("CARGO_BIN_EXE_cdm-host");

    let probe = Command::new(bin)
        .args([
            "--probe-capabilities",
            "--widevine-path",
            "/nonexistent/libwidevinecdm.dylib",
        ])
        .output()
        .expect("run cdm-host --probe-capabilities");
    assert!(
        probe.status.success(),
        "probe failed: {}",
        String::from_utf8_lossy(&probe.stderr)
    );
    let parsed: serde_json::Value =
        serde_json::from_slice(&probe.stdout).expect("valid JSON probe output");
    assert_eq!(parsed["status"], "capabilities");
    // `--probe-capabilities` runs unsandboxed, so `network_isolated` MUST honestly be `false`.
    assert_eq!(parsed["sandbox_enforced"], false);
    assert_eq!(parsed["network_isolated"], false);

    #[cfg(target_os = "macos")]
    {
        let sandbox = Command::new(bin)
            .arg("--sandbox-self-test")
            .output()
            .expect("run cdm-host --sandbox-self-test");
        assert!(
            sandbox.status.success(),
            "cdm-host --sandbox-self-test failed: stdout={} stderr={}",
            String::from_utf8_lossy(&sandbox.stdout),
            String::from_utf8_lossy(&sandbox.stderr)
        );
        let audit: serde_json::Value =
            serde_json::from_slice(&sandbox.stdout).expect("valid JSON sandbox audit");
        assert_eq!(audit["passwd_blocked"], true);
        assert_eq!(audit["ssh_blocked"], true);
        assert_eq!(audit["direct_network_blocked"], true);
        assert_eq!(audit["zero_network_all_blocked"], true);
    }
}
