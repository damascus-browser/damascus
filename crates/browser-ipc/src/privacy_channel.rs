//! Typed per-request correlated IPC channel between renderer processes and `privacy-broker`.

use anyhow::{Context, Result};
use browser_core::{ContainerId, PrivacyFilterEvent, ResourceKind, TabId};
use ipc_channel::ipc::{self, IpcOneShotServer, IpcReceiver, IpcSender};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};

/// Request sent by `servo-host` (or `browser-shell`) to `privacy-broker`.
///
/// Each request carries a per-request one-shot `reply_tx` so concurrent workers
/// receive strictly correlated responses without head-of-line blocking or misrouting.
#[derive(Debug, Serialize, Deserialize)]
pub enum PrivacyRequest {
    EvaluateOnly {
        tab_id: TabId,
        container_id: ContainerId,
        url: String,
        source_url: Option<String>,
        top_level_url: Option<String>,
        resource_kind: ResourceKind,
        is_main_frame: bool,
        reply_tx: IpcSender<PrivacyResponse>,
    },
    CosmeticForUrl {
        tab_id: TabId,
        url: String,
        reply_tx: IpcSender<PrivacyResponse>,
    },
    FilterHtml {
        tab_id: TabId,
        url: String,
        html_bytes: Vec<u8>,
        reply_tx: IpcSender<PrivacyResponse>,
    },
    Shutdown,
}

/// Response sent back over a [`PrivacyRequest`]'s one-shot `reply_tx`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PrivacyResponse {
    Blocked {
        event: PrivacyFilterEvent,
    },
    Substitute {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
        event: PrivacyFilterEvent,
    },
    RedirectSanitized {
        sanitized_url: String,
        event: PrivacyFilterEvent,
    },
    Allow {
        event: PrivacyFilterEvent,
    },
    CosmeticRules {
        css: String,
        scriptlets: Vec<String>,
        generichide: bool,
    },
    FilteredHtml {
        html_bytes: Vec<u8>,
        stripped_count: u64,
    },
}

impl PrivacyResponse {
    /// Returns the recommended renderer-side verdict cache TTL in seconds (`0` if uncacheable).
    #[must_use]
    pub const fn cache_ttl_secs(&self) -> u32 {
        match self {
            Self::Blocked { event }
            | Self::Substitute { event, .. }
            | Self::RedirectSanitized { event, .. }
            | Self::Allow { event } => event.recommended_cache_ttl_secs(),
            Self::CosmeticRules { .. } | Self::FilteredHtml { .. } => 0,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct PrivacyHandshake {
    request_rx: IpcReceiver<PrivacyRequest>,
}

/// Shell-side bootstrap server accepting a renderer's [`PrivacyRequest`] channel.
pub struct PrivacyControlServer {
    server: IpcOneShotServer<PrivacyHandshake>,
    server_name: String,
}

impl PrivacyControlServer {
    /// Binds a one-shot IPC server whose name is passed via `--privacy-server <name>`.
    pub fn bind() -> Result<Self> {
        let (server, server_name) = IpcOneShotServer::<PrivacyHandshake>::new()
            .context("failed to bind PrivacyControlServer")?;
        Ok(Self {
            server,
            server_name,
        })
    }

    /// Returns the OS bootstrap name to pass to `servo-host --privacy-server <name>`.
    #[must_use]
    pub fn server_name(&self) -> &str {
        &self.server_name
    }

    /// Accepts the renderer's handshake and returns the receiving end of [`PrivacyRequest`].
    pub fn accept(self) -> Result<IpcReceiver<PrivacyRequest>> {
        let (_rx, handshake) = self
            .server
            .accept()
            .context("privacy broker handshake failed")?;
        Ok(handshake.request_rx)
    }
}

/// Thread-safe, cloneable renderer-side client for querying `privacy-broker` over IPC.
#[derive(Clone)]
pub struct PrivacyBrokerClient {
    tx: Arc<Mutex<IpcSender<PrivacyRequest>>>,
}

impl PrivacyBrokerClient {
    /// Connects to a [`PrivacyControlServer`] by its bootstrap name.
    pub fn connect(server_name: &str) -> Result<Self> {
        let bootstrap = IpcSender::<PrivacyHandshake>::connect(server_name.to_owned())
            .with_context(|| format!("failed to connect to privacy server '{server_name}'"))?;

        let (request_tx, request_rx) =
            ipc::channel::<PrivacyRequest>().context("failed to allocate PrivacyRequest channel")?;

        bootstrap
            .send(PrivacyHandshake { request_rx })
            .context("failed to send PrivacyHandshake")?;

        Ok(Self {
            tx: Arc::new(Mutex::new(request_tx)),
        })
    }

    /// Sends a pre-constructed [`PrivacyRequest`] to the broker.
    pub fn send_request(&self, request: PrivacyRequest) -> Result<()> {
        let guard = self
            .tx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .send(request)
            .context("failed to send PrivacyRequest to broker")
    }

    /// Performs a correlated synchronous `EvaluateOnly` query using a fresh one-shot reply channel.
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_only(
        &self,
        tab_id: TabId,
        container_id: ContainerId,
        url: String,
        source_url: Option<String>,
        top_level_url: Option<String>,
        resource_kind: ResourceKind,
        is_main_frame: bool,
    ) -> Result<PrivacyResponse> {
        let (reply_tx, reply_rx) = ipc::channel::<PrivacyResponse>()
            .context("failed to allocate one-shot PrivacyResponse channel")?;
        self.send_request(PrivacyRequest::EvaluateOnly {
            tab_id,
            container_id,
            url,
            source_url,
            top_level_url,
            resource_kind,
            is_main_frame,
            reply_tx,
        })?;
        reply_rx
            .recv()
            .context("failed to receive PrivacyResponse for EvaluateOnly")
    }

    /// Fetches cosmetic CSS & scriptlets for `url` using a fresh one-shot reply channel.
    pub fn cosmetic_for_url(&self, tab_id: TabId, url: String) -> Result<PrivacyResponse> {
        let (reply_tx, reply_rx) = ipc::channel::<PrivacyResponse>()
            .context("failed to allocate one-shot PrivacyResponse channel")?;
        self.send_request(PrivacyRequest::CosmeticForUrl {
            tab_id,
            url,
            reply_tx,
        })?;
        reply_rx
            .recv()
            .context("failed to receive PrivacyResponse for CosmeticForUrl")
    }

    /// Filters raw HTML bytes for `url` using a fresh one-shot reply channel.
    pub fn filter_html(
        &self,
        tab_id: TabId,
        url: String,
        html_bytes: Vec<u8>,
    ) -> Result<PrivacyResponse> {
        let (reply_tx, reply_rx) = ipc::channel::<PrivacyResponse>()
            .context("failed to allocate one-shot PrivacyResponse channel")?;
        self.send_request(PrivacyRequest::FilterHtml {
            tab_id,
            url,
            html_bytes,
            reply_tx,
        })?;
        reply_rx
            .recv()
            .context("failed to receive PrivacyResponse for FilterHtml")
    }

    /// Signals the privacy broker loop to exit cleanly.
    pub fn shutdown(&self) -> Result<()> {
        self.send_request(PrivacyRequest::Shutdown)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use browser_core::PrivacyDecisionKind;
    use std::thread;

    fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn client_is_send_and_sync() {
        assert_send_sync::<PrivacyBrokerClient>();
    }

    #[test]
    fn concurrent_requests_receive_exact_correlated_replies() {
        let server = PrivacyControlServer::bind().expect("bind PrivacyControlServer");
        let name = server.server_name().to_owned();

        let server_thread = thread::spawn(move || {
            let rx = server.accept().expect("accept privacy client");
            let mut pending = Vec::new();
            while let Ok(req) = rx.recv() {
                match req {
                    PrivacyRequest::Shutdown => break,
                    other => {
                        // Collect several requests before replying out-of-order (reverse) to prove
                        // per-request `reply_tx` prevents cross-worker misrouting.
                        pending.push(other);
                        if pending.len() == 8 {
                            for item in pending.drain(..).rev() {
                                match item {
                                    PrivacyRequest::EvaluateOnly {
                                        url,
                                        resource_kind,
                                        reply_tx,
                                        ..
                                    } => {
                                        let event = PrivacyFilterEvent {
                                            timestamp_ms: 1,
                                            url: url.clone(),
                                            source_host: "example.org".to_owned(),
                                            resource_kind,
                                            decision: if url.contains("blocked") {
                                                PrivacyDecisionKind::BlockedAdblock
                                            } else {
                                                PrivacyDecisionKind::Allowed
                                            },
                                            rule: None,
                                            source_list: None,
                                            latency_us: 10,
                                        };
                                        let resp = if url.contains("blocked") {
                                            PrivacyResponse::Blocked { event }
                                        } else {
                                            PrivacyResponse::Allow { event }
                                        };
                                        reply_tx.send(resp).expect("send correlated reply");
                                    }
                                    PrivacyRequest::CosmeticForUrl { url, reply_tx, .. } => {
                                        reply_tx
                                            .send(PrivacyResponse::CosmeticRules {
                                                css: format!("/* {url} */ .ad {{ display: none; }}"),
                                                scriptlets: vec![],
                                                generichide: false,
                                            })
                                            .expect("send cosmetic reply");
                                    }
                                    PrivacyRequest::FilterHtml {
                                        html_bytes,
                                        reply_tx,
                                        ..
                                    } => {
                                        reply_tx
                                            .send(PrivacyResponse::FilteredHtml {
                                                html_bytes,
                                                stripped_count: 1,
                                            })
                                            .expect("send html reply");
                                    }
                                    PrivacyRequest::Shutdown => {}
                                }
                            }
                        }
                    }
                }
            }
        });

        let client = PrivacyBrokerClient::connect(&name).expect("connect PrivacyBrokerClient");
        let mut handles = Vec::new();
        for idx in 0..8 {
            let c = client.clone();
            handles.push(thread::spawn(move || {
                let tab_id = TabId::new();
                let url = if idx % 2 == 0 {
                    format!("https://tracker-{idx}.example/blocked.js")
                } else {
                    format!("https://cdn-{idx}.example/app.js")
                };
                let resp = c
                    .evaluate_only(
                        tab_id,
                        ContainerId::default_container(),
                        url.clone(),
                        Some("https://example.org/".to_owned()),
                        Some("https://example.org/".to_owned()),
                        ResourceKind::Script,
                        false,
                    )
                    .expect("evaluate_only");

                match (idx % 2 == 0, resp) {
                    (true, PrivacyResponse::Blocked { event }) => {
                        assert_eq!(event.url, url);
                    }
                    (false, PrivacyResponse::Allow { event }) => {
                        assert_eq!(event.url, url);
                    }
                    other => panic!("misrouted response for worker {idx}: {other:?}"),
                }
            }));
        }

        for h in handles {
            h.join().expect("worker joined");
        }

        client.shutdown().expect("send shutdown");
        server_thread.join().expect("server joined");
    }

    #[test]
    fn cosmetic_and_html_filter_roundtrip() {
        let server = PrivacyControlServer::bind().expect("bind PrivacyControlServer");
        let name = server.server_name().to_owned();

        let server_thread = thread::spawn(move || {
            let rx = server.accept().expect("accept");
            while let Ok(req) = rx.recv() {
                match req {
                    PrivacyRequest::CosmeticForUrl { url, reply_tx, .. } => {
                        reply_tx
                            .send(PrivacyResponse::CosmeticRules {
                                css: format!("/* {url} */"),
                                scriptlets: vec!["abort-on-property-read".to_owned()],
                                generichide: true,
                            })
                            .unwrap();
                    }
                    PrivacyRequest::FilterHtml {
                        html_bytes,
                        reply_tx,
                        ..
                    } => {
                        reply_tx
                            .send(PrivacyResponse::FilteredHtml {
                                html_bytes,
                                stripped_count: 2,
                            })
                            .unwrap();
                    }
                    PrivacyRequest::EvaluateOnly { reply_tx, url, .. } => {
                        reply_tx
                            .send(PrivacyResponse::RedirectSanitized {
                                sanitized_url: url.clone(),
                                event: PrivacyFilterEvent {
                                    timestamp_ms: 0,
                                    url,
                                    source_host: String::new(),
                                    resource_kind: ResourceKind::Document,
                                    decision: PrivacyDecisionKind::SanitizedUrl,
                                    rule: None,
                                    source_list: None,
                                    latency_us: 5,
                                },
                            })
                            .unwrap();
                    }
                    PrivacyRequest::Shutdown => break,
                }
            }
        });

        let client = PrivacyBrokerClient::connect(&name).expect("connect");
        let tab_id = TabId::new();

        let cosmetic = client
            .cosmetic_for_url(tab_id, "https://example.com".to_owned())
            .expect("cosmetic_for_url");
        assert_eq!(
            cosmetic,
            PrivacyResponse::CosmeticRules {
                css: "/* https://example.com */".to_owned(),
                scriptlets: vec!["abort-on-property-read".to_owned()],
                generichide: true,
            }
        );

        let html = client
            .filter_html(tab_id, "https://example.com".to_owned(), b"<html></html>".to_vec())
            .expect("filter_html");
        assert_eq!(
            html,
            PrivacyResponse::FilteredHtml {
                html_bytes: b"<html></html>".to_vec(),
                stripped_count: 2,
            }
        );

        client.shutdown().expect("shutdown");
        server_thread.join().expect("server joined");
    }
}
