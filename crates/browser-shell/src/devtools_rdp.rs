//! Pure-Rust Firefox Remote Debugging Protocol (RDP) TCP client for `servo-devtools 0.9.0`.
//!
//! Speaks `<decimal_len>:<utf8_json>` framing (`servo-devtools-0.9.0/protocol.rs`) and implements
//! the exact `servo-devtools 0.9.0` actor handshake:
//! `greeting` -> `getRoot` -> `listTabs` -> `TabDescriptorActor::getTarget` +
//! `TabDescriptorActor::getWatcher` -> `WatcherActor::watchResources`.
//!
//! Note: `BrowsingContextActor` in `servo-devtools 0.9.0` does NOT implement `"attach"`, so this
//! client deliberately never sends `"attach"`.

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::io::{BufReader, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

const MAX_RDP_PACKET_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// Default resource types subscribed during `WatcherActor::watchResources`.
pub const DEFAULT_WATCH_RESOURCES: &[&str] = &[
    "console-message",
    "error-message",
    "network-event",
    "document-event",
    "stylesheet",
    "source",
    "reflow",
];

/// Encodes a JSON value into `<decimal_len>:<utf8_json>` Firefox RDP packet framing.
pub fn encode_rdp_packet(value: &Value) -> Result<Vec<u8>> {
    let json_str = serde_json::to_string(value).context("failed to serialize RDP JSON packet")?;
    let header = format!("{}:", json_str.len());
    let mut out = Vec::with_capacity(header.len() + json_str.len());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(json_str.as_bytes());
    Ok(out)
}

/// Reads a single `<decimal_len>:<utf8_json>` Firefox RDP packet from `reader`.
///
/// Returns `Ok(None)` on clean EOF or `WouldBlock`/`TimedOut` when `timeout_as_none` is `true`.
pub fn read_rdp_packet<R: Read>(
    reader: &mut R,
    timeout_as_none: bool,
) -> Result<Option<Value>> {
    let mut len_buf = Vec::with_capacity(16);
    loop {
        let mut byte = [0u8; 1];
        match reader.read(&mut byte) {
            Ok(0) => {
                if len_buf.is_empty() {
                    return Ok(None);
                }
                bail!("unexpected EOF while reading RDP packet length prefix");
            }
            Ok(1) => {
                if byte[0] == b':' {
                    break;
                }
                if !byte[0].is_ascii_digit() || len_buf.len() >= 12 {
                    bail!(
                        "invalid RDP packet length prefix byte: {:?}",
                        byte[0] as char
                    );
                }
                len_buf.push(byte[0]);
            }
            Ok(_) => unreachable!(),
            Err(err)
                if timeout_as_none
                    && matches!(
                        err.kind(),
                        ErrorKind::WouldBlock | ErrorKind::TimedOut
                    )
                    && len_buf.is_empty() =>
            {
                return Ok(None);
            }
            Err(err) if err.kind() == ErrorKind::ConnectionReset && len_buf.is_empty() => {
                return Ok(None);
            }
            Err(err) => return Err(err).context("failed reading RDP packet length"),
        }
    }

    let len_str = std::str::from_utf8(&len_buf).context("non-UTF-8 RDP packet length")?;
    let packet_len: usize = len_str
        .parse()
        .with_context(|| format!("invalid RDP packet length {len_str:?}"))?;
    if packet_len > MAX_RDP_PACKET_BYTES {
        bail!("RDP packet length {packet_len} exceeds safety limit {MAX_RDP_PACKET_BYTES}");
    }

    let mut payload = vec![0u8; packet_len];
    reader
        .read_exact(&mut payload)
        .with_context(|| format!("failed reading {packet_len}-byte RDP packet body"))?;

    let value: Value =
        serde_json::from_slice(&payload).context("failed to parse RDP packet JSON body")?;
    Ok(Some(value))
}

/// Global actors returned by `RootActor::getRoot`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RdpGlobalActors {
    #[serde(default)]
    pub device_actor: String,
    #[serde(default)]
    pub perf_actor: String,
    #[serde(default)]
    pub preference_actor: String,
}

/// Tab descriptor returned by `RootActor::listTabs`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RdpTabDescriptor {
    pub actor: String,
    #[serde(default, rename = "browserId")]
    pub browser_id: u32,
    #[serde(default, rename = "browsingContextID")]
    pub browsing_context_id: u32,
    #[serde(default, rename = "outerWindowID")]
    pub outer_window_id: u32,
    #[serde(default)]
    pub selected: bool,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub url: String,
}

/// Browsing context target actors returned by `TabDescriptorActor::getTarget` (`frame` object).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RdpTargetActors {
    pub actor: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub url: String,
    #[serde(default, rename = "browserId")]
    pub browser_id: u32,
    #[serde(default, rename = "browsingContextID")]
    pub browsing_context_id: u32,
    #[serde(default, rename = "outerWindowID")]
    pub outer_window_id: u32,
    #[serde(default)]
    pub accessibility_actor: String,
    #[serde(default)]
    pub console_actor: String,
    #[serde(default)]
    pub css_properties_actor: String,
    #[serde(default)]
    pub inspector_actor: String,
    #[serde(default)]
    pub reflow_actor: String,
    #[serde(default)]
    pub style_sheets_actor: String,
    #[serde(default)]
    pub thread_actor: String,
}

/// DOM attribute serialized on a `NodeActorMsg`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdpNodeAttr {
    pub name: String,
    pub value: String,
}

/// Node metadata returned by `WalkerActor` (`getWalker`, `documentElement`, `children`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RdpNodeActorMsg {
    pub actor: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub node_name: String,
    #[serde(default)]
    pub node_type: u16,
    #[serde(default)]
    pub node_value: Option<String>,
    #[serde(default)]
    pub num_children: usize,
    #[serde(default)]
    pub is_displayed: bool,
    #[serde(default)]
    pub is_shadow_host: bool,
    #[serde(default)]
    pub is_shadow_root: bool,
    #[serde(default)]
    pub attrs: Vec<RdpNodeAttr>,
}

/// Hierarchical DOM node tree fetched via `WalkerActor`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdpDomNode {
    pub actor: String,
    pub display_name: String,
    pub node_name: String,
    pub node_type: u16,
    pub node_value: Option<String>,
    pub num_children: usize,
    pub attrs: Vec<RdpNodeAttr>,
    pub children: Vec<RdpDomNode>,
}

/// Stylesheet metadata returned by `StyleSheetsActor::getStyleSheets` or `stylesheet` resource.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RdpStyleSheet {
    #[serde(default)]
    pub resource_id: String,
    #[serde(default)]
    pub href: Option<String>,
    #[serde(default)]
    pub node_href: String,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub system: bool,
    #[serde(default)]
    pub style_sheet_index: i32,
    #[serde(default)]
    pub rule_count: u32,
}

/// Result of `ConsoleActor::evaluateJSAsync` / `evaluateJS`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RdpEvalResult {
    #[serde(default)]
    pub input: String,
    #[serde(default)]
    pub result: Value,
    #[serde(default)]
    pub timestamp: u64,
    #[serde(default)]
    pub exception: Value,
    #[serde(default)]
    pub exception_message: Option<String>,
    #[serde(default)]
    pub has_exception: bool,
}

/// Structured event parsed from Firefox RDP server-push packets.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum RdpEvent {
    ConsoleMessage {
        from: String,
        level: String,
        arguments: Vec<Value>,
        filename: Option<String>,
        line_number: Option<u32>,
    },
    PageError {
        from: String,
        message: String,
        source_name: Option<String>,
        line_number: Option<u32>,
    },
    NetworkEvent {
        from: String,
        updated: bool,
        payload: Value,
    },
    DocumentEvent {
        from: String,
        name: String,
        url: Option<String>,
        title: Option<String>,
    },
    StyleSheet {
        from: String,
        stylesheet: RdpStyleSheet,
    },
    Source {
        from: String,
        url: Option<String>,
        payload: Value,
    },
    Resource {
        from: String,
        resource_type: String,
        updated: bool,
        payload: Value,
    },
    DomMutations {
        from: String,
    },
    EvaluationResult {
        result_id: String,
        eval: RdpEvalResult,
    },
    TargetLifecycle {
        from: String,
        event_type: String,
        target: Value,
    },
    FrameUpdate {
        from: String,
        frames: Vec<Value>,
    },
    Other(Value),
}

/// Active session actor handles acquired during the `servo-devtools` handshake.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdpSessionInfo {
    pub addr: String,
    pub application_type: String,
    pub global_actors: RdpGlobalActors,
    pub tab: RdpTabDescriptor,
    pub target: RdpTargetActors,
    pub watcher_actor: String,
}

/// Blocking Firefox Remote Debugging Protocol TCP client tailored to `servo-devtools 0.9.0`.
pub struct RdpClient {
    writer: TcpStream,
    reader: BufReader<TcpStream>,
    session: RdpSessionInfo,
    highlighter_actor: Option<String>,
    pending_events: VecDeque<RdpEvent>,
}

impl RdpClient {
    /// Connects to `host:port`, optionally sends an 8-hex-char auth token packet, and completes
    /// the exact `servo-devtools 0.9.0` actor handshake (`getRoot` -> `listTabs` -> `getTarget` ->
    /// `getWatcher` -> `watchResources`).
    pub fn connect(host: &str, port: u16, token: Option<&str>) -> Result<Self> {
        let addr: SocketAddr = format!("{host}:{port}")
            .parse()
            .with_context(|| format!("invalid RDP address {host}:{port}"))?;
        let stream = TcpStream::connect_timeout(&addr, DEFAULT_CONNECT_TIMEOUT)
            .with_context(|| format!("failed to connect to Servo RDP at {addr}"))?;
        stream.set_nodelay(true).ok();
        stream
            .set_read_timeout(Some(DEFAULT_READ_TIMEOUT))
            .context("failed to set RDP read timeout")?;
        stream
            .set_write_timeout(Some(DEFAULT_READ_TIMEOUT))
            .context("failed to set RDP write timeout")?;

        let read_stream = stream
            .try_clone()
            .context("failed to clone RDP TcpStream")?;
        let mut client = Self {
            writer: stream,
            reader: BufReader::new(read_stream),
            session: RdpSessionInfo {
                addr: addr.to_string(),
                ..Default::default()
            },
            highlighter_actor: None,
            pending_events: VecDeque::new(),
        };

        // Work around `servo-devtools-0.9.0/lib.rs:940`: only send the auth packet when the token
        // matches the exact 8-hex-char format expected by the 28-byte `peek(&mut [0; 28])`.
        // Otherwise `EngineServoDelegate::request_devtools_connection` admits the connection
        // cleanly without leaving unconsumed bytes in the TCP stream.
        if let Some(tok) = token
            && tok.len() == 8
            && tok.chars().all(|c| c.is_ascii_hexdigit())
        {
            let auth_packet = encode_rdp_packet(&json!({ "auth_token": tok }))?;
            client
                .writer
                .write_all(&auth_packet)
                .context("failed to write RDP auth_token packet")?;
            client.writer.flush().ok();
        }

        // 1. Read unsolicited root greeting sent immediately upon connection acceptance.
        let greeting = client
            .read_next_packet(false)?
            .ok_or_else(|| anyhow!("Servo RDP closed connection before sending root greeting"))?;
        if greeting.get("from").and_then(Value::as_str) != Some("root") {
            bail!("unexpected initial RDP greeting packet: {greeting}");
        }
        client.session.application_type = greeting
            .get("applicationType")
            .and_then(Value::as_str)
            .unwrap_or("browser")
            .to_owned();

        // 2. `root -> getRoot`
        let root_reply = client.request_reply("root", json!({ "to": "root", "type": "getRoot" }))?;
        client.session.global_actors =
            serde_json::from_value(root_reply).unwrap_or_default();

        // 3. `root -> listTabs`
        let tabs_reply =
            client.request_reply("root", json!({ "to": "root", "type": "listTabs" }))?;
        let tabs_val = tabs_reply
            .get("tabs")
            .cloned()
            .unwrap_or_else(|| Value::Array(Vec::new()));
        let tabs: Vec<RdpTabDescriptor> =
            serde_json::from_value(tabs_val).context("failed to parse listTabs response")?;
        let selected_tab = tabs
            .iter()
            .find(|t| t.selected)
            .or_else(|| tabs.first())
            .cloned()
            .ok_or_else(|| anyhow!("Servo RDP listTabs returned no inspectable tabs"))?;
        client.session.tab = selected_tab.clone();

        // 4. `TabDescriptorActor::getTarget` (never send invalid `BrowsingContextActor::attach`)
        let target_reply = client.request_reply(
            &selected_tab.actor,
            json!({ "to": selected_tab.actor, "type": "getTarget" }),
        )?;
        let frame_val = target_reply
            .get("frame")
            .cloned()
            .ok_or_else(|| anyhow!("getTarget reply missing `frame`: {target_reply}"))?;
        let target: RdpTargetActors =
            serde_json::from_value(frame_val).context("failed to parse getTarget frame")?;
        client.session.target = target;

        // 5. `TabDescriptorActor::getWatcher`
        let watcher_reply = client.request_reply(
            &selected_tab.actor,
            json!({ "to": selected_tab.actor, "type": "getWatcher" }),
        )?;
        let watcher_actor = watcher_reply
            .get("actor")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("getWatcher reply missing `actor`: {watcher_reply}"))?
            .to_owned();
        client.session.watcher_actor = watcher_actor.clone();

        // 6. `WatcherActor::watchResources`
        let _watch_reply = client.request_reply(
            &watcher_actor,
            json!({
                "to": watcher_actor,
                "type": "watchResources",
                "resourceTypes": DEFAULT_WATCH_RESOURCES,
            }),
        )?;

        Ok(client)
    }

    /// Returns the discovered actor IDs and tab metadata for this session.
    #[must_use]
    pub const fn session(&self) -> &RdpSessionInfo {
        &self.session
    }

    /// Evaluates JavaScript in the target's console via `ConsoleActor::evaluateJSAsync`.
    pub fn evaluate_console(&mut self, js: &str) -> Result<RdpEvalResult> {
        let console_actor = self.session.target.console_actor.clone();
        if console_actor.is_empty() {
            bail!("target has no consoleActor");
        }

        let early = self.request_reply(
            &console_actor,
            json!({
                "to": console_actor,
                "type": "evaluateJSAsync",
                "text": js,
            }),
        )?;

        let result_id = early
            .get("resultID")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("evaluateJSAsync reply missing resultID: {early}"))?
            .to_owned();

        // Check if evaluationResult already arrived into `pending_events`.
        if let Some(pos) = self.pending_events.iter().position(
            |ev| matches!(ev, RdpEvent::EvaluationResult { result_id: id, .. } if id == &result_id),
        ) && let Some(RdpEvent::EvaluationResult { eval, .. }) = self.pending_events.remove(pos)
        {
            return Ok(eval);
        }

        // Wait for the matching `evaluationResult` event packet.
        for _ in 0..256 {
            let pkt = self
                .read_next_packet(false)?
                .ok_or_else(|| anyhow!("RDP closed while waiting for evaluationResult"))?;
            if let Some(ev) = parse_rdp_event(&pkt) {
                match ev {
                    RdpEvent::EvaluationResult {
                        result_id: id,
                        eval,
                    } if id == result_id => return Ok(eval),
                    other => self.pending_events.push_back(other),
                }
            }
        }

        bail!("timed out waiting for evaluationResult {result_id}")
    }

    /// Fetches the live DOM tree via `InspectorActor::getWalker` and `WalkerActor::children`
    /// up to `max_depth`.
    pub fn inspect_dom_tree(&mut self, max_depth: usize) -> Result<RdpDomNode> {
        let inspector_actor = self.session.target.inspector_actor.clone();
        if inspector_actor.is_empty() {
            bail!("target has no inspectorActor");
        }

        let walker_reply = self.request_reply(
            &inspector_actor,
            json!({ "to": inspector_actor, "type": "getWalker" }),
        )?;
        let walker_obj = walker_reply
            .get("walker")
            .ok_or_else(|| anyhow!("getWalker reply missing `walker`: {walker_reply}"))?;
        let walker_actor = walker_obj
            .get("actor")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("walker missing `actor`: {walker_obj}"))?
            .to_owned();
        let root_msg: RdpNodeActorMsg = serde_json::from_value(
            walker_obj
                .get("root")
                .cloned()
                .ok_or_else(|| anyhow!("walker missing `root`: {walker_obj}"))?,
        )
        .context("failed to parse Walker root node")?;

        let mut remaining_budget = 256usize;
        self.build_dom_subtree(&walker_actor, root_msg, 0, max_depth, &mut remaining_budget)
    }

    fn build_dom_subtree(
        &mut self,
        walker_actor: &str,
        node: RdpNodeActorMsg,
        depth: usize,
        max_depth: usize,
        remaining_budget: &mut usize,
    ) -> Result<RdpDomNode> {
        let mut children_nodes = Vec::new();
        if depth < max_depth && node.num_children > 0 && *remaining_budget > 0 {
            let reply = self.request_reply(
                walker_actor,
                json!({
                    "to": walker_actor,
                    "type": "children",
                    "node": node.actor,
                }),
            )?;
            let raw_children: Vec<RdpNodeActorMsg> = serde_json::from_value(
                reply
                    .get("nodes")
                    .cloned()
                    .unwrap_or_else(|| Value::Array(Vec::new())),
            )
            .unwrap_or_default();

            for child in raw_children {
                if *remaining_budget == 0 {
                    break;
                }
                *remaining_budget -= 1;
                children_nodes.push(self.build_dom_subtree(
                    walker_actor,
                    child,
                    depth + 1,
                    max_depth,
                    remaining_budget,
                )?);
            }
        }

        Ok(RdpDomNode {
            actor: node.actor,
            display_name: node.display_name,
            node_name: node.node_name,
            node_type: node.node_type,
            node_value: node.node_value,
            num_children: node.num_children,
            attrs: node.attrs,
            children: children_nodes,
        })
    }

    /// Highlights a DOM node actor in Servo via `InspectorActor::getHighlighterByType` +
    /// `HighlighterActor::show`.
    pub fn highlight_node(&mut self, node_actor: &str) -> Result<bool> {
        let highlighter = self.ensure_highlighter()?;
        let reply = self.request_reply(
            &highlighter,
            json!({
                "to": highlighter,
                "type": "show",
                "node": node_actor,
            }),
        )?;
        Ok(reply.get("value").and_then(Value::as_bool).unwrap_or(false))
    }

    /// Hides the active DOM node highlight via `HighlighterActor::hide`.
    pub fn hide_highlight(&mut self) -> Result<()> {
        if let Some(highlighter) = self.highlighter_actor.clone() {
            let _ = self.request_reply(
                &highlighter,
                json!({
                    "to": highlighter,
                    "type": "hide",
                }),
            )?;
        }
        Ok(())
    }

    fn ensure_highlighter(&mut self) -> Result<String> {
        if let Some(ref existing) = self.highlighter_actor {
            return Ok(existing.clone());
        }
        let inspector_actor = self.session.target.inspector_actor.clone();
        if inspector_actor.is_empty() {
            bail!("target has no inspectorActor");
        }
        let reply = self.request_reply(
            &inspector_actor,
            json!({
                "to": inspector_actor,
                "type": "getHighlighterByType",
                "typeName": "BoxModelHighlighter",
            }),
        )?;
        let actor = reply
            .get("highlighter")
            .and_then(|h| h.get("actor"))
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("getHighlighterByType reply missing highlighter.actor: {reply}"))?
            .to_owned();
        self.highlighter_actor = Some(actor.clone());
        Ok(actor)
    }

    /// Lists loaded stylesheets via `StyleSheetsActor::getStyleSheets`.
    pub fn list_stylesheets(&mut self) -> Result<Vec<RdpStyleSheet>> {
        let style_actor = self.session.target.style_sheets_actor.clone();
        if style_actor.is_empty() {
            bail!("target has no styleSheetsActor");
        }
        let reply = self.request_reply(
            &style_actor,
            json!({
                "to": style_actor,
                "type": "getStyleSheets",
            }),
        )?;
        let sheets_val = reply
            .get("styleSheets")
            .cloned()
            .unwrap_or_else(|| Value::Array(Vec::new()));
        serde_json::from_value(sheets_val).context("failed to parse getStyleSheets response")
    }

    /// Polls the TCP stream up to `timeout` for pushed RDP events (`resources-available-array`,
    /// `newMutations`, etc.) and returns all buffered + newly received events.
    pub fn poll_events(&mut self, timeout: Duration) -> Result<Vec<RdpEvent>> {
        self.reader
            .get_ref()
            .set_read_timeout(Some(timeout.max(Duration::from_millis(1))))
            .ok();
        while let Some(pkt) = self.read_next_packet(true)? {
            if let Some(ev) = parse_rdp_event(&pkt) {
                self.pending_events.push_back(ev);
            }
        }
        self.reader
            .get_ref()
            .set_read_timeout(Some(DEFAULT_READ_TIMEOUT))
            .ok();
        Ok(self.drain_events())
    }

    /// Drains already-buffered server-push events without performing socket I/O.
    pub fn drain_events(&mut self) -> Vec<RdpEvent> {
        self.pending_events.drain(..).collect()
    }

    fn request_reply(&mut self, expected_actor: &str, payload: Value) -> Result<Value> {
        let bytes = encode_rdp_packet(&payload)?;
        self.writer
            .write_all(&bytes)
            .with_context(|| format!("failed writing RDP request to {expected_actor}"))?;
        self.writer.flush().ok();

        for _ in 0..512 {
            let pkt = self
                .read_next_packet(false)?
                .ok_or_else(|| anyhow!("Servo RDP closed stream waiting for reply from {expected_actor}"))?;

            // Replies in Firefox RDP have no `type` field (`servo-devtools/protocol.rs:199-204`).
            let is_reply = pkt.get("type").is_none()
                && pkt.get("from").and_then(Value::as_str) == Some(expected_actor);
            if is_reply {
                if let Some(err_code) = pkt.get("error").and_then(Value::as_str) {
                    let msg = pkt
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or(err_code);
                    bail!("RDP actor `{expected_actor}` returned error `{err_code}`: {msg}");
                }
                return Ok(pkt);
            }

            if let Some(ev) = parse_rdp_event(&pkt) {
                self.pending_events.push_back(ev);
            }
        }

        bail!("exceeded max interleaved packets waiting for reply from {expected_actor}")
    }

    fn read_next_packet(&mut self, timeout_as_none: bool) -> Result<Option<Value>> {
        read_rdp_packet(&mut self.reader, timeout_as_none)
    }
}

/// Parses an unsolicited server-push RDP JSON packet into a typed [`RdpEvent`] (or multiple
/// flattened events if `resources-available-array` carries a batch; extra items are returned via
/// [`parse_rdp_events`]).
#[must_use]
pub fn parse_rdp_event(packet: &Value) -> Option<RdpEvent> {
    parse_rdp_events(packet).into_iter().next()
}

/// Parses a server-push RDP packet into one or more [`RdpEvent`] items.
#[must_use]
pub fn parse_rdp_events(packet: &Value) -> Vec<RdpEvent> {
    let Some(event_type) = packet.get("type").and_then(Value::as_str) else {
        return Vec::new();
    };
    let from = packet
        .get("from")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();

    match event_type {
        "resources-available-array" | "resources-updated-array" => {
            let updated = event_type == "resources-updated-array";
            let mut out = Vec::new();
            let Some(array) = packet.get("array").and_then(Value::as_array) else {
                return out;
            };
            for pair in array {
                let Some(pair_arr) = pair.as_array() else {
                    continue;
                };
                let Some(resource_type) = pair_arr.first().and_then(Value::as_str) else {
                    continue;
                };
                let Some(items) = pair_arr.get(1).and_then(Value::as_array) else {
                    continue;
                };
                for item in items {
                    out.push(parse_resource_item(&from, resource_type, updated, item));
                }
            }
            out
        }
        "evaluationResult" => {
            let result_id = packet
                .get("resultID")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let eval: RdpEvalResult = serde_json::from_value(packet.clone()).unwrap_or_default();
            vec![RdpEvent::EvaluationResult { result_id, eval }]
        }
        "newMutations" => vec![RdpEvent::DomMutations { from }],
        "target-available-form" | "target-destroyed-form" => vec![RdpEvent::TargetLifecycle {
            from,
            event_type: event_type.to_owned(),
            target: packet.get("target").cloned().unwrap_or(Value::Null),
        }],
        "frameUpdate" => vec![RdpEvent::FrameUpdate {
            from,
            frames: packet
                .get("frames")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default(),
        }],
        _ => vec![RdpEvent::Other(packet.clone())],
    }
}

fn parse_resource_item(
    from: &str,
    resource_type: &str,
    updated: bool,
    item: &Value,
) -> RdpEvent {
    match resource_type {
        "console-message" => {
            let level = item
                .get("level")
                .and_then(Value::as_str)
                .unwrap_or("log")
                .to_owned();
            let arguments = item
                .get("arguments")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let filename = item
                .get("filename")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let line_number = item
                .get("lineNumber")
                .and_then(Value::as_u64)
                .map(|n| n as u32);
            RdpEvent::ConsoleMessage {
                from: from.to_owned(),
                level,
                arguments,
                filename,
                line_number,
            }
        }
        "error-message" => {
            let err_obj = item.get("pageError").unwrap_or(item);
            let message = err_obj
                .get("errorMessage")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let source_name = err_obj
                .get("sourceName")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let line_number = err_obj
                .get("lineNumber")
                .and_then(Value::as_u64)
                .map(|n| n as u32);
            RdpEvent::PageError {
                from: from.to_owned(),
                message,
                source_name,
                line_number,
            }
        }
        "network-event" => RdpEvent::NetworkEvent {
            from: from.to_owned(),
            updated,
            payload: item.clone(),
        },
        "document-event" => RdpEvent::DocumentEvent {
            from: from.to_owned(),
            name: item
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            url: item.get("url").and_then(Value::as_str).map(str::to_owned),
            title: item.get("title").and_then(Value::as_str).map(str::to_owned),
        },
        "stylesheet" => {
            let stylesheet: RdpStyleSheet =
                serde_json::from_value(item.clone()).unwrap_or_default();
            RdpEvent::StyleSheet {
                from: from.to_owned(),
                stylesheet,
            }
        }
        "source" => RdpEvent::Source {
            from: from.to_owned(),
            url: item.get("url").and_then(Value::as_str).map(str::to_owned),
            payload: item.clone(),
        },
        other => RdpEvent::Resource {
            from: from.to_owned(),
            resource_type: other.to_owned(),
            updated,
            payload: item.clone(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;

    #[test]
    fn wire_framing_roundtrip_handles_utf8_and_back_to_back_packets() {
        let p1 = json!({ "from": "root", "msg": "hello Ω" });
        let p2 = json!({ "to": "console0", "type": "evaluateJSAsync", "text": "1+1" });
        let mut wire = encode_rdp_packet(&p1).unwrap();
        wire.extend_from_slice(&encode_rdp_packet(&p2).unwrap());

        let mut cursor = Cursor::new(wire);
        assert_eq!(read_rdp_packet(&mut cursor, false).unwrap(), Some(p1));
        assert_eq!(read_rdp_packet(&mut cursor, false).unwrap(), Some(p2));
        assert_eq!(read_rdp_packet(&mut cursor, false).unwrap(), None);
    }

    #[test]
    fn event_stream_parses_servo_resources_and_mutations() {
        let packet = json!({
            "from": "context0",
            "type": "resources-available-array",
            "array": [
                ["console-message", [{
                    "level": "warn",
                    "arguments": ["hello", 42],
                    "filename": "https://example.org/app.js",
                    "lineNumber": 12
                }]],
                ["error-message", [{
                    "pageError": {
                        "errorMessage": "ReferenceError: x is not defined",
                        "sourceName": "https://example.org/app.js",
                        "lineNumber": 99
                    }
                }]],
                ["document-event", [{
                    "name": "dom-complete",
                    "url": "https://example.org/",
                    "title": "Example"
                }]]
            ]
        });

        let events = parse_rdp_events(&packet);
        assert_eq!(events.len(), 3);
        assert!(matches!(
            &events[0],
            RdpEvent::ConsoleMessage { level, line_number: Some(12), .. } if level == "warn"
        ));
        assert!(matches!(
            &events[1],
            RdpEvent::PageError { message, .. } if message.contains("ReferenceError")
        ));
        assert!(matches!(
            &events[2],
            RdpEvent::DocumentEvent { name, title: Some(t), .. } if name == "dom-complete" && t == "Example"
        ));
    }

    #[test]
    fn mock_servo_devtools_handshake_and_actors_never_send_attach() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let saw_attach = Arc::new(AtomicBool::new(false));
        let saw_attach_srv = Arc::clone(&saw_attach);

        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut writer = stream;

            // Consume expected 8-hex-char auth packet `25:{"auth_token":"DEADBEEF"}`.
            let auth = read_rdp_packet(&mut reader, false).unwrap().unwrap();
            assert_eq!(
                auth.get("auth_token").and_then(Value::as_str),
                Some("DEADBEEF")
            );

            // Send unsolicited root greeting.
            writer
                .write_all(
                    &encode_rdp_packet(&json!({
                        "from": "root",
                        "applicationType": "browser",
                        "traits": { "networkMonitor": true }
                    }))
                    .unwrap(),
                )
                .unwrap();

            while let Ok(Some(req)) = read_rdp_packet(&mut reader, false) {
                let to = req.get("to").and_then(Value::as_str).unwrap_or("");
                let msg_type = req.get("type").and_then(Value::as_str).unwrap_or("");
                if msg_type == "attach" {
                    saw_attach_srv.store(true, Ordering::SeqCst);
                    break;
                }

                match (to, msg_type) {
                    ("root", "getRoot") => {
                        writer
                            .write_all(
                                &encode_rdp_packet(&json!({
                                    "from": "root",
                                    "deviceActor": "device1",
                                    "perfActor": "perf1",
                                    "preferenceActor": "pref1"
                                }))
                                .unwrap(),
                            )
                            .unwrap();
                    }
                    ("root", "listTabs") => {
                        writer
                            .write_all(
                                &encode_rdp_packet(&json!({
                                    "from": "root",
                                    "tabs": [{
                                        "actor": "tab1",
                                        "browserId": 1,
                                        "browsingContextID": 2,
                                        "outerWindowID": 3,
                                        "selected": true,
                                        "title": "Servo Test",
                                        "url": "https://example.org/"
                                    }]
                                }))
                                .unwrap(),
                            )
                            .unwrap();
                    }
                    ("tab1", "getTarget") => {
                        writer
                            .write_all(
                                &encode_rdp_packet(&json!({
                                    "from": "tab1",
                                    "frame": {
                                        "actor": "context1",
                                        "title": "Servo Test",
                                        "url": "https://example.org/",
                                        "browserId": 1,
                                        "browsingContextID": 2,
                                        "outerWindowID": 3,
                                        "accessibilityActor": "acc1",
                                        "consoleActor": "console1",
                                        "cssPropertiesActor": "cssprops1",
                                        "inspectorActor": "inspector1",
                                        "reflowActor": "reflow1",
                                        "styleSheetsActor": "sheets1",
                                        "threadActor": "thread1"
                                    }
                                }))
                                .unwrap(),
                            )
                            .unwrap();
                    }
                    ("tab1", "getWatcher") => {
                        writer
                            .write_all(
                                &encode_rdp_packet(&json!({
                                    "from": "tab1",
                                    "actor": "watcher1",
                                    "traits": {}
                                }))
                                .unwrap(),
                            )
                            .unwrap();
                    }
                    ("watcher1", "watchResources") => {
                        writer
                            .write_all(
                                &encode_rdp_packet(&json!({
                                    "from": "context1",
                                    "type": "resources-available-array",
                                    "array": [["document-event", [{
                                        "name": "dom-complete",
                                        "url": "https://example.org/",
                                        "title": "Servo Test"
                                    }]]]
                                }))
                                .unwrap(),
                            )
                            .unwrap();
                        writer
                            .write_all(&encode_rdp_packet(&json!({ "from": "watcher1" })).unwrap())
                            .unwrap();
                    }
                    ("console1", "evaluateJSAsync") => {
                        let text = req.get("text").and_then(Value::as_str).unwrap_or("");
                        writer
                            .write_all(
                                &encode_rdp_packet(&json!({
                                    "from": "console1",
                                    "resultID": "res-42"
                                }))
                                .unwrap(),
                            )
                            .unwrap();
                        writer
                            .write_all(
                                &encode_rdp_packet(&json!({
                                    "from": "console1",
                                    "type": "evaluationResult",
                                    "input": text,
                                    "result": 2,
                                    "timestamp": 1000,
                                    "resultID": "res-42",
                                    "exception": Value::Null,
                                    "exceptionMessage": Value::Null,
                                    "hasException": false,
                                    "helperResult": Value::Null
                                }))
                                .unwrap(),
                            )
                            .unwrap();
                    }
                    ("inspector1", "getWalker") => {
                        writer
                            .write_all(
                                &encode_rdp_packet(&json!({
                                    "from": "inspector1",
                                    "walker": {
                                        "actor": "walker1",
                                        "root": {
                                            "actor": "node-doc",
                                            "displayName": "#document",
                                            "nodeName": "#document",
                                            "nodeType": 9,
                                            "numChildren": 1,
                                            "attrs": []
                                        }
                                    }
                                }))
                                .unwrap(),
                            )
                            .unwrap();
                    }
                    ("walker1", "children") => {
                        writer
                            .write_all(
                                &encode_rdp_packet(&json!({
                                    "from": "walker1",
                                    "hasFirst": true,
                                    "hasLast": true,
                                    "nodes": [{
                                        "actor": "node-html",
                                        "displayName": "html",
                                        "nodeName": "HTML",
                                        "nodeType": 1,
                                        "numChildren": 0,
                                        "attrs": [{ "name": "lang", "value": "en" }]
                                    }]
                                }))
                                .unwrap(),
                            )
                            .unwrap();
                    }
                    ("inspector1", "getHighlighterByType") => {
                        writer
                            .write_all(
                                &encode_rdp_packet(&json!({
                                    "from": "inspector1",
                                    "highlighter": { "actor": "highlighter1" }
                                }))
                                .unwrap(),
                            )
                            .unwrap();
                    }
                    ("highlighter1", "show") => {
                        writer
                            .write_all(
                                &encode_rdp_packet(&json!({
                                    "from": "highlighter1",
                                    "value": true
                                }))
                                .unwrap(),
                            )
                            .unwrap();
                    }
                    ("sheets1", "getStyleSheets") => {
                        writer
                            .write_all(
                                &encode_rdp_packet(&json!({
                                    "from": "sheets1",
                                    "styleSheets": [{
                                        "resourceId": "2-0",
                                        "href": "https://example.org/main.css",
                                        "nodeHref": "https://example.org/",
                                        "disabled": false,
                                        "title": Value::Null,
                                        "system": false,
                                        "styleSheetIndex": 0,
                                        "ruleCount": 14
                                    }]
                                }))
                                .unwrap(),
                            )
                            .unwrap();
                    }
                    _ => break,
                }
            }
        });

        let mut client = RdpClient::connect("127.0.0.1", port, Some("DEADBEEF")).unwrap();
        assert_eq!(client.session().target.console_actor, "console1");
        assert_eq!(client.session().target.inspector_actor, "inspector1");
        assert_eq!(client.session().target.style_sheets_actor, "sheets1");
        assert_eq!(client.session().watcher_actor, "watcher1");

        let initial_events = client.drain_events();
        assert_eq!(initial_events.len(), 1);

        let eval = client.evaluate_console("1 + 1").unwrap();
        assert_eq!(eval.result, json!(2));
        assert!(!eval.has_exception);

        let dom = client.inspect_dom_tree(4).unwrap();
        assert_eq!(dom.actor, "node-doc");
        assert_eq!(dom.children.len(), 1);
        assert_eq!(dom.children[0].display_name, "html");
        assert_eq!(dom.children[0].attrs[0].name, "lang");

        assert!(client.highlight_node("node-html").unwrap());

        let sheets = client.list_stylesheets().unwrap();
        assert_eq!(sheets.len(), 1);
        assert_eq!(sheets[0].rule_count, 14);

        drop(client);
        server.join().unwrap();
        assert!(!saw_attach.load(Ordering::SeqCst));
    }
}
