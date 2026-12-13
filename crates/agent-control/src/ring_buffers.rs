//! Thread-safe bounded (`1024`-entry) ring buffers for console logs, uncaught JS
//! exceptions, network observations, and live `PrivacyFilterEvent` pushes.

use browser_core::{
    ConsoleEntry, NetworkEntry, PrivacyEventSink, PrivacyFilterEvent, TabId,
};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

/// Maximum entries retained in each bounded ring buffer.
pub const MAX_RING_ENTRIES: usize = 1024;

/// Optional callback invoked when a live [`PrivacyFilterEvent`] arrives from `PrivacyBroker`.
pub type PrivacyEventObserver = Arc<dyn Fn(&PrivacyFilterEvent) + Send + Sync>;

/// Bounded `1024`-entry telemetry ring buffers shared across Instrumentation Bus, MCP, and BiDi.
#[derive(Default)]
pub struct RingBuffers {
    console: Mutex<VecDeque<ConsoleEntry>>,
    exceptions: Mutex<VecDeque<ConsoleEntry>>,
    network: Mutex<VecDeque<NetworkEntry>>,
    privacy: Mutex<VecDeque<PrivacyFilterEvent>>,
    privacy_observer: Mutex<Option<PrivacyEventObserver>>,
}

impl std::fmt::Debug for RingBuffers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RingBuffers")
            .field("console_len", &self.console.lock().map(|g| g.len()).unwrap_or(0))
            .field(
                "exceptions_len",
                &self.exceptions.lock().map(|g| g.len()).unwrap_or(0),
            )
            .field("network_len", &self.network.lock().map(|g| g.len()).unwrap_or(0))
            .field("privacy_len", &self.privacy.lock().map(|g| g.len()).unwrap_or(0))
            .finish()
    }
}

impl RingBuffers {
    /// Creates an empty [`RingBuffers`] collection with `MAX_RING_ENTRIES` capacity per buffer.
    #[must_use]
    pub fn new() -> Self {
        Self {
            console: Mutex::new(VecDeque::with_capacity(MAX_RING_ENTRIES.min(128))),
            exceptions: Mutex::new(VecDeque::with_capacity(MAX_RING_ENTRIES.min(64))),
            network: Mutex::new(VecDeque::with_capacity(MAX_RING_ENTRIES.min(128))),
            privacy: Mutex::new(VecDeque::with_capacity(MAX_RING_ENTRIES.min(128))),
            privacy_observer: Mutex::new(None),
        }
    }

    /// Registers an observer invoked synchronously whenever [`PrivacyEventSink::on_privacy_event`]
    /// delivers a new event.
    pub fn set_privacy_observer(&self, observer: PrivacyEventObserver) {
        let mut guard = self
            .privacy_observer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some(observer);
    }

    /// Records a console message (and duplicates it into the exceptions ring when `is_exception`).
    pub fn push_console(&self, entry: ConsoleEntry) {
        if entry.is_exception {
            let mut exc = self
                .exceptions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            push_bounded(&mut exc, entry.clone(), MAX_RING_ENTRIES);
        }
        let mut con = self
            .console
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        push_bounded(&mut con, entry, MAX_RING_ENTRIES);
    }

    /// Records a network observation entry.
    pub fn push_network(&self, entry: NetworkEntry) {
        let mut guard = self
            .network
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        push_bounded(&mut guard, entry, MAX_RING_ENTRIES);
    }

    /// Records a privacy decision event.
    pub fn push_privacy(&self, event: PrivacyFilterEvent) {
        {
            let mut guard = self
                .privacy
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            push_bounded(&mut guard, event.clone(), MAX_RING_ENTRIES);
        }
        let observer = self
            .privacy_observer
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if let Some(cb) = observer {
            cb(&event);
        }
    }

    /// Returns a push sink implementing [`browser_core::PrivacyEventSink`] for registration on
    /// `privacy_broker::PrivacyBroker`.
    #[must_use]
    pub fn privacy_event_sink(self: &Arc<Self>) -> Arc<dyn PrivacyEventSink> {
        Arc::new(RingBufferPrivacySink {
            buffers: Arc::clone(self),
        })
    }

    /// Queries console entries filtered by optional `tab_id`, `since_ms`, `exceptions_only`,
    /// and bounded to at most `limit` most recent items (oldest-to-newest order).
    #[must_use]
    pub fn query_console(
        &self,
        tab_id: Option<TabId>,
        since_ms: Option<u64>,
        limit: usize,
        exceptions_only: bool,
    ) -> Vec<ConsoleEntry> {
        if exceptions_only {
            return self.query_exceptions(tab_id, since_ms, limit);
        }
        let guard = self
            .console
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        filter_tail(
            guard.iter(),
            |e| {
                tab_id.is_none_or(|id| e.tab_id == id)
                    && since_ms.is_none_or(|ts| e.timestamp_ms >= ts)
            },
            limit,
        )
    }

    /// Queries uncaught JS exceptions filtered by optional `tab_id` and `since_ms`.
    #[must_use]
    pub fn query_exceptions(
        &self,
        tab_id: Option<TabId>,
        since_ms: Option<u64>,
        limit: usize,
    ) -> Vec<ConsoleEntry> {
        let guard = self
            .exceptions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        filter_tail(
            guard.iter(),
            |e| {
                tab_id.is_none_or(|id| e.tab_id == id)
                    && since_ms.is_none_or(|ts| e.timestamp_ms >= ts)
            },
            limit,
        )
    }

    /// Queries network observations filtered by optional `tab_id` and `since_ms`.
    #[must_use]
    pub fn query_network(
        &self,
        tab_id: Option<TabId>,
        since_ms: Option<u64>,
        limit: usize,
    ) -> Vec<NetworkEntry> {
        let guard = self
            .network
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        filter_tail(
            guard.iter(),
            |e| {
                tab_id.is_none_or(|id| e.tab_id == id)
                    && since_ms.is_none_or(|ts| e.timestamp_ms >= ts)
            },
            limit,
        )
    }

    /// Queries privacy filter events filtered by optional `since_ms`.
    #[must_use]
    pub fn query_privacy(&self, since_ms: Option<u64>, limit: usize) -> Vec<PrivacyFilterEvent> {
        let guard = self
            .privacy
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        filter_tail(
            guard.iter(),
            |e| since_ms.is_none_or(|ts| e.timestamp_ms >= ts),
            limit,
        )
    }
}

struct RingBufferPrivacySink {
    buffers: Arc<RingBuffers>,
}

impl PrivacyEventSink for RingBufferPrivacySink {
    fn on_privacy_event(&self, event: PrivacyFilterEvent) {
        self.buffers.push_privacy(event);
    }
}

fn push_bounded<T>(buf: &mut VecDeque<T>, item: T, max_entries: usize) {
    while buf.len() >= max_entries {
        buf.pop_front();
    }
    buf.push_back(item);
}

fn filter_tail<'a, T: Clone + 'a>(
    iter: impl Iterator<Item = &'a T>,
    predicate: impl Fn(&T) -> bool,
    limit: usize,
) -> Vec<T> {
    if limit == 0 {
        return Vec::new();
    }
    let mut matched: Vec<T> = iter.filter(|item| predicate(item)).cloned().collect();
    if matched.len() > limit {
        let drain_count = matched.len() - limit;
        matched.drain(..drain_count);
    }
    matched
}

#[cfg(test)]
mod tests {
    use super::*;
    use browser_core::{PrivacyDecisionKind, ResourceKind};

    #[test]
    fn ring_buffers_enforce_1024_bound_and_push_sink() {
        let buffers = Arc::new(RingBuffers::new());
        let tab = TabId::new();
        for i in 0..1200u64 {
            buffers.push_console(ConsoleEntry {
                timestamp_ms: i,
                tab_id: tab,
                level: if i % 10 == 0 { "error" } else { "log" }.to_owned(),
                message: format!("msg-{i}"),
                source: None,
                line: None,
                is_exception: i % 10 == 0,
            });
        }
        let all = buffers.query_console(Some(tab), None, 2000, false);
        assert_eq!(all.len(), MAX_RING_ENTRIES);
        assert_eq!(all.first().unwrap().timestamp_ms, 176);
        assert_eq!(all.last().unwrap().timestamp_ms, 1199);

        let exc = buffers.query_exceptions(Some(tab), Some(1150), 100);
        assert!(exc.iter().all(|e| e.is_exception && e.timestamp_ms >= 1150));

        let sink = buffers.privacy_event_sink();
        sink.on_privacy_event(PrivacyFilterEvent {
            timestamp_ms: 42,
            url: "https://tracker.example/js".to_owned(),
            source_host: "site.example".to_owned(),
            resource_kind: ResourceKind::Script,
            decision: PrivacyDecisionKind::BlockedAdblock,
            rule: Some("||tracker.example^".to_owned()),
            source_list: Some("easylist".to_owned()),
            latency_us: 15,
        });
        let priv_events = buffers.query_privacy(None, 10);
        assert_eq!(priv_events.len(), 1);
        assert_eq!(priv_events[0].url, "https://tracker.example/js");
    }
}
