//! Interface-independent application events. The TUI and any future GUI
//! subscribe to the same bus; events never carry secrets or message content.

use pingme_config::NetworkMode;
use tokio::sync::broadcast;

/// Bounded so a stalled subscriber cannot grow memory without limit
/// (slow subscribers observe `RecvError::Lagged` instead).
const CAPACITY: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Initialized,
    Opened { schema_version: u32 },
    NetworkModeChanged { mode: NetworkMode },
}

#[derive(Debug, Clone)]
pub struct EventBus {
    tx: broadcast::Sender<Event>,
}

impl EventBus {
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(CAPACITY);
        EventBus { tx }
    }

    /// Returns the number of subscribers that received the event. Having no
    /// subscribers is normal (a headless CLI run), not an error.
    pub fn publish(&self, event: Event) -> usize {
        self.tx.send(event).unwrap_or(0)
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.tx.subscribe()
    }
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn subscribers_receive_events_in_order() {
        let bus = EventBus::new();
        let mut rx = bus.subscribe();
        assert_eq!(bus.publish(Event::Initialized), 1);
        bus.publish(Event::Opened { schema_version: 1 });
        assert_eq!(rx.try_recv().ok(), Some(Event::Initialized));
        assert_eq!(
            rx.try_recv().ok(),
            Some(Event::Opened { schema_version: 1 })
        );
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn publishing_without_subscribers_is_not_an_error() {
        assert_eq!(EventBus::new().publish(Event::Initialized), 0);
    }
}
