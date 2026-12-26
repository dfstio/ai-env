//! relay.log in a test: what `reqlog::log_subscriber` writes, kept.

/// relay.log's lines, as `reqlog::log_subscriber`'s formatter wrote them.
#[derive(Clone, Default)]
pub struct Written(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Written {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Written {
    pub fn lines(&self) -> Vec<String> {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap().lines().map(str::to_string).collect()
    }
}

/// Every log callsite hit so far speaks to this thread's subscriber. Tests run side by side, and with one subscriber
/// registered `tracing` caches a callsite off when its first hit comes on a thread with none: a line of that callsite
/// would then not be seen here until the cache is rebuilt, its absence proving nothing.
pub fn hear_the_relay() {
    tracing::callsite::rebuild_interest_cache();
}
