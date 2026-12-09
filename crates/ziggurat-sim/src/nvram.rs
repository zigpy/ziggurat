//! The NVRAM of a simulated node, kept across power cycles.

use ziggurat_driver::zigbee_stack::{Nvram, Persisted, PersistedKey};

pub struct MemoryNvram {
    /// One entry per key
    entries: Vec<Persisted>,
}

impl Default for MemoryNvram {
    /// Fresh from the factory: no network, and a NWK frame counter of 0. Only
    /// `factory_reset` erases the counter again.
    fn default() -> Self {
        Self {
            entries: vec![Persisted::NwkFrameCounter(0)],
        }
    }
}

impl MemoryNvram {
    fn store(&mut self, persisted: Persisted) {
        self.entries.retain(|entry| entry.key() != persisted.key());
        self.entries.push(persisted);
    }
}

impl Nvram for MemoryNvram {
    async fn commit(&mut self, persisted: Persisted) {
        self.store(persisted);
    }

    async fn write(&mut self, persisted: Persisted) {
        self.store(persisted);
    }

    async fn load(&mut self) -> Vec<Persisted> {
        self.entries.clone()
    }

    async fn erase(&mut self, key: PersistedKey) {
        self.entries.retain(|entry| entry.key() != key);
    }

    async fn erase_network(&mut self) {
        self.entries
            .retain(|entry| entry.key() == PersistedKey::NwkFrameCounter);
    }

    async fn erase_all(&mut self) {
        self.entries.clear();
    }
}
