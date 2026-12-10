//! Small tasks multiplexed on one executor slot.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::Ordering as AtomicOrdering;

use futures::stream::{FuturesUnordered, StreamExt};

use crate::runtime::Runtime;
use crate::sync::{Mutex, Notify};
use ziggurat_phy::{RadioPhy, SecondaryPhy};

use super::ZigbeeStack;

type Tasklet = Pin<Box<dyn Future<Output = ()> + Send>>;

/// The inbox of not-yet-started tasklets.
#[derive(Default)]
pub struct Tasklets {
    injected: Mutex<Vec<Tasklet>>,
    wake: Notify,
}

impl core::fmt::Debug for Tasklets {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Tasklets")
            .field("injected", &self.injected.lock().len())
            .finish()
    }
}

impl<P: RadioPhy, S: SecondaryPhy, R: Runtime> ZigbeeStack<P, S, R> {
    /// Hand a tasklet to the runner, or drop it if the stack is shut down. The future
    /// must own its stack reference (capture an `Arc`); it starts on the runner's next
    /// pass.
    pub(crate) fn push_tasklet(&self, tasklet: impl Future<Output = ()> + Send + 'static) {
        let mut injected = self.tasklets.injected.lock();
        if self.closed.load(AtomicOrdering::Relaxed) {
            return;
        }
        injected.push(Box::pin(tasklet));
        drop(injected);

        self.tasklets.wake.notify_one();
    }

    /// Drop the tasklets that have not started.
    pub(super) fn drop_queued_tasklets(&self) {
        let queued = core::mem::take(&mut *self.tasklets.injected.lock());
        drop(queued);
    }

    /// Drive every in-flight tasklet, multiplexed on this one task.
    pub(super) async fn tasklet_task(&self) {
        let mut running: FuturesUnordered<Tasklet> = FuturesUnordered::new();

        loop {
            running.extend(self.tasklets.injected.lock().drain(..));

            // `next()` on an empty set is `None` immediately, not pending: park on the
            // inbox wake instead of spinning.
            if running.is_empty() {
                self.tasklets.wake.notified().await;
                continue;
            }

            // Wake on a tasklet finishing or a new injection. Dropping the losing
            // `next()` future drops only the poll adapter, never the tasklets.
            let injected = core::pin::pin!(self.tasklets.wake.notified());
            let _ = futures::future::select(running.next(), injected).await;
        }
    }
}
