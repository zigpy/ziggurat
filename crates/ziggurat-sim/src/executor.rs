//! A deterministic single-threaded executor on a virtual clock.

// Tasks run in the order they are woken. When no task can run, the clock jumps to the
// next timer, so a sleep costs no wall time. The clock, the timers and the random
// source live in thread-locals, because `Runtime` has no `self`: one simulation runs
// per thread at a time.

use std::cell::{Cell, RefCell};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, VecDeque};
use std::future::Future;
use std::ops::Add;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

use rand::rngs::Xoshiro256PlusPlus;
use rand::{Rng, SeedableRng};
use tracing::Instrument;
use ziggurat_runtime::runtime::{RtInstant, Runtime, Spawn, SpawnedTask};
use ziggurat_runtime::sync::Mutex;

/// Microseconds since the simulation started.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct SimInstant(pub u64);

impl SimInstant {
    pub const fn as_micros(self) -> u64 {
        self.0
    }
}

impl Add<Duration> for SimInstant {
    type Output = Self;

    fn add(self, rhs: Duration) -> Self {
        // A sleep for `Duration::MAX` is a sleep forever
        Self(
            self.0
                .saturating_add(u64::try_from(rhs.as_micros()).unwrap_or(u64::MAX)),
        )
    }
}

impl RtInstant for SimInstant {
    fn saturating_duration_since(self, earlier: Self) -> Duration {
        Duration::from_micros(self.0.saturating_sub(earlier.0))
    }
}

/// Wake `waker` at `deadline`; `sequence` orders timers with equal deadlines.
struct Timer {
    deadline: SimInstant,
    sequence: u64,
    waker: Waker,
}

impl PartialEq for Timer {
    fn eq(&self, other: &Self) -> bool {
        (self.deadline, self.sequence) == (other.deadline, other.sequence)
    }
}

impl Eq for Timer {}

impl PartialOrd for Timer {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Timer {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.deadline, self.sequence).cmp(&(other.deadline, other.sequence))
    }
}

thread_local! {
    static RUNNING: Cell<bool> = const { Cell::new(false) };
    static NOW: Cell<SimInstant> = const { Cell::new(SimInstant(0)) };
    static TIMERS: RefCell<BinaryHeap<Reverse<Timer>>> = const { RefCell::new(BinaryHeap::new()) };
    static NEXT_TIMER: Cell<u64> = const { Cell::new(0) };
    static RNG: RefCell<Xoshiro256PlusPlus> = RefCell::new(Xoshiro256PlusPlus::seed_from_u64(0));
    static SPAWNED: RefCell<Vec<(u64, SpawnedTask)>> = const { RefCell::new(Vec::new()) };
    static CANCELLED: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) };
    static NEXT_GROUP: Cell<u64> = const { Cell::new(1) };
}

fn assert_running() {
    assert!(
        RUNNING.get(),
        "the simulation runtime is used outside of a simulation"
    );
}

pub fn now() -> SimInstant {
    assert_running();
    NOW.get()
}

/// Draw from the simulation's random source.
pub fn rng<T>(draw: impl FnOnce(&mut Xoshiro256PlusPlus) -> T) -> T {
    assert_running();
    RNG.with_borrow_mut(draw)
}

fn add_timer(deadline: SimInstant, waker: Waker) {
    let sequence = NEXT_TIMER.get();
    NEXT_TIMER.set(sequence + 1);

    TIMERS.with_borrow_mut(|timers| {
        timers.push(Reverse(Timer {
            deadline,
            sequence,
            waker,
        }));
    });
}

/// Resolves at `deadline`.
pub struct Sleep {
    deadline: SimInstant,
    waker: Option<Waker>,
}

impl Future for Sleep {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if now() >= self.deadline {
            return Poll::Ready(());
        }

        // A timer whose sleep was dropped only wakes its task for nothing
        if !self
            .waker
            .as_ref()
            .is_some_and(|waker| waker.will_wake(cx.waker()))
        {
            self.waker = Some(cx.waker().clone());
            add_timer(self.deadline, cx.waker().clone());
        }

        Poll::Pending
    }
}

pub const fn sleep_until(deadline: SimInstant) -> Sleep {
    Sleep {
        deadline,
        waker: None,
    }
}

pub fn sleep(duration: Duration) -> Sleep {
    sleep_until(now() + duration)
}

/// Run a task outside of any stack, never cancelled.
pub fn spawn(task: impl Future<Output = ()> + Send + 'static) {
    assert_running();
    SPAWNED.with_borrow_mut(|spawned| spawned.push((0, Box::pin(task))));
}

/// The [`Runtime`] of simulated nodes.
#[derive(Debug, Clone, Copy)]
pub struct SimRuntime;

impl Runtime for SimRuntime {
    type Instant = SimInstant;
    type Spawner = SimSpawner;

    fn now() -> SimInstant {
        now()
    }

    fn fill_random(buf: &mut [u8]) {
        rng(|rng| rng.fill_bytes(buf));
    }

    fn sleep(duration: Duration) -> impl Future<Output = ()> + Send {
        sleep(duration)
    }

    fn sleep_until(deadline: SimInstant) -> impl Future<Output = ()> + Send {
        sleep_until(deadline)
    }
}

/// Spawns one stack's tasks as a group that shuts down on its own, logging in `span`.
pub struct SimSpawner {
    group: u64,
    span: tracing::Span,
}

impl SimSpawner {
    pub fn new(span: tracing::Span) -> Self {
        let group = NEXT_GROUP.get();
        NEXT_GROUP.set(group + 1);
        Self { group, span }
    }
}

// A clone is a new group in the same span, so each stack can get its own
impl Clone for SimSpawner {
    fn clone(&self) -> Self {
        Self::new(self.span.clone())
    }
}

impl Spawn for SimSpawner {
    fn spawn(&self, task: SpawnedTask) {
        assert_running();
        let task = Box::pin(task.instrument(self.span.clone()));
        SPAWNED.with_borrow_mut(|spawned| spawned.push((self.group, task)));
    }

    fn shutdown(&self) -> impl Future<Output = ()> + Send {
        CANCELLED.with_borrow_mut(|cancelled| cancelled.push(self.group));

        // The executor drops the group's tasks before it polls any task again
        let mut yielded = false;
        std::future::poll_fn(move |cx| {
            if yielded {
                Poll::Ready(())
            } else {
                yielded = true;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        })
    }
}

/// A task in the table, or the future `block_on` drives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TaskId {
    Main,
    Spawned(usize),
}

struct TaskWaker {
    id: TaskId,
    ready: Arc<Mutex<VecDeque<TaskId>>>,
}

impl Wake for TaskWaker {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.ready.lock().push_back(self.id);
    }
}

struct Task {
    group: u64,
    future: SpawnedTask,
    waker: Waker,
}

/// A simulation: its clock, its random source and its tasks.
pub struct Sim {
    /// Indexed by spawn order; a finished task leaves `None`
    tasks: Vec<Option<Task>>,
    ready: Arc<Mutex<VecDeque<TaskId>>>,
}

impl Sim {
    pub fn new(seed: u64) -> Self {
        assert!(
            !RUNNING.get(),
            "a simulation is already running on this thread"
        );

        RUNNING.set(true);
        NOW.set(SimInstant(0));
        TIMERS.with_borrow_mut(BinaryHeap::clear);
        NEXT_TIMER.set(0);
        RNG.set(Xoshiro256PlusPlus::seed_from_u64(seed));
        SPAWNED.with_borrow_mut(Vec::clear);
        CANCELLED.with_borrow_mut(Vec::clear);

        Self {
            tasks: Vec::new(),
            ready: Arc::new(Mutex::new(VecDeque::new())),
        }
    }

    /// Run the simulation until `future` completes. Panics on a deadlock.
    pub fn block_on<F: Future>(&mut self, future: F) -> F::Output {
        let mut future = pin!(future);
        let main_waker = Waker::from(Arc::new(TaskWaker {
            id: TaskId::Main,
            ready: self.ready.clone(),
        }));
        self.ready.lock().push_back(TaskId::Main);

        loop {
            self.adopt_spawned();
            self.drop_cancelled();

            let next = self.ready.lock().pop_front();

            match next {
                Some(TaskId::Main) => {
                    if let Poll::Ready(output) =
                        future.as_mut().poll(&mut Context::from_waker(&main_waker))
                    {
                        return output;
                    }
                }
                Some(TaskId::Spawned(index)) => self.poll_task(index),
                None => self.advance_clock(),
            }
        }
    }

    fn adopt_spawned(&mut self) {
        let spawned = SPAWNED.with_borrow_mut(std::mem::take);

        for (group, future) in spawned {
            let index = self.tasks.len();
            let waker = Waker::from(Arc::new(TaskWaker {
                id: TaskId::Spawned(index),
                ready: self.ready.clone(),
            }));
            self.tasks.push(Some(Task {
                group,
                future,
                waker,
            }));
            self.ready.lock().push_back(TaskId::Spawned(index));
        }
    }

    fn drop_cancelled(&mut self) {
        let cancelled = CANCELLED.with_borrow_mut(std::mem::take);

        for group in cancelled {
            for slot in &mut self.tasks {
                if slot.as_ref().is_some_and(|task| task.group == group) {
                    *slot = None;
                }
            }
        }
    }

    fn poll_task(&mut self, index: usize) {
        // A wake can outlive its task
        let Some(task) = self.tasks[index].as_mut() else {
            return;
        };

        if task
            .future
            .as_mut()
            .poll(&mut Context::from_waker(&task.waker))
            .is_ready()
        {
            self.tasks[index] = None;
        }
    }

    /// Jump to the next deadline and wake every timer set for it.
    fn advance_clock(&self) {
        let deadline = TIMERS.with_borrow(|timers| timers.peek().map(|timer| timer.0.deadline));
        let deadline = deadline.expect("deadlock: nothing is ready and no timer is set");

        NOW.set(NOW.get().max(deadline));

        loop {
            let timer = TIMERS.with_borrow_mut(|timers| {
                if timers
                    .peek()
                    .is_some_and(|timer| timer.0.deadline <= deadline)
                {
                    timers.pop()
                } else {
                    None
                }
            });

            match timer {
                Some(Reverse(timer)) => timer.waker.wake(),
                None => break,
            }
        }
    }
}

impl Drop for Sim {
    fn drop(&mut self) {
        // Task futures may touch the runtime as they drop
        self.tasks.clear();
        SPAWNED.with_borrow_mut(Vec::clear);
        TIMERS.with_borrow_mut(BinaryHeap::clear);
        RUNNING.set(false);
    }
}
