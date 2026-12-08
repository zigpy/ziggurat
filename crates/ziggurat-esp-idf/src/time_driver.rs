//! `embassy-time` driver over the platform layer: `now` reads esp_timer's monotonic
//! microseconds, alarms use the glue's one-shot esp_timer, whose expiry calls
//! `ziggurat_timer_fired` on the Ziggurat task. Ticks are microseconds.

use core::cell::RefCell;
use core::task::Waker;

use critical_section::Mutex;
use embassy_time_driver::Driver;
use embassy_time_queue_utils::Queue;

use crate::platform;

struct IdfTimeDriver {
    queue: Mutex<RefCell<Queue>>,
}

embassy_time_driver::time_driver_impl!(
    static DRIVER: IdfTimeDriver = IdfTimeDriver {
        queue: Mutex::new(RefCell::new(Queue::new())),
    }
);

impl IdfTimeDriver {
    fn now64(&self) -> u64 {
        unsafe { platform::ziggurat_platform_time_now_us() }
    }

    /// Program (or cancel, for `u64::MAX`) the timer. `false` if `at` already passed.
    fn set_alarm(&self, at: u64) -> bool {
        if at != u64::MAX && at <= self.now64() {
            return false;
        }
        unsafe { platform::ziggurat_platform_timer_arm(at) };
        true
    }

    /// Re-arm to the queue's next deadline, waking expired timers. The timer is armed
    /// outside the critical section, since arming calls into esp_timer; only the Ziggurat
    /// task gets here, so nothing changes the queue in between.
    fn rearm(&self) {
        loop {
            let next = critical_section::with(|cs| {
                self.queue.borrow_ref_mut(cs).next_expiration(self.now64())
            });
            if self.set_alarm(next) {
                break;
            }
        }
    }
}

impl Driver for IdfTimeDriver {
    fn now(&self) -> u64 {
        self.now64()
    }

    fn schedule_wake(&self, at: u64, waker: &Waker) {
        let changed =
            critical_section::with(|cs| self.queue.borrow_ref_mut(cs).schedule_wake(at, waker));
        if changed {
            self.rearm();
        }
    }
}

pub fn timer_fired() {
    DRIVER.rearm();
}
