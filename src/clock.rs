use std::sync::LazyLock;

use quanta::Clock;

static CLOCK: LazyLock<Clock> = LazyLock::new(Clock::new);

#[inline]
pub fn now() -> u64 {
    CLOCK.raw()
}
