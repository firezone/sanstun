//! The crate's internal point in time.

use core::ops::{Add, Sub};
use core::time::Duration;
use jiff::SignedDuration;

/// A point in time as the duration since the Unix epoch, with arithmetic that saturates instead of
/// panicking.
///
/// [`jiff::Timestamp`]'s `+` panics on overflow. On targets whose panic handler prints messages,
/// any reachable use pulls jiff's error formatting, 100–185 KB, into the binary. sanstun keeps time
/// in this type internally and converts at the public API. Storing a duration keeps the arithmetic
/// to a few integer operations; only converting back to a [`jiff::Timestamp`] checks jiff's range.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Timestamp(SignedDuration);

impl Timestamp {
    /// Returns the time from `earlier` to `self`, negative if `self` is earlier.
    pub(crate) fn duration_since(self, earlier: Timestamp) -> SignedDuration {
        self.0.saturating_sub(earlier.0)
    }
}

impl From<jiff::Timestamp> for Timestamp {
    fn from(timestamp: jiff::Timestamp) -> Self {
        Timestamp(timestamp.as_duration())
    }
}

impl From<Timestamp> for jiff::Timestamp {
    /// Saturates at jiff's earliest or latest timestamp.
    fn from(time: Timestamp) -> Self {
        jiff::Timestamp::from_duration(time.0).unwrap_or(if time.0.is_negative() {
            jiff::Timestamp::MIN
        } else {
            jiff::Timestamp::MAX
        })
    }
}

impl Add<Duration> for Timestamp {
    type Output = Timestamp;

    #[inline]
    fn add(self, duration: Duration) -> Timestamp {
        let duration = SignedDuration::try_from(duration).unwrap_or(SignedDuration::MAX);

        Timestamp(self.0.saturating_add(duration))
    }
}

impl Sub<Duration> for Timestamp {
    type Output = Timestamp;

    fn sub(self, duration: Duration) -> Timestamp {
        let duration = SignedDuration::try_from(duration).unwrap_or(SignedDuration::MAX);

        Timestamp(self.0.saturating_sub(duration))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arithmetic_saturates_at_jiffs_limits() {
        let max = Timestamp::from(jiff::Timestamp::MAX);
        let min = Timestamp::from(jiff::Timestamp::MIN);

        assert_eq!(
            jiff::Timestamp::from(max + Duration::from_secs(1)),
            jiff::Timestamp::MAX
        );
        assert_eq!(
            jiff::Timestamp::from(max + Duration::MAX),
            jiff::Timestamp::MAX
        );
        assert_eq!(
            jiff::Timestamp::from(min - Duration::from_secs(1)),
            jiff::Timestamp::MIN
        );
        assert_eq!(
            jiff::Timestamp::from(min - Duration::MAX),
            jiff::Timestamp::MIN
        );
    }

    #[test]
    fn arithmetic_matches_jiff_within_range() {
        let time = Timestamp::from(jiff::Timestamp::constant(1_700_000_000, 123_456_789));
        let duration = Duration::new(5, 900_000_000);

        assert_eq!(
            jiff::Timestamp::from(time + duration),
            jiff::Timestamp::from(time) + duration
        );
        assert_eq!(
            jiff::Timestamp::from(time - duration),
            jiff::Timestamp::from(time) - duration
        );
        assert_eq!(
            (time + duration).duration_since(time),
            SignedDuration::try_from(duration).unwrap()
        );
    }
}
