//! Time-based animation independent of any windowing or rendering system.

use serde::{Deserialize, Serialize};

/// Cubic ease-out, with input clamped to `[0, 1]` (NaN becomes zero).
pub fn ease_out_cubic(t: f32) -> f32 {
    let t = if t.is_nan() { 0.0 } else { t.clamp(0.0, 1.0) };
    1.0 - (1.0 - t).powi(3)
}

/// A cubic ease-out interpolation measured in monotonic milliseconds.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Tween {
    from: f32,
    to: f32,
    start_ms: u64,
    duration_ms: u32,
}

impl Tween {
    /// Construct an animation; a zero duration reaches `to` immediately.
    pub fn new(from: f32, to: f32, start_ms: u64, duration_ms: u32) -> Self {
        Self {
            from,
            to,
            start_ms,
            duration_ms,
        }
    }

    /// Sample the animation; times before its start return the starting value.
    pub fn value(&self, now_ms: u64) -> f32 {
        if self.duration_ms == 0 || self.done(now_ms) {
            return self.to;
        }
        let t = now_ms.saturating_sub(self.start_ms) as f32 / self.duration_ms as f32;
        self.from + (self.to - self.from) * ease_out_cubic(t)
    }

    /// Return whether the animation has reached its end, without timestamp overflow.
    pub fn done(&self, now_ms: u64) -> bool {
        now_ms >= self.start_ms
            && now_ms.saturating_sub(self.start_ms) >= u64::from(self.duration_ms)
    }

    /// Start toward a new target from the current value, retaining the duration.
    ///
    /// Retargeting preserves value continuity for nonzero-duration animations.
    /// Zero-duration animations immediately take the new target value.
    pub fn retarget(&mut self, to: f32, now_ms: u64) {
        self.from = self.value(now_ms);
        self.to = to;
        self.start_ms = now_ms;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn easing_boundaries_and_monotonicity() {
        assert_eq!(ease_out_cubic(-1.0), 0.0);
        assert_eq!(ease_out_cubic(2.0), 1.0);
        assert_eq!(ease_out_cubic(f32::NAN), 0.0);
        for i in 0..100 {
            assert!(ease_out_cubic(i as f32 / 100.0) <= ease_out_cubic((i + 1) as f32 / 100.0));
        }
    }

    #[test]
    fn tween_endpoints_and_retarget_are_continuous() {
        let mut tween = Tween::new(0.0, 1.0, 100, 150);
        assert_eq!(tween.value(0), 0.0);
        assert_eq!(tween.value(100), 0.0);
        assert!(!tween.done(249));
        assert!(tween.done(250));
        assert_eq!(tween.value(300), 1.0);
        let value = tween.value(175);
        tween.retarget(0.0, 175);
        assert_eq!(tween.value(175), value);
        assert_eq!(tween.value(325), 0.0);
    }

    #[test]
    fn zero_duration_and_large_timestamps() {
        let tween = Tween::new(2.0, 4.0, 0, 0);
        assert_eq!(tween.value(0), 4.0);
        assert!(tween.done(0));
        let tween = Tween::new(0.0, 1.0, u64::MAX - 10, 100);
        assert!(!tween.done(u64::MAX));
        assert!(tween.value(u64::MAX) < 1.0);
    }
}
