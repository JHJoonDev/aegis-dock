use aegis_core::anim::Tween;

/// Keep the core timer contract while using a constant-speed transition.
pub struct LinearTween {
    clock: Tween,
    from: f32,
    to: f32,
    start: u64,
    duration: u32,
    full_duration: u32,
}
impl LinearTween {
    pub fn new(from: f32, to: f32, start: u64, full_duration: u32) -> Self {
        let duration = (full_duration as f32 * (to - from).abs()).round() as u32;
        Self {
            clock: Tween::new(from, to, start, duration),
            from,
            to,
            start,
            duration,
            full_duration,
        }
    }
    pub fn value(&self, now: u64) -> f32 {
        let progress = if self.duration == 0 {
            1.0
        } else {
            (now.saturating_sub(self.start) as f32 / self.duration as f32).clamp(0.0, 1.0)
        };
        self.from + (self.to - self.from) * progress
    }
    pub fn done(&self, now: u64) -> bool {
        self.clock.done(now)
    }
    pub fn retarget(&mut self, to: f32, now: u64) {
        *self = Self::new(self.value(now), to, now, self.full_duration);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn halfway_is_linear_and_reversal_starts_without_a_jump() {
        let mut tween = LinearTween::new(0.0, 1.0, 0, 200);
        assert_eq!(tween.value(100), 0.5);
        tween.retarget(0.0, 100);
        assert_eq!(tween.value(100), 0.5);
        assert_eq!(tween.value(150), 0.25);
        tween.retarget(1.0, 150);
        assert_eq!(tween.value(250), 0.75);
        assert!(tween.done(300));
    }
}
