//! A rolling capture-time histogram with a fixed memory cost even across long gaps

#[derive(Default)]
pub(super) struct Timeline {
    pub span: usize,
    latest: Option<i128>,
    pub frames: [u64; 30],
    pub review: [u64; 30],
    pub omitted: u64,
}

impl Timeline {
    pub(super) fn include(&mut self, stamp: Option<i128>, issue: u64) {
        let Some(stamp) = stamp else {
            self.omitted += 1;
            return;
        };
        let second = stamp.div_euclid(1_000_000_000);
        let latest = self.latest.get_or_insert(second);
        if second > *latest {
            let shift = usize::try_from(second - *latest)
                .unwrap_or(usize::MAX)
                .min(self.frames.len());
            for bins in [&mut self.frames, &mut self.review] {
                let (expired, _) = bins.split_at_mut(shift);
                expired.fill(0);
                bins.rotate_left(shift);
            }
            self.span = (self.span + shift).min(self.frames.len());
            *latest = second;
        }
        // Late observations still count in the correct second if it remains visible
        if let Ok(age) = usize::try_from(*latest - second)
            && let Some((frames, review)) =
                self.frames.iter_mut().zip(&mut self.review).rev().nth(age)
        {
            self.span = self.span.max(age + 1);
            *frames += 1;
            *review += issue;
        } else {
            self.omitted += 1;
        }
    }
}
