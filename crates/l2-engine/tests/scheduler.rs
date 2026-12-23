use l2_engine::{EngineConfig, EngineError, Event, EventEngine, ManualClock, MonoTime};
use std::error::Error;

#[test]
fn mixed_deadlines_after_timer_refill() -> Result<(), Box<dyn Error>> {
    // Assign each of six submissions independently to time zero or one
    for mask in 0..64_u64 {
        let at = |slot: u32| MonoTime::from_nanos((mask >> slot) & 1);
        let mut engine = EventEngine::with_default_clock(EngineConfig::new(2, 3, 2)?)?;
        let first = engine.set_timer_at(at(0))?;
        let removed = engine.set_timer_at(at(1))?;
        let third = engine.set_timer_at(at(2))?;
        engine.enqueue_at(at(3), Event::SourceClosed)?;
        engine.enqueue_at(at(4), Event::CaptureGap { dropped: 1 })?;

        assert_eq!(
            engine.set_timer_at(at(5)),
            Err(EngineError::TimerLimitReached { limit: 3 })
        );
        assert!(engine.cancel_timer(removed));
        let fourth = engine.set_timer_at(at(5))?;
        assert_eq!(fourth.get(), 4);
        assert!(!engine.cancel_timer(removed));

        // Stable sorting preserves event FIFO, then timer creation order within ties
        let mut expected = [
            (at(3), Event::SourceClosed),
            (at(4), Event::CaptureGap { dropped: 1 }),
            (at(0), Event::TimerExpired(first)),
            (at(2), Event::TimerExpired(third)),
            (at(5), Event::TimerExpired(fourth)),
        ];
        expected.sort_by_key(|(time, _)| *time);
        let mut sequence = 0;
        for now in [MonoTime::ZERO, MonoTime::from_nanos(1)] {
            *engine.clock_mut() = ManualClock::at(now);
            for (_, event) in expected.iter().filter(|(time, _)| *time == now) {
                let actual = engine.next_ready()?.ok_or("missing due work")?;
                sequence += 1;
                assert_eq!(
                    (actual.at(), actual.event(), actual.sequence().get()),
                    (now, event, sequence),
                    "mask {mask:06b}"
                );
            }
            assert_eq!(engine.next_ready()?, None, "mask {mask:06b}");
        }
        assert_eq!((engine.pending_events(), engine.pending_timers()), (0, 0));
    }
    Ok(())
}

#[test]
fn regressed_clock_preserves_due_work() -> Result<(), Box<dyn Error>> {
    let mut engine = EventEngine::with_default_clock(EngineConfig::default())?;
    engine.clock_mut().advance_nanos(1)?;
    engine.enqueue(Event::SourceClosed)?;
    engine.next_ready()?.ok_or("missing initial delivery")?;

    // Simulate a faulty clock after establishing the last delivery time
    *engine.clock_mut() = ManualClock::new();
    let timer = engine.set_timer_at(MonoTime::ZERO)?;
    engine.enqueue(Event::SourceClosed)?;
    assert_eq!(engine.next_ready(), Err(EngineError::QueueInvariant));
    assert!(engine.cancel_timer(timer));
    assert_eq!(engine.cleanup().discarded_events, 1);
    Ok(())
}
