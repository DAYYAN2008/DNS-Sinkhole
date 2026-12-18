from backend.security.rate_limiter import RateLimiter


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def test_burst_then_exhaustion():
    rl = RateLimiter(rps=10, burst=5, clock=FakeClock())
    assert [rl.allow("a") for _ in range(5)] == [True] * 5
    assert rl.allow("a") is False


def test_refill_over_time_and_cap():
    clock = FakeClock()
    rl = RateLimiter(rps=10, burst=5, clock=clock)
    for _ in range(5):
        rl.allow("a")
    clock.now += 0.25  # 2.5 tokens
    assert rl.allow("a") and rl.allow("a") and not rl.allow("a")
    clock.now += 100  # capped at burst
    assert sum(rl.allow("a") for _ in range(10)) == 5


def test_clients_isolated_and_reset_and_defaults():
    rl = RateLimiter(rps=1, burst=1, clock=FakeClock())
    assert rl.allow("a") and not rl.allow("a") and rl.allow("b")
    rl.reset()
    assert rl.allow("a")
    d = RateLimiter()
    assert d.rps == 30.0 and d.burst == 60


def test_default_clock_is_monotonic():
    import time

    assert RateLimiter()._clock is time.monotonic