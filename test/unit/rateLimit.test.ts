import { afterEach, describe, expect, it, vi } from "vitest";
import { createRateLimiter } from "../../src/rateLimit.js";

afterEach(() => {
  vi.useRealTimers();
});

describe("rateLimiter", () => {
  it("blocks after maxFailures within the window and reports Retry-After", () => {
    vi.useFakeTimers();
    vi.setSystemTime(0);
    const rl = createRateLimiter({ enabled: true, windowMs: 60_000, maxFailures: 3 });
    rl.fail("1.2.3.4");
    rl.fail("1.2.3.4");
    expect(rl.blocked("1.2.3.4")).toBe(false);
    rl.fail("1.2.3.4");
    expect(rl.blocked("1.2.3.4")).toBe(true);
    expect(rl.retryAfterSeconds("1.2.3.4")).toBe(60);
  });

  it("expirs the window (fixed window semantics)", () => {
    vi.useFakeTimers();
    vi.setSystemTime(0);
    const rl = createRateLimiter({ enabled: true, windowMs: 60_000, maxFailures: 3 });
    for (let i = 0; i < 5; i++) rl.fail("a");
    expect(rl.blocked("a")).toBe(true);
    vi.setSystemTime(61_000);
    expect(rl.blocked("a")).toBe(false);
    rl.fail("a");
    expect(rl.blocked("a")).toBe(false);
  });

  it("success clears the failure state", () => {
    const rl = createRateLimiter({ enabled: true, windowMs: 60_000, maxFailures: 2 });
    rl.fail("ip");
    rl.fail("ip");
    expect(rl.blocked("ip")).toBe(true);
    rl.success("ip");
    expect(rl.blocked("ip")).toBe(false);
    expect(rl.retryAfterSeconds("ip")).toBe(0);
  });

  it("buckets per IP", () => {
    const rl = createRateLimiter({ enabled: true, windowMs: 60_000, maxFailures: 1 });
    rl.fail("x");
    expect(rl.blocked("x")).toBe(true);
    expect(rl.blocked("y")).toBe(false);
  });

  it("disabled limiter never blocks nor records", () => {
    const rl = createRateLimiter({ enabled: false, windowMs: 60_000, maxFailures: 1 });
    rl.fail("x");
    expect(rl.blocked("x")).toBe(false);
    expect(rl.size()).toBe(0);
  });
});
