'use strict';

/**
 * In-memory sliding-window rate limiter.
 * Keys are kept in memory only (never persisted, never logged).
 * Used for per-IP limits and per-session signal limits.
 */
class RateLimiter {
  constructor() {
    this.windows = new Map(); // key -> array of timestamps (ms)
  }

  /**
   * @param {string} key
   * @param {number} limit max events in the window
   * @param {number} windowMs window length in ms
   * @returns {boolean} true if the event is allowed (and recorded)
   */
  allow(key, limit, windowMs) {
    const now = Date.now();
    let arr = this.windows.get(key);
    if (!arr) {
      arr = [];
      this.windows.set(key, arr);
    }
    // Drop timestamps outside the window.
    while (arr.length > 0 && arr[0] <= now - windowMs) arr.shift();
    if (arr.length >= limit) return false;
    arr.push(now);
    return true;
  }

  /** Drop old entries so the map does not grow forever. */
  sweep() {
    const now = Date.now();
    for (const [key, arr] of this.windows) {
      while (arr.length > 0 && arr[0] <= now - 15 * 60 * 1000) arr.shift();
      if (arr.length === 0) this.windows.delete(key);
    }
  }
}

module.exports = { RateLimiter };
