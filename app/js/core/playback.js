// Playback building blocks with no DOM: the clock, the batch prefetch buffer and a guard
// against stale asynchronous responses. The UI wires them to the worker and the renderers.
//
// Times are capture seconds since the first timed packet (the same scale as TimeIndex.t).

export const SPEEDS = [0.5, 1, 2, 5, 10, 25, 50, 100];

/** Thrown (or resolved as) when a newer request has superseded this one. */
export const STALE = Symbol("stale");

/**
 * Wrap an async function so only the most recent call's result is delivered; older ones
 * resolve to STALE. `bump()` invalidates everything in flight (e.g. on capture replacement).
 */
export function latestOnly(fn) {
  let seq = 0;
  const wrapped = async (...args) => {
    const my = ++seq;
    const res = await fn(...args);
    return my === seq ? res : STALE;
  };
  wrapped.bump = () => { seq++; };
  return wrapped;
}

/**
 * The playback clock. It knows nothing about rendering: `advance(dtMs, nextT)` moves the
 * playhead by wall time × speed and, with skip-idle on, jumps over silent stretches to the
 * next packet, reporting how much capture time it skipped.
 */
export class PlayClock {
  constructor({ start = 0, end = 0, speed = 1, idleWall = 1.5 } = {}) {
    this.start = start; this.end = end;
    this.a = start; this.b = end;            // selected range (defaults to the whole capture)
    this.t = start;
    this.speed = speed;
    this.playing = false;
    this.skipIdle = true;
    this.idleWall = idleWall;                 // a gap longer than this much wall time is "idle"
    this.lastSkip = null;                     // {from, to, seconds}
  }
  play() { if (this.t >= this.b) this.t = this.a; this.playing = this.b > this.a || this.t < this.b; return this; }
  pause() { this.playing = false; return this; }
  toggle() { return this.playing ? this.pause() : this.play(); }
  restart() { this.t = this.a; this.lastSkip = null; return this; }
  seek(x) { this.t = Math.max(this.a, Math.min(this.b, Number(x) || 0)); this.lastSkip = null; return this; }
  setSpeed(s) {
    const v = Number(s);
    this.speed = Number.isFinite(v) ? Math.max(SPEEDS[0], Math.min(SPEEDS[SPEEDS.length - 1], v)) : 1;
    return this;
  }
  /** Limit playback to [a, b] (clamped to the capture); null resets to the whole capture. */
  setRange(a, b) {
    if (a === null || a === undefined) { this.a = this.start; this.b = this.end; }
    else { this.a = Math.max(this.start, Math.min(a, b)); this.b = Math.min(this.end, Math.max(a, b)); }
    this.t = Math.max(this.a, Math.min(this.b, this.t));
    return this;
  }
  /**
   * Advance by `dtMs` of wall time. `nextT` is the time of the next packet after the playhead
   * (or null if unknown / none). Returns { t, ended, skipped } where skipped is the capture
   * time jumped over (0 if none).
   */
  advance(dtMs, nextT = null) {
    if (!this.playing) return { t: this.t, ended: false, skipped: 0 };
    const dt = Math.max(0, Math.min(250, dtMs)) / 1000;   // clamp long frames (background tab)
    let nt = this.t + dt * this.speed, skipped = 0;
    if (this.skipIdle && nextT !== null && nextT > nt && nextT - this.t > this.idleWall * this.speed && nextT <= this.b) {
      skipped = nextT - this.t;
      this.lastSkip = { from: this.t, to: nextT, seconds: skipped };
      nt = nextT;
    }
    let ended = false;
    if (nt >= this.b) { nt = this.b; this.playing = false; ended = true; }
    this.t = nt;
    return { t: nt, ended, skipped };
  }
}

/**
 * Prefetches playback batches ahead of the playhead and hands out the items the playhead
 * passes. `fetch(t0, t1)` must resolve to a worker batch (see core/timeline.js playbackBatch).
 * Windows are contiguous and half-open: [t0, t1). `reset()` (seek, filter change, new capture)
 * makes every in-flight response stale.
 */
export class BatchBuffer {
  constructor(fetch, { aheadWall = 2, minSpan = 0.05, maxBatches = 8 } = {}) {
    this.fetch = fetch;
    this.aheadWall = aheadWall; this.minSpan = minSpan; this.maxBatches = maxBatches;
    this.reset(0);
  }
  reset(t) {
    this.gen = (this.gen || 0) + 1;
    this.batches = [];
    this.end = t;          // fetched up to (exclusive)
    this.cursor = t;       // items before this were handed out
    this.inflight = false;
    this.nextKnown = null; // time of the first kept packet at/after `end` (from the last batch)
    this.done = false;     // reached the end of the capture
  }
  /** Request more if less than aheadWall × speed of capture time is buffered. */
  ensure(t, speed, limit = Infinity) {
    if (this.inflight || this.done) return null;
    if (this.end - t >= this.aheadWall * speed || this.end >= limit) return null;
    if (this.batches.length >= this.maxBatches) return null;
    // Nothing buffered for a while ahead? Start the window at the next known packet.
    let t0 = this.end;
    if (this.nextKnown !== null && this.nextKnown > t0 && this.nextKnown - t0 > this.aheadWall * speed) t0 = this.nextKnown;
    const t1 = Math.min(limit === Infinity ? Infinity : limit + 1e-9, t0 + Math.max(this.minSpan, this.aheadWall * speed));
    const gen = this.gen;
    this.inflight = true;
    return Promise.resolve(this.fetch(t0, t1)).then((b) => {
      if (gen !== this.gen) return STALE;          // a seek / filter change happened meanwhile
      this.inflight = false;
      if (!b) return null;
      b.k = 0;
      if (t0 > this.end) this.batches.push({ t0: this.end, t1: t0, kept: 0, total: 0, items: null, k: 0, skippedGap: true });
      this.batches.push(b);
      this.end = b.t1;
      this.nextKnown = b.nextKept ?? b.next;
      if (b.next === null && !b.truncated) this.done = true;
      return b;
    }, (err) => { if (gen === this.gen) this.inflight = false; throw err; });
  }
  /**
   * Items whose time is in [cursor, t) — what the playhead passed since last call — as a flat
   * list of { batch, k }. Batches fully behind the playhead are dropped.
   */
  take(t, inclusive = false) {
    const out = [];
    for (const b of this.batches) {
      if (!b.items) continue;
      const it = b.items, n = it.t.length;
      while (b.k < n && (it.t[b.k] < t || (inclusive && it.t[b.k] === t))) { if (it.t[b.k] >= this.cursor) out.push({ batch: b, k: b.k }); b.k++; }
    }
    this.cursor = Math.max(this.cursor, t);
    return out;
  }
  /** Drop batches entirely behind the playhead (call after accounting for them). */
  prune(t) {
    while (this.batches.length && this.batches[0].t1 <= t) this.batches.shift();
  }
  /** Time of the next buffered item after t, else the next known packet time, else null. */
  nextAfter(t) {
    for (const b of this.batches) {
      if (!b.items) continue;
      const it = b.items;
      for (let k = b.k; k < it.t.length; k++) if (it.t[k] > t) return it.t[k];
    }
    if (this.end <= t && !this.done) return null;     // not loaded that far yet: unknown
    return this.nextKnown;
  }
  /** Whether the buffer covers the playhead (otherwise the renderer should wait, not guess). */
  covers(t) { return this.end > t || this.done; }
}

/** Packet filter that selects exactly the packets an aggregate particle stands for: same
 *  source and destination node, same decoded protocol, inside its time and packet-number span. */
export function particleFilter(p) {
  const lo = (Math.floor(p.t * 1e6) / 1e6).toFixed(6), hi = (Math.ceil(p.tEnd * 1e6) / 1e6).toFixed(6);
  return `node.src==${p.s} and node.dst==${p.d} and proto.top==${p.proto} and time>=${lo} and time<=${hi} and no>=${p.firstNo} and no<=${p.lastNo}`;
}
/** Seconds as a filter-safe decimal range around [a, b] (rounded outwards to the microsecond). */
export function timeFilter(a, b) {
  return `time>=${(Math.floor(a * 1e6) / 1e6).toFixed(6)} and time<=${(Math.ceil(b * 1e6) / 1e6).toFixed(6)}`;
}
