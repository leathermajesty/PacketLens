// Playback controller: connects the clock, the batch buffer and the worker, and keeps the list
// of particles that the renderers draw. No DOM: the frame scheduler and the clock source are
// injected, so it runs under Node tests too.
//
// Three loops stay separate:
//   playback clock  PlayClock.advance(), once per animation frame, only while playing
//   worker queries  BatchBuffer.ensure(): bounded windows ahead of the playhead, async
//   rendering       onFrame() → the renderer draws the static graph (cached) + particles
// When paused (or the workspace is hidden) the frame loop stops completely.

import { PlayClock, BatchBuffer } from "./playback.js";

export const PARTICLE_MS = 900;     // wall time a particle takes from source to destination
export const MAX_PARTICLES = 1500;  // beyond this, new packets merge into a labelled aggregate

export function createPlayer({ request, getQuery, onFrame, onStatus, raf, caf, now, isShown = () => true }) {
  const clock = new PlayClock();
  let q = null;                        // current query: { limits, expanded, pinned, protos, expr, mapKey, ids }
  const buffer = new BatchBuffer((t0, t1) => fetchBatch(t0, t1), { aheadWall: 2 });
  let particles = [];
  let anim = 0, last = 0, rafId = 0, running = false, disposed = false;
  let tallies = zero();
  let processed = 0, waiting = false;
  let names = {};                      // protocol id -> name (from batches)
  let retryAt = 0;
  const latest = new Map();            // edge>direction>protocol -> newest particle (for folding)                     // after an empty / failed answer, don't re-ask every frame

  // packets = every packet the playhead passed since the last seek, split exactly into
  // kept (drawable) + unplaced + sameNode + filteredOut; kept = drawn + hidden (node hidden by a
  // "Show" checkbox or not yet observed) + overflow (too many in flight to animate);
  // aggregated = kept packets that came from the worker as aggregates (high volume).
  function zero() { return { packets: 0, kept: 0, drawn: 0, hidden: 0, overflow: 0, aggregated: 0, unplaced: 0, sameNode: 0, filteredOut: 0, skipped: 0 }; }

  async function fetchBatch(t0, t1) {
    const query = q;
    if (!query) return null;
    const res = await request("batch", { t0, t1, limits: query.limits, expanded: query.expanded, pinned: query.pinned, protos: query.protos, expr: query.expr, maxItems: 400 });
    const b = res?.batch;
    if (!b || query !== q || b.mapKey !== query.mapKey) { retryAt = now() + 300; return null; }   // the graph changed meanwhile
    Object.assign(names, b.names);
    return b;
  }

  function load({ start, end }) {
    clock.start = start; clock.end = end; clock.setRange(null); clock.pause(); clock.restart();
    resetQuery();
    status();
  }
  function resetQuery() {
    q = getQuery();
    buffer.reset(clock.t);
    particles = []; latest.clear();
    tallies = zero();
    processed = 0;
    syncProcessed();
  }

  // Asking for "processed" goes to the worker (exact, uses binary search), at most ~5×/s.
  let lastSync = -1e9, syncSeq = 0;
  function syncProcessed(force = true) {
    const tNow = now();
    if (!force && tNow - lastSync < 200) return;
    lastSync = tNow;
    const my = ++syncSeq, t = clock.t;
    request("seek", { t }).then((r) => { if (my === syncSeq && r && !disposed) { processed = r.processed; status(); } }, () => {});
  }

  function schedule() {
    if (running || disposed) return;
    running = true;
    last = now();
    rafId = raf(frame);
  }
  function frame() {
    if (disposed) return;
    const tNow = now(), dt = tNow - last;
    last = tNow;
    if (clock.playing) {
      // Never run ahead of the data: wait at the buffered edge instead of skipping packets.
      const covered = buffer.covers(clock.t + 1e-9);
      waiting = !covered;
      if (covered) {
        const before = clock.t;
        const r = clock.advance(dt, buffer.nextAfter(clock.t));
        if (!buffer.done && clock.t > buffer.end) clock.t = Math.max(before, buffer.end);
        if (r.skipped) tallies.skipped += r.skipped;
        // At the end of the range, packets stamped exactly at the end belong to it.
        const atEnd = clock.t >= clock.b;
        spawn(buffer.take(clock.t, atEnd));
        account(atEnd);
        buffer.prune(clock.t);
        if (r.ended) status();
      }
      if (now() >= retryAt) buffer.ensure(clock.t, clock.speed, clock.b)?.then(() => {}, () => { retryAt = now() + 1000; });
      anim += dt;
      syncProcessed(false);
    }
    particles = particles.filter((p) => anim - p.born < p.dur);
    onFrame?.();
    status();
    running = false;
    if (clock.playing) schedule();
  }

  /** Add up each batch once the playhead has passed its window (or reached the range end). */
  function account(atEnd = false) {
    for (const b of buffer.batches) {
      if (b.counted || !b.items) continue;
      if (b.t1 > clock.t && !(atEnd && b.t0 <= clock.t)) continue;
      b.counted = true;
      tallies.packets += b.total; tallies.kept += b.kept; tallies.unplaced += b.unplaced;
      tallies.sameNode += b.sameNode; tallies.filteredOut += b.filteredOut;
      tallies.drawn += b.drawn || 0; tallies.hidden += b.hidden || 0; tallies.overflow += b.overflow || 0;   // same packet set as the rest
      if (b.mode === "aggregate") tallies.aggregated += b.kept;
    }
  }

  function spawn(list) {
    if (!q) return;
    const ids = q.ids;
    for (const { batch, k } of list) {
      const it = batch.items;
      const s = ids[it.s[k]], d = ids[it.d[k]];
      const count = it.count[k];
      if (s === undefined || d === undefined || !isShown(s, d)) { batch.hidden = (batch.hidden || 0) + count; continue; }
      batch.drawn = (batch.drawn || 0) + count;
      const proto = names[it.proto[k]] || batch.names[it.proto[k]] || "";
      const key = `${s}>${d}>${proto}`;
      if (particles.length >= MAX_PARTICLES) {
        // Too many in flight: fold into the newest particle with the same edge, direction and
        // protocol (packets of one key arrive in time order, so a particle always covers one
        // unbroken run of them). Counts stay exact; the label says it's an aggregate. In-flight
        // particles are then bounded by the number of distinct keys.
        const host = latest.get(key);
        if (host && anim - host.born < host.dur) {
          host.count += count; host.len += it.len[k]; host.lastNo = Math.max(host.lastNo, it.lastNo[k]);
          host.firstNo = Math.min(host.firstNo, it.firstNo[k]); host.tEnd = Math.max(host.tEnd, it.tEnd[k]); host.no = 0;
          continue;
        }
        if (particles.length >= MAX_PARTICLES * 2) {
          // Hard ceiling: not animated, but counted and reported ("too busy to animate").
          batch.drawn -= count; batch.overflow = (batch.overflow || 0) + count;
          continue;
        }
      }
      const p = {
        s, d, proto, count, len: it.len[k], no: count === 1 ? it.firstNo[k] : 0,
        firstNo: it.firstNo[k], lastNo: it.lastNo[k], t: it.t[k], tEnd: it.tEnd[k],
        born: anim, dur: PARTICLE_MS,
      };
      particles.push(p);
      latest.set(key, p);
    }
  }

  function status() {
    onStatus?.({
      t: clock.t, start: clock.start, end: clock.end, a: clock.a, b: clock.b, playing: clock.playing, speed: clock.speed,
      skipIdle: clock.skipIdle, lastSkip: clock.lastSkip, processed, tallies: { ...tallies }, waiting, particles: particles.length,
    });
  }

  const api = {
    clock,
    get particles() { return particles; },
    /** Progress (0..1) of a particle at the current animation time. */
    progress(p) { return Math.min(1, Math.max(0, (anim - p.born) / p.dur)); },
    load,
    play() { if (disposed) return; clock.play(); schedule(); status(); },
    pause() { clock.pause(); waiting = false; status(); },
    toggle() { clock.playing ? api.pause() : api.play(); },
    restart() { clock.restart(); resetQuery(); onFrame?.(); status(); if (clock.playing) schedule(); },
    seek(t) { clock.seek(t); resetQuery(); onFrame?.(); status(); if (clock.playing) schedule(); },
    setSpeed(s) { clock.setSpeed(s); status(); },
    setSkipIdle(on) { clock.skipIdle = !!on; status(); },
    setRange(a, b) { clock.setRange(a, b); resetQuery(); onFrame?.(); status(); },
    /** Filters, protocol selection or graph mapping changed: re-query from the playhead. */
    queryChanged() { resetQuery(); onFrame?.(); status(); },
    /** Show one specific packet as a particle (stepping, selection), without playing. */
    flash(item) {
      particles.push({ ...item, count: 1, born: anim, dur: PARTICLE_MS });
      // Run the frame loop just long enough to animate it, then stop again.
      let left = PARTICLE_MS;
      const tick = () => {
        if (disposed) return;
        const tNow = now(), dt = tNow - last; last = tNow;
        if (!clock.playing) { anim += dt; left -= dt; }
        particles = particles.filter((p) => anim - p.born < p.dur);
        onFrame?.();
        if (left > 0 && !clock.playing && particles.length) rafId = raf(tick);
      };
      last = now();
      caf(rafId);
      rafId = raf(tick);
    },
    get running() { return running; },
    get waiting() { return waiting; },
    get tallies() { return { ...tallies }; },
    get processed() { return processed; },
    /** Stop everything: frame loop, pending queries (their answers are ignored), particles. */
    dispose() {
      disposed = true;
      clock.pause();
      caf(rafId);
      running = false;
      buffer.reset(0);
      q = null;
      particles = []; latest.clear();
      syncSeq++;
    },
    get disposed() { return disposed; },
    /** Capture closed or replaced: stop and forget everything, but stay usable. */
    stop() {
      clock.pause();
      caf(rafId);
      running = false;
      buffer.reset(0);
      q = null;
      particles = []; latest.clear();
      tallies = zero();
      processed = 0;
      syncSeq++;
      onFrame?.();
    },
  };
  return api;
}
