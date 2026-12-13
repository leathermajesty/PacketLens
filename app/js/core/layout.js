// Force-directed layout, run once per graph in a worker (never per frame).
//
// Barnes–Hut approximation for repulsion (O(n log n) per iteration), springs along edges,
// weak gravity to the centre. Deterministic: initial positions come from a hash of the node id,
// so the same capture always gives the same picture. Already-placed nodes can be pinned so
// that expanding a group or filtering never moves what the user has seen.

/**
 * @param {object} g
 * @param {string[]} g.ids         node ids
 * @param {Float32Array} g.radius  node radius (drawing units)
 * @param {Uint32Array} g.links    edge endpoints as index pairs [a0, b0, a1, b1, ...]
 * @param {Float32Array} g.weight  edge weight (e.g. log bytes), one per edge
 * @param {Float32Array} [g.groupMask] 1 for group nodes (kept towards the outside)
 * @param {number} dims            2 or 3
 * @param {Float32Array} [init]    initial positions (dims per node); NaN = not placed yet
 * @param {Uint8Array} [pinned]    1 = keep this node where `init` put it
 * @returns {Float32Array} positions, dims values per node
 */
export function forceLayout(g, dims = 3, init = null, pinned = null, { iterations } = {}) {
  const n = g.ids.length;
  const pos = new Float32Array(n * 3);
  const vel = new Float32Array(n * 3);
  const spread = 40 * Math.sqrt(n + 1);
  const ext = new Float32Array(n);                   // neighbours placed from init, for seeding
  for (let i = 0; i < n; i++) {
    const have = init && Number.isFinite(init[i * dims]);
    if (have) {
      for (let k = 0; k < dims; k++) pos[i * 3 + k] = init[i * dims + k];
      ext[i] = 1;
    } else {
      const h = hash(g.ids[i]);
      const u = (h & 0xffff) / 65536, v = ((h >>> 16) & 0xffff) / 65536;
      const theta = u * Math.PI * 2, phi = Math.acos(2 * v - 1);
      const r = spread * (0.6 + 0.4 * (((h >>> 8) & 0xff) / 255));
      pos[i * 3] = r * Math.sin(phi) * Math.cos(theta);
      pos[i * 3 + 1] = r * Math.sin(phi) * Math.sin(theta);
      pos[i * 3 + 2] = dims === 3 ? r * Math.cos(phi) : 0;
    }
  }
  // New nodes next to an already-placed neighbour start there, so they unfold locally.
  if (init) {
    const m = g.links.length / 2;
    for (let e = 0; e < m; e++) {
      const a = g.links[2 * e], b = g.links[2 * e + 1];
      const [placed, fresh] = ext[a] && !ext[b] ? [a, b] : ext[b] && !ext[a] ? [b, a] : [-1, -1];
      if (placed < 0) continue;
      const h = hash(g.ids[fresh]);
      for (let k = 0; k < dims; k++) pos[fresh * 3 + k] = pos[placed * 3 + k] + ((((h >>> (k * 8)) & 0xff) / 255) - 0.5) * 60;
      ext[fresh] = 2;
    }
  }

  const iters = iterations ?? (n <= 300 ? 300 : n <= 1000 ? 200 : 120);
  const m = g.links.length / 2;
  const deg = new Float32Array(n);
  for (let e = 0; e < m; e++) { deg[g.links[2 * e]]++; deg[g.links[2 * e + 1]]++; }
  const charge = 900;
  const force = new Float32Array(n * 3);
  for (let it = 0; it < iters; it++) {
    const alpha = 1 - it / iters;
    force.fill(0);
    // Repulsion (Barnes–Hut)
    const tree = buildTree(pos, n, dims);
    for (let i = 0; i < n; i++) repel(tree, pos, i, dims, charge * (1 + g.radius[i] / 12), force);
    // Springs
    for (let e = 0; e < m; e++) {
      const a = g.links[2 * e], b = g.links[2 * e + 1];
      let dx = pos[b * 3] - pos[a * 3], dy = pos[b * 3 + 1] - pos[a * 3 + 1], dz = dims === 3 ? pos[b * 3 + 2] - pos[a * 3 + 2] : 0;
      const d = Math.sqrt(dx * dx + dy * dy + dz * dz) || 0.01;
      const groupGap = (g.groupMask?.[a] || g.groupMask?.[b]) ? 50 : 0;
      const want = 45 + 1.6 * (g.radius[a] + g.radius[b]) + groupGap;
      // Busy nodes have many springs; scale so hubs don't collapse their neighbourhood.
      const k = (0.04 + 0.03 * g.weight[e]) / Math.sqrt(Math.min(deg[a], deg[b]) || 1);
      const f = k * (d - want) / d;
      dx *= f; dy *= f; dz *= f;
      force[a * 3] += dx; force[a * 3 + 1] += dy; force[a * 3 + 2] += dz;
      force[b * 3] -= dx; force[b * 3 + 1] -= dy; force[b * 3 + 2] -= dz;
    }
    // Gravity; isolated nodes are pulled a little harder so they don't drift away.
    for (let i = 0; i < n; i++) {
      const gk = deg[i] ? 0.008 : 0.03;
      for (let k = 0; k < dims; k++) force[i * 3 + k] -= pos[i * 3 + k] * gk;
    }
    // Integrate
    const maxStep = 40 * alpha + 1;
    for (let i = 0; i < n; i++) {
      if (pinned && pinned[i]) continue;
      for (let k = 0; k < dims; k++) {
        const v = (vel[i * 3 + k] + force[i * 3 + k]) * 0.6;
        vel[i * 3 + k] = v;
        pos[i * 3 + k] += Math.max(-maxStep, Math.min(maxStep, v * alpha));
      }
    }
  }
  resolveOverlaps(pos, g.radius, n, dims, pinned);
  const out = new Float32Array(n * dims);
  for (let i = 0; i < n; i++) for (let k = 0; k < dims; k++) out[i * dims + k] = pos[i * 3 + k];
  return out;
}

// Push apart nodes whose circles/spheres still overlap (spatial hash, a few passes).
function resolveOverlaps(pos, radius, n, dims, pinned) {
  let maxR = 1;
  for (let i = 0; i < n; i++) maxR = Math.max(maxR, radius[i]);
  const cellSize = maxR * 2 + 6;
  for (let pass = 0; pass < 40; pass++) {
    const grid = new Map();
    const key = (x, y, z) => `${x},${y},${z}`;
    for (let i = 0; i < n; i++) {
      const k = key(Math.floor(pos[i * 3] / cellSize), Math.floor(pos[i * 3 + 1] / cellSize), dims === 3 ? Math.floor(pos[i * 3 + 2] / cellSize) : 0);
      let list = grid.get(k);
      if (!list) grid.set(k, list = []);
      list.push(i);
    }
    let moved = 0;
    for (let i = 0; i < n; i++) {
      const cx = Math.floor(pos[i * 3] / cellSize), cy = Math.floor(pos[i * 3 + 1] / cellSize), cz = dims === 3 ? Math.floor(pos[i * 3 + 2] / cellSize) : 0;
      for (let ax = -1; ax <= 1; ax++) for (let ay = -1; ay <= 1; ay++) for (let az = dims === 3 ? -1 : 0; az <= (dims === 3 ? 1 : 0); az++) {
        const list = grid.get(key(cx + ax, cy + ay, cz + az));
        if (!list) continue;
        for (const j of list) {
          if (j <= i) continue;
          const dx = pos[j * 3] - pos[i * 3], dy = pos[j * 3 + 1] - pos[i * 3 + 1], dz = dims === 3 ? pos[j * 3 + 2] - pos[i * 3 + 2] : 0;
          const d = Math.sqrt(dx * dx + dy * dy + dz * dz) || 0.01;
          const want = radius[i] + radius[j] + 4;
          if (d >= want) continue;
          const pi = pinned?.[i] ? 0 : 1, pj = pinned?.[j] ? 0 : 1;
          if (!pi && !pj) continue;
          const push = (want - d) / d / (pi + pj);
          const ux = dx === 0 && dy === 0 && dz === 0 ? 1 : dx;
          pos[i * 3] -= ux * push * pi; pos[i * 3 + 1] -= dy * push * pi; pos[i * 3 + 2] -= dz * push * pi;
          pos[j * 3] += ux * push * pj; pos[j * 3 + 1] += dy * push * pj; pos[j * 3 + 2] += dz * push * pj;
          moved++;
        }
      }
    }
    if (!moved) break;
  }
}

// ------------------------------------------------------------------ Barnes–Hut tree

function buildTree(pos, n, dims) {
  let min = Infinity, max = -Infinity;
  for (let i = 0; i < n; i++) for (let k = 0; k < dims; k++) { const v = pos[i * 3 + k]; if (v < min) min = v; if (v > max) max = v; }
  const size = Math.max(1, max - min) * 1.01;
  const root = cell(min, min, dims === 3 ? min : 0, size);
  for (let i = 0; i < n; i++) insert(root, pos, i, dims, 0);
  finish(root, pos);
  return root;
}
function cell(x, y, z, size) { return { x, y, z, size, body: -1, kids: null, mass: 0, cx: 0, cy: 0, cz: 0 }; }
function insert(c, pos, i, dims, depth) {
  if (c.body === -1 && !c.kids && c.mass === 0) { c.body = i; c.mass = 1; return; }
  if (!c.kids) {
    if (depth > 40) { c.mass++; c.extra = (c.extra || []); c.extra.push(i); return; }   // coincident points
    c.kids = new Array(dims === 3 ? 8 : 4).fill(null);
    const old = c.body;
    c.body = -1;
    c.mass = 0;
    insert(c, pos, old, dims, depth);
  }
  c.mass++;
  const h = c.size / 2;
  const ox = pos[i * 3] >= c.x + h ? 1 : 0, oy = pos[i * 3 + 1] >= c.y + h ? 1 : 0, oz = dims === 3 && pos[i * 3 + 2] >= c.z + h ? 1 : 0;
  const q = ox + oy * 2 + oz * 4;
  if (!c.kids[q]) c.kids[q] = cell(c.x + ox * h, c.y + oy * h, c.z + oz * h, h);
  insert(c.kids[q], pos, i, dims, depth + 1);
}
function finish(c, pos) {
  if (!c.kids) {
    const all = c.body >= 0 ? [c.body, ...(c.extra || [])] : [];
    for (const i of all) { c.cx += pos[i * 3]; c.cy += pos[i * 3 + 1]; c.cz += pos[i * 3 + 2]; }
    if (all.length) { c.cx /= all.length; c.cy /= all.length; c.cz /= all.length; }
    c.mass = all.length;
    return;
  }
  let m = 0;
  for (const k of c.kids) if (k) { finish(k, pos); c.cx += k.cx * k.mass; c.cy += k.cy * k.mass; c.cz += k.cz * k.mass; m += k.mass; }
  c.mass = m;
  if (m) { c.cx /= m; c.cy /= m; c.cz /= m; }
}
const THETA2 = 0.8 * 0.8;
function repel(c, pos, i, dims, strength, force) {
  if (!c || !c.mass) return;
  const dx = pos[i * 3] - c.cx, dy = pos[i * 3 + 1] - c.cy, dz = dims === 3 ? pos[i * 3 + 2] - c.cz : 0;
  let d2 = dx * dx + dy * dy + dz * dz;
  const leaf = !c.kids;
  if (leaf && c.body === i && c.mass === 1) return;
  if (leaf || (c.size * c.size) / (d2 || 1e-9) < THETA2) {
    let m = c.mass;
    if (leaf && c.body === i) m -= 1;               // coincident with others in the same leaf
    if (m <= 0) return;
    if (d2 < 1) {                                   // overlapping: push apart along a fixed direction
      const h = (i * 2654435761) >>> 0;
      force[i * 3] += ((h & 0xff) / 255 - 0.5) * strength * 0.01;
      force[i * 3 + 1] += (((h >>> 8) & 0xff) / 255 - 0.5) * strength * 0.01;
      d2 = 1;
    }
    const f = (strength * m) / (d2 * Math.sqrt(d2));
    force[i * 3] += dx * f; force[i * 3 + 1] += dy * f; if (dims === 3) force[i * 3 + 2] += dz * f;
    return;
  }
  for (const k of c.kids) if (k) repel(k, pos, i, dims, strength, force);
}

/** FNV-1a 32-bit. */
export function hash(s) {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 0x01000193); }
  return h >>> 0;
}
