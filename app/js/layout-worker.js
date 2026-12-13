// Layout worker: positions graph nodes off the main thread, once per graph change.
import { forceLayout } from "./core/layout.js";

self.onmessage = (e) => {
  const { id, graph, dims, init, pinned } = e.data;
  try {
    const t0 = performance.now();
    const pos = forceLayout(graph, dims, init, pinned);
    postMessage({ id, pos, ms: Math.round(performance.now() - t0) }, [pos.buffer]);
  } catch (err) {
    postMessage({ id, error: String(err?.message || err) });
  }
};
