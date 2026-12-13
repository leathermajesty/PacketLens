// Analysis worker: runs the analysis service (core/service.js) off the main thread.
// The File object is a handle to the user's local file; its bytes are only ever read.
import { createService } from "./core/service.js";

const service = createService((msg, transfer) => postMessage(msg, transfer || []));
self.onmessage = (e) => service.handle(e.data);
