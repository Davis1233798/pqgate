import worker, { type WorkerEnv } from '../../src/worker.ts';

interface PagesFunctionContext {
  request: Request;
  env: WorkerEnv;
  waitUntil(promise: Promise<unknown>): void;
}

/**
 * Cloudflare Pages Functions catch-all adapter for /api/*.
 * Delegates directly to src/worker.ts so Pages Functions and Workers share one implementation.
 * Do not destructure `context` — pass it directly to preserve `this` on `waitUntil`.
 */
export function onRequest(context: PagesFunctionContext): Promise<Response> {
  return worker.fetch(context.request, context.env, context);
}
