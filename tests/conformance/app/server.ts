// The conformance app: one Ultimate `deviceSocket` at /helpers/link, served by Bun, with a small
// control surface the Rust tests drive over plain HTTP on the same port. It is the node a helper
// dials in production, cut to what the wire needs: no database, no auth beyond a fixed token rule.
//
//   PORT=0 bun server.ts            # prints `listening <port>` on stdout once it serves
//   HEARTBEAT_MS=1000               # the node's beat interval (the framework's floor)
//
// Token rule: `device-<id>` is device `<id>` in org A; anything else is a 401.
//
// Control routes (loopback only, JSON in and out):
//   POST /control/request  { deviceId, frame, deadlineMs? }   → { frame } | { error }
//   POST /control/sized    { deviceId, bytes }                → a request whose frame is `bytes` long
//   POST /control/drain    { graceMs, spreadMs }              → {} once every socket is closed
//   GET  /control/stats                                        → { opens, closes, connected, frames }

import { userActor } from '@ultimat3/core';
import { deviceSocket, InProcessTransport } from '@ultimat3/realtime/server';

const ORG = '00000000-0000-4000-8000-00000000000a';
const heartbeatMs = Number(process.env.HEARTBEAT_MS ?? '1000');
const stats = { opens: 0, closes: [] as string[], frames: 0 };

const link = deviceSocket({
  path: '/helpers/link',
  heartbeatMs,
  resolveToken: (token) => {
    const match = /^device-([A-Za-z0-9_-]{1,40})$/.exec(token);
    if (match === null) return null;
    return { actor: userActor({ id: `user-${match[1]}`, orgId: ORG }), deviceId: match[1] ?? '' };
  },
  // A frame from the device is answered with a frame back: the round trip the tests assert.
  onFrame: ({ frame }) => {
    stats.frames += 1;
    return { pong: frame };
  },
  onOpen: () => {
    stats.opens += 1;
  },
  onClose: ({ reason }) => {
    stats.closes.push(reason);
  },
});

const attachment = await link.attach({
  transport: new InProcessTransport(),
  serve: true,
  lifecycle: false,
});
const ctx = { actor: userActor({ id: 'control', orgId: ORG }) };

const json = (value: unknown, status = 200): Response =>
  new Response(JSON.stringify(value), { status, headers: { 'content-type': 'application/json' } });

const codeOf = (error: unknown): string =>
  typeof error === 'object' && error !== null && 'code' in error ? String(error.code) : 'X_UNKNOWN';

async function request(deviceId: string, frame: unknown, deadlineMs?: number): Promise<Response> {
  try {
    return json({ frame: await link.request(ctx, deviceId, frame as never, { deadlineMs }) });
  } catch (error) {
    return json({ error: codeOf(error) });
  }
}

async function control(req: Request, path: string): Promise<Response> {
  if (req.method === 'GET' && path === '/control/stats') {
    return json({ ...stats, connected: link.connected });
  }
  const body = (await req.json()) as Record<string, unknown>;
  const deviceId = String(body.deviceId ?? '');
  switch (path) {
    case '/control/request':
      return request(deviceId, body.frame, body.deadlineMs as number | undefined);
    case '/control/sized':
      return request(deviceId, { pad: 'a'.repeat(Number(body.bytes)) });
    case '/control/drain':
      await attachment.drain({ graceMs: Number(body.graceMs), spreadMs: Number(body.spreadMs) });
      return json({});
    default:
      return json({ error: 'no such route' }, 404);
  }
}

const server = Bun.serve({
  hostname: '127.0.0.1',
  port: Number(process.env.PORT ?? '0'),
  async fetch(req, srv) {
    const path = new URL(req.url).pathname;
    if (path.startsWith('/control/')) return control(req, path);
    return (await link.fetch(req, srv)) ?? new Response('not found', { status: 404 });
  },
  websocket: link.websocket,
});

process.stdout.write(`listening ${server.port}\n`);
