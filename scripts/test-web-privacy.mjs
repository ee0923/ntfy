// Exercise real Web modules with isolated transport/storage adapters, without a browser.
// Run with: node --experimental-vm-modules scripts/test-web-privacy.mjs SOURCE
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { createContext, SourceTextModule, SyntheticModule } from 'node:vm';

const source = resolve(process.argv[2] || 'source');
const logs = [];
const requests = [];
const handlers = {};
const shown = [];
const token = 'web-token-secret';
const notification = { event: 'message', id: 'message-id', time: 1, message: 'web-body-secret' };
const account = { username: 'web-user-secret', tokens: [{ token }] };
const capture = (...args) => logs.push(args);
const context = createContext({
  console: { log: capture, debug: capture, warn: capture, error: capture },
  config: { base_url: 'https://web-host-secret.invalid' },
  WebSocket: class { constructor(url) { this.url = url; } close() {} },
  setTimeout, clearTimeout,
  BroadcastChannel: class {},
  self: {
    addEventListener: (name, handler) => { handlers[name] = handler; },
    registration: { showNotification: async (...args) => { shown.push(args); } },
  },
});
const utils = {
  topicShortUrl: (base, topic) => `${base}/${topic}`,
  topicUrlWs: (base, topic) => `${base.replace('https:', 'wss:')}/${topic}/ws`,
  basicAuth: (user, password) => `Basic ${Buffer.from(`${user}:${password}`).toString('base64')}`,
  bearerAuth: (value) => `Bearer ${value}`,
  encodeBase64Url: (value) => Buffer.from(value).toString('base64url'),
  accountTokenUrl: (base) => `${base}/v1/account/token`,
  accountUrl: (base) => `${base}/v1/account`,
  withBearerAuth: (headers, value) => ({ ...headers, Authorization: `Bearer ${value}` }),
  maybeWithBearerAuth: (headers, value) => ({ ...headers, Authorization: `Bearer ${value}` }),
  topicUrlJsonPoll: (base, topic) => `${base}/${topic}/json?poll=1`,
  webPushUrl: (base) => `${base}/v1/webpush`,
  maybeWithAuth: (headers) => headers,
  fetchLinesIterator: async function* () { yield JSON.stringify(notification); },
};
const adapters = {
  './utils': utils,
  'workbox-precaching': { cleanupOutdatedCaches() {}, precacheAndRoute() {} },
  'workbox-core': { clientsClaim() {} },
  '../src/app/i18n': { default: async () => (key) => key },
  './events': { EVENT_OPEN: 'open', isNotificationEvent: (event) => event === 'message' },
  './Session': { default: { token: () => token } },
  './UserManager': { default: { get: async () => undefined } },
  './errors': {
    UnauthorizedError: class extends Error {},
    fetchOrThrow: async (url, options) => {
      requests.push({ url, options });
      return { json: async () => account };
    },
  },
};
async function load(name) {
  const filename = name === 'sw' ? 'web/public/sw.js' : `web/src/app/${name}.js`;
  const text = await readFile(`${source}/${filename}`, 'utf8');
  const mod = new SourceTextModule(text, { context, initializeImportMeta: (meta) => { meta.env = { DEV: true }; } });
  await mod.link((specifier) => {
    // Each module only imports a dependency once. Restrict the match to that import.
    const imports = [...text.matchAll(/import\s+([^;]+?)\s+from\s+["']([^"']+)["'];/g)];
    const clause = imports.find((match) => match[2] === specifier)?.[1];
    assert.ok(clause, `Unsupported import ${specifier}`);
    const names = clause.startsWith('{')
      ? clause.replace(/[{}]/g, '').split(',').map((name) => name.trim()).filter(Boolean)
      : ['default'];
    return new SyntheticModule(names, function () {
      for (const name of names) this.setExport(name, adapters[specifier]?.[name] ?? {});
    }, { context });
  });
  await mod.evaluate();
  return mod.namespace.default;
}
const Connection = await load('Connection');
let received;
const conn = new Connection('connection-id', 'subscription-id', 'https://web-host-secret.invalid',
  'web-topic-secret', { token }, '', (_id, message) => { received = message; }, () => {});
conn.start();
assert.ok(conn.ws.url.includes(Buffer.from(`Bearer ${token}`).toString('base64url')));
conn.ws.onopen({ target: conn.ws });
conn.ws.onmessage({ data: JSON.stringify(notification) });
assert.equal(received.message, notification.message);
conn.ws.onmessage({ data: 'malformed-web-body-secret' });
conn.ws.onerror({ target: conn.ws, message: 'web-error-secret' });
conn.ws.onclose({ wasClean: true, code: 1000, reason: 'web-close-secret' });
const api = await load('AccountApi');
await api.logout();
assert.equal(requests[0].options.headers.Authorization, `Bearer ${token}`);
assert.equal((await api.get()).username, account.username);
const topicApi = await load('Api');
assert.equal((await topicApi.poll('https://web-host-secret.invalid', 'web-topic-secret')).length, 1);
const endpoint = 'https://web.push.apple.com/web-endpoint-secret';
const auth = 'browser-auth-secret';
await topicApi.deleteWebPush({ endpoint, keys: { auth, p256dh: 'public-key' } });
const deletion = requests.at(-1).options;
assert.equal(deletion.method, 'DELETE');
assert.deepEqual(JSON.parse(deletion.body), { endpoint, auth });
await load('sw');
let pushFinished;
handlers.push({ data: { json: () => ({ event: 'unknown', message: notification }) },
  waitUntil: (promise) => { pushFinished = promise; } });
await pushFinished;
assert.equal(shown.length, 1, 'Service Worker must still show a notification');
assert.ok(logs.length >= 8, 'Expected diagnostic events');
assert.ok(!JSON.stringify(logs).includes(Buffer.from(`Bearer ${token}`).toString('base64url')));
assert.doesNotMatch(JSON.stringify(logs), /secret|auth=|Bearer|d2ViLXRva2Vu/);
console.log('Web logout, account, polling, Web Push deletion, WebSocket, Service Worker and failure privacy checks passed');
