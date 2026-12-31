import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { createServer } from 'vite';

// Renders the real component through the project's Vite config, without a build.
let server;
let renderCard;

before(async () => {
  server = await createServer({
    root: fileURLToPath(new URL('..', import.meta.url)),
    appType: 'custom',
    logLevel: 'error',
    server: { middlewareMode: true, ws: false, watch: null },
    optimizeDeps: { noDiscovery: true }
  });
  const { render } = await server.ssrLoadModule('svelte/server');
  const { default: ModuleCard } = await server.ssrLoadModule('/src/lib/components/ModuleCard.svelte');
  renderCard = (module, collapsed = false) =>
    render(ModuleCard, { props: { module: { ...BASE, ...module }, collapsed } }).body;
});

after(() => server?.close());

const BASE = { id: 'm1', name: 'reputation', status: 'completed', score: 100, findings: [], logs: [] };
const LOG = {
  level: 'warning',
  message: 'reputation: PhishTank check failed: timeout',
  created_at: '2026-01-01T10:00:00Z'
};
const FINDING = { id: 'f1', severity: 'low', title: 'Listed IP', description: 'd', remediation: null };

test('a module with logs and no finding does not claim that there is no issue', () => {
  const html = renderCard({ logs: [LOG] });
  assert.doesNotMatch(html, /No issues found/);
  assert.match(html, /Some checks could not be performed/);
});

test('the diagnostics panel lists the logs and is closed by default', () => {
  const html = renderCard({ logs: [LOG], findings: [FINDING] });
  const [tag] = html.match(/<details[^>]*>/);
  assert.doesNotMatch(tag, /\bopen\b/);
  assert.ok(html.includes(LOG.message));
  assert.ok(html.includes(FINDING.title));
});

test('a collapsed card still shows how many diagnostics it holds', () => {
  assert.match(renderCard({ logs: [LOG] }, true), />1 diagnostic</);
  const html = renderCard({ logs: [LOG, LOG] }, true);
  assert.match(html, />2 diagnostics</);
  assert.ok(!html.includes(LOG.message));
});

test('a module without logs shows no diagnostics', () => {
  const html = renderCard({});
  assert.match(html, /No issues found/);
  assert.doesNotMatch(html, /diagnostic/i);
});
