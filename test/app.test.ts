import assert from 'node:assert/strict';
import test from 'node:test';
import { loadConfig } from '../src/config.js';
import {
  escapeHtml,
  generateWebhookSecret,
  maskSecret,
  signWebhookPayload,
  verifyWebhookSignature,
} from '../src/signing.js';
import {
  isPrivateOrReservedIp,
  SsrfBlockedError,
  validateWebhookUrlSyntax,
} from '../src/ssrf.js';

test('HMAC-SHA256 webhook signing verifies valid payloads and rejects tampering or stale timestamps', () => {
  const secret = generateWebhookSecret();
  assert.match(secret, /^whsec_[A-Za-z0-9_-]+$/);
  assert.ok(maskSecret(secret).includes('...'));

  const body = JSON.stringify({ id: 'evt_1', type: 'invoice.paid', data: { amount: 4900 } });
  const now = 1_760_000_000;
  const signed = signWebhookPayload(body, secret, now);

  assert.equal(verifyWebhookSignature(body, signed.header, secret, 300, now + 10).valid, true);
  assert.equal(verifyWebhookSignature(`${body} `, signed.header, secret, 300, now + 10).valid, false);
  assert.equal(verifyWebhookSignature(body, signed.header, 'whsec_wrong_secret', 300, now + 10).valid, false);
  assert.equal(verifyWebhookSignature(body, signed.header, secret, 300, now + 301).valid, false);
});

test('SSRF guard blocks loopback, RFC1918, cloud metadata, CGNAT, IPv6 ULA, and IPv4-mapped IPv6', () => {
  const blockedIps = [
    '127.0.0.1',
    '10.0.0.5',
    '172.16.0.1',
    '172.31.255.254',
    '192.168.1.10',
    '169.254.169.254',
    '100.64.0.1',
    '0.0.0.0',
    '::1',
    'fc00::1',
    'fd12:3456::1',
    'fe80::1',
    '::ffff:127.0.0.1',
    '::ffff:169.254.169.254',
    '::ffff:10.0.0.1',
  ];
  for (const ip of blockedIps) {
    assert.equal(isPrivateOrReservedIp(ip), true, `Expected ${ip} to be blocked`);
  }

  const publicIps = ['1.1.1.1', '8.8.8.8', '93.184.216.34', '2606:2800:220:1:248:1893:25c8:1946'];
  for (const ip of publicIps) {
    assert.equal(isPrivateOrReservedIp(ip), false, `Expected public IP ${ip} to be allowed`);
  }
});

test('validateWebhookUrlSyntax blocks bad schemes, credentials, internal hostnames, and private literals', () => {
  assert.throws(() => validateWebhookUrlSyntax('file:///etc/passwd'), SsrfBlockedError);
  assert.throws(() => validateWebhookUrlSyntax('https://user:pass@example.com/hook'), SsrfBlockedError);
  assert.throws(() => validateWebhookUrlSyntax('http://localhost:8080/hook'), SsrfBlockedError);
  assert.throws(() => validateWebhookUrlSyntax('http://redis.railway.internal:6379'), SsrfBlockedError);
  assert.throws(() => validateWebhookUrlSyntax('http://169.254.169.254/latest/meta-data/'), SsrfBlockedError);
  assert.throws(() => validateWebhookUrlSyntax('http://[::1]:8080/hook'), SsrfBlockedError);

  const ok = validateWebhookUrlSyntax('https://hooks.example.com/webhooks/stripe');
  assert.equal(ok.hostname, 'hooks.example.com');
});

test('loadConfig enforces required secrets in API mode and allows worker mode without dashboard password', () => {
  const snapshot = { ...process.env };
  try {
    process.env.APP_MODE = 'api';
    process.env.DATABASE_URL = 'postgresql://postgres:test@localhost:5432/railway';
    process.env.REDIS_URL = 'redis://default:test@localhost:6379';
    process.env.DASHBOARD_PASS = 'short';
    process.env.ADMIN_API_KEY = 'short';

    assert.throws(() => loadConfig(), /DASHBOARD_PASS/);

    process.env.DASHBOARD_PASS = 'secure_dashboard_pass_24';
    process.env.ADMIN_API_KEY = 'secure_admin_api_key_32_chars';
    const apiCfg = loadConfig();
    assert.equal(apiCfg.appMode, 'api');
    assert.equal(apiCfg.maxAttempts, 5);

    process.env.APP_MODE = 'worker';
    delete process.env.DASHBOARD_PASS;
    delete process.env.ADMIN_API_KEY;
    const workerCfg = loadConfig();
    assert.equal(workerCfg.appMode, 'worker');
    assert.equal(workerCfg.workerConcurrency, 10);
  } finally {
    for (const key of Object.keys(process.env)) {
      if (!(key in snapshot)) delete process.env[key];
    }
    Object.assign(process.env, snapshot);
  }
});

test('escapeHtml neutralizes HTML injection characters', () => {
  assert.equal(escapeHtml('<img src=x onerror="alert(1)">'), '&lt;img src=x onerror=&quot;alert(1)&quot;&gt;');
});
