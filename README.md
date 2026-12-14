# Self-Hosted Webhook Delivery Engine (HMAC + SSRF Guard + Retries + DLQ + Dashboard UI)

[![Deploy on Railway](https://railway.com/button.svg)](https://railway.com/deploy/self-hosted-webhook-delivery-engine-hmac?referralCode=2psx_t)

Production-ready **4-service outbound webhook engine** (self-hosted Svix-lite) built with Node.js 22, TypeScript 5.8, Express 5, BullMQ, Bull Board, PostgreSQL 18, and Redis 8 — engineered for 1-click deployment on [Railway](https://railway.com) with zero required inputs.

## Architecture (4 Services, 1 Repo)

```text
[Your SaaS Backend] ── POST /api/v1/events ──► [api (Express 5 + Dashboard UI + Bull Board)]
                                                    │                    │
                                                    ▼                    ▼
                                             [PostgreSQL 18]      [Redis 8 / BullMQ]
                                         (endpoints, deliveries,  (webhook-deliveries
                                          & attempt logs)          + webhook-dlq)
                                                    ▲                    │
                                                    │                    ▼
                                       [worker (SSRF Guard + HMAC-SHA256 + Retries)]
                                                                         │
                                                                         ▼
                                                             [Customer Webhook URL]
```

## Security & Production Features

- **Stripe-Style HMAC-SHA256 Signatures:** Every delivery includes `X-Webhook-Signature: t=<unix>,v1=<hex>`, `X-Webhook-Id`, `X-Webhook-Event`, and `X-Webhook-Timestamp` with replay-window verification (`crypto.timingSafeEqual`).
- **DNS-Resolving SSRF Guard (`src/ssrf.ts`):** Re-validates DNS A/AAAA records before **every** delivery attempt; blocks loopback (`127.0.0.0/8`, `::1`), RFC 1918 private networks, AWS/GCP/Azure metadata (`169.254.169.254`), CGNAT (`100.64.0.0/10`), IPv6 ULA (`fc00::/7`), link-local (`fe80::/10`), IPv4-mapped IPv6 (`::ffff:127.0.0.1`), `.internal`/`.localhost` suffixes, embedded credentials, and HTTP 3xx redirects (`redirect: 'manual'`).
- **Database-First Fan-Out + `Idempotency-Key`:** Persists every delivery row in PostgreSQL before calling `queue.add()`, preventing fast worker races and deduplicating retries per `(endpoint_id, idempotency_key)`.
- **Smart Exponential Retries + Dead-Letter Queue (`webhook-dlq`):** Retries `5xx`, `429`, `408`, and network timeouts with exponential backoff while failing fast (`UnrecoverableError`) on SSRF blocks and permanent `4xx` errors; logs every attempt (`http_status`, `latency_ms`, 4KB-capped response snippet, error) to `webhook_attempts`.
- **Built-In Dark-Mode Operations UI (`/dashboard`) + Bull Board (`/admin/queues`):** Register endpoints, publish test events, inspect delivery history, and trigger **1-click Replay** for failed or dead-lettered deliveries — plus built-in `/sandbox/receiver` (verifies HMAC-SHA256) and `/sandbox/fail` (returns `500` to test retries & DLQ) endpoints!
- **Cold-Start Resilience & Graceful `SIGTERM`:** PostgreSQL startup retry loop (`ensureSchemaWithRetry`), `ioredis` dual-stack `family: 0` for Railway IPv6 private networking, non-root multi-stage Node 22 Docker image, and clean `worker.close()` draining.

## Verifying Signatures on Your Receiver

```ts
import crypto from 'node:crypto';

function verifyWebhook(rawBody: string, sigHeader: string, secret: string): boolean {
  const parts = Object.fromEntries(sigHeader.split(',').map((kv) => kv.trim().split('=')));
  const expected = crypto
    .createHmac('sha256', secret)
    .update(`${parts.t}.${rawBody}`, 'utf8')
    .digest('hex');
  return crypto.timingSafeEqual(Buffer.from(parts.v1, 'hex'), Buffer.from(expected, 'hex'));
}
```

## Local Development & Tests

```bash
npm install
npm test
npm run build
```

## Companion Agent Skills & Production Playbooks

- [AI Code Auditing & Full-Stack Security (13 Agent Skills, 39 Playbooks)](https://aymenkani.gumroad.com/l/ai-security-auditing-agent-skills) — Deep playbooks covering SSRF, HMAC/webhook verification, auth/JWT, RLS/IDOR, Docker & CI/CD.
- [Autonomous Backend Architect (15 Agent Skills, 58 Playbooks)](https://aymenkani.gumroad.com/l/agent-skills-nodejs-nestjs-enterprise) — Production patterns for BullMQ + DLQs, Redis Lua rate limiting, ACID transactions, circuit breakers & OpenTelemetry.
- [The Autonomous Engineering & Security Suite (28 Agent Skills + 4-Hr Code Auditing Course)](https://aymenkani.gumroad.com/l/autonomous-engineering-security-suite)
- **Free Open-Source Pre-Ship Security Scanner:** `npx ai-code-audit-lite scan .` ([github.com/aymenkani/ai-code-audit-lite](https://github.com/aymenkani/ai-code-audit-lite))

## License

MIT
