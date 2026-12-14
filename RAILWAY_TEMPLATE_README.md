# Deploy and Host Self-Hosted Webhook Delivery Engine (HMAC + SSRF + BullMQ) on Railway

Self-Hosted Webhook Delivery Engine (HMAC + SSRF + BullMQ) is a production-ready 4-service outbound webhook platform (Svix-lite) built with Node.js 22, TypeScript, Express 5, BullMQ, Bull Board, PostgreSQL 18, and Redis 8. It deploys in one click with zero required inputs, Stripe-style HMAC-SHA256 signing, a DNS-resolving SSRF guard, exponential retries, Dead-Letter Queue routing, and a built-in Operations Dashboard with 1-click replay.

## About Hosting Self-Hosted Webhook Delivery Engine (HMAC + SSRF + BullMQ)

Hosting Self-Hosted Webhook Delivery Engine (HMAC + SSRF + BullMQ) on Railway provisions a complete outbound webhook infrastructure over Railway private networking: an HTTP API & Dashboard service (`APP_MODE=api`), an independently scalable BullMQ delivery worker (`APP_MODE=worker`), managed PostgreSQL 18 storing registered endpoints, deliveries, and per-attempt HTTP logs (`webhook_attempts`), and managed Redis 8 powering delivery queues and Dead-Letter Queues (`webhook-dlq`). Every deployment auto-generates `DASHBOARD_PASS` and `ADMIN_API_KEY` secrets and ships with built-in `/sandbox/receiver` and `/sandbox/fail` endpoints so you can verify HMAC-SHA256 signatures, exponential retries, DLQ routing, and 1-click replay in under 60 seconds.

## Common Use Cases

- **SaaS Customer Webhooks Without Per-Event SaaS Fees:** Fan out `invoice.paid`, `order.created`, or `job.completed` events to customer URLs with per-endpoint `whsec_...` signing secrets, idempotency keys, and full attempt logs.
- **SSRF-Safe Outbound HTTP Dispatch:** Protect your Railway private network and cloud metadata endpoints by validating every resolved IPv4/IPv6 DNS record before each delivery attempt and blocking HTTP 3xx redirects.
- **Observable Retries & 1-Click Replay:** Automatically retry transient `5xx`/`429`/timeout errors with exponential backoff, fail fast on permanent `4xx` or SSRF blocks, inspect failures in `/dashboard` or `/admin/queues`, and replay dead-lettered deliveries with one click.

## Dependencies for Self-Hosted Webhook Delivery Engine (HMAC + SSRF + BullMQ) Hosting

- **PostgreSQL 18:** Managed Railway database with persistent volume storing `webhook_endpoints`, `webhook_deliveries`, `webhook_attempts`, and per-endpoint idempotency keys.
- **Redis 8:** Managed Railway Redis with persistent volume backing BullMQ `webhook-deliveries`, `webhook-dlq`, and Bull Board monitoring.
- **Node.js 22 (Multi-Stage Non-Root Docker):** Runs both `api` and `worker` services from a single repository via `APP_MODE`.

### Deployment Dependencies

- [Source Code Repository on GitHub](https://github.com/aymenkani/webhook-engine-railway-starter)
- [Free Open-Source Pre-Ship Security Scanner (`npx ai-code-audit-lite scan .`)](https://github.com/aymenkani/ai-code-audit-lite)

### Implementation Details

Once deployed, open your public `api` Railway domain:
- **`GET /dashboard`** — Dark-mode Operations UI protected by constant-time Basic Auth (`DASHBOARD_USER` / `DASHBOARD_PASS` from your `api` service variables). Register `https://<your-domain>/sandbox/receiver` to verify live HMAC-SHA256 delivery or `https://<your-domain>/sandbox/fail` to watch exponential retries, Dead-Letter Queue routing, and 1-click Replay.
- **`GET /admin/queues`** — Bull Board queue monitor behind the same Basic Auth credentials.
- **`POST /api/v1/endpoints` & `POST /api/v1/events`** — Programmatic REST API protected by `x-api-key` (`ADMIN_API_KEY`).
- **`GET /health`** — Live PostgreSQL + Redis readiness probe and BullMQ queue counters.

**Companion Agent Skills & Production Playbooks (Claude Code, Cursor, Codex):**
- [AI Code Auditing & Full-Stack Security (13 Agent Skills, 39 Playbooks)](https://aymenkani.gumroad.com/l/ai-security-auditing-agent-skills) — Deep auditing playbooks for SSRF, HMAC webhook verification, BOLA/IDOR, Auth/JWT, Docker & CI/CD.
- [Autonomous Backend Architect (15 Agent Skills, 58 Playbooks)](https://aymenkani.gumroad.com/l/agent-skills-nodejs-nestjs-enterprise) — Production patterns for BullMQ + DLQs, Redis Lua rate limiting, ACID transactions, circuit breakers & OpenTelemetry.
- [The Autonomous Engineering & Security Suite (28 Agent Skills + 4-Hr Code Auditing Course)](https://aymenkani.gumroad.com/l/autonomous-engineering-security-suite) — Complete bundle with all 28 production agent skills, video walkthroughs & 12 visual PDFs.

## Why Deploy Self-Hosted Webhook Delivery Engine (HMAC + SSRF + BullMQ) on Railway?

Railway is a singular platform to deploy your infrastructure stack. Railway will host your infrastructure so you don't have to deal with configuration, while allowing you to vertically and horizontally scale it.

By deploying Self-Hosted Webhook Delivery Engine (HMAC + SSRF + BullMQ) on Railway, you are one step closer to supporting a complete full-stack application with minimal burden. Host your servers, databases, AI agents, and more on Railway.
