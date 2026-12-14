import crypto from 'node:crypto';
import express, { type NextFunction, type Request, type Response } from 'express';
import helmet from 'helmet';
import * as z from 'zod/v4';
import type { AppConfig } from './config.js';
import type { Database } from './database.js';
import { renderDashboardHtml } from './dashboard.js';
import type { QueueManager } from './queues.js';
import {
  generateWebhookSecret,
  maskSecret,
  timingSafeEqualStrings,
  verifyWebhookSignature,
} from './signing.js';
import { assertSafeWebhookDestination, SsrfBlockedError } from './ssrf.js';

const CreateEndpointSchema = z.object({
  url: z.string().url().max(2000),
  description: z.string().max(250).optional().default(''),
  eventTypes: z.array(z.string().min(1).max(100)).min(1).max(30).optional().default(['*']),
  secret: z.string().min(16).max(128).optional(),
});

const UpdateEndpointSchema = z.object({
  enabled: z.boolean().optional(),
  description: z.string().max(250).optional(),
  eventTypes: z.array(z.string().min(1).max(100)).min(1).max(30).optional(),
  rotateSecret: z.boolean().optional(),
});

const PublishEventSchema = z.object({
  eventType: z.string().min(1).max(120),
  payload: z.record(z.string(), z.unknown()),
  maxAttempts: z.number().int().min(1).max(12).optional(),
});

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function createBasicAuthMiddleware(expectedUser: string, expectedPass: string) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const header = req.headers.authorization;
    if (!header || !header.startsWith('Basic ')) {
      res.setHeader('WWW-Authenticate', 'Basic realm="Webhook Engine Dashboard"');
      res.status(401).json({ error: 'Authentication required' });
      return;
    }

    const decoded = Buffer.from(header.slice(6), 'base64').toString('utf8');
    const sep = decoded.indexOf(':');
    if (sep === -1) {
      res.setHeader('WWW-Authenticate', 'Basic realm="Webhook Engine Dashboard"');
      res.status(401).json({ error: 'Invalid credentials' });
      return;
    }

    const user = decoded.slice(0, sep);
    const pass = decoded.slice(sep + 1);
    if (!timingSafeEqualStrings(user, expectedUser) || !timingSafeEqualStrings(pass, expectedPass)) {
      res.setHeader('WWW-Authenticate', 'Basic realm="Webhook Engine Dashboard"');
      res.status(401).json({ error: 'Invalid credentials' });
      return;
    }

    next();
  };
}

function createApiKeyOrBasicAuthMiddleware(config: AppConfig) {
  const basicAuth = createBasicAuthMiddleware(config.dashboardUser, config.dashboardPass);
  return (req: Request, res: Response, next: NextFunction): void => {
    const providedKey = typeof req.headers['x-api-key'] === 'string' ? req.headers['x-api-key'].trim() : '';
    if (providedKey) {
      if (timingSafeEqualStrings(providedKey, config.adminApiKey)) {
        next();
        return;
      }
      res.status(401).json({ error: 'Invalid x-api-key header' });
      return;
    }

    if (req.headers.authorization?.startsWith('Basic ')) {
      basicAuth(req, res, next);
      return;
    }

    res.status(401).json({ error: 'Missing x-api-key or Basic Authorization header' });
  };
}

export function createApiApp(config: AppConfig, db: Database, queues: QueueManager) {
  const app = express();
  app.set('trust proxy', 1);

  const basicAuth = createBasicAuthMiddleware(config.dashboardUser, config.dashboardPass);
  const apiAuth = createApiKeyOrBasicAuthMiddleware(config);

  app.use((req, res, next) => {
    if (req.path.startsWith('/admin/queues')) {
      return next();
    }
    return helmet({
      contentSecurityPolicy: {
        directives: {
          defaultSrc: ["'self'"],
          styleSrc: ["'self'", "'unsafe-inline'"],
          scriptSrc: ["'none'"],
          frameAncestors: ["'none'"],
        },
      },
    })(req, res, next);
  });

  // Public overview
  app.get('/', (_req, res) => {
    res.json({
      name: 'Self-Hosted Webhook Delivery Engine',
      mode: 'api',
      endpoints: {
        dashboard: '/dashboard',
        bullBoard: '/admin/queues',
        health: '/health',
        registerEndpoint: 'POST /api/v1/endpoints',
        publishEvent: 'POST /api/v1/events',
        listDeliveries: 'GET /api/v1/deliveries',
        replayDelivery: 'POST /api/v1/deliveries/:id/replay',
        sandboxReceiver: 'POST /sandbox/receiver',
        sandboxFail: 'POST /sandbox/fail',
      },
    });
  });

  // Readiness probe
  app.get('/health', async (_req, res) => {
    try {
      const [postgresOk, redisOk, queueCounts] = await Promise.all([
        db.ping(),
        queues.ping(),
        queues.getCounts(),
      ]);
      if (!postgresOk || !redisOk) {
        res.status(503).json({ status: 'degraded', postgresOk, redisOk });
        return;
      }
      res.json({
        status: 'ok',
        uptimeSeconds: Math.floor(process.uptime()),
        checks: { postgres: 'up', redis: 'up' },
        queues: queueCounts,
      });
    } catch (err) {
      console.error('[health] failed:', err);
      res.status(503).json({ status: 'error', message: 'Health check failed' });
    }
  });

  // Built-in HMAC-verifying sandbox receiver so users can test end-to-end delivery immediately
  app.post('/sandbox/receiver', express.raw({ type: 'application/json', limit: '256kb' }), async (req, res) => {
    const rawBody = Buffer.isBuffer(req.body) ? req.body.toString('utf8') : '';
    const sigHeader =
      typeof req.headers['x-webhook-signature'] === 'string'
        ? req.headers['x-webhook-signature']
        : undefined;
    const deliveryId =
      typeof req.headers['x-webhook-id'] === 'string' ? req.headers['x-webhook-id'] : '';

    let verified = false;
    let verificationReason = 'No matching registered delivery secret found';

    if (deliveryId && UUID_REGEX.test(deliveryId)) {
      const delivery = await db.getDeliveryWithEndpoint(deliveryId);
      if (delivery) {
        const check = verifyWebhookSignature(rawBody, sigHeader, delivery.endpoint_secret);
        verified = check.valid;
        verificationReason = check.reason ?? 'HMAC-SHA256 verified';
      }
    }

    res.status(200).json({
      received: true,
      signatureVerified: verified,
      verification: verificationReason,
      deliveryId: deliveryId || null,
      eventType: req.headers['x-webhook-event'] ?? null,
    });
  });

  // Built-in failing sandbox endpoint to demo exponential retries + Dead-Letter Queue + Replay
  app.post('/sandbox/fail', (_req, res) => {
    res.status(500).json({
      error: 'Simulated downstream 500 error for exponential retry and DLQ testing',
    });
  });

  // Bull Board queue monitor
  app.use('/admin/queues', basicAuth, queues.createBullBoardRouter('/admin/queues'));

  // Helper to dispatch an event across all matching active endpoints (DB-first enqueue)
  async function dispatchEvent(
    eventType: string,
    payload: Record<string, unknown>,
    idempotencyKey: string | null,
    maxAttempts?: number,
  ) {
    const endpoints = await db.findMatchingEnabledEndpoints(eventType);
    const effectiveMax = maxAttempts ?? config.maxAttempts;
    const deliveries = [];

    for (const ep of endpoints) {
      if (idempotencyKey) {
        const existing = await db.findDeliveryByIdempotency(ep.id, idempotencyKey);
        if (existing) {
          deliveries.push({ delivery: existing, replayed: true });
          continue;
        }
      }

      const deliveryId = crypto.randomUUID();
      const created = await db.createDelivery({
        id: deliveryId,
        endpointId: ep.id,
        eventType,
        idempotencyKey,
        payload,
        maxAttempts: effectiveMax,
      });

      try {
        await queues.deliveriesQueue.add(
          eventType,
          { deliveryId },
          {
            jobId: deliveryId,
            attempts: effectiveMax,
          },
        );
      } catch (err) {
        await db.deleteDelivery(deliveryId).catch((cleanupErr) => {
          console.error(`[api] Failed to clean up orphaned delivery ${deliveryId}:`, cleanupErr);
        });
        throw err;
      }

      deliveries.push({ delivery: created, replayed: false });
    }

    return { matchedEndpoints: endpoints.length, deliveries };
  }

  // Operations Dashboard UI (Basic Auth)
  async function sendDashboard(res: Response, flash?: { kind: 'ok' | 'err'; text: string }) {
    const [stats, endpoints, deliveries] = await Promise.all([
      db.getDashboardStats(),
      db.listEndpoints(),
      db.listDeliveries({ limit: 30, offset: 0 }),
    ]);
    res.type('html').send(
      renderDashboardHtml({
        publicBaseUrl: config.publicBaseUrl,
        stats,
        endpoints,
        deliveries,
        flash,
      }),
    );
  }

  app.get('/dashboard', basicAuth, async (_req, res) => {
    await sendDashboard(res);
  });

  app.post('/dashboard/endpoints', basicAuth, express.urlencoded({ extended: false }), async (req, res) => {
    try {
      const url = typeof req.body?.url === 'string' ? req.body.url.trim() : '';
      const description = typeof req.body?.description === 'string' ? req.body.description.trim() : '';
      const rawTypes = typeof req.body?.eventTypes === 'string' ? req.body.eventTypes : '*';
      const eventTypes = rawTypes
        .split(',')
        .map((s: string) => s.trim())
        .filter(Boolean);

      await assertSafeWebhookDestination(url);
      const secret = generateWebhookSecret();
      await db.createEndpoint(url, description, secret, eventTypes.length > 0 ? eventTypes : ['*']);
      await sendDashboard(res, {
        kind: 'ok',
        text: `Endpoint registered (${url}). Signing secret generated: ${secret}`,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      await sendDashboard(res, { kind: 'err', text: msg });
    }
  });

  app.post('/dashboard/endpoints/:id/delete', basicAuth, async (req, res) => {
    const id = String(req.params.id ?? '');
    if (UUID_REGEX.test(id)) {
      await db.deleteEndpoint(id);
    }
    res.redirect(303, '/dashboard');
  });

  app.post('/dashboard/events', basicAuth, express.urlencoded({ extended: false }), async (req, res) => {
    try {
      const eventType = typeof req.body?.eventType === 'string' ? req.body.eventType.trim() : '';
      const rawPayload = typeof req.body?.payload === 'string' ? req.body.payload : '{}';
      if (!eventType) throw new Error('Event type is required.');
      const parsed = JSON.parse(rawPayload) as Record<string, unknown>;
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('Payload must be a JSON object.');
      }
      const result = await dispatchEvent(eventType, parsed, null);
      await sendDashboard(res, {
        kind: 'ok',
        text: `Dispatched "${eventType}" to ${result.matchedEndpoints} active endpoint(s). Refresh in 2s to view delivery outcome.`,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      await sendDashboard(res, { kind: 'err', text: msg });
    }
  });

  app.post('/dashboard/deliveries/:id/replay', basicAuth, async (req, res) => {
    const id = String(req.params.id ?? '');
    if (!UUID_REGEX.test(id)) {
      await sendDashboard(res, { kind: 'err', text: 'Invalid delivery ID.' });
      return;
    }
    const delivery = await db.getDeliveryWithEndpoint(id);
    if (!delivery) {
      await sendDashboard(res, { kind: 'err', text: 'Delivery not found.' });
      return;
    }
    await db.updateDeliveryStatus(id, { status: 'queued', lastError: null });
    await queues.deliveriesQueue.add(
      delivery.event_type,
      { deliveryId: id, isReplay: true },
      { attempts: delivery.max_attempts },
    );
    await sendDashboard(res, { kind: 'ok', text: `Replayed delivery ${id} onto worker queue.` });
  });

  // REST API v1 (protected by x-api-key or Basic Auth)
  const apiRouter = express.Router();
  apiRouter.use(express.json({ limit: '512kb' }));
  apiRouter.use(apiAuth);

  apiRouter.post('/endpoints', async (req, res) => {
    const parsed = CreateEndpointSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid request body', details: parsed.error.issues });
      return;
    }

    try {
      await assertSafeWebhookDestination(parsed.data.url);
    } catch (err) {
      const status = err instanceof SsrfBlockedError ? 400 : 422;
      res.status(status).json({ error: err instanceof Error ? err.message : 'URL validation failed' });
      return;
    }

    const secret = parsed.data.secret ?? generateWebhookSecret();
    const created = await db.createEndpoint(
      parsed.data.url,
      parsed.data.description,
      secret,
      parsed.data.eventTypes,
    );
    res.status(201).json({ endpoint: created });
  });

  apiRouter.get('/endpoints', async (_req, res) => {
    const rows = await db.listEndpoints();
    res.json({
      endpoints: rows.map((row) => ({ ...row, secret: maskSecret(row.secret) })),
    });
  });

  apiRouter.patch('/endpoints/:id', async (req, res) => {
    const id = String(req.params.id ?? '');
    if (!UUID_REGEX.test(id)) {
      res.status(400).json({ error: 'Invalid endpoint UUID' });
      return;
    }

    const parsed = UpdateEndpointSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid patch body', details: parsed.error.issues });
      return;
    }

    const nextSecret = parsed.data.rotateSecret ? generateWebhookSecret() : undefined;
    const updated = await db.updateEndpoint(id, {
      enabled: parsed.data.enabled,
      description: parsed.data.description,
      eventTypes: parsed.data.eventTypes,
      secret: nextSecret,
    });
    if (!updated) {
      res.status(404).json({ error: 'Endpoint not found' });
      return;
    }
    res.json({
      endpoint: nextSecret ? updated : { ...updated, secret: maskSecret(updated.secret) },
    });
  });

  apiRouter.delete('/endpoints/:id', async (req, res) => {
    const id = String(req.params.id ?? '');
    if (!UUID_REGEX.test(id)) {
      res.status(400).json({ error: 'Invalid endpoint UUID' });
      return;
    }
    const deleted = await db.deleteEndpoint(id);
    if (!deleted) {
      res.status(404).json({ error: 'Endpoint not found' });
      return;
    }
    res.status(204).end();
  });

  apiRouter.post('/events', async (req, res) => {
    const parsed = PublishEventSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid event body', details: parsed.error.issues });
      return;
    }

    const idemHeader =
      typeof req.headers['idempotency-key'] === 'string' && req.headers['idempotency-key'].trim()
        ? req.headers['idempotency-key'].trim()
        : null;

    const result = await dispatchEvent(
      parsed.data.eventType,
      parsed.data.payload,
      idemHeader,
      parsed.data.maxAttempts,
    );
    res.status(202).json(result);
  });

  apiRouter.get('/deliveries', async (req, res) => {
    const status = typeof req.query.status === 'string' ? req.query.status : undefined;
    const endpointId =
      typeof req.query.endpointId === 'string' && UUID_REGEX.test(req.query.endpointId)
        ? req.query.endpointId
        : undefined;
    const limit = Number.parseInt(String(req.query.limit ?? '25'), 10) || 25;
    const offset = Number.parseInt(String(req.query.offset ?? '0'), 10) || 0;

    const items = await db.listDeliveries({ status, endpointId, limit, offset });
    res.json({ items, limit, offset });
  });

  apiRouter.get('/deliveries/:id', async (req, res) => {
    const id = String(req.params.id ?? '');
    if (!UUID_REGEX.test(id)) {
      res.status(400).json({ error: 'Invalid delivery UUID' });
      return;
    }
    const delivery = await db.getDeliveryWithEndpoint(id);
    if (!delivery) {
      res.status(404).json({ error: 'Delivery not found' });
      return;
    }
    const attempts = await db.listAttempts(id);
    const { endpoint_secret: _hidden, ...safeDelivery } = delivery;
    res.json({ delivery: safeDelivery, attempts });
  });

  apiRouter.post('/deliveries/:id/replay', async (req, res) => {
    const id = String(req.params.id ?? '');
    if (!UUID_REGEX.test(id)) {
      res.status(400).json({ error: 'Invalid delivery UUID' });
      return;
    }
    const delivery = await db.getDeliveryWithEndpoint(id);
    if (!delivery) {
      res.status(404).json({ error: 'Delivery not found' });
      return;
    }
    await db.updateDeliveryStatus(id, { status: 'queued', lastError: null });
    await queues.deliveriesQueue.add(
      delivery.event_type,
      { deliveryId: id, isReplay: true },
      { attempts: delivery.max_attempts },
    );
    res.status(202).json({ replayed: true, deliveryId: id });
  });

  app.use('/api/v1', apiRouter);

  return app;
}
