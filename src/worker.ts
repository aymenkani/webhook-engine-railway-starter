import { Job, UnrecoverableError, Worker } from 'bullmq';
import type { AppConfig } from './config.js';
import type { Database } from './database.js';
import { createRedisConnection, DELIVERIES_QUEUE, type DeliveryJobData, type QueueManager } from './queues.js';
import { signWebhookPayload } from './signing.js';
import { assertSafeWebhookDestination, SsrfBlockedError } from './ssrf.js';

const MAX_RESPONSE_BYTES = 4096;

async function readBoundedText(response: Response): Promise<string> {
  if (!response.body) return '';
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    while (total < MAX_RESPONSE_BYTES) {
      const { done, value } = await reader.read();
      if (done || !value) break;
      const remaining = MAX_RESPONSE_BYTES - total;
      const slice = value.byteLength > remaining ? value.subarray(0, remaining) : value;
      chunks.push(slice);
      total += slice.byteLength;
    }
  } finally {
    await reader.cancel().catch((cancelErr) => {
      console.warn('[worker] Stream cancel warning:', cancelErr);
    });
  }

  return Buffer.concat(chunks).toString('utf8');
}

function isRetryableStatus(status: number): boolean {
  return status === 408 || status === 429 || status >= 500;
}

export function startWebhookWorker(
  config: AppConfig,
  db: Database,
  queues: QueueManager,
): { close: () => Promise<void> } {
  const workerRedis = createRedisConnection(config.redisUrl);

  const worker = new Worker<DeliveryJobData>(
    DELIVERIES_QUEUE,
    async (job: Job<DeliveryJobData>) => {
      const { deliveryId } = job.data;
      const delivery = await db.getDeliveryWithEndpoint(deliveryId);

      if (!delivery) {
        throw new UnrecoverableError(`Delivery ${deliveryId} not found in PostgreSQL`);
      }

      if (!delivery.endpoint_enabled) {
        throw new UnrecoverableError(`Endpoint ${delivery.endpoint_id} is disabled`);
      }

      const attemptNumber = delivery.attempts + 1;
      await db.updateDeliveryStatus(deliveryId, {
        status: 'delivering',
        attempts: attemptNumber,
        lastError: null,
      });

      const startedAt = Date.now();

      try {
        // Re-validate DNS on every attempt to block DNS rebinding / SSRF
        await assertSafeWebhookDestination(delivery.endpoint_url);
      } catch (err) {
        const latencyMs = Date.now() - startedAt;
        const message = err instanceof Error ? err.message : String(err);
        await db.recordAttempt({
          deliveryId,
          attemptNumber,
          httpStatus: null,
          latencyMs,
          responseSnippet: null,
          errorMessage: message,
        });

        if (err instanceof SsrfBlockedError) {
          throw new UnrecoverableError(message);
        }
        throw err;
      }

      const rawBody = JSON.stringify({
        id: delivery.id,
        type: delivery.event_type,
        created_at: new Date(delivery.created_at).toISOString(),
        data: delivery.payload,
      });

      const signed = signWebhookPayload(rawBody, delivery.endpoint_secret);

      let response: Response;
      try {
        response = await fetch(delivery.endpoint_url, {
          method: 'POST',
          redirect: 'manual', // Block 3xx redirects to prevent redirect-based SSRF
          signal: AbortSignal.timeout(config.deliveryTimeoutMs),
          headers: {
            'Content-Type': 'application/json',
            'User-Agent': 'WebhookEngine/1.0',
            'X-Webhook-Id': delivery.id,
            'X-Webhook-Event': delivery.event_type,
            'X-Webhook-Timestamp': String(signed.timestamp),
            'X-Webhook-Signature': signed.header,
          },
          body: rawBody,
        });
      } catch (err) {
        const latencyMs = Date.now() - startedAt;
        const message = err instanceof Error ? err.message : String(err);
        await db.recordAttempt({
          deliveryId,
          attemptNumber,
          httpStatus: null,
          latencyMs,
          responseSnippet: null,
          errorMessage: message,
        });
        throw new Error(`Network/timeout error: ${message}`);
      }

      const latencyMs = Date.now() - startedAt;
      const snippet = await readBoundedText(response);

      if (response.status >= 300 && response.status < 400) {
        const msg = `Blocked HTTP ${response.status} redirect (redirects disallowed by SSRF guard)`;
        await db.recordAttempt({
          deliveryId,
          attemptNumber,
          httpStatus: response.status,
          latencyMs,
          responseSnippet: snippet,
          errorMessage: msg,
        });
        throw new UnrecoverableError(msg);
      }

      if (response.status >= 200 && response.status < 300) {
        await db.recordAttempt({
          deliveryId,
          attemptNumber,
          httpStatus: response.status,
          latencyMs,
          responseSnippet: snippet,
          errorMessage: null,
        });
        await db.updateDeliveryStatus(deliveryId, {
          status: 'delivered',
          attempts: attemptNumber,
          lastHttpStatus: response.status,
          lastError: null,
          deliveredAt: new Date(),
        });
        console.log(
          `[worker] Delivered ${deliveryId} (${delivery.event_type}) -> HTTP ${response.status} in ${latencyMs}ms`,
        );
        return { httpStatus: response.status, latencyMs };
      }

      const errorMsg = `HTTP ${response.status}: ${snippet.slice(0, 240) || response.statusText}`;
      await db.recordAttempt({
        deliveryId,
        attemptNumber,
        httpStatus: response.status,
        latencyMs,
        responseSnippet: snippet,
        errorMessage: errorMsg,
      });

      if (!isRetryableStatus(response.status)) {
        throw new UnrecoverableError(`Permanent ${errorMsg}`);
      }

      throw new Error(errorMsg);
    },
    {
      connection: workerRedis,
      concurrency: config.workerConcurrency,
      lockDuration: 45_000,
    },
  );

  worker.on('failed', async (job, err) => {
    if (!job) return;
    const { deliveryId } = job.data;
    const maxAttempts = job.opts.attempts ?? config.maxAttempts;
    const isUnrecoverable = err instanceof UnrecoverableError || err.name === 'UnrecoverableError';
    const exhausted = isUnrecoverable || job.attemptsMade >= maxAttempts;

    const status = exhausted ? 'dead_letter' : 'retrying';
    const lastError = err.message.slice(0, 1000);

    await db.updateDeliveryStatus(deliveryId, {
      status,
      lastError,
    });

    if (exhausted) {
      await queues.dlqQueue.add('dead-letter', {
        deliveryId,
        bullJobId: job.id,
        attemptsMade: job.attemptsMade,
        unrecoverable: isUnrecoverable,
        reason: lastError,
        failedAt: new Date().toISOString(),
      });
      console.error(`[worker] Delivery ${deliveryId} routed to Dead-Letter Queue: ${lastError}`);
    } else {
      console.warn(
        `[worker] Delivery ${deliveryId} failed (${job.attemptsMade}/${maxAttempts}), retrying: ${lastError}`,
      );
    }
  });

  console.log(
    `[worker] BullMQ webhook worker listening on "${DELIVERIES_QUEUE}" (concurrency=${config.workerConcurrency})`,
  );

  return {
    async close() {
      console.log('[worker] Draining in-flight webhook deliveries...');
      await worker.close();
      await workerRedis.quit();
    },
  };
}
