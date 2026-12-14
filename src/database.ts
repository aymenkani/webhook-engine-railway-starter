import { Pool } from 'pg';

export interface WebhookEndpointRow {
  id: string;
  url: string;
  description: string;
  secret: string;
  event_types: string[];
  enabled: boolean;
  created_at: Date;
  updated_at: Date;
}

export type DeliveryStatus = 'queued' | 'delivering' | 'delivered' | 'retrying' | 'dead_letter';

export interface WebhookDeliveryRow {
  id: string;
  endpoint_id: string;
  endpoint_url?: string;
  event_type: string;
  idempotency_key: string | null;
  payload: Record<string, unknown>;
  status: DeliveryStatus;
  attempts: number;
  max_attempts: number;
  last_http_status: number | null;
  last_error: string | null;
  created_at: Date;
  updated_at: Date;
  delivered_at: Date | null;
}

export interface WebhookAttemptRow {
  id: string;
  delivery_id: string;
  attempt_number: number;
  http_status: number | null;
  latency_ms: number;
  response_snippet: string | null;
  error_message: string | null;
  created_at: Date;
}

export class Database {
  public readonly pool: Pool;

  constructor(connectionString: string) {
    this.pool = new Pool({
      connectionString,
      max: 15,
      idleTimeoutMillis: 30_000,
      connectionTimeoutMillis: 10_000,
    });
  }

  async ensureSchemaWithRetry(maxAttempts = 15): Promise<void> {
    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      try {
        await this.ensureSchema();
        return;
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        if (attempt === maxAttempts) {
          console.error(`[db] PostgreSQL initialization failed after ${maxAttempts} attempts: ${message}`);
          throw err;
        }
        const delayMs = Math.min(attempt * 1000, 3000);
        console.warn(`[db] PostgreSQL not ready (${attempt}/${maxAttempts}): ${message}. Retrying in ${delayMs}ms...`);
        await new Promise((resolve) => setTimeout(resolve, delayMs));
      }
    }
  }

  private async ensureSchema(): Promise<void> {
    await this.pool.query(`
      CREATE TABLE IF NOT EXISTS webhook_endpoints (
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        url TEXT NOT NULL,
        description TEXT NOT NULL DEFAULT '',
        secret TEXT NOT NULL,
        event_types JSONB NOT NULL DEFAULT '["*"]'::jsonb,
        enabled BOOLEAN NOT NULL DEFAULT TRUE,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
    `);

    await this.pool.query(`
      CREATE TABLE IF NOT EXISTS webhook_deliveries (
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        endpoint_id UUID NOT NULL REFERENCES webhook_endpoints(id) ON DELETE CASCADE,
        event_type TEXT NOT NULL,
        idempotency_key TEXT,
        payload JSONB NOT NULL DEFAULT '{}'::jsonb,
        status TEXT NOT NULL DEFAULT 'queued',
        attempts INTEGER NOT NULL DEFAULT 0,
        max_attempts INTEGER NOT NULL DEFAULT 5,
        last_http_status INTEGER,
        last_error TEXT,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        delivered_at TIMESTAMPTZ
      );
    `);

    await this.pool.query(`
      CREATE UNIQUE INDEX IF NOT EXISTS webhook_deliveries_endpoint_idem_idx
      ON webhook_deliveries (endpoint_id, idempotency_key)
      WHERE idempotency_key IS NOT NULL;
    `);

    await this.pool.query(`
      CREATE INDEX IF NOT EXISTS webhook_deliveries_status_created_idx
      ON webhook_deliveries (status, created_at DESC);
    `);

    await this.pool.query(`
      CREATE TABLE IF NOT EXISTS webhook_attempts (
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        delivery_id UUID NOT NULL REFERENCES webhook_deliveries(id) ON DELETE CASCADE,
        attempt_number INTEGER NOT NULL,
        http_status INTEGER,
        latency_ms INTEGER NOT NULL DEFAULT 0,
        response_snippet TEXT,
        error_message TEXT,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
    `);

    await this.pool.query(`
      CREATE INDEX IF NOT EXISTS webhook_attempts_delivery_idx
      ON webhook_attempts (delivery_id, attempt_number ASC);
    `);

    console.log('[db] PostgreSQL schema verified (webhook_endpoints, webhook_deliveries, webhook_attempts ready)');
  }

  async ping(): Promise<boolean> {
    const res = await this.pool.query('SELECT 1 AS ok');
    return res.rowCount === 1;
  }

  async createEndpoint(
    url: string,
    description: string,
    secret: string,
    eventTypes: string[],
  ): Promise<WebhookEndpointRow> {
    const res = await this.pool.query<WebhookEndpointRow>(
      `INSERT INTO webhook_endpoints (url, description, secret, event_types)
       VALUES ($1, $2, $3, $4::jsonb)
       RETURNING *`,
      [url, description, secret, JSON.stringify(eventTypes)],
    );
    return res.rows[0];
  }

  async listEndpoints(): Promise<WebhookEndpointRow[]> {
    const res = await this.pool.query<WebhookEndpointRow>(
      `SELECT * FROM webhook_endpoints ORDER BY created_at DESC LIMIT 100`,
    );
    return res.rows;
  }

  async getEndpointById(id: string): Promise<WebhookEndpointRow | null> {
    const res = await this.pool.query<WebhookEndpointRow>(
      `SELECT * FROM webhook_endpoints WHERE id = $1`,
      [id],
    );
    return res.rows[0] ?? null;
  }

  async findMatchingEnabledEndpoints(eventType: string): Promise<WebhookEndpointRow[]> {
    const res = await this.pool.query<WebhookEndpointRow>(
      `SELECT * FROM webhook_endpoints
       WHERE enabled = TRUE
         AND (event_types @> '["*"]'::jsonb OR event_types @> $1::jsonb)
       ORDER BY created_at ASC`,
      [JSON.stringify([eventType])],
    );
    return res.rows;
  }

  async updateEndpoint(
    id: string,
    patch: { enabled?: boolean; secret?: string; description?: string; eventTypes?: string[] },
  ): Promise<WebhookEndpointRow | null> {
    const current = await this.getEndpointById(id);
    if (!current) return null;

    const res = await this.pool.query<WebhookEndpointRow>(
      `UPDATE webhook_endpoints
       SET enabled = $2,
           secret = $3,
           description = $4,
           event_types = $5::jsonb,
           updated_at = NOW()
       WHERE id = $1
       RETURNING *`,
      [
        id,
        patch.enabled ?? current.enabled,
        patch.secret ?? current.secret,
        patch.description ?? current.description,
        JSON.stringify(patch.eventTypes ?? current.event_types),
      ],
    );
    return res.rows[0] ?? null;
  }

  async deleteEndpoint(id: string): Promise<boolean> {
    const res = await this.pool.query(`DELETE FROM webhook_endpoints WHERE id = $1`, [id]);
    return (res.rowCount ?? 0) > 0;
  }

  async findDeliveryByIdempotency(
    endpointId: string,
    idempotencyKey: string,
  ): Promise<WebhookDeliveryRow | null> {
    const res = await this.pool.query<WebhookDeliveryRow>(
      `SELECT * FROM webhook_deliveries WHERE endpoint_id = $1 AND idempotency_key = $2 LIMIT 1`,
      [endpointId, idempotencyKey],
    );
    return res.rows[0] ?? null;
  }

  async createDelivery(params: {
    id: string;
    endpointId: string;
    eventType: string;
    idempotencyKey: string | null;
    payload: Record<string, unknown>;
    maxAttempts: number;
  }): Promise<WebhookDeliveryRow> {
    const res = await this.pool.query<WebhookDeliveryRow>(
      `INSERT INTO webhook_deliveries (
        id, endpoint_id, event_type, idempotency_key, payload, status, attempts, max_attempts
      ) VALUES ($1, $2, $3, $4, $5::jsonb, 'queued', 0, $6)
      RETURNING *`,
      [
        params.id,
        params.endpointId,
        params.eventType,
        params.idempotencyKey,
        JSON.stringify(params.payload),
        params.maxAttempts,
      ],
    );
    return res.rows[0];
  }

  async deleteDelivery(id: string): Promise<void> {
    await this.pool.query(`DELETE FROM webhook_deliveries WHERE id = $1`, [id]);
  }

  async getDeliveryWithEndpoint(
    id: string,
  ): Promise<(WebhookDeliveryRow & { endpoint_url: string; endpoint_secret: string; endpoint_enabled: boolean }) | null> {
    const res = await this.pool.query<
      WebhookDeliveryRow & { endpoint_url: string; endpoint_secret: string; endpoint_enabled: boolean }
    >(
      `SELECT d.*, e.url AS endpoint_url, e.secret AS endpoint_secret, e.enabled AS endpoint_enabled
       FROM webhook_deliveries d
       JOIN webhook_endpoints e ON e.id = d.endpoint_id
       WHERE d.id = $1`,
      [id],
    );
    return res.rows[0] ?? null;
  }

  async listDeliveries(filters: {
    status?: string;
    endpointId?: string;
    limit: number;
    offset: number;
  }): Promise<WebhookDeliveryRow[]> {
    const clauses: string[] = [];
    const values: unknown[] = [];

    if (filters.status) {
      values.push(filters.status);
      clauses.push(`d.status = $${values.length}`);
    }
    if (filters.endpointId) {
      values.push(filters.endpointId);
      clauses.push(`d.endpoint_id = $${values.length}`);
    }

    const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    values.push(Math.min(Math.max(filters.limit, 1), 100));
    const limitIdx = values.length;
    values.push(Math.max(filters.offset, 0));
    const offsetIdx = values.length;

    const res = await this.pool.query<WebhookDeliveryRow>(
      `SELECT d.*, e.url AS endpoint_url
       FROM webhook_deliveries d
       JOIN webhook_endpoints e ON e.id = d.endpoint_id
       ${whereSql}
       ORDER BY d.created_at DESC
       LIMIT $${limitIdx} OFFSET $${offsetIdx}`,
      values,
    );
    return res.rows;
  }

  async listAttempts(deliveryId: string): Promise<WebhookAttemptRow[]> {
    const res = await this.pool.query<WebhookAttemptRow>(
      `SELECT * FROM webhook_attempts WHERE delivery_id = $1 ORDER BY attempt_number ASC, created_at ASC`,
      [deliveryId],
    );
    return res.rows;
  }

  async recordAttempt(params: {
    deliveryId: string;
    attemptNumber: number;
    httpStatus: number | null;
    latencyMs: number;
    responseSnippet: string | null;
    errorMessage: string | null;
  }): Promise<void> {
    await this.pool.query(
      `INSERT INTO webhook_attempts (
        delivery_id, attempt_number, http_status, latency_ms, response_snippet, error_message
      ) VALUES ($1, $2, $3, $4, $5, $6)`,
      [
        params.deliveryId,
        params.attemptNumber,
        params.httpStatus,
        Math.max(0, Math.round(params.latencyMs)),
        params.responseSnippet?.slice(0, 500) ?? null,
        params.errorMessage?.slice(0, 1000) ?? null,
      ],
    );
  }

  async updateDeliveryStatus(
    id: string,
    patch: {
      status: DeliveryStatus;
      attempts?: number;
      lastHttpStatus?: number | null;
      lastError?: string | null;
      deliveredAt?: Date | null;
    },
  ): Promise<void> {
    await this.pool.query(
      `UPDATE webhook_deliveries
       SET status = $2,
           attempts = COALESCE($3, attempts),
           last_http_status = COALESCE($4, last_http_status),
           last_error = $5,
           delivered_at = COALESCE($6, delivered_at),
           updated_at = NOW()
       WHERE id = $1`,
      [
        id,
        patch.status,
        patch.attempts ?? null,
        patch.lastHttpStatus ?? null,
        patch.lastError === undefined ? null : patch.lastError?.slice(0, 1000) ?? null,
        patch.deliveredAt ?? null,
      ],
    );
  }

  async getDashboardStats(): Promise<{
    endpointsCount: number;
    statusCounts: Record<string, number>;
  }> {
    const [epRes, statusRes] = await Promise.all([
      this.pool.query<{ count: string }>('SELECT COUNT(*)::text AS count FROM webhook_endpoints'),
      this.pool.query<{ status: string; count: string }>(
        'SELECT status, COUNT(*)::text AS count FROM webhook_deliveries GROUP BY status',
      ),
    ]);

    const statusCounts: Record<string, number> = {
      queued: 0,
      delivering: 0,
      delivered: 0,
      retrying: 0,
      dead_letter: 0,
    };
    for (const row of statusRes.rows) {
      statusCounts[row.status] = Number.parseInt(row.count, 10);
    }

    return {
      endpointsCount: Number.parseInt(epRes.rows[0]?.count ?? '0', 10),
      statusCounts,
    };
  }

  async close(): Promise<void> {
    await this.pool.end();
  }
}
