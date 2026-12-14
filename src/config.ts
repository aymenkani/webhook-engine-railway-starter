export type AppMode = 'api' | 'worker';

export interface AppConfig {
  appMode: AppMode;
  port: number;
  databaseUrl: string;
  redisUrl: string;
  dashboardUser: string;
  dashboardPass: string;
  adminApiKey: string;
  workerConcurrency: number;
  maxAttempts: number;
  deliveryTimeoutMs: number;
  publicBaseUrl: string;
}

function requireEnv(name: string): string {
  const val = process.env[name]?.trim();
  if (!val) {
    throw new Error(`Missing required environment variable: ${name}`);
  }
  return val;
}

function parseIntBounded(raw: string | undefined, fallback: number, min: number, max: number): number {
  const parsed = Number.parseInt(raw ?? '', 10);
  if (!Number.isFinite(parsed) || parsed < min) return fallback;
  return Math.min(parsed, max);
}

export function resolvePublicBaseUrl(port: number): string {
  const railwayDomain = process.env.RAILWAY_PUBLIC_DOMAIN?.trim();
  if (railwayDomain) {
    return `https://${railwayDomain.replace(/^https?:\/\//, '').replace(/\/+$/, '')}`;
  }
  return `http://localhost:${port}`;
}

export function loadConfig(): AppConfig {
  const rawMode = (process.env.APP_MODE ?? 'api').trim().toLowerCase();
  if (rawMode !== 'api' && rawMode !== 'worker') {
    throw new Error(`Invalid APP_MODE "${rawMode}". Expected "api" or "worker".`);
  }

  const port = parseIntBounded(process.env.PORT, 8080, 1, 65535);
  const databaseUrl = requireEnv('DATABASE_URL');
  const redisUrl = requireEnv('REDIS_URL');

  const dashboardUser = (process.env.DASHBOARD_USER ?? 'admin').trim() || 'admin';
  const dashboardPass = process.env.DASHBOARD_PASS?.trim() ?? '';
  const adminApiKey = process.env.ADMIN_API_KEY?.trim() ?? '';

  if (rawMode === 'api') {
    if (dashboardPass.length < 12) {
      throw new Error('DASHBOARD_PASS must be set and at least 12 characters long when APP_MODE=api.');
    }
    if (adminApiKey.length < 16) {
      throw new Error('ADMIN_API_KEY must be set and at least 16 characters long when APP_MODE=api.');
    }
  }

  return {
    appMode: rawMode,
    port,
    databaseUrl,
    redisUrl,
    dashboardUser,
    dashboardPass,
    adminApiKey,
    workerConcurrency: parseIntBounded(process.env.WORKER_CONCURRENCY, 10, 1, 100),
    maxAttempts: parseIntBounded(process.env.WEBHOOK_MAX_ATTEMPTS, 5, 1, 12),
    deliveryTimeoutMs: parseIntBounded(process.env.WEBHOOK_TIMEOUT_MS, 10_000, 1000, 30_000),
    publicBaseUrl: resolvePublicBaseUrl(port),
  };
}
