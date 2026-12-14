import { createApiApp } from './api.js';
import { loadConfig } from './config.js';
import { Database } from './database.js';
import { QueueManager } from './queues.js';
import { startWebhookWorker } from './worker.js';

async function main() {
  const config = loadConfig();
  const db = new Database(config.databaseUrl);
  await db.ensureSchemaWithRetry();

  const queues = new QueueManager(config.redisUrl, config.maxAttempts);

  if (config.appMode === 'worker') {
    const workerHandle = startWebhookWorker(config, db, queues);

    const shutdown = async (signal: string) => {
      console.log(`[worker] Received ${signal}, shutting down cleanly...`);
      await workerHandle.close();
      await queues.close();
      await db.close();
      process.exit(0);
    };

    process.on('SIGTERM', () => void shutdown('SIGTERM'));
    process.on('SIGINT', () => void shutdown('SIGINT'));
    return;
  }

  const app = createApiApp(config, db, queues);
  const server = app.listen(config.port, '0.0.0.0', () => {
    console.log(
      `[api] Webhook Delivery Engine listening on 0.0.0.0:${config.port} (Dashboard: /dashboard, Queues: /admin/queues, Health: /health)`,
    );
  });

  const shutdown = async (signal: string) => {
    console.log(`[api] Received ${signal}, draining connections...`);
    server.close(async () => {
      await Promise.allSettled([queues.close(), db.close()]);
      process.exit(0);
    });
    setTimeout(() => process.exit(1), 10_000).unref();
  };

  process.on('SIGTERM', () => void shutdown('SIGTERM'));
  process.on('SIGINT', () => void shutdown('SIGINT'));
}

main().catch((err) => {
  console.error('[fatal] Startup failed:', err);
  process.exit(1);
});
