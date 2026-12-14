import { createBullBoard } from '@bull-board/api';
import { BullMQAdapter } from '@bull-board/api/bullMQAdapter';
import { ExpressAdapter } from '@bull-board/express';
import { Queue } from 'bullmq';
import { Redis } from 'ioredis';

export const DELIVERIES_QUEUE = 'webhook-deliveries';
export const DLQ_QUEUE = 'webhook-dlq';

export interface DeliveryJobData {
  deliveryId: string;
  isReplay?: boolean;
}

export function createRedisConnection(redisUrl: string): Redis {
  // family: 0 enables dual-stack IPv4/IPv6 resolution required by Railway *.railway.internal
  return new Redis(redisUrl, {
    maxRetriesPerRequest: null,
    enableReadyCheck: true,
    family: 0,
  });
}

export class QueueManager {
  public readonly redis: Redis;
  public readonly deliveriesQueue: Queue<DeliveryJobData>;
  public readonly dlqQueue: Queue<Record<string, unknown>>;

  constructor(redisUrl: string, defaultAttempts: number) {
    this.redis = createRedisConnection(redisUrl);

    this.deliveriesQueue = new Queue<DeliveryJobData>(DELIVERIES_QUEUE, {
      connection: this.redis,
      defaultJobOptions: {
        attempts: defaultAttempts,
        backoff: {
          type: 'exponential',
          delay: 2000,
        },
        removeOnComplete: { count: 1000, age: 86_400 },
        removeOnFail: { count: 2000, age: 604_800 },
      },
    });

    this.dlqQueue = new Queue<Record<string, unknown>>(DLQ_QUEUE, {
      connection: this.redis,
      defaultJobOptions: {
        removeOnComplete: { count: 2000 },
        removeOnFail: { count: 2000 },
      },
    });
  }

  createBullBoardRouter(basePath: string) {
    const adapter = new ExpressAdapter();
    adapter.setBasePath(basePath);
    createBullBoard({
      queues: [new BullMQAdapter(this.deliveriesQueue), new BullMQAdapter(this.dlqQueue)],
      serverAdapter: adapter,
    });
    return adapter.getRouter();
  }

  async ping(): Promise<boolean> {
    const res = await this.redis.ping();
    return res === 'PONG';
  }

  async getCounts() {
    const [deliveries, dlq] = await Promise.all([
      this.deliveriesQueue.getJobCounts('waiting', 'active', 'delayed', 'completed', 'failed'),
      this.dlqQueue.getJobCounts('waiting', 'completed', 'failed'),
    ]);
    return { deliveries, dlq };
  }

  async close(): Promise<void> {
    await this.deliveriesQueue.close();
    await this.dlqQueue.close();
    await this.redis.quit();
  }
}
