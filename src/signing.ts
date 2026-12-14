import crypto from 'node:crypto';

export function timingSafeEqualStrings(a: string, b: string): boolean {
  const hashA = crypto.createHash('sha256').update(a, 'utf8').digest();
  const hashB = crypto.createHash('sha256').update(b, 'utf8').digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

export function generateWebhookSecret(): string {
  return `whsec_${crypto.randomBytes(24).toString('base64url')}`;
}

export function maskSecret(secret: string): string {
  if (secret.length <= 12) return 'whsec_****';
  return `${secret.slice(0, 10)}...${secret.slice(-4)}`;
}

/**
 * Stripe-style webhook signature: `t=<unix_seconds>,v1=<hex_hmac_sha256>`
 * Signed payload format: `<timestamp>.<rawBody>`
 */
export function signWebhookPayload(
  rawBody: string,
  secret: string,
  timestampSeconds = Math.floor(Date.now() / 1000),
): { header: string; timestamp: number; signature: string } {
  const signedPayload = `${timestampSeconds}.${rawBody}`;
  const signature = crypto
    .createHmac('sha256', secret)
    .update(signedPayload, 'utf8')
    .digest('hex');

  return {
    header: `t=${timestampSeconds},v1=${signature}`,
    timestamp: timestampSeconds,
    signature,
  };
}

export function verifyWebhookSignature(
  rawBody: string,
  signatureHeader: string | undefined,
  secret: string,
  toleranceSeconds = 300,
  nowSeconds = Math.floor(Date.now() / 1000),
): { valid: boolean; reason?: string } {
  if (!signatureHeader) {
    return { valid: false, reason: 'Missing X-Webhook-Signature header' };
  }

  const parts = Object.fromEntries(
    signatureHeader
      .split(',')
      .map((kv) => kv.trim().split('='))
      .filter((pair) => pair.length === 2),
  );

  const ts = Number.parseInt(parts.t ?? '', 10);
  const v1 = parts.v1 ?? '';

  if (!Number.isFinite(ts) || !v1) {
    return { valid: false, reason: 'Malformed signature header' };
  }

  if (Math.abs(nowSeconds - ts) > toleranceSeconds) {
    return { valid: false, reason: 'Signature timestamp outside replay tolerance window' };
  }

  const expected = signWebhookPayload(rawBody, secret, ts).signature;
  if (!timingSafeEqualStrings(v1, expected)) {
    return { valid: false, reason: 'Signature digest mismatch' };
  }

  return { valid: true };
}

export function escapeHtml(input: string): string {
  return input
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}
