import type { WebhookDeliveryRow, WebhookEndpointRow } from './database.js';
import { escapeHtml, maskSecret } from './signing.js';

function statusBadge(status: string): string {
  const colors: Record<string, { bg: string; fg: string }> = {
    delivered: { bg: 'rgba(16,185,129,0.16)', fg: '#34D399' },
    retrying: { bg: 'rgba(245,158,11,0.16)', fg: '#FBBF24' },
    dead_letter: { bg: 'rgba(239,68,68,0.16)', fg: '#F87171' },
    delivering: { bg: 'rgba(56,189,248,0.16)', fg: '#38BDF8' },
    queued: { bg: 'rgba(148,163,184,0.16)', fg: '#CBD5E1' },
  };
  const style = colors[status] ?? colors.queued;
  return `<span class="badge" style="background:${style.bg};color:${style.fg}">${escapeHtml(status)}</span>`;
}

export function renderDashboardHtml(params: {
  publicBaseUrl: string;
  stats: { endpointsCount: number; statusCounts: Record<string, number> };
  endpoints: WebhookEndpointRow[];
  deliveries: WebhookDeliveryRow[];
  flash?: { kind: 'ok' | 'err'; text: string };
}): string {
  const { publicBaseUrl, stats, endpoints, deliveries, flash } = params;
  const sandboxOkUrl = `${publicBaseUrl}/sandbox/receiver`;
  const sandboxFailUrl = `${publicBaseUrl}/sandbox/fail`;

  const flashHtml = flash
    ? `<div class="flash ${flash.kind}">${escapeHtml(flash.text)}</div>`
    : '';

  const endpointRows =
    endpoints.length === 0
      ? `<tr><td colspan="5" class="muted">No endpoints registered yet. Add <code>${escapeHtml(sandboxOkUrl)}</code> above to test signed deliveries immediately.</td></tr>`
      : endpoints
          .map(
            (ep) => `<tr>
              <td><code>${escapeHtml(ep.url)}</code><div class="sub">${escapeHtml(ep.description || '—')}</div></td>
              <td><code>${escapeHtml(maskSecret(ep.secret))}</code></td>
              <td>${ep.event_types.map((t) => `<span class="chip">${escapeHtml(t)}</span>`).join(' ')}</td>
              <td>${ep.enabled ? '<span class="ok-dot">Active</span>' : '<span class="muted">Disabled</span>'}</td>
              <td>
                <form method="POST" action="/dashboard/endpoints/${escapeHtml(ep.id)}/delete">
                  <button class="btn-sm btn-danger" type="submit">Delete</button>
                </form>
              </td>
            </tr>`,
          )
          .join('');

  const deliveryRows =
    deliveries.length === 0
      ? `<tr><td colspan="6" class="muted">No deliveries yet. Send a test event above to watch live HMAC-signed dispatch.</td></tr>`
      : deliveries
          .map(
            (d) => `<tr>
              <td>${statusBadge(d.status)}</td>
              <td><code>${escapeHtml(d.event_type)}</code><div class="sub">${escapeHtml(d.id.slice(0, 8))}…</div></td>
              <td><code>${escapeHtml(d.endpoint_url ?? d.endpoint_id)}</code></td>
              <td>${d.attempts}/${d.max_attempts} ${d.last_http_status ? `<span class="chip">HTTP ${d.last_http_status}</span>` : ''}</td>
              <td class="err-cell">${d.last_error ? escapeHtml(d.last_error.slice(0, 120)) : '<span class="muted">—</span>'}</td>
              <td>
                ${
                  d.status === 'dead_letter' || d.status === 'retrying'
                    ? `<form method="POST" action="/dashboard/deliveries/${escapeHtml(d.id)}/replay"><button class="btn-sm" type="submit">Replay</button></form>`
                    : `<a class="link" href="/api/v1/deliveries/${escapeHtml(d.id)}">JSON</a>`
                }
              </td>
            </tr>`,
          )
          .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Webhook Delivery Engine — Operations Dashboard</title>
  <style>
    * { box-sizing: border-box; }
    body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: #0B0F1A; color: #F1F5F9; padding: 28px; }
    .wrap { max-width: 1180px; margin: 0 auto; }
    header { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 16px; margin-bottom: 24px; }
    h1 { margin: 0; font-size: 24px; }
    .nav { display: flex; gap: 10px; }
    .nav a { color: #38BDF8; text-decoration: none; background: #111827; border: 1px solid #1E293B; padding: 8px 14px; border-radius: 10px; font-size: 13px; font-weight: 600; }
    .metrics { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 14px; margin-bottom: 22px; }
    .card { background: #111827; border: 1px solid #1E293B; border-radius: 14px; padding: 18px; }
    .metric-label { font-size: 12px; color: #94A3B8; text-transform: uppercase; letter-spacing: 0.06em; }
    .metric-val { font-size: 30px; font-weight: 800; margin-top: 6px; }
    .grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 16px; margin-bottom: 22px; }
    h2 { margin: 0 0 12px; font-size: 16px; }
    label { display: block; font-size: 12px; color: #94A3B8; margin: 10px 0 4px; }
    input, textarea { width: 100%; background: #0B0F1A; border: 1px solid #334155; color: #F8FAFC; border-radius: 10px; padding: 10px 12px; font-size: 13px; font-family: inherit; }
    textarea { min-height: 76px; font-family: ui-monospace, monospace; }
    button { margin-top: 12px; background: linear-gradient(135deg, #06B6D4, #8B5CF6); color: #FFF; border: 0; border-radius: 10px; padding: 10px 16px; font-weight: 700; font-size: 13px; cursor: pointer; }
    .btn-sm { margin-top: 0; padding: 6px 10px; font-size: 12px; }
    .btn-danger { background: rgba(239,68,68,0.2); color: #FCA5A5; border: 1px solid rgba(239,68,68,0.4); }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid #1E293B; vertical-align: top; }
    th { color: #94A3B8; font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; }
    code { font-family: ui-monospace, monospace; font-size: 12px; color: #E2E8F0; }
    .sub { color: #64748B; font-size: 11px; margin-top: 2px; }
    .badge { display: inline-block; padding: 3px 9px; border-radius: 999px; font-size: 11px; font-weight: 700; }
    .chip { display: inline-block; background: #1E293B; color: #CBD5E1; padding: 2px 7px; border-radius: 6px; font-size: 11px; }
    .muted { color: #64748B; }
    .ok-dot { color: #34D399; font-weight: 600; }
    .err-cell { color: #FCA5A5; max-width: 280px; word-break: break-word; }
    .hint { font-size: 12px; color: #94A3B8; margin-top: 8px; line-height: 1.5; }
    .flash { padding: 12px 16px; border-radius: 12px; margin-bottom: 18px; font-size: 13px; font-weight: 600; }
    .flash.ok { background: rgba(16,185,129,0.14); border: 1px solid rgba(16,185,129,0.4); color: #6EE7B7; }
    .flash.err { background: rgba(239,68,68,0.14); border: 1px solid rgba(239,68,68,0.4); color: #FCA5A5; }
    .link { color: #38BDF8; text-decoration: none; font-weight: 600; }
    .table-wrap { overflow-x: auto; margin-bottom: 22px; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1>Webhook Delivery Engine</h1>
        <div class="sub">HMAC-SHA256 Signing &bull; DNS-Pinning SSRF Guard &bull; Exponential Retries &bull; Dead-Letter Queue</div>
      </div>
      <nav class="nav">
        <a href="/dashboard">Refresh</a>
        <a href="/admin/queues">Bull Board Queues</a>
        <a href="/health">Health JSON</a>
      </nav>
    </header>

    ${flashHtml}

    <section class="metrics">
      <div class="card"><div class="metric-label">Endpoints</div><div class="metric-val">${stats.endpointsCount}</div></div>
      <div class="card"><div class="metric-label">Delivered</div><div class="metric-val" style="color:#34D399">${stats.statusCounts.delivered ?? 0}</div></div>
      <div class="card"><div class="metric-label">Retrying</div><div class="metric-val" style="color:#FBBF24">${stats.statusCounts.retrying ?? 0}</div></div>
      <div class="card"><div class="metric-label">Dead-Lettered</div><div class="metric-val" style="color:#F87171">${stats.statusCounts.dead_letter ?? 0}</div></div>
      <div class="card"><div class="metric-label">Queued</div><div class="metric-val" style="color:#38BDF8">${(stats.statusCounts.queued ?? 0) + (stats.statusCounts.delivering ?? 0)}</div></div>
    </section>

    <section class="grid-2">
      <div class="card">
        <h2>1. Register Webhook Endpoint</h2>
        <form method="POST" action="/dashboard/endpoints">
          <label for="url">Destination URL (SSRF-guarded public HTTP/HTTPS)</label>
          <input id="url" name="url" type="url" required placeholder="${escapeHtml(sandboxOkUrl)}" />
          <label for="description">Description</label>
          <input id="description" name="description" type="text" placeholder="Built-in HMAC Receiver Sandbox" />
          <label for="eventTypes">Subscribed Event Types (comma-separated or *)</label>
          <input id="eventTypes" name="eventTypes" type="text" value="*" />
          <button type="submit">Register Endpoint</button>
        </form>
        <div class="hint">
          Built-in test receivers:<br/>
          &bull; 200 OK (HMAC verified): <code>${escapeHtml(sandboxOkUrl)}</code><br/>
          &bull; 500 Fail (test retries &amp; DLQ): <code>${escapeHtml(sandboxFailUrl)}</code>
        </div>
      </div>

      <div class="card">
        <h2>2. Publish Test Event</h2>
        <form method="POST" action="/dashboard/events">
          <label for="eventType">Event Type</label>
          <input id="eventType" name="eventType" type="text" required value="invoice.paid" />
          <label for="payload">JSON Payload</label>
          <textarea id="payload" name="payload">{"invoiceId":"inv_1042","amountCents":4900,"currency":"usd"}</textarea>
          <button type="submit">Dispatch Event to Workers</button>
        </form>
      </div>
    </section>

    <section class="card table-wrap">
      <h2>Registered Endpoints</h2>
      <table>
        <thead>
          <tr><th>URL &amp; Description</th><th>Signing Secret</th><th>Events</th><th>Status</th><th>Action</th></tr>
        </thead>
        <tbody>${endpointRows}</tbody>
      </table>
    </section>

    <section class="card table-wrap">
      <h2>Recent Deliveries</h2>
      <table>
        <thead>
          <tr><th>Status</th><th>Event</th><th>Endpoint</th><th>Attempts</th><th>Last Error</th><th>Action</th></tr>
        </thead>
        <tbody>${deliveryRows}</tbody>
      </table>
    </section>
  </div>
</body>
</html>`;
}
