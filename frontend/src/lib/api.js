const BASE = '/api';

function errorFrom(status, body) {
  // Pydantic returns detail as an array [{msg, ...}] on 422 responses
  const detail = Array.isArray(body.detail)
    ? body.detail.map(e => e.msg).join(', ')
    : body.detail;
  // The rate limiter answers with `error` instead of `detail`.
  return new Error(detail || body.error || `Error ${status}`);
}

// Sends a JSON body and returns the parsed response.
async function send(method, path, payload) {
  const res = await fetch(`${BASE}${path}`, {
    method,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload)
  });
  if (res.ok) return res.json();
  // A proxy can answer with an HTML page: only the status is then usable.
  const body = await res.json().catch(() => ({}));
  // Unconfirmed homograph domain. This is not an error but a request for
  // explicit confirmation; we return the structured detail so the caller can
  // display the warning and offer to proceed anyway.
  if (res.status === 409 && body.detail?.needs_confirmation) {
    return { needsConfirmation: true, ...body.detail };
  }
  throw errorFrom(res.status, body);
}

export function createScan(domain, confirm = false) {
  return send('POST', '/scans', { domain, confirm });
}

export async function getScan(id) {
  const res = await fetch(`${BASE}/scans/${id}`);
  if (!res.ok) throw new Error(`Error ${res.status}`);
  return res.json();
}

export async function listScans() {
  const res = await fetch(`${BASE}/scans`);
  if (!res.ok) throw new Error(`Error ${res.status}`);
  return res.json();
}

export async function getScanHistory(domain) {
  const res = await fetch(`${BASE}/scans/history?domain=${encodeURIComponent(domain)}`);
  if (!res.ok) throw new Error(`Error ${res.status}`);
  return res.json();
}

export async function getScanDiff(id) {
  const res = await fetch(`${BASE}/scans/${id}/diff`);
  if (!res.ok) throw new Error(`Error ${res.status}`);
  return res.json();
}

export async function rescanInPlace(id) {
  const res = await fetch(`${BASE}/scans/${id}/rescan`, { method: 'POST' });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || `Error ${res.status}`);
  }
  return res.json();
}

export async function deleteScan(id) {
  const res = await fetch(`${BASE}/scans/${id}`, { method: 'DELETE' });
  if (!res.ok) throw new Error(`Error ${res.status}`);
}

export async function listSchedules() {
  const res = await fetch(`${BASE}/schedules`);
  if (!res.ok) throw new Error(`Error ${res.status}`);
  return res.json();
}

export function createSchedule(domain, frequency, confirm = false) {
  return send('POST', '/schedules', { domain, frequency, confirm });
}

export function updateSchedule(id, frequency) {
  return send('PATCH', `/schedules/${id}`, { frequency });
}

export async function deleteSchedule(id) {
  const res = await fetch(`${BASE}/schedules/${id}`, { method: 'DELETE' });
  if (!res.ok) throw errorFrom(res.status, await res.json().catch(() => ({})));
}
