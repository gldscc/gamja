export const escapeHtml = (value) =>
  String(value ?? '').replace(
    /[&<>"']/g,
    (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c],
  );
export const number = (value, digits = 0) =>
  typeof value === 'number' && Number.isFinite(value)
    ? new Intl.NumberFormat('en-US', {
        maximumFractionDigits: digits,
        minimumFractionDigits: digits,
      }).format(value)
    : '—';
export function bytes(value, decimal = false) {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0)
    return { value: '—', unit: '' };
  const base = decimal ? 1000 : 1024,
    units = decimal
      ? ['B', 'KB', 'MB', 'GB', 'TB', 'PB']
      : ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
  let i = 0;
  while (value >= base && i < units.length - 1) {
    value /= base;
    i++;
  }
  return {
    value: number(
      value,
      i && value < 10 && !Number.isInteger(value) ? 2 : i && value < 100 ? 1 : 0,
    ),
    unit: units[i],
  };
}
export const byteText = (v, decimal = false) => {
  const b = bytes(v, decimal);
  return `${b.value}${b.unit ? ` ${b.unit}` : ''}`;
};
export const percent = (part, total) =>
  typeof part === 'number' && typeof total === 'number' && total > 0
    ? Math.min(100, Math.max(0, (part / total) * 100))
    : 0;
export const latency = (value) =>
  typeof value === 'number' && Number.isFinite(value) ? number(value, value < 10 ? 2 : 1) : '—';
export const timeLabel = (value) =>
  new Intl.DateTimeFormat('en-US', { hour: '2-digit', minute: '2-digit', hour12: false }).format(
    new Date(value),
  );
export function age(value) {
  const seconds = Math.max(0, Math.floor((Date.now() - value) / 1000));
  return seconds < 5
    ? 'Updated now'
    : seconds < 60
      ? `Updated ${seconds}s ago`
      : `Updated ${Math.floor(seconds / 60)}m ago`;
}
export function duration(value) {
  if (value < 60) return `${Math.floor(value)}s`;
  if (value < 3600) return `${Math.floor(value / 60)}m`;
  if (value < 86400) return `${Math.floor(value / 3600)}h ${Math.floor((value % 3600) / 60)}m`;
  return `${Math.floor(value / 86400)}d ${Math.floor((value % 86400) / 3600)}h`;
}
export const compact = (value) =>
  typeof value !== 'number'
    ? '—'
    : value >= 1000000
      ? `${number(value / 1000000, 1)}m`
      : value >= 1000
        ? `${number(value / 1000, value < 10000 ? 1 : 0)}k`
        : number(value);
export const icon = (name) => `<svg class="icon" aria-hidden="true"><use href="#i-${name}"/></svg>`;
export function badge(state) {
  const labels = {
    ready: 'Ready',
    listening: 'Listening',
    unreachable: 'Unreachable',
    shrunk: 'Shrunk',
    submitted: 'Submitted',
    failed: 'Failed',
    unknown: 'Unknown',
    current: 'Current',
    historical: 'Historical',
    online: 'Ready',
    running: 'Running',
    draining: 'Draining',
    fenced: 'Fenced',
    growth_detected: 'Growth detected',
    pending: 'Pending',
    unavailable: 'Unavailable',
    disabled: 'Disabled',
    not_supported: 'Unsupported',
    complete: 'Complete',
    configured: 'Configured',
    sub_quorum_fail_closed: 'Sub-quorum fail-closed',
    pin_warning: 'Pin TTL approaching',
    pin_expired: 'Pin TTL exceeded',
    brake_active: 'Brake active',
    brakes_clear: 'Brakes clear',
    blocked: 'Blocked',
    approved: 'Approved',
    rejected: 'Rejected',
    verified: 'Verified',
    tampered: 'Tampered',
    enabled: 'Enabled',
    auto: 'Auto',
    manual: 'Manual',
    info: 'Info',
    warning: 'Warning',
    critical: 'Critical',
  };
  return `<span class="badge ${['fenced', 'failed', 'shrunk', 'unreachable', 'sub_quorum_fail_closed', 'pin_expired', 'brake_active', 'blocked', 'critical', 'tampered', 'rejected'].includes(state) ? 'dark' : ['unavailable', 'disabled', 'not_supported', 'pin_warning', 'warning', 'manual'].includes(state) ? 'outline' : ''}"><span class="status-dot"></span>${escapeHtml(labels[state] || state || 'Unknown')}</span>`;
}
