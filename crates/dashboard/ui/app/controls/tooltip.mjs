import { getLocale, t } from '../i18n.mjs';
// One delegated tooltip handles controls added by later page renders.
const LABEL_KEYS = {
  Refresh: 'nav.refresh',
  'Analyze capacity': 'op.analyze.tip',
  'Add device': 'op.join.tip',
  'Expand device': 'op.grow.tip',
  'Replace device': 'op.replace.tip',
  'Remove device': 'op.remove.tip',
  'Restart owner': 'op.restart.tip',
  'Drain owner': 'op.drain.tip',
  'Prepare handoff': 'op.handoff.tip',
  'Trigger GC': 'cluster.gc.tip',
  'Reconcile EC': 'cluster.reconcile.tip',
  Cordon: 'cluster.cordon.tip',
  Uncordon: 'cluster.uncordon.tip',
  Drain: 'cluster.drain.tip',
  Maintenance: 'cluster.maintenance.tip',
  'Step down': 'cluster.step_down.tip',
  Promote: 'cluster.promote.tip',
  'Sign out': 'nav.sign_out',
  Upload: 'user.upload',
  'New folder': 'user.new_folder',
  'New bucket': 'user.new_bucket',
  'New share': 'user.new_share',
};
export const descriptions = {
  Upload: 'Upload a file to this location.',
  Replace: 'Replace this version after selecting a file.',
  Download: 'Download the selected version.',
  Delete: 'Review and confirm deletion.',
  Copy: 'Copy to the clipboard.',
  'Replace contents': 'Replace only the displayed version after selecting a file.',
  'Move or rename': 'Move without overwriting the destination.',
  Move: 'Move without overwriting the destination.',
  Refresh: 'Reload the current page.',
  'Analyze capacity': 'Measure allocation and reclaimable space.',
  'Add device': 'Attach a raw block device or image to this storage group.',
  'Expand device': 'Use additional capacity made available on a device.',
  'Replace device': 'Evacuate live blocks to a replacement device and restart the owner.',
  'Remove device': 'Evacuate live blocks before removing a device.',
  'Restart owner': 'Drain active requests and restart the owner process.',
  'Drain owner': 'Stop new requests and wait for active work.',
  'Prepare handoff': 'Preserve NFS state for the next owner.',
  'Admin console': 'Open device and access administration.',
  'User dashboard': 'Open buckets, file shares and registry.',
  'New folder': 'Create an empty folder here.',
  'New bucket': 'Create a bucket without changing server configuration.',
  'New share': 'Create an independent NFS filesystem.',
  'Sign out': 'End this browser session.',
  'Trigger GC': 'Reclaim deleted disk segments in the background without pausing I/O.',
  'Reconcile EC': 'Verify erasure-coded shards and repair any degraded stripes.',
  Cordon: 'Stop placing new data on this node while keeping reads online.',
  Uncordon: 'Allow new placements on this node again.',
  Drain: 'Move active workloads off this node before maintenance.',
  Maintenance: 'Pause serving on this node for maintenance.',
  'Step down': 'Safely transfer Tier 1 Primary leadership to a healthy follower.',
  Promote: 'Promote this follower to Tier 1 Primary after quorum verification.',
  'Issue join token': 'Generate a one-time enrollment token for adding a new node.',
  Revoke: 'Invalidate this unused join token.',
};
export function description(control) {
  if (control.matches('[data-copy-dav]')) return 'Copy this WebDAV URL to the clipboard.';
  if (control.matches('[data-registry-copy], [data-copy-mount]'))
    return 'Copy this command to the clipboard.';
  if (control.getAttribute('data-item-op') === 'copy')
    return 'Copy without overwriting the destination.';
  const explicit = control.getAttribute('data-tooltip');
  if (explicit) return explicit;
  const title = control.getAttribute('title');
  const label = title || control.getAttribute('aria-label') || control.textContent.trim();
  if (control.disabled)
    return (
      control.getAttribute('data-disabled-reason') ||
      `${label || 'Action'} is currently unavailable.`
    );
  const key = LABEL_KEYS[label];
  if (getLocale() === 'ko' && key) return t(key);
  return descriptions[label] || title || label;
}
export function installTooltips(doc = document) {
  const bubble = doc.createElement('div');
  bubble.id = 'control-tooltip';
  bubble.className = 'control-tooltip';
  bubble.setAttribute('role', 'tooltip');
  bubble.setAttribute('popover', 'manual');
  doc.body.append(bubble);
  // Updating a same-origin stylesheet rule avoids inline style under the console CSP.
  const sheet = [...doc.styleSheets].find((s) => s.href?.endsWith('/tooltip.css'));
  const position = sheet && [...sheet.cssRules].find((r) => r.selectorText === '.control-tooltip');
  let active = null,
    timer = null,
    title = null,
    previous = null;
  const hide = () => {
    clearTimeout(timer);
    if (bubble.matches(':popover-open')) bubble.hidePopover();
    bubble.classList.remove('visible');
    if (active) {
      if (title !== null) active.setAttribute('title', title);
      if (previous === null) active.removeAttribute('aria-describedby');
      else active.setAttribute('aria-describedby', previous);
    }
    active = null;
  };
  const show = (target, immediate) => {
    if (target === active) return;
    hide();
    const text = description(target);
    if (!text || !position) return;
    const parent = target.closest('dialog[open]') || doc.body;
    if (bubble.parentElement !== parent) parent.append(bubble);
    active = target;
    title = target.getAttribute('title');
    previous = target.getAttribute('aria-describedby');
    target.removeAttribute('title');
    timer = setTimeout(
      () => {
        if (!target.isConnected) return hide();
        bubble.textContent = text;
        target.setAttribute('aria-describedby', [previous, bubble.id].filter(Boolean).join(' '));
        bubble.showPopover();
        bubble.classList.add('visible');
        const rect = target.getBoundingClientRect();
        const b = bubble.getBoundingClientRect();
        const x = Math.max(
          8,
          Math.min(rect.left + (rect.width - b.width) / 2, innerWidth - b.width - 8),
        );
        const below = rect.bottom + 8;
        const y = below + b.height < innerHeight - 8 ? below : Math.max(8, rect.top - b.height - 8);
        position.style.left = `${x}px`;
        position.style.top = `${y}px`;
      },
      immediate ? 0 : 320,
    );
  };
  const control = (target) =>
    target.closest?.('button, [role="button"], a[title], a[data-tooltip]');
  doc.addEventListener('pointerover', (event) => {
    if (event.pointerType === 'touch') return;
    const target = control(event.target);
    if (target) show(target, false);
  });
  doc.addEventListener('pointerout', (event) => {
    if (active && !active.contains(event.relatedTarget)) hide();
  });
  doc.addEventListener('focusin', (event) => {
    const target = control(event.target);
    if (target) show(target, true);
  });
  doc.addEventListener('focusout', hide);
  doc.addEventListener('pointerdown', hide);
  doc.addEventListener('keydown', (event) => {
    if (event.key === 'Escape') hide();
  });
  doc.addEventListener('scroll', hide, true);
  doc.addEventListener('visibilitychange', hide);
  window.addEventListener('resize', hide);
  window.addEventListener('hashchange', hide);
}
