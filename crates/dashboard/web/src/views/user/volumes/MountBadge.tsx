export function MountBadge({ state }: { state?: string | null }) {
  const normalized = (state ?? '').toLowerCase();
  const cls =
    normalized === 'mounted' || normalized === 'attached'
      ? 'border-ink bg-ink text-on-ink'
      : normalized === 'provisioning'
        ? 'border-warn-line bg-warn-bg text-warn-strong'
        : 'border-line bg-soft text-ink';
  return (
    <span className={`inline-flex rounded-full border px-2 py-0.5 text-2xs font-medium ${cls}`}>
      {state || '-'}
    </span>
  );
}
