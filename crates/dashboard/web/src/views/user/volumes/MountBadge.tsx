export function MountBadge({ state }: { state?: string | null }) {
  const normalized = (state ?? '').toLowerCase();
  const cls =
    normalized === 'mounted' || normalized === 'attached'
      ? 'border-[#161616] bg-[#161616] text-[#fafafa]'
      : normalized === 'provisioning'
        ? 'border-[#fde68a] bg-[#fffbeb] text-[#92400e]'
        : 'border-[#e7e7e7] bg-[#f3f3f3] text-[#161616]';
  return (
    <span className={`inline-flex rounded-full border px-2 py-0.5 text-[11px] font-medium ${cls}`}>
      {state || '-'}
    </span>
  );
}
