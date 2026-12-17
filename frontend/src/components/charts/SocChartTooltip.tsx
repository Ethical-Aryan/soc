interface TooltipPayloadItem {
  name?: string;
  value?: number | string;
  color?: string;
}

interface SocChartTooltipProps {
  active?: boolean;
  label?: string;
  payload?: ReadonlyArray<TooltipPayloadItem>;
}

export function SocChartTooltip({ active, label, payload }: SocChartTooltipProps) {
  if (!active || !payload || payload.length === 0) return null;

  return (
    <div className="rounded-xl border border-[#2dd4bf]/28 bg-[#050d0d]/95 px-3 py-2 font-mono text-[11px] shadow-[0_12px_28px_-10px_rgba(0,0,0,0.9)] backdrop-blur-md">
      {label && (
        <div className="mb-1.5 border-b border-white/[0.08] pb-1 text-vg-text-secondary">
          {label}
        </div>
      )}
      <div className="space-y-1">
        {payload.map((entry, idx) => (
          <div key={idx} className="flex items-center justify-between gap-4">
            <span className="flex items-center gap-1.5 text-vg-text-muted">
              <span
                className="h-2 w-2 rounded-full"
                style={{ backgroundColor: entry.color ?? '#2dd4bf' }}
              />
              {entry.name}
            </span>
            <span className="font-semibold text-vg-text tabular-nums">
              {typeof entry.value === 'number' ? entry.value.toLocaleString() : entry.value}
            </span>
          </div>
        ))}
      </div>
    </div>
  );
}
