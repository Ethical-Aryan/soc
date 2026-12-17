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
    <div className="bg-vg-void border border-vg-border-strong px-3 py-2 rounded-[2px] text-[11px] font-mono">
      {label && <div className="text-vg-text-secondary border-b border-vg-border pb-1 mb-1.5">{label}</div>}
      <div className="space-y-1">
        {payload.map((entry, idx) => (
          <div key={idx} className="flex items-center justify-between gap-4">
            <span className="flex items-center gap-1.5 text-vg-text-muted">
              <span
                className="w-2 h-2 rounded-[1px]"
                style={{ backgroundColor: entry.color ?? '#10b981' }}
              />
              {entry.name}
            </span>
            <span className="text-vg-text font-semibold tabular-nums">
              {typeof entry.value === 'number' ? entry.value.toLocaleString() : entry.value}
            </span>
          </div>
        ))}
      </div>
    </div>
  );
}
