import { Pause, Play, RotateCcw, SkipBack, SkipForward } from 'lucide-react';
import type { BackendGraphTimelineEvent } from '@/api/client';
import { formatUtcTimestamp } from '@/utils/format';
import { cn } from '@/utils/cn';

interface GraphTimelineBarProps {
  events: BackendGraphTimelineEvent[];
  activeMode: boolean;
  playing: boolean;
  cursor: number;
  speed: 1 | 2 | 4;
  eventTypeFilter: string;
  severityFilter: string;
  availableTypes: string[];
  onTogglePlay: () => void;
  onCursorChange: (idx: number) => void;
  onSpeedChange: (speed: 1 | 2 | 4) => void;
  onEventTypeChange: (val: string) => void;
  onSeverityChange: (val: string) => void;
  onResetTimeline: () => void;
  onSelectNode: (nodeId: string) => void;
}

export function GraphTimelineBar({
  events,
  activeMode,
  playing,
  cursor,
  speed,
  eventTypeFilter,
  severityFilter,
  availableTypes,
  onTogglePlay,
  onCursorChange,
  onSpeedChange,
  onEventTypeChange,
  onSeverityChange,
  onResetTimeline,
  onSelectNode,
}: GraphTimelineBarProps) {
  const total = events.length;
  const clampedIdx = total > 0 ? Math.min(cursor, total - 1) : 0;
  const currentEvent = total > 0 && activeMode ? events[clampedIdx] : total > 0 ? events[total - 1] : null;

  return (
    <div className="border border-vg-border bg-[#040d0c] px-3 py-2.5 space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={onTogglePlay}
            disabled={total === 0}
            className="inline-flex items-center gap-1.5 px-2.5 py-1 text-[11px] font-mono border border-[#2dd4bf]/40 bg-[#071f1d] text-[#5eead4] hover:bg-[#0c2d2a] disabled:opacity-40 cursor-pointer"
            aria-label={playing ? 'Pause timeline playback' : 'Play timeline playback'}
          >
            {playing ? <Pause className="w-3 h-3" /> : <Play className="w-3 h-3" />}
            {playing ? 'Pause' : 'Play'}
          </button>
          <button
            type="button"
            onClick={() => onCursorChange(Math.max(0, clampedIdx - 1))}
            disabled={total === 0 || (activeMode && clampedIdx <= 0)}
            className="p-1.5 border border-vg-border bg-vg-void text-vg-text-muted hover:text-vg-text disabled:opacity-35 cursor-pointer"
            aria-label="Previous timeline event"
          >
            <SkipBack className="w-3 h-3" />
          </button>
          <button
            type="button"
            onClick={() => onCursorChange(Math.min(total - 1, activeMode ? clampedIdx + 1 : 0))}
            disabled={total === 0 || (activeMode && clampedIdx >= total - 1)}
            className="p-1.5 border border-vg-border bg-vg-void text-vg-text-muted hover:text-vg-text disabled:opacity-35 cursor-pointer"
            aria-label="Next timeline event"
          >
            <SkipForward className="w-3 h-3" />
          </button>
          <button
            type="button"
            onClick={onResetTimeline}
            disabled={!activeMode && !playing}
            className="inline-flex items-center gap-1 px-2 py-1 text-[10.5px] font-mono border border-vg-border bg-vg-void text-vg-text-muted hover:text-vg-text disabled:opacity-35 cursor-pointer"
            title="Show full graph instead of time-stepped view"
          >
            <RotateCcw className="w-3 h-3" />
            Full View
          </button>

          <div className="flex items-center border border-vg-border bg-vg-void ml-1">
            {([1, 2, 4] as const).map((s) => (
              <button
                key={s}
                type="button"
                onClick={() => onSpeedChange(s)}
                className={cn(
                  'px-2 py-0.5 text-[10px] font-mono cursor-pointer',
                  speed === s
                    ? 'bg-[#2dd4bf]/15 text-[#5eead4]'
                    : 'text-vg-text-muted hover:text-vg-text',
                )}
              >
                {s}x
              </button>
            ))}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono">
          <select
            aria-label="Timeline event type filter"
            value={eventTypeFilter}
            onChange={(e) => onEventTypeChange(e.target.value)}
            className="bg-vg-void border border-vg-border px-2 py-1 text-[11px] text-vg-text"
          >
            <option value="all">All Event Types</option>
            {availableTypes.map((t) => (
              <option key={t} value={t}>
                {t}
              </option>
            ))}
          </select>

          <select
            aria-label="Timeline severity filter"
            value={severityFilter}
            onChange={(e) => onSeverityChange(e.target.value)}
            className="bg-vg-void border border-vg-border px-2 py-1 text-[11px] text-vg-text"
          >
            <option value="all">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>

          <span className="px-2 py-0.5 border border-vg-border bg-vg-void text-[#5eead4] tabular-nums">
            {total === 0
              ? '0 / 0 events'
              : activeMode
                ? `Step ${clampedIdx + 1} / ${total}`
                : `${total} / ${total} events`}
          </span>
        </div>
      </div>

      <div className="flex items-center gap-3">
        <input
          type="range"
          min={0}
          max={Math.max(0, total - 1)}
          value={activeMode ? clampedIdx : Math.max(0, total - 1)}
          disabled={total === 0}
          onChange={(e) => onCursorChange(Number(e.target.value))}
          aria-label="Forensic timeline scrubber"
          className="w-full accent-[#2dd4bf] cursor-pointer"
        />
      </div>

      {currentEvent ? (
        <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-vg-text-muted pt-0.5 border-t border-vg-border/60">
          <div className="flex flex-wrap items-center gap-2 min-w-0">
            <span className="text-[#5eead4]">{formatUtcTimestamp(currentEvent.timestamp)}</span>
            <span className="uppercase px-1.5 py-px bg-vg-void border border-vg-border text-[9.5px] text-vg-text">
              {currentEvent.severity}
            </span>
            <span className="text-vg-text truncate">
              {currentEvent.event_type} · {currentEvent.action} ({currentEvent.status})
            </span>
            {currentEvent.source_ip && (
              <span className="text-vg-text-dim">
                {currentEvent.source_ip}
                {currentEvent.destination_ip ? ` → ${currentEvent.destination_ip}` : ''}
              </span>
            )}
          </div>
          {currentEvent.involved_node_ids[0] && (
            <button
              type="button"
              onClick={() => onSelectNode(currentEvent.involved_node_ids[0])}
              className="text-[10.5px] text-[#5eead4] hover:underline cursor-pointer shrink-0"
            >
              Focus Entity ({currentEvent.event_id})
            </button>
          )}
        </div>
      ) : (
        <div className="text-[11px] font-mono text-vg-text-dim">
          No chronological events match current timeline filters.
        </div>
      )}
    </div>
  );
}
