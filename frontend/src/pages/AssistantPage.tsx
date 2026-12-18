import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  Bot,
  ChevronDown,
  Send,
  ShieldAlert,
} from 'lucide-react';
import {
  ApiRequestError,
  askBackendAssistant,
  listBackendIncidents,
  type BackendAssistantCitation,
  type BackendAssistantResponse,
  type BackendIncidentBrief,
} from '@/api/client';
import { DetailDrawer, EmptyState } from '@/components/feedback/Feedback';
import {
  Button,
  Input,
  PageHeader,
  Panel,
  Select,
  SeverityBadge,
} from '@/components/ui/Primitives';
import { useVaultStore } from '@/services/useVaultStore';
import { cn } from '@/utils/cn';
import { formatUtcTimestamp } from '@/utils/format';

const CONF_LABEL: Record<
  BackendAssistantResponse['confidence_assessment'],
  { label: string; style: string }
> = {
  high: {
    label: 'High Confidence',
    style: 'bg-vg-emerald-bg text-vg-emerald-bright border-vg-emerald-border',
  },
  moderate: {
    label: 'Moderate Confidence',
    style: 'bg-vg-amber-bg text-vg-amber border-vg-amber-border',
  },
  low: {
    label: 'Low Confidence',
    style: 'bg-vg-elevated text-vg-text-secondary border-vg-border-strong',
  },
  insufficient_evidence: {
    label: 'Needs More Logs',
    style: 'bg-vg-critical-bg text-vg-critical border-vg-critical-border',
  },
};

export function AssistantPage() {
  const apiToken = useVaultStore((s) => s.apiToken);
  const refreshTick = useVaultStore((s) => s.refreshTick);

  const [incidents, setIncidents] = useState<BackendIncidentBrief[]>([]);
  const [selectedIncidentId, setSelectedIncidentId] = useState<string>('');
  const [question, setQuestion] = useState('');
  const [loadingMeta, setLoadingMeta] = useState(false);
  const [asking, setAsking] = useState(false);
  const [askError, setAskError] = useState<string | null>(null);
  const [messages, setMessages] = useState<BackendAssistantResponse[]>([]);
  const [activeCitation, setActiveCitation] = useState<BackendAssistantCitation | null>(null);

  useEffect(() => {
    if (!apiToken) {
      setIncidents([]);
      setSelectedIncidentId('');
      setMessages([]);
      return;
    }
    let cancelled = false;
    setLoadingMeta(true);
    setAskError(null);
    listBackendIncidents(apiToken)
      .then((incList) => {
        if (cancelled) return;
        setIncidents(incList.items);
        setSelectedIncidentId((prev) =>
          prev && incList.items.some((i) => i.id === prev) ? prev : incList.items[0]?.id ?? '',
        );
      })
      .catch((err) => {
        if (cancelled) return;
        setAskError(
          err instanceof ApiRequestError
            ? `[HTTP ${err.status || 'ERR'}] ${err.message}`
            : 'Unable to load incidents.',
        );
      })
      .finally(() => {
        if (!cancelled) setLoadingMeta(false);
      });
    return () => {
      cancelled = true;
    };
  }, [apiToken, refreshTick]);

  const handleAsk = async () => {
    const q = question.trim();
    if (!q || !apiToken || asking) return;
    setAsking(true);
    setAskError(null);
    try {
      const res = await askBackendAssistant(apiToken, {
        question: q,
        incident_id: selectedIncidentId || undefined,
        max_events: 15,
      });
      setMessages((prev) => [...prev, res]);
      setQuestion('');
    } catch (err) {
      setAskError(
        err instanceof ApiRequestError
          ? `[HTTP ${err.status || 'ERR'}] ${err.message}`
          : 'Assistant query failed.',
      );
    } finally {
      setAsking(false);
    }
  };

  return (
    <div className="space-y-5">
      <PageHeader title="AI Investigation Assistant" />

      <Panel
        title="Investigation Chat"
        noPadding
        actions={
          <Select
            value={selectedIncidentId}
            onChange={(e) => setSelectedIncidentId(e.target.value)}
            disabled={!apiToken || loadingMeta}
            className="h-8 font-mono text-[11px]"
            aria-label="Investigation scope"
          >
            <option value="">
              {loadingMeta ? 'Loading incidents…' : 'All Persisted Events'}
            </option>
            {incidents.map((inc) => (
              <option key={inc.id} value={inc.id}>
                {inc.incident_code} — {inc.title.slice(0, 32)}
              </option>
            ))}
          </Select>
        }
      >
        <div className="flex h-[620px] flex-col">
          <div className="flex-1 space-y-6 overflow-y-auto p-5">
            {messages.length === 0 ? (
              <div className="flex h-full items-center justify-center">
                <EmptyState
                  icon={<Bot className="h-8 w-8" strokeWidth={1.5} />}
                  title="Ask about your logs or incidents"
                  description="Type a question below to get a clear summary backed by your log records."
                />
              </div>
            ) : (
              messages.map((msg, idx) => {
                const conf = CONF_LABEL[msg.confidence_assessment];
                const hasTechDetails =
                  msg.rule_explanations.length > 0 ||
                  msg.missing_information.length > 0 ||
                  msg.uncertainty_notes.length > 0;

                return (
                  <div key={idx} className="space-y-3">
                    {/* User question */}
                    <div className="flex justify-end">
                      <div className="max-w-xl rounded-2xl border border-[#2dd4bf]/30 bg-[#0b2a28]/80 px-4 py-2.5 text-[13px] text-vg-text">
                        {msg.question}
                      </div>
                    </div>

                    {/* Clear readable answer card */}
                    <article className="space-y-4 rounded-2xl border border-white/[0.08] bg-[#040c0c]/90 p-5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span
                          className={cn(
                            'rounded-full border px-2.5 py-0.5 text-[11px] font-medium',
                            conf.style,
                          )}
                        >
                          {conf.label}
                        </span>
                        {msg.metadata.incident_code && (
                          <span className="font-mono text-[11px] text-vg-emerald-bright">
                            {msg.metadata.incident_code}
                          </span>
                        )}
                      </div>

                      {msg.security_warnings.length > 0 && (
                        <div className="space-y-1 rounded-xl border border-vg-critical-border bg-vg-critical-bg p-3 text-[12px] text-vg-critical">
                          {msg.security_warnings.map((w, i) => (
                            <div key={i} className="flex items-start gap-2">
                              <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
                              <span>{w}</span>
                            </div>
                          ))}
                        </div>
                      )}

                      <p className="text-[14px] leading-relaxed text-vg-text">
                        {msg.answer_summary}
                      </p>

                      {msg.key_findings.length > 0 && (
                        <div className="space-y-1.5">
                          <h3 className="text-[12px] font-semibold text-vg-text">
                            What Happened
                          </h3>
                          <ul className="list-disc space-y-1.5 pl-5 text-[13px] leading-relaxed text-vg-text-secondary">
                            {msg.key_findings.map((f, i) => (
                              <li key={i}>{f}</li>
                            ))}
                          </ul>
                        </div>
                      )}

                      {msg.suggested_next_steps.length > 0 && (
                        <div className="space-y-1.5">
                          <h3 className="text-[12px] font-semibold text-vg-text">
                            Recommended Next Steps
                          </h3>
                          <ol className="list-decimal space-y-1.5 pl-5 text-[13px] leading-relaxed text-vg-text-secondary">
                            {msg.suggested_next_steps.map((s, i) => (
                              <li key={i}>{s}</li>
                            ))}
                          </ol>
                        </div>
                      )}

                      {msg.citations.length > 0 && (
                        <div className="space-y-1.5 border-t border-white/[0.06] pt-3">
                          <div className="text-[11px] text-vg-text-muted">
                            Supporting Logs ({msg.citations.length})
                          </div>
                          <div className="flex flex-wrap gap-1.5">
                            {msg.citations.map((cit) => (
                              <button
                                key={cit.event_id}
                                type="button"
                                onClick={() => setActiveCitation(cit)}
                                className="cursor-pointer rounded-lg border border-[#2dd4bf]/25 bg-[#082120]/70 px-2.5 py-1 font-mono text-[10px] text-vg-emerald-bright transition-colors hover:bg-[#0d3330]"
                              >
                                {cit.event_id} · {formatUtcTimestamp(cit.timestamp, false)}
                              </button>
                            ))}
                          </div>
                        </div>
                      )}

                      {hasTechDetails && (
                        <details className="group border-t border-white/[0.06] pt-2.5 text-[12px]">
                          <summary className="flex cursor-pointer list-none items-center gap-1.5 text-vg-text-muted hover:text-vg-text">
                            <ChevronDown className="h-3.5 w-3.5 transition-transform group-open:rotate-180" />
                            <span>Detection rules &amp; notes</span>
                          </summary>
                          <div className="mt-3 space-y-3">
                            {msg.rule_explanations.map((r) => (
                              <div
                                key={r.rule_code}
                                className="rounded-xl border border-white/[0.06] bg-white/[0.02] p-3 text-[12px]"
                              >
                                <div className="flex flex-wrap items-center justify-between gap-2">
                                  <span className="font-mono text-vg-emerald-bright">
                                    {r.rule_code} · {r.rule_name}
                                  </span>
                                  <SeverityBadge
                                    severity={r.severity as 'low' | 'medium' | 'high' | 'critical'}
                                  />
                                </div>
                                <p className="mt-1 text-vg-text-secondary">{r.plain_explanation}</p>
                              </div>
                            ))}

                            {(msg.missing_information.length > 0 ||
                              msg.uncertainty_notes.length > 0) && (
                              <div className="space-y-1 rounded-xl border border-vg-amber-border bg-vg-amber-bg/40 p-3 text-[11px] text-vg-amber">
                                {msg.missing_information.map((m, i) => (
                                  <div key={`m-${i}`} className="flex items-start gap-1.5">
                                    <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                                    <span>{m}</span>
                                  </div>
                                ))}
                                {msg.uncertainty_notes.map((u, i) => (
                                  <div key={`u-${i}`} className="text-vg-text-secondary">
                                    {u}
                                  </div>
                                ))}
                              </div>
                            )}
                          </div>
                        </details>
                      )}
                    </article>
                  </div>
                );
              })
            )}
          </div>

          {/* Prompt input */}
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void handleAsk();
            }}
            className="shrink-0 space-y-2 border-t border-white/[0.06] bg-[#040a0a]/80 p-3.5"
          >
            {askError && (
              <div className="font-mono text-[11px] text-vg-critical">{askError}</div>
            )}
            <div className="flex items-center gap-2">
              <Input
                value={question}
                onChange={(e) => setQuestion(e.target.value)}
                disabled={!apiToken || asking}
                placeholder="Ask a question about this incident or your logs…"
                className="h-10 flex-1 text-[13px]"
              />
              <Button
                type="submit"
                variant="primary"
                size="md"
                disabled={!apiToken || asking || question.trim().length < 3}
              >
                <Send className="h-3.5 w-3.5" />
                {asking ? 'Thinking…' : 'Ask'}
              </Button>
            </div>
          </form>
        </div>
      </Panel>

      {/* Verified Citation Raw Log Drawer */}
      <DetailDrawer
        open={activeCitation !== null}
        onClose={() => setActiveCitation(null)}
        eyebrow="Supporting Log Entry"
        title={activeCitation?.event_id ?? ''}
        subtitle={activeCitation?.evidence_reference}
      >
        {activeCitation && (
          <div className="space-y-3 font-mono text-[11px]">
            <div className="grid grid-cols-2 gap-2">
              <div className="rounded-xl border border-white/[0.08] bg-[#040a0a]/80 p-2.5">
                <span className="block text-[10px] text-vg-text-dim">TIMESTAMP</span>
                <span className="text-vg-text">{formatUtcTimestamp(activeCitation.timestamp)}</span>
              </div>
              <div className="rounded-xl border border-white/[0.08] bg-[#040a0a]/80 p-2.5">
                <span className="block text-[10px] text-vg-text-dim">TYPE / SEVERITY</span>
                <span className="uppercase text-vg-text">
                  {activeCitation.event_type} · {activeCitation.severity}
                </span>
              </div>
            </div>
            <div>
              <div className="mb-1 text-[10px] uppercase text-vg-text-muted">Raw Log Excerpt</div>
              <pre className="whitespace-pre-wrap break-all rounded-xl border border-[#2dd4bf]/20 bg-[#020606] p-3 text-vg-emerald-bright">
                {activeCitation.raw_excerpt}
              </pre>
            </div>
          </div>
        )}
      </DetailDrawer>
    </div>
  );
}
