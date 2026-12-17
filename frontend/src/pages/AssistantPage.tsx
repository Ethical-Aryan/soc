import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  Lock,
  Send,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import {
  ApiRequestError,
  askBackendAssistant,
  fetchAssistantStatus,
  listBackendIncidents,
  type BackendAssistantCitation,
  type BackendAssistantResponse,
  type BackendAssistantStatus,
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

const QUICK_QUESTIONS = [
  'What happened during this incident?',
  'Which account appears suspicious?',
  'What evidence supports the brute-force alert?',
  'Which systems were accessed?',
  'What should an analyst investigate next?',
  'Is there evidence of possible data exfiltration?',
];

const CONF_STYLE: Record<BackendAssistantResponse['confidence_assessment'], string> = {
  high: 'bg-vg-emerald-bg text-vg-emerald-bright border-vg-emerald-border',
  moderate: 'bg-vg-amber-bg text-vg-amber border-vg-amber-border',
  low: 'bg-vg-elevated text-vg-text-secondary border-vg-border-strong',
  insufficient_evidence: 'bg-vg-critical-bg text-vg-critical border-vg-critical-border',
};

export function AssistantPage() {
  const navigate = useNavigate();
  const sessionMode = useVaultStore((s) => s.sessionMode);
  const apiToken = useVaultStore((s) => s.apiToken);
  const isLive = sessionMode === 'live' && Boolean(apiToken);

  const [providerStatus, setProviderStatus] = useState<BackendAssistantStatus | null>(null);
  const [incidents, setIncidents] = useState<BackendIncidentBrief[]>([]);
  const [selectedIncidentId, setSelectedIncidentId] = useState<string>('');
  const [question, setQuestion] = useState('');
  const [asking, setAsking] = useState(false);
  const [askError, setAskError] = useState<string | null>(null);
  const [messages, setMessages] = useState<BackendAssistantResponse[]>([]);
  const [activeCitation, setActiveCitation] = useState<BackendAssistantCitation | null>(null);

  useEffect(() => {
    if (!isLive || !apiToken) {
      setProviderStatus(null);
      setIncidents([]);
      setSelectedIncidentId('');
      setMessages([]);
      return;
    }
    let cancelled = false;
    Promise.all([fetchAssistantStatus(apiToken), listBackendIncidents(apiToken)])
      .then(([status, incList]) => {
        if (cancelled) return;
        setProviderStatus(status);
        setIncidents(incList.items);
        if (incList.items.length > 0) setSelectedIncidentId(incList.items[0].id);
      })
      .catch((err) => {
        if (cancelled) return;
        setAskError(
          err instanceof ApiRequestError
            ? `[HTTP ${err.status || 'ERR'}] ${err.message}`
            : 'Unable to load assistant metadata.',
        );
      });
    return () => {
      cancelled = true;
    };
  }, [isLive, apiToken]);

  const handleAsk = async (queryText?: string) => {
    const q = (queryText ?? question).trim();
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
      <PageHeader
        eyebrow="Read-Only RAG"
        title="AI Investigation Assistant"
        description="Ask evidence-grounded questions about incidents. Every citation links directly to verified log records."
      />

      {!isLive ? (
        <Panel title="Live Backend Required" subtitle="Read-only RAG retrieval queries persisted forensic records">
          <EmptyState
            icon={<Bot className="w-8 h-8" strokeWidth={1.5} />}
            title="Sign in with Live API"
            description="The AI Investigation Assistant never fabricates answers from mock preview data. Authenticate once to query real evidence."
            actionLabel="Go to Sign In"
            onAction={() => navigate('/login')}
          />
        </Panel>
      ) : (
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start">
        {/* Left Context, Safety & Prompts Rail */}
        <div className="xl:col-span-4 space-y-4">
          <Panel title="Investigation Scope" subtitle="Bind RAG retrieval to one incident or global events">
            <div className="space-y-2.5">
              <Select
                value={selectedIncidentId}
                onChange={(e) => setSelectedIncidentId(e.target.value)}
                disabled={!apiToken}
                className="w-full font-mono text-[11px]"
              >
                <option value="">All Persisted Events (Global)</option>
                {incidents.map((inc) => (
                  <option key={inc.id} value={inc.id}>
                    {inc.incident_code} — {inc.title.slice(0, 28)}
                  </option>
                ))}
              </Select>
              <div className="text-[10px] font-mono text-vg-text-dim">
                Only retrieved PostgreSQL rows are supplied to the reasoning layer.
              </div>
            </div>
          </Panel>

          <Panel title="Suggested Forensic Prompts" subtitle="Click to run immediately">
            <div className="space-y-1.5">
              {QUICK_QUESTIONS.map((q) => (
                <button
                  key={q}
                  type="button"
                  disabled={!apiToken || asking}
                  onClick={() => void handleAsk(q)}
                  className="w-full text-left px-2.5 py-2 text-[11px] border border-vg-border bg-vg-void hover:bg-vg-elevated hover:border-vg-emerald-border text-vg-text-secondary hover:text-vg-text rounded-[2px] transition-colors cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed"
                >
                  {q}
                </button>
              ))}
            </div>
          </Panel>

          <Panel title="AI Safety Guardrails" subtitle="Enforced server-side on every query">
            <ul className="space-y-2 text-[11px] font-mono text-vg-text-secondary">
              <li className="flex items-center gap-2">
                <Lock className="w-3.5 h-3.5 text-vg-emerald shrink-0" />
                Read-only (no command execution / verdict edits)
              </li>
              <li className="flex items-center gap-2">
                <ShieldCheck className="w-3.5 h-3.5 text-vg-emerald shrink-0" />
                Untrusted log framing &amp; prompt-injection detection
              </li>
              <li className="flex items-center gap-2">
                <CheckCircle2 className="w-3.5 h-3.5 text-vg-emerald shrink-0" />
                Citation verification strips hallucinated event IDs
              </li>
              {providerStatus && (
                <li className="pt-2 border-t border-vg-border text-[10px] text-vg-text-muted">
                  Provider: <span className="text-vg-text">{providerStatus.ai_provider}</span> ·{' '}
                  {providerStatus.ai_provider_available ? (
                    <span className="text-vg-emerald">LLM ACTIVE</span>
                  ) : (
                    <span className="text-vg-amber">FALLBACK RAG ACTIVE</span>
                  )}
                </li>
              )}
            </ul>
          </Panel>
        </div>

        {/* Main Evidence-Linked Conversation Panel */}
        <Panel
          className="xl:col-span-8 min-h-[600px]"
          title="Evidence-Grounded Dialogue"
          subtitle="Structured responses verified against retrieved PostgreSQL evidence"
          noPadding
        >
          <div className="flex flex-col h-[600px]">
            <div className="flex-1 overflow-y-auto p-4 space-y-5">
              {messages.length === 0 ? (
                <div className="h-full flex items-center justify-center">
                  <EmptyState
                    icon={<Bot className="w-8 h-8" strokeWidth={1.5} />}
                    title="Ask about an incident or alert"
                    description={
                      apiToken
                        ? 'Select a suggested prompt or ask a specific question. Citations link straight to raw log excerpts.'
                        : 'Sign in above to query your PostgreSQL evidence securely.'
                    }
                  />
                </div>
              ) : (
                messages.map((msg, idx) => (
                  <div key={idx} className="space-y-2.5">
                    {/* Operator question */}
                    <div className="flex justify-end">
                      <div className="max-w-xl px-3.5 py-2 border border-vg-emerald-border bg-vg-emerald-bg text-[12px] text-vg-text rounded-[2px]">
                        {msg.question}
                      </div>
                    </div>

                    {/* Structured assistant response */}
                    <article className="border border-vg-border-strong bg-vg-void rounded-[2px] p-4 space-y-3.5">
                      <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-vg-border">
                        <div className="flex flex-wrap items-center gap-2 text-[10px] font-mono uppercase">
                          <span className={cn('px-1.5 py-0.5 border rounded-[2px]', CONF_STYLE[msg.confidence_assessment])}>
                            Confidence: {msg.confidence_assessment.replace('_', ' ')}
                          </span>
                          <span className="px-1.5 py-0.5 border border-vg-border bg-vg-surface text-vg-text-secondary rounded-[2px]">
                            {msg.metadata.provider_used}
                          </span>
                          {msg.metadata.incident_code && (
                            <span className="text-vg-emerald">{msg.metadata.incident_code}</span>
                          )}
                        </div>
                        <span className="text-[10px] font-mono text-vg-text-dim">
                          {msg.metadata.retrieved_event_count} evt · {msg.citations.length} verified citations
                        </span>
                      </div>

                      {msg.security_warnings.length > 0 && (
                        <div className="p-2.5 border border-vg-critical-border bg-vg-critical-bg text-[11px] font-mono text-vg-critical rounded-[2px] space-y-1">
                          {msg.security_warnings.map((w, i) => (
                            <div key={i} className="flex items-start gap-2">
                              <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" />
                              <span>{w}</span>
                            </div>
                          ))}
                        </div>
                      )}

                      <p className="text-[12px] leading-relaxed text-vg-text">{msg.answer_summary}</p>

                      {msg.key_findings.length > 0 && (
                        <div>
                          <div className="text-[10px] font-mono uppercase text-vg-text-muted mb-1">
                            Key Findings
                          </div>
                          <ul className="list-disc list-inside space-y-1 text-[12px] text-vg-text-secondary">
                            {msg.key_findings.map((f, i) => (
                              <li key={i}>{f}</li>
                            ))}
                          </ul>
                        </div>
                      )}

                      {msg.rule_explanations.length > 0 && (
                        <div>
                          <div className="text-[10px] font-mono uppercase text-vg-text-muted mb-1.5">
                            Detection Rule Explanations
                          </div>
                          <div className="space-y-1.5">
                            {msg.rule_explanations.map((r) => (
                              <div
                                key={r.rule_code}
                                className="p-2.5 border border-vg-border bg-vg-surface text-[11px] rounded-[2px]"
                              >
                                <div className="flex flex-wrap items-center justify-between gap-2">
                                  <span className="font-mono text-vg-emerald">{r.rule_code} · {r.rule_name}</span>
                                  <SeverityBadge severity={r.severity as 'low' | 'medium' | 'high' | 'critical'} />
                                </div>
                                <p className="text-vg-text-secondary mt-1">{r.plain_explanation}</p>
                              </div>
                            ))}
                          </div>
                        </div>
                      )}

                      {msg.citations.length > 0 && (
                        <div>
                          <div className="text-[10px] font-mono uppercase text-vg-text-muted mb-1.5">
                            Verified Evidence Citations (click to inspect raw log)
                          </div>
                          <div className="flex flex-wrap gap-1.5">
                            {msg.citations.map((cit) => (
                              <button
                                key={cit.event_id}
                                type="button"
                                onClick={() => setActiveCitation(cit)}
                                className="px-2 py-1 text-[10px] font-mono border border-vg-emerald-border bg-vg-emerald-bg/60 text-vg-emerald-bright hover:bg-vg-emerald-bg rounded-[2px] cursor-pointer"
                              >
                                {cit.event_id} · {formatUtcTimestamp(cit.timestamp, false)}
                              </button>
                            ))}
                          </div>
                        </div>
                      )}

                      {msg.suggested_next_steps.length > 0 && (
                        <div>
                          <div className="text-[10px] font-mono uppercase text-vg-text-muted mb-1">
                            Suggested Investigation Steps
                          </div>
                          <ol className="list-decimal list-inside space-y-1 text-[11px] text-vg-text-secondary">
                            {msg.suggested_next_steps.map((s, i) => (
                              <li key={i}>{s}</li>
                            ))}
                          </ol>
                        </div>
                      )}

                      {(msg.missing_information.length > 0 || msg.uncertainty_notes.length > 0) && (
                        <div className="p-2.5 border border-vg-amber-border bg-vg-amber-bg/50 rounded-[2px] space-y-1 text-[10px] font-mono text-vg-amber">
                          {msg.missing_information.map((m, i) => (
                            <div key={`m-${i}`} className="flex items-start gap-1.5">
                              <AlertTriangle className="w-3 h-3 shrink-0 mt-0.5" />
                              <span>Missing: {m}</span>
                            </div>
                          ))}
                          {msg.uncertainty_notes.map((u, i) => (
                            <div key={`u-${i}`} className="text-vg-text-secondary">
                              Note: {u}
                            </div>
                          ))}
                        </div>
                      )}
                    </article>
                  </div>
                ))
              )}
            </div>

            {/* Composer */}
            <form
              onSubmit={(e) => {
                e.preventDefault();
                void handleAsk();
              }}
              className="p-3 border-t border-vg-border bg-vg-surface shrink-0 space-y-2"
            >
              {askError && (
                <div className="text-[11px] font-mono text-vg-critical">{askError}</div>
              )}
              <div className="flex items-center gap-2">
                <Input
                  value={question}
                  onChange={(e) => setQuestion(e.target.value)}
                  disabled={!apiToken || asking}
                  placeholder="Ask about accounts, brute-force evidence, accessed systems, exfiltration…"
                  className="flex-1 h-9 font-mono text-[12px]"
                />
                <Button
                  type="submit"
                  variant="primary"
                  size="md"
                  disabled={!apiToken || asking || question.trim().length < 3}
                >
                  <Send className="w-3.5 h-3.5" />
                  {asking ? 'Analyzing…' : 'Ask'}
                </Button>
              </div>
            </form>
          </div>
        </Panel>
      </div>
      )}

      {/* Verified Citation Raw Log Drawer */}
      <DetailDrawer
        open={activeCitation !== null}
        onClose={() => setActiveCitation(null)}
        eyebrow="Verified Evidence Citation"
        title={activeCitation?.event_id ?? ''}
        subtitle={activeCitation?.evidence_reference}
      >
        {activeCitation && (
          <div className="space-y-3 text-[11px] font-mono">
            <div className="grid grid-cols-2 gap-2">
              <div className="p-2 border border-vg-border bg-vg-void">
                <span className="text-[10px] text-vg-text-dim block">TIMESTAMP</span>
                <span className="text-vg-text">{formatUtcTimestamp(activeCitation.timestamp)}</span>
              </div>
              <div className="p-2 border border-vg-border bg-vg-void">
                <span className="text-[10px] text-vg-text-dim block">TYPE / SEVERITY</span>
                <span className="text-vg-text uppercase">
                  {activeCitation.event_type} · {activeCitation.severity}
                </span>
              </div>
            </div>
            <div>
              <div className="text-[10px] uppercase text-vg-text-muted mb-1">
                Sanitized Log Excerpt (Untrusted Data)
              </div>
              <pre className="p-3 bg-[#050709] border border-vg-border-strong text-vg-emerald-bright whitespace-pre-wrap break-all rounded-[2px]">
                {activeCitation.raw_excerpt}
              </pre>
            </div>
          </div>
        )}
      </DetailDrawer>
    </div>
  );
}
