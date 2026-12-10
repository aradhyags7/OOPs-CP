import { useState } from 'react';
import type { FormEvent } from 'react';
import { Activity, Check, ChevronDown, CircleAlert, ListOrdered, LoaderCircle, Play, X } from 'lucide-react';
import { api } from '../api/client';
import type { DirectionType, PacketInspectRequest, PacketInspectResponse, ProtocolType, RuleEvaluation } from '../types';
import { DecisionBadge, PacketRoute } from '../components/PacketDecision';

interface PacketInspectorPageProps {
  onEvaluationComplete?: () => void;
}

const presets: { name: string; packet: PacketInspectRequest }[] = [
  { name: 'HTTPS', packet: { srcIP: '10.0.1.25', dstIP: '192.0.2.1', srcPort: 51234, dstPort: 443, protocol: 'TCP', direction: 'INBOUND' } },
  { name: 'DNS', packet: { srcIP: '192.168.1.50', dstIP: '192.0.2.53', srcPort: 53421, dstPort: 53, protocol: 'UDP', direction: 'OUTBOUND' } },
  { name: 'Telnet', packet: { srcIP: '198.51.100.5', dstIP: '10.0.0.1', srcPort: 48112, dstPort: 23, protocol: 'TCP', direction: 'INBOUND' } },
  { name: 'Office subnet', packet: { srcIP: '10.0.5.20', dstIP: '192.0.2.1', srcPort: 5000, dstPort: 8080, protocol: 'TCP', direction: 'INBOUND' } },
  { name: 'Blocked subnet', packet: { srcIP: '192.168.100.25', dstIP: '10.0.0.1', srcPort: 55000, dstPort: 80, protocol: 'TCP', direction: 'INBOUND' } },
  { name: 'ICMP ping', packet: { srcIP: '172.16.0.10', dstIP: '10.0.0.1', srcPort: 0, dstPort: 0, protocol: 'ICMP', direction: 'INBOUND' } },
];

const outcomeLabel: Record<RuleEvaluation['outcome'], string> = {
  DISABLED: 'Disabled',
  NO_MATCH: 'No match',
  LOGGED: 'Logged · continued',
  TERMINAL: 'Final match',
};

const endpointFields = [
  { side: 'Source', ip: 'srcIP', port: 'srcPort' },
  { side: 'Destination', ip: 'dstIP', port: 'dstPort' },
] as const;

function RuleTrace({ result }: { result: PacketInspectResponse }) {
  return (
    <section className="panel" aria-labelledby="rule-trace-title">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border-subtle px-5 py-4 sm:px-6">
        <div className="flex items-center gap-2.5">
          <ListOrdered className="h-4 w-4 text-primary" aria-hidden="true" />
          <h3 id="rule-trace-title" className="text-sm font-semibold">Rule evaluation trace</h3>
        </div>
        <span className="font-mono text-xs text-text-secondary">
          {result.trace.length} visited
          {result.remainingRules > 0 && ' / ' + result.remainingRules + ' after verdict'}
        </span>
      </div>
      <div className="divide-y divide-border-subtle">
        {result.trace.map(step => {
          const failed = step.conditions.find(condition => !condition.matched);
          const highlighted = step.outcome === 'TERMINAL' || step.outcome === 'LOGGED';
          return (
            <details key={step.id} open={highlighted} className={highlighted ? 'bg-primary-light/30' : ''}>
              <summary className="trace-summary grid cursor-pointer items-center gap-x-3 gap-y-1 px-5 py-3 hover:bg-slate-50 sm:px-6">
                <ChevronDown className="trace-chevron h-4 w-4 text-text-muted" aria-hidden="true" />
                <span className="font-mono text-xs text-text-secondary">#{step.id} / {step.priority}</span>
                <span className="min-w-0 text-sm font-medium">
                  {step.name}
                  {failed && <span className="ml-2 inline-block font-mono text-[11px] font-normal text-text-secondary">{failed.description}</span>}
                </span>
                <span className={'text-xs font-semibold ' + (highlighted ? 'text-primary' : 'text-text-secondary')}>
                  {outcomeLabel[step.outcome]}
                </span>
              </summary>
              <div className="flex flex-wrap gap-2 px-5 pb-3 sm:pl-12">
                {step.conditions.map((condition, index) => (
                  <span key={index} className={'inline-flex items-center gap-1.5 rounded-md px-2 py-1 font-mono text-[11px] ' +
                    (condition.matched ? 'bg-allow-bg text-allow-text' : 'bg-block-bg text-block-text')}>
                    {condition.matched ? <Check className="h-3 w-3" aria-label="Matched" /> : <X className="h-3 w-3" aria-label="Failed" />}
                    {condition.description}
                  </span>
                ))}
                {step.conditions.length === 0 && <span className="text-xs text-text-secondary">Conditions were skipped.</span>}
              </div>
            </details>
          );
        })}
        {result.matchedRuleId === -1 && (
          <div className="flex flex-wrap items-center justify-between gap-2 bg-slate-50 px-5 py-3.5 sm:px-6">
            <span className="text-sm font-medium">Default policy <span className="ml-2 text-xs font-normal text-text-secondary">No terminal rule matched.</span></span>
            <DecisionBadge decision={result.decision} />
          </div>
        )}
      </div>
    </section>
  );
}

export function PacketInspectorPage({ onEvaluationComplete }: PacketInspectorPageProps) {
  const [form, setForm] = useState(presets[0].packet);
  const [result, setResult] = useState<PacketInspectResponse | null>(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  function changePacket(packet: PacketInspectRequest) {
    setForm(packet);
    setResult(null);
    setError('');
  }

  async function inspect(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setLoading(true);
    setError('');
    setResult(null);
    try {
      setResult(await api.inspectPacket(form));
      onEvaluationComplete?.();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Inspection failed.');
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="space-y-5">
      <div className="grid items-start gap-5 xl:grid-cols-[1.2fr_1fr]">
        <section className="panel px-5 py-5 sm:px-6" aria-labelledby="packet-input-title">
          <div className="mb-4 flex items-center gap-2.5">
            <Activity className="h-4 w-4 text-primary" aria-hidden="true" />
            <h3 id="packet-input-title" className="text-sm font-semibold">Packet input</h3>
          </div>
          <form onSubmit={inspect}>
            <fieldset disabled={loading} className="space-y-4">
              <div className="flex flex-wrap gap-1.5" aria-label="Sample packets">
                {presets.map(preset => (
                  <button key={preset.name} type="button" aria-pressed={form === preset.packet}
                    onClick={() => changePacket(preset.packet)} className="selection-chip">
                    {preset.name}
                  </button>
                ))}
              </div>
              <div className="grid gap-3 sm:grid-cols-2">
                {endpointFields.map(({ side, ip, port }) => (
                  <div key={side} className="space-y-3 rounded-lg border border-border-subtle bg-slate-50/70 p-3">
                    <label className="block text-xs font-medium text-text-secondary">
                      {side} IPv4
                      <input className="console-field font-mono" value={form[ip]} required spellCheck={false}
                        onChange={event => changePacket({ ...form, [ip]: event.target.value })} />
                    </label>
                    <label className="block text-xs font-medium text-text-secondary">
                      {side} port
                      <input className="console-field font-mono" type="number" min="0" max="65535" step="1" required
                        disabled={form.protocol === 'ICMP'} value={form.protocol === 'ICMP' || Number.isNaN(form[port]) ? '' : form[port]}
                        placeholder="No port for ICMP"
                        onChange={event => changePacket({ ...form, [port]: event.target.valueAsNumber })} />
                    </label>
                  </div>
                ))}
                <label className="block text-xs font-medium text-text-secondary">
                  Protocol
                  <select className="console-field" value={form.protocol}
                    onChange={event => changePacket({ ...form, protocol: event.target.value as ProtocolType })}>
                    <option>TCP</option><option>UDP</option><option>ICMP</option>
                  </select>
                </label>
                <label className="block text-xs font-medium text-text-secondary">
                  Direction
                  <select className="console-field" value={form.direction}
                    onChange={event => changePacket({ ...form, direction: event.target.value as DirectionType })}>
                    <option value="INBOUND">Inbound</option><option value="OUTBOUND">Outbound</option>
                  </select>
                </label>
              </div>
              <div className="flex flex-wrap items-center gap-3 border-t border-border-subtle pt-4">
                <button type="submit" className="console-primary">
                  {loading ? <LoaderCircle className="h-4 w-4 animate-spin" /> : <Play className="h-4 w-4" />}
                  {loading ? 'Inspecting…' : 'Inspect packet'}
                </button>
                <span className="text-xs text-text-secondary">Synthetic IPv4 traffic</span>
              </div>
            </fieldset>
          </form>
        </section>

        <section className="panel min-w-0 overflow-hidden" aria-labelledby="packet-verdict-title">
          <div className="flex items-center justify-between gap-2 border-b border-border-subtle px-5 py-4 sm:px-6">
            <h3 id="packet-verdict-title" className="text-sm font-semibold">Packet verdict</h3>
            {result && <span className="font-mono text-xs text-text-secondary">Packet #{result.packetId}</span>}
          </div>
          <div className="px-5 py-5 sm:px-6" aria-live="polite" aria-busy={loading}>
            {error && (
              <div role="alert" className="flex items-start gap-2.5 rounded-lg border border-block/20 bg-block-bg p-3 text-sm text-block-text">
                <CircleAlert className="mt-0.5 h-4 w-4 shrink-0" />{error}
              </div>
            )}
            {result && (
              <div className="space-y-4">
                <div>
                  <DecisionBadge decision={result.decision} />
                  <p className="mt-2.5 text-base font-semibold">{result.matchedRuleName}</p>
                  <p className="mt-0.5 text-sm text-text-secondary">{result.reason}</p>
                </div>
                <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 rounded-lg border border-border-subtle bg-slate-50 p-3 font-mono text-xs">
                  <PacketRoute packet={result.packet} />
                  <span className="text-text-secondary">{result.packet.protocol} · {result.packet.direction.toLowerCase()}</span>
                </div>
                <dl className="grid grid-cols-2 gap-3 text-xs">
                  <div><dt className="text-text-secondary">Final rule</dt><dd className="mt-1 font-semibold">{result.matchedRuleId === -1 ? 'Default policy' : '#' + result.matchedRuleId}</dd></div>
                  <div><dt className="text-text-secondary">Audit rules</dt><dd className="mt-1 font-semibold">{result.loggedRuleIds.length ? result.loggedRuleIds.map(id => '#' + id).join(', ') : 'None'}</dd></div>
                </dl>
              </div>
            )}
            {!result && !error && (
              <div className="flex min-h-48 flex-col items-center justify-center gap-3 text-center">
                {loading ? <LoaderCircle className="h-6 w-6 animate-spin text-primary" /> : <Activity className="h-6 w-6 text-text-muted" />}
                <p className="text-sm text-text-secondary">{loading ? 'Evaluating the packet…' : 'Inspect a packet to see its verdict and rule trace.'}</p>
              </div>
            )}
          </div>
        </section>
      </div>
      {result && <RuleTrace key={result.packetId} result={result} />}
    </div>
  );
}
