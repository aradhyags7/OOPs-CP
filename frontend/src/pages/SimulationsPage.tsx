import { useState } from 'react';
import type { FormEvent } from 'react';
import { CheckCircle2, ChevronRight, CircleAlert, FlaskConical, Gauge, LoaderCircle, Play } from 'lucide-react';
import { api } from '../api/client';
import type { SimulationResult } from '../types';
import { DecisionBadge, PacketRoute } from '../components/PacketDecision';

const scenarios = [
  { id: 'A', title: 'Basic filtering', description: 'Allow HTTPS, block a specific source and apply the default policy to an unmatched packet.' },
  { id: 'B', title: 'Port and protocol', description: 'Compare outbound DNS, inbound Telnet and ICMP against TCP and UDP rules.' },
  { id: 'C', title: 'Overlapping rules', description: 'Send the same packet twice. First the host allow rule runs at priority 10. Then move the overlapping subnet block rule to priority 5.' },
  { id: 'D', title: 'CIDR boundaries', description: 'Evaluate four IPv4 sources on either side of /16 and /24 subnet boundaries.' },
  { id: 'E', title: 'Audit and reject', description: 'Follow a Telnet packet through a matching LOG rule and a later REJECT rule.' },
  { id: 'F', title: 'Configuration rollback', description: 'Load the saved policy, then try a fixture with an invalid IPv4 address. Check whether the original rules survive validation.' },
  { id: 'G', title: 'Batch benchmark', description: 'Measure the C++ evaluation loop against the saved policy using a repeatable mix of HTTPS, DNS, Telnet and ICMP packets.' },
] as const;

function RunSummary({ result }: { result: SimulationResult }) {
  const verdicts = [
    { label: 'Allowed', count: result.packetsAllowed, bar: 'bg-allow', text: 'text-allow-text' },
    { label: 'Blocked', count: result.packetsBlocked, bar: 'bg-block', text: 'text-block-text' },
    { label: 'Rejected', count: result.packetsRejected, bar: 'bg-reject', text: 'text-reject-text' },
  ];
  const throughput = result.throughputPps >= 1_000_000
    ? (result.throughputPps / 1_000_000).toFixed(2) + ' Mpps'
    : Math.round(result.throughputPps).toLocaleString() + ' packets/s';
  const runTime = (result.elapsedSeconds * 1000).toFixed(2) + ' ms';

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3">
        <Metric label="Packets evaluated" value={result.packetsProcessed.toLocaleString()} />
        <Metric label={result.scenario === 'G' ? 'Evaluation time' : 'Scenario time'} value={runTime} />
        {result.scenario === 'G'
          ? <Metric label="Throughput" value={throughput} />
          : <Metric label="Audit matches" value={result.loggingEvents.toLocaleString()} />}
      </div>
      <div>
        <div className="flex h-2 overflow-hidden rounded-full bg-slate-100" aria-hidden="true">
          {verdicts.map(verdict => (
            <div key={verdict.label} className={verdict.bar} style={{ width: 100 * verdict.count / result.packetsProcessed + '%' }} />
          ))}
        </div>
        <div className="mt-2.5 flex flex-wrap gap-x-5 gap-y-2 text-xs">
          {verdicts.map(verdict => (
            <span key={verdict.label} className="inline-flex items-center gap-1.5 text-text-secondary">
              <span className={'rounded-full h-2 w-2 ' + verdict.bar} aria-hidden="true" />
              {verdict.label} <strong className={'font-mono ' + verdict.text}>{verdict.count.toLocaleString()}</strong>
            </span>
          ))}
          <span className="text-text-secondary">Default policy <strong className="ml-1 font-mono text-text-primary">{result.defaultPolicyHits.toLocaleString()}</strong></span>
        </div>
      </div>
    </div>
  );
}

function Metric({ label, value }: { label: string; value: string }) {
  return (
    <div className="min-w-0 rounded-lg border border-border-subtle bg-slate-50/80 px-3.5 py-3">
      <p className="text-xs text-text-secondary">{label}</p>
      <p className="mt-0.5 break-words font-mono text-base font-semibold tracking-tight sm:text-lg">{value}</p>
    </div>
  );
}

function ObservationList({ observations }: { observations: SimulationResult['observations'] }) {
  return (
    <ul aria-label="Evaluated packets" className="divide-y divide-border-subtle overflow-hidden rounded-lg border border-border-subtle">
      {observations.map(observation => (
        <li key={observation.label} className="grid gap-2 px-3.5 py-3 sm:grid-cols-[1fr_auto] sm:items-center">
          <div className="min-w-0">
            <p className="text-sm font-semibold">{observation.label}</p>
            <p className="mt-1 flex flex-wrap items-center gap-x-1.5 gap-y-0.5 font-mono text-[11px] text-text-secondary">
              {observation.packet.protocol} <PacketRoute packet={observation.packet} />
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1 sm:justify-end">
            {observation.loggedRuleIds.length > 0 && (
              <span className="text-xs text-primary">LOG {observation.loggedRuleIds.map(id => '#' + id).join(', ')}</span>
            )}
            <DecisionBadge decision={observation.decision} />
            <span className="text-xs text-text-secondary">{observation.matchedRuleId === -1 ? 'Default policy' : '#' + observation.matchedRuleId + ' ' + observation.matchedRuleName}</span>
          </div>
        </li>
      ))}
    </ul>
  );
}

function ConfigurationResult({ trial }: { trial: NonNullable<SimulationResult['configuration']> }) {
  const preserved = trial.validLoaded && trial.invalidRejected && trial.rulesBefore === trial.rulesAfter;
  const Icon = preserved ? CheckCircle2 : CircleAlert;
  return (
    <div className="space-y-4">
      <div className="flex items-start gap-2.5 rounded-lg border border-border-subtle bg-slate-50 p-3.5">
        <Icon className={'mt-0.5 h-5 w-5 shrink-0 ' + (preserved ? 'text-allow-text' : 'text-block-text')} />
        <div>
          <p className="text-sm font-semibold">{preserved ? 'Malformed rule rejected. Saved policy preserved.' : 'Rollback could not be verified.'}</p>
          <p className="mt-1 break-words font-mono text-xs text-text-secondary">{trial.diagnostic || 'The test configuration was accepted.'}</p>
        </div>
      </div>
      <div className="grid grid-cols-2 gap-3">
        <Metric label="Rules before" value={String(trial.rulesBefore)} />
        <Metric label="Rules after" value={String(trial.rulesAfter)} />
      </div>
    </div>
  );
}

export function SimulationsPage({ onOpenBenchmarks }: { onOpenBenchmarks: () => void }) {
  const [activeId, setActiveId] = useState<(typeof scenarios)[number]['id']>('C');
  const [packetCount, setPacketCount] = useState(50_000);
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState<SimulationResult | null>(null);
  const [error, setError] = useState('');
  const active = scenarios.find(scenario => scenario.id === activeId)!;
  const benchmark = active.id === 'G';

  async function run(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setRunning(true);
    setResult(null);
    setError('');
    try {
      setResult(await api.runSimulation(active.id, benchmark ? packetCount : undefined));
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Simulation failed.');
    } finally {
      setRunning(false);
    }
  }

  return (
    <div className="grid items-start gap-5 lg:grid-cols-[minmax(230px,0.86fr)_minmax(0,2fr)]">
      <section className="panel overflow-hidden" aria-labelledby="scenario-list">
        <h3 id="scenario-list" className="border-b border-border-subtle px-4 py-4 text-sm font-semibold">Scenarios</h3>
        <ul className="grid grid-cols-2 divide-border-subtle sm:grid-cols-3 lg:block lg:divide-y">
          {scenarios.map(scenario => (
            <li key={scenario.id}>
              <button type="button" aria-pressed={scenario.id === activeId} disabled={running} onClick={() => {
                if (activeId !== scenario.id) {
                  setActiveId(scenario.id);
                  setResult(null);
                  setError('');
                }
              }} className="group flex min-h-12 w-full items-center gap-2 px-3 py-2.5 text-left text-xs hover:bg-slate-50 aria-pressed:bg-primary-light aria-pressed:text-primary sm:px-4 lg:text-sm">
                <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded border border-border-subtle bg-white font-mono text-[11px] text-text-secondary">{scenario.id}</span>
                <span className="flex-1 font-medium">{scenario.title}</span>
                <ChevronRight className="hidden h-4 w-4 shrink-0 text-primary group-aria-pressed:block" aria-hidden="true" />
              </button>
            </li>
          ))}
        </ul>
      </section>

      <section className="panel min-w-0 space-y-5 px-5 py-5 sm:px-6" aria-labelledby="active-scenario">
        <div className="space-y-2">
          <div className="flex items-center gap-2 text-xs font-medium text-text-secondary">
            {benchmark ? <Gauge className="h-4 w-4 text-primary" /> : <FlaskConical className="h-4 w-4 text-primary" />}
            {benchmark || active.id === 'F' ? 'Saved policy' : 'Built-in policy'}
          </div>
          <h3 id="active-scenario" className="text-xl font-semibold tracking-tight">{active.title}</h3>
          <p className="max-w-xl text-sm text-text-secondary">{active.description}</p>
        </div>
        <form onSubmit={run} className="flex flex-wrap items-end gap-3">
          {benchmark && (
            <label className="block w-36 text-xs font-medium text-text-secondary">
              Packet count
              <input type="number" min="10" max="500000" step="1" required className="console-field font-mono"
                value={Number.isNaN(packetCount) ? '' : packetCount} disabled={running}
                onChange={event => { setPacketCount(event.target.valueAsNumber); setResult(null); setError(''); }} />
            </label>
          )}
          <button type="submit" disabled={running} className="console-primary">
            {running ? <LoaderCircle className="h-4 w-4 animate-spin" /> : <Play className="h-4 w-4" />}
            {running ? 'Running…' : benchmark ? 'Run benchmark' : 'Run scenario'}
          </button>
          {benchmark && (
            <button type="button" onClick={onOpenBenchmarks} className="console-secondary">
              Compare benchmarks
            </button>
          )}
        </form>

        <div className="border-t border-border-subtle pt-4" aria-live="polite" aria-busy={running}>
          {error && <p role="alert" className="rounded-lg bg-block-bg p-3 text-sm text-block-text">{error}</p>}
          {result && (
            <div className="space-y-4">
              <h4 className="text-sm font-semibold">Results</h4>
              {result.configuration ? <ConfigurationResult trial={result.configuration} /> : <RunSummary result={result} />}
              {result.observations.length > 0 && <ObservationList observations={result.observations} />}
              {benchmark && (
                <p className="text-xs leading-relaxed text-text-secondary">
                  {result.ruleCount} rules loaded. Timing covers the C++ evaluation loop with audit output disabled. Packet generation and API overhead are excluded.
                </p>
              )}
            </div>
          )}
          {!result && !error && (
            <p className="text-xs leading-relaxed text-text-secondary">
              {running ? 'Waiting for the C++ engine.' : 'Scenario results are separate from dashboard counters and audit history.'}
            </p>
          )}
        </div>
      </section>
    </div>
  );
}
