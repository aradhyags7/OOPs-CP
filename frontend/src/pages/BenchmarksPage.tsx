import { useEffect, useState } from 'react';
import { ChevronRight, Download, Gauge, Layers3, LoaderCircle, Play } from 'lucide-react';
import { api } from '../api/client';
import { BenchmarkCharts } from '../components/BenchmarkCharts';
import type { BenchmarkPoint } from '../components/BenchmarkCharts';
import type { BenchmarkResult, BenchmarkStudy } from '../types';

const studies = [
  {
    id: 'volume', title: 'Packet volume', source: 'Saved policy',
    varies: 'Packets per batch',
    fixed: 'Policy and the seeded mix of HTTPS, DNS, Telnet and ICMP',
    note: 'Every batch starts with the same generated sequence. Batch time measures the whole batch, while throughput divides the packet count by that time.',
  },
  {
    id: 'rules', title: 'Rule count', source: 'Controlled policy',
    varies: '8, 32, 128 or 256 rules',
    fixed: 'Identical packets and one allow rule at the end',
    note: 'Added rules fail the destination check. The engine visits each one before reaching the allow rule, so the verdict stays the same while traversal grows.',
  },
  {
    id: 'position', title: 'Match position', source: 'Controlled policy',
    varies: 'The same allow rule at position 1, 64 or 128',
    fixed: '128 rules, their conditions, and the same packets',
    note: 'The first terminal match ends evaluation. Reordering the matching rule changes how much of the policy the engine visits and still allows every packet.',
  },
  {
    id: 'conditions', title: 'Conditions per rule', source: 'Controlled policy',
    varies: '1, 2, 3 or 4 matching conditions',
    fixed: 'One allow rule and the same HTTPS packet',
    note: 'The engine always visits one rule. Adding direction, destination port, then source CIDR increases the number of condition checks within that rule.',
  },
  {
    id: 'traffic', title: 'Traffic profile', source: 'Saved policy',
    varies: 'Seeded mix or repeated HTTPS, DNS, Telnet and ICMP packets',
    fixed: 'Saved policy and packet count',
    note: 'Different packet headers can match at different positions, trigger a LOG rule, or reach the default policy. Use the work chart and verdict mix to interpret the timing.',
  },
] as const;

type Results = Partial<Record<BenchmarkStudy, BenchmarkResult>>;
const storageKey = 'firewall.benchmarks.v1';

function readResults(): Results {
  try {
    const saved = sessionStorage.getItem(storageKey);
    return saved ? JSON.parse(saved) : {};
  } catch {
    return {};
  }
}

function formatCount(value: number) {
  return value.toLocaleString();
}

function formatWork(value: number) {
  return value.toLocaleString(undefined, { maximumFractionDigits: 2 });
}

function toPoints(result: BenchmarkResult): BenchmarkPoint[] {
  return result.cases.map(sample => {
    const ordered = [...sample.trialSeconds].sort((a, b) => a - b);
    const median = ordered[Math.floor(ordered.length / 2)];
    const fastest = ordered[0];
    const slowest = ordered[ordered.length - 1];
    return {
      label: result.study === 'volume' ? formatCount(sample.packetCount) + ' packets' : sample.label,
      shortLabel: result.study === 'volume'
        ? (sample.packetCount / 1000).toLocaleString(undefined, { maximumFractionDigits: 2 }) + 'k'
        : result.study === 'traffic' ? sample.label : String(sample.value),
      value: sample.value,
      medianMs: median * 1000,
      minMs: fastest * 1000,
      maxMs: slowest * 1000,
      medianMpps: sample.packetCount / median / 1_000_000,
      minMpps: sample.packetCount / slowest / 1_000_000,
      maxMpps: sample.packetCount / fastest / 1_000_000,
      rulesPerPacket: sample.rulesVisited / sample.packetCount,
      checksPerPacket: sample.conditionsChecked / sample.packetCount,
      allowedPercent: 100 * sample.allowed / sample.packetCount,
      blockedPercent: 100 * sample.blocked / sample.packetCount,
      rejectedPercent: 100 * sample.rejected / sample.packetCount,
    };
  });
}

function observedDifference(result: BenchmarkResult, points: BenchmarkPoint[]) {
  const first = points[0];
  const last = points[points.length - 1];
  switch (result.study) {
    case 'volume':
      return first.label + ' took ' + first.medianMs.toFixed(2) + ' ms at the median. ' +
        last.label + ' took ' + last.medianMs.toFixed(2) + ' ms.';
    case 'rules':
    case 'position':
      return 'Average rules visited rose from ' + formatWork(first.rulesPerPacket) + ' to ' +
        formatWork(last.rulesPerPacket) + ' per packet. Both cases allowed every packet. Median batch time was ' +
        first.medianMs.toFixed(2) + ' ms and ' + last.medianMs.toFixed(2) + ' ms, respectively.';
    case 'conditions':
      return 'The engine visited one rule per packet. Average condition checks rose from ' +
        formatWork(first.checksPerPacket) + ' to ' + formatWork(last.checksPerPacket) + '.';
    case 'traffic': {
      const byWork = [...points].sort((a, b) => a.rulesPerPacket - b.rulesPerPacket);
      const fewest = byWork[0];
      const most = byWork[byWork.length - 1];
      if (fewest.rulesPerPacket === most.rulesPerPacket) {
        return 'Every profile visited ' + formatWork(fewest.rulesPerPacket) +
          ' rules per packet under this policy. Compare the condition checks and verdicts below.';
      }
      return fewest.label + ' visited the fewest rules (' + formatWork(fewest.rulesPerPacket) + ' per packet). ' +
        most.label + ' visited the most (' + formatWork(most.rulesPerPacket) + ').';
    }
  }
}

function exportCsv(results: Results) {
  const headers = [
    'Study', 'Case', 'Batch packets', 'Policy rules', 'Enabled rules', 'Trial',
    'Evaluation ms', 'Packets per second', 'Rules visited', 'Conditions checked',
    'Allowed', 'Blocked', 'Rejected', 'Default policy hits', 'Log matches',
  ];
  const rows = studies.flatMap(({ id }) => results[id]?.cases.flatMap(sample =>
    sample.trialSeconds.map((seconds, index) => [
      id, sample.label, sample.packetCount, sample.ruleCount, sample.enabledRules, index + 1,
      seconds * 1000, sample.packetCount / seconds, sample.rulesVisited, sample.conditionsChecked,
      sample.allowed, sample.blocked, sample.rejected, sample.defaultHits, sample.logEvents,
    ]),
  ) ?? []);
  const csv = [headers, ...rows].map(row =>
    row.map(value => '"' + String(value).replaceAll('"', '""') + '"').join(','),
  ).join('\r\n');
  const url = URL.createObjectURL(new Blob([csv], { type: 'text/csv;charset=utf-8' }));
  const link = document.createElement('a');
  link.href = url;
  link.download = 'firewall-benchmark-trials.csv';
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function Measurements({ result, points }: { result: BenchmarkResult; points: BenchmarkPoint[] }) {
  return (
    <section className="panel min-w-0 overflow-hidden" aria-labelledby="benchmark-measurements">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border-subtle px-4 py-3.5 sm:px-5">
        <h3 id="benchmark-measurements" className="text-sm font-semibold">Measurements</h3>
        <p className="text-xs text-text-secondary">
          {result.trials} trials per case · {formatCount(result.basePackets)} base packets
        </p>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full min-w-[720px] text-left text-xs tabular-nums">
          <thead className="bg-slate-50 text-text-secondary">
            <tr>
              {['Case', 'Packets', 'Median time', 'Median throughput', 'Rules / packet', 'Checks / packet', 'Default hits', 'LOG matches'].map(label => (
                <th key={label} scope="col" className="whitespace-nowrap px-4 py-2.5 font-semibold">{label}</th>
              ))}
            </tr>
          </thead>
          <tbody className="divide-y divide-border-subtle">
            {result.cases.map((sample, index) => {
              const point = points[index];
              return (
                <tr key={sample.label}>
                  <th scope="row" className="whitespace-nowrap px-4 py-2.5 font-medium">{point.label}</th>
                  <td className="px-4 py-2.5">{formatCount(sample.packetCount)}</td>
                  <td className="whitespace-nowrap px-4 py-2.5">{point.medianMs.toFixed(2)} ms</td>
                  <td className="whitespace-nowrap px-4 py-2.5 font-semibold text-primary">{point.medianMpps.toFixed(2)} Mpps</td>
                  <td className="px-4 py-2.5">{formatWork(point.rulesPerPacket)}</td>
                  <td className="px-4 py-2.5">{formatWork(point.checksPerPacket)}</td>
                  <td className="px-4 py-2.5">{formatCount(sample.defaultHits)}</td>
                  <td className="px-4 py-2.5">{formatCount(sample.logEvents)}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </section>
  );
}

export function BenchmarksPage() {
  const [selected, setSelected] = useState<BenchmarkStudy>('position');
  const [packets, setPackets] = useState(50_000);
  const [trials, setTrials] = useState(5);
  const [results, setResults] = useState<Results>(readResults);
  const [progress, setProgress] = useState<{ study: BenchmarkStudy; index: number; total: number } | null>(null);
  const [errors, setErrors] = useState<Partial<Record<BenchmarkStudy, string>>>({});
  const study = studies.find(entry => entry.id === selected)!;
  const result = results[selected];
  const points = result ? toPoints(result) : [];
  const running = progress !== null;
  const validPackets = Number.isInteger(packets) && packets >= 10_000 && packets <= 100_000;
  const pendingTitle = progress ? studies.find(entry => entry.id === progress.study)?.title : '';

  useEffect(() => {
    try {
      sessionStorage.setItem(storageKey, JSON.stringify(results));
    } catch {
      // Results remain available while this view is open.
    }
  }, [results]);

  async function run(studyIds: readonly BenchmarkStudy[]) {
    if (running || !validPackets) return;
    for (const [index, id] of studyIds.entries()) {
      setProgress({ study: id, index: index + 1, total: studyIds.length });
      setErrors(previous => ({ ...previous, [id]: undefined }));
      try {
        const next = await api.runBenchmark(id, packets, trials);
        setResults(previous => ({ ...previous, [id]: next }));
      } catch (cause) {
        setErrors(previous => ({
          ...previous,
          [id]: cause instanceof Error ? cause.message : 'Benchmark failed.',
        }));
      }
    }
    setProgress(null);
  }

  return (
    <div className="space-y-4">
      <section className="panel px-4 py-4 sm:px-5" aria-label="Benchmark settings">
        <div className="flex flex-wrap items-end justify-between gap-3">
          <div className="flex flex-wrap items-end gap-3">
            <label className="block w-36 text-xs font-medium text-text-secondary">
              Base packets
              <input type="number" min="10000" max="100000" step="1" required disabled={running}
                className="console-field font-mono" value={Number.isNaN(packets) ? '' : packets}
                onChange={event => setPackets(event.target.valueAsNumber)} />
            </label>
            <label className="block w-32 text-xs font-medium text-text-secondary">
              Trials per case
              <select className="console-field" value={trials} onChange={event => setTrials(Number(event.target.value))} disabled={running}>
                <option value="3">3 trials</option><option value="5">5 trials</option><option value="7">7 trials</option>
              </select>
            </label>
            <button type="button" className="console-primary" onClick={() => run([selected])} disabled={running || !validPackets}>
              <Play className="h-4 w-4" /> Run study
            </button>
            <button type="button" className="console-secondary disabled:opacity-60"
              onClick={() => run(studies.map(entry => entry.id))} disabled={running || !validPackets}>
              <Layers3 className="h-4 w-4 text-primary" /> Run all five
            </button>
          </div>
          <button type="button" className="console-secondary disabled:opacity-50" disabled={Object.keys(results).length === 0}
            onClick={() => exportCsv(results)}>
            <Download className="h-4 w-4 text-primary" /> Export trial CSV
          </button>
        </div>
        <div className="mt-2.5 text-xs text-text-secondary" role="status">
          {progress ? (
            <span className="inline-flex items-center gap-1.5"><LoaderCircle className="h-3.5 w-3.5 animate-spin text-primary" />
              Running {pendingTitle}{progress.total > 1 && ' (' + progress.index + ' / ' + progress.total + ')'}
            </span>
          ) : !validPackets ? (
            <span className="text-block-text">Enter a packet count from 10,000 to 100,000.</span>
          ) : (
            'Packet volume tests four batch sizes around the base count. Each other study uses that count for every case.'
          )}
        </div>
      </section>

      <div className="grid items-start gap-4 lg:grid-cols-[200px_minmax(0,1fr)]">
        <section className="panel overflow-hidden" aria-label="Benchmark studies">
          <h2 className="border-b border-border-subtle px-4 py-3.5 text-sm font-semibold">Studies</h2>
          <div className="grid grid-cols-2 gap-1 p-1.5 sm:grid-cols-3 lg:grid-cols-1">
            {studies.map(entry => (
              <button key={entry.id} type="button" aria-pressed={entry.id === selected} onClick={() => setSelected(entry.id)}
                className="flex min-h-10 items-center gap-2 rounded-md px-2.5 py-2 text-left text-xs font-medium hover:bg-slate-50 aria-pressed:bg-primary-light aria-pressed:text-primary">
                <span className="flex-1">{entry.title}</span>
                {errors[entry.id]
                  ? <span className="text-[10px] text-block-text">Error</span>
                  : results[entry.id] && <span className="h-1.5 w-1.5 rounded-full bg-allow" role="img" aria-label="Results available" />}
                {entry.id === selected && <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />}
              </button>
            ))}
          </div>
        </section>

        <div className="min-w-0 space-y-4">
          <section className="panel px-4 py-4 sm:px-5" aria-labelledby="study-title">
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
              <h2 id="study-title" className="text-lg font-semibold tracking-tight">{study.title}</h2>
              <span className="text-xs text-text-secondary">{study.source}</span>
            </div>
            <dl className="my-3 grid gap-3 border-y border-border-subtle py-3 text-xs sm:grid-cols-2">
              <div><dt className="font-semibold">Changes</dt><dd className="mt-1 text-text-secondary">{study.varies}</dd></div>
              <div><dt className="font-semibold">Held fixed</dt><dd className="mt-1 text-text-secondary">{study.fixed}</dd></div>
            </dl>
            <p className="text-sm leading-relaxed text-text-secondary">{study.note}</p>
            {result && (
              <p className="mt-3 flex items-start gap-2 rounded-md bg-primary-light/70 p-2.5 text-sm">
                <Gauge className="mt-0.5 h-4 w-4 shrink-0 text-primary" />
                <span>{observedDifference(result, points)}</span>
              </p>
            )}
          </section>
          {errors[selected] && <p role="alert" className="rounded-md bg-block-bg p-3 text-sm text-block-text">{errors[selected]}</p>}
          {result ? (
            <>
              <BenchmarkCharts key={selected} points={points} study={selected} trials={result.trials} />
              <Measurements result={result} points={points} />
              <details className="panel px-4 py-3 text-xs text-text-secondary sm:px-5">
                <summary className="cursor-pointer text-sm font-medium text-text-primary">Measurement method</summary>
                <p className="mt-2 leading-relaxed">
                  The C++ engine warms each case and rotates case order between trials. Timing covers packet evaluation and statistics updates.
                  Packet generation, API time and audit file output are outside the timed loop. Rule and condition counts come from a separate pass over the same packets.
                  Rules visited include disabled rules encountered before the verdict. Individual trial timings and verdict counts are in the CSV.
                </p>
              </details>
            </>
          ) : (
            <div className="panel flex min-h-32 items-center justify-center gap-2 px-5 py-6 text-sm text-text-secondary">
              <Gauge className="h-4 w-4 text-primary" />
              Run this study to see measured performance and evaluation work.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
