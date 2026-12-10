import { useState } from 'react';
import {
  Bar, BarChart, CartesianGrid, ComposedChart, ErrorBar, Line, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from 'recharts';
import type { BenchmarkStudy } from '../types';

export interface BenchmarkPoint {
  label: string;
  shortLabel: string;
  value: number;
  medianMs: number;
  minMs: number;
  maxMs: number;
  medianMpps: number;
  minMpps: number;
  maxMpps: number;
  rulesPerPacket: number;
  checksPerPacket: number;
  allowedPercent: number;
  blockedPercent: number;
  rejectedPercent: number;
}

const colors = {
  primary: '#1769E8', range: '#526B94', grid: '#E2E8F0', text: '#526179', checks: '#9CC3F5',
  allowed: '#22B86A', blocked: '#E55353', rejected: '#F59E0B',
};
const chartTick = { fill: colors.text, fontSize: 11 };
const tooltipStyle = {
  borderColor: colors.grid, borderRadius: '8px', boxShadow: '0 3px 10px #111c3610', fontSize: '12px',
};

const units: Record<BenchmarkStudy, string> = {
  volume: 'Packets per batch',
  rules: 'Rules in policy',
  position: 'Position of the matching rule',
  conditions: 'Conditions on the matching rule',
  traffic: 'Traffic profile',
};

function compactNumber(value: number) {
  return value >= 1000 ? (value / 1000).toLocaleString(undefined, { maximumFractionDigits: 1 }) + 'k' : String(value);
}

function ChartLegend({ items }: { items: { color: string; label: string }[] }) {
  return (
    <div className="flex flex-wrap gap-x-4 gap-y-1 text-[11px] font-medium text-text-secondary">
      {items.map(item => (
        <span key={item.label} className="inline-flex items-center gap-1.5">
          <span className="h-2 w-2 rounded-sm" style={{ backgroundColor: item.color }} aria-hidden="true" />
          {item.label}
        </span>
      ))}
    </div>
  );
}

export function BenchmarkCharts({ points, study, trials }: { points: BenchmarkPoint[]; study: BenchmarkStudy; trials: number }) {
  const [metric, setMetric] = useState<'throughput' | 'time'>(study === 'volume' ? 'time' : 'throughput');
  const isTime = metric === 'time';
  const unit = isTime ? 'ms' : 'Mpps';
  const numeric = study !== 'traffic';
  const data = points.map(point => {
    const median = isTime ? point.medianMs : point.medianMpps;
    const min = isTime ? point.minMs : point.minMpps;
    const max = isTime ? point.maxMs : point.maxMpps;
    return { ...point, median, range: [median - min, max - median], min, max };
  });
  const verdictLegend = [
    { color: colors.allowed, label: 'Allowed' },
    { color: colors.blocked, label: 'Blocked' },
    { color: colors.rejected, label: 'Rejected' },
  ];

  return (
    <div className="space-y-4">
      <section className="panel min-w-0 px-4 py-4 sm:px-5" aria-label="Benchmark performance chart">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold">{isTime ? 'Batch evaluation time (ms)' : 'Throughput (million packets/s)'}</h3>
            <p className="mt-1 text-xs text-text-secondary">
              Median of {trials} trials. Whiskers show the observed minimum and maximum.
            </p>
          </div>
          <div className="flex gap-1.5" aria-label="Performance metric">
            <button type="button" className="selection-chip" aria-pressed={!isTime} onClick={() => setMetric('throughput')}>Throughput</button>
            <button type="button" className="selection-chip" aria-pressed={isTime} onClick={() => setMetric('time')}>Batch time</button>
          </div>
        </div>
        <div className="mt-4 h-[260px] w-full sm:h-[290px]">
          <ResponsiveContainer width="100%" height="100%" minWidth={0}>
            <ComposedChart accessibilityLayer data={data} margin={{ top: 10, right: 25, bottom: 1, left: 0 }} title={isTime ? 'Batch evaluation time' : 'Benchmark throughput'}>
              <CartesianGrid vertical={false} stroke={colors.grid} strokeDasharray="3 4" />
              {numeric ? (
                <XAxis type="number" dataKey="value" domain={['dataMin', 'dataMax']} ticks={points.map(point => point.value)}
                  allowDecimals={false} tick={chartTick} tickLine={false} tickMargin={8} tickFormatter={compactNumber} />
              ) : (
                <XAxis dataKey="shortLabel" tick={chartTick} tickLine={false} tickMargin={8} interval={0} />
              )}
              <YAxis width={47} domain={[0, 'auto']} tick={chartTick} tickLine={false} axisLine={false} />
              <Tooltip contentStyle={tooltipStyle} cursor={{ stroke: colors.range, fill: '#EBF3FE' }}
                labelFormatter={label => numeric ? Number(label).toLocaleString() : String(label)}
                formatter={(value, _name, entry) => {
                  const point = entry.payload as (typeof data)[number];
                  return [
                    Number(value).toFixed(2) + ' ' + unit + ' (' + point.min.toFixed(2) + '–' + point.max.toFixed(2) + ')',
                    'Median (min–max)',
                  ];
                }} />
              {numeric ? (
                <Line type="linear" dataKey="median" stroke={colors.primary} strokeWidth={2.5} dot={{ r: 4, fill: colors.primary }}
                  activeDot={{ r: 6 }} isAnimationActive={false}>
                  <ErrorBar dataKey="range" stroke={colors.range} strokeWidth={1.4} width={4} />
                </Line>
              ) : (
                <Bar dataKey="median" fill={colors.primary} maxBarSize={52} radius={[4, 4, 0, 0]} isAnimationActive={false}>
                  <ErrorBar dataKey="range" stroke={colors.range} strokeWidth={1.4} width={4} />
                </Bar>
              )}
            </ComposedChart>
          </ResponsiveContainer>
        </div>
        <p className="mt-1 text-center text-xs text-text-secondary">{units[study]}</p>
      </section>

      <div className="grid gap-4 xl:grid-cols-2">
        <section className="panel min-w-0 space-y-2 px-4 py-4 sm:px-5" aria-label="Evaluation work chart">
          <h3 className="text-sm font-semibold">Work per packet</h3>
          <ChartLegend items={[{ color: colors.primary, label: 'Rules visited' }, { color: colors.checks, label: 'Conditions checked' }]} />
          <div className="h-[185px] w-full">
            <ResponsiveContainer width="100%" height="100%" minWidth={0}>
              <BarChart accessibilityLayer data={points} margin={{ top: 8, right: 6, left: 0, bottom: 0 }} title="Average work per packet">
                <CartesianGrid vertical={false} stroke={colors.grid} strokeDasharray="3 4" />
                <XAxis dataKey="shortLabel" tick={chartTick} tickLine={false} tickMargin={7} interval={0} />
                <YAxis width={34} tick={chartTick} axisLine={false} tickLine={false} allowDecimals={false} />
                <Tooltip contentStyle={tooltipStyle} formatter={value => Number(value).toFixed(2)} />
                <Bar dataKey="rulesPerPacket" name="Rules visited" fill={colors.primary} maxBarSize={24} radius={[3, 3, 0, 0]} isAnimationActive={false} />
                <Bar dataKey="checksPerPacket" name="Conditions checked" fill={colors.checks} maxBarSize={24} radius={[3, 3, 0, 0]} isAnimationActive={false} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </section>
        <section className="panel min-w-0 space-y-2 px-4 py-4 sm:px-5" aria-label="Verdict distribution chart">
          <h3 className="text-sm font-semibold">Verdict mix</h3>
          <ChartLegend items={verdictLegend} />
          <div className="h-[185px] w-full">
            <ResponsiveContainer width="100%" height="100%" minWidth={0}>
              <BarChart accessibilityLayer data={points} margin={{ top: 8, right: 6, left: 0, bottom: 0 }} title="Verdict distribution by case">
                <CartesianGrid vertical={false} stroke={colors.grid} strokeDasharray="3 4" />
                <XAxis dataKey="shortLabel" tick={chartTick} tickLine={false} tickMargin={7} interval={0} />
                <YAxis width={45} domain={[0, 100]} ticks={[0, 25, 50, 75, 100]}
                  tickFormatter={value => value + '%'} tick={chartTick} tickLine={false} axisLine={false} />
                <Tooltip contentStyle={tooltipStyle} formatter={value => Number(value).toFixed(1) + '%'} />
                <Bar dataKey="allowedPercent" name="Allowed" stackId="verdict" fill={colors.allowed} maxBarSize={42} isAnimationActive={false} />
                <Bar dataKey="blockedPercent" name="Blocked" stackId="verdict" fill={colors.blocked} maxBarSize={42} isAnimationActive={false} />
                <Bar dataKey="rejectedPercent" name="Rejected" stackId="verdict" fill={colors.rejected} maxBarSize={42} isAnimationActive={false} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </section>
      </div>
    </div>
  );
}
