import React from 'react';
import { Activity, ArrowRight, FileText, CheckCircle2, Ban, AlertTriangle, Shield } from 'lucide-react';
import type { DashboardData } from '../types';
import { StatCard } from '../components/StatCard';
import { PacketDecisionsDonut } from '../components/PacketDecisionsDonut';
import { TopRulesBarChart } from '../components/TopRulesBarChart';
import { RecentDecisionsTable } from '../components/RecentDecisionsTable';

interface OverviewPageProps {
  data: DashboardData | null;
  loading: boolean;
  onNavigateTab: (tab: 'rules' | 'audit' | 'inspector' | 'simulations') => void;
}

export const OverviewPage: React.FC<OverviewPageProps> = ({
  data,
  loading,
  onNavigateTab,
}) => {
  if (loading && !data) {
    return (
      <div className="flex items-center justify-center min-h-[400px]">
        <div className="flex flex-col items-center space-y-3">
          <div className="w-8 h-8 border-3 border-primary border-t-transparent rounded-full animate-spin" />
          <p className="text-xs font-medium text-text-secondary">Loading firewall engine metrics...</p>
        </div>
      </div>
    );
  }

  if (!data) return null;
  const { summary } = data;

  return (
    <div className="space-y-5">
      <section aria-label="Active firewall policy" className="panel relative flex flex-wrap items-center justify-between gap-x-5 gap-y-4 overflow-hidden px-5 py-4 sm:px-6">
        <span className="absolute inset-y-0 left-0 w-0.5 bg-primary" aria-hidden="true" />
        <div className="flex items-center gap-3">
          <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-primary-light text-primary">
            <Shield className="h-5 w-5" aria-hidden="true" />
          </span>
          <div>
            <h3 className="text-sm font-semibold">Active policy</h3>
            <p className="mt-0.5 text-xs text-text-secondary">
              {data.enabledRuleCount} enabled {data.enabledRuleCount === 1 ? 'rule' : 'rules'}
              {' · '}
              {data.defaultPolicy === 'BLOCKED' ? 'Default deny' : 'Default ' + data.defaultPolicy.toLowerCase()}
            </p>
          </div>
        </div>
        <div className="flex flex-wrap gap-2">
          <button type="button" className="console-primary" onClick={() => onNavigateTab('inspector')}>
            <Activity className="h-4 w-4" aria-hidden="true" /> Inspect a packet
          </button>
          <button type="button" className="console-secondary" onClick={() => onNavigateTab('simulations')}>
            Run a scenario <ArrowRight className="h-4 w-4 text-text-secondary" aria-hidden="true" />
          </button>
        </div>
      </section>
      {/* 4 Summary Cards Grid */}
      <div className="grid grid-cols-2 gap-3 sm:gap-4 lg:grid-cols-4">
        {/* Total Packets */}
        <StatCard
          title="Total Packets"
          value={summary.totalPackets}
          icon={FileText}
          iconBgColor="bg-blue-50/80"
          iconColor="text-primary"
          trendText={summary.changeIndicator}
        />

        {/* Allowed */}
        <StatCard
          title="Allowed"
          value={summary.allowed}
          subtext={`${summary.allowedPercent}%`}
          icon={CheckCircle2}
          iconBgColor="bg-allow-bg"
          iconColor="text-allow-text"
          progressPercent={summary.allowedPercent}
          progressBarColor="bg-allow"
        />

        {/* Blocked */}
        <StatCard
          title="Blocked"
          value={summary.blocked}
          subtext={`${summary.blockedPercent}%`}
          icon={Ban}
          iconBgColor="bg-block-bg"
          iconColor="text-block-text"
          progressPercent={summary.blockedPercent}
          progressBarColor="bg-block"
        />

        {/* Rejected */}
        <StatCard
          title="Rejected"
          value={summary.rejected}
          subtext={`${summary.rejectedPercent}%`}
          icon={AlertTriangle}
          iconBgColor="bg-reject-bg"
          iconColor="text-reject-text"
          progressPercent={summary.rejectedPercent}
          progressBarColor="bg-reject"
        />
      </div>

      {/* Analytical Visuals Grid: Donut + Bar Chart */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <PacketDecisionsDonut
          totalPackets={summary.totalPackets}
          allowed={summary.allowed}
          allowedPercent={summary.allowedPercent}
          blocked={summary.blocked}
          blockedPercent={summary.blockedPercent}
          rejected={summary.rejected}
          rejectedPercent={summary.rejectedPercent}
        />

        <TopRulesBarChart
          topRules={data.topRules}
          onViewAll={() => onNavigateTab('rules')}
        />
      </div>

      {/* Recent Packet Decisions Table */}
      <RecentDecisionsTable
        decisions={data.recentDecisions}
        onViewAllLogs={() => onNavigateTab('audit')}
      />
    </div>
  );
};
