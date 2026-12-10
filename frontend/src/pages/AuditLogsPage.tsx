import React, { useState, useEffect } from 'react';
import { 
  FileText, 
  Search, 
  Filter, 
  RotateCw,
  Download
} from 'lucide-react';
import { api } from '../api/client';
import type { AuditResponse } from '../types';

export const AuditLogsPage: React.FC = () => {
  const [search, setSearch] = useState('');
  const [filters, setFilters] = useState({ decision: 'ALL', protocol: 'ALL', search: '' });
  const [response, setResponse] = useState<{
    filters: typeof filters;
    data?: AuditResponse;
    error?: string;
  }>();
  const current = response?.filters === filters ? response : undefined;
  const logs = current?.data?.records ?? [];
  const totalCount = current?.data?.totalRecords ?? 0;
  const loading = !current;
  const error = current?.error;

  useEffect(() => {
    let active = true;
    api.getAuditLogs({ ...filters, limit: 500 })
      .then(data => { if (active) setResponse({ filters, data }); })
      .catch(err => { if (active) setResponse({ filters, error: err.message || 'Failed to fetch audit logs' }); });
    return () => { active = false; };
  }, [filters]);

  const handleSearchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setFilters({ ...filters, search: search.trim() });
  };

  const getBadgeStyle = (decision: string) => {
    switch (decision.toUpperCase()) {
      case 'ALLOW':
      case 'ALLOWED':
        return 'bg-allow-bg text-allow-text border border-allow/20';
      case 'BLOCK':
      case 'BLOCKED':
        return 'bg-block-bg text-block-text border border-block/20';
      case 'REJECT':
      case 'REJECTED':
        return 'bg-reject-bg text-reject-text border border-reject/20';
      default:
        return 'bg-slate-100 text-slate-700';
    }
  };

  const exportCsv = () => {
    if (logs.length === 0) return;
    const headers = ["Timestamp", "PacketID", "Protocol", "Direction", "Source", "Destination", "Decision", "Rule", "Reason"];
    const rows = logs.map(l => [
      l.timestamp,
      l.packetId,
      l.protocol,
      l.direction,
      l.src,
      l.dst,
      l.decision,
      l.rule,
      l.reason,
    ]);
    const csv = [headers, ...rows].map(row =>
      row.map(value => '"' + value.replaceAll('"', '""') + '"').join(','),
    ).join('\r\n');
    const url = URL.createObjectURL(new Blob([csv], { type: 'text/csv;charset=utf-8' }));
    const link = document.createElement('a');
    link.href = url;
    link.download = 'firewall_audit_' + new Date().toISOString().slice(0, 10) + '.csv';
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  return (
    <div className="space-y-6">
      {/* Control and Filter Bar */}
      <div className="bg-card p-4 rounded-card border border-border-subtle shadow-card flex flex-col md:flex-row md:items-center justify-between gap-4">
        {/* Search Input */}
        <form onSubmit={handleSearchSubmit} className="relative flex w-full max-w-md flex-1 items-center gap-2">
          <Search className="w-4 h-4 absolute left-3.5 top-1/2 -translate-y-1/2 text-text-muted" />
          <input
            type="text"
            aria-label="Search audit records"
            placeholder="IP, port, packet or rule ID…"
            value={search}
            onChange={e => setSearch(e.target.value)}
            className="w-full pl-9 pr-4 py-2 bg-slate-50 border border-border-subtle rounded-lg text-xs text-text-primary placeholder:text-text-muted focus:outline-none focus:ring-1 focus:ring-primary"
          />
          <button type="submit" className="console-secondary !text-xs">Search</button>
        </form>

        {/* Filter Dropdowns */}
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center space-x-1.5 text-xs text-text-secondary">
            <Filter className="w-3.5 h-3.5" />
            <span className="font-medium">Verdict:</span>
            <select
              aria-label="Filter by verdict"
              value={filters.decision}
              onChange={e => setFilters({ ...filters, decision: e.target.value })}
              className="px-2.5 py-1.5 bg-slate-50 border border-border-subtle rounded-lg text-xs font-semibold text-text-primary"
            >
              <option value="ALL">All Verdicts</option>
              <option value="ALLOW">Allow</option>
              <option value="BLOCK">Block</option>
              <option value="REJECT">Reject</option>
            </select>
          </div>

          <div className="flex items-center space-x-1.5 text-xs text-text-secondary">
            <span className="font-medium">Protocol:</span>
            <select
              aria-label="Filter by protocol"
              value={filters.protocol}
              onChange={e => setFilters({ ...filters, protocol: e.target.value })}
              className="px-2.5 py-1.5 bg-slate-50 border border-border-subtle rounded-lg text-xs font-semibold text-text-primary"
            >
              <option value="ALL">All Protocols</option>
              <option value="TCP">TCP</option>
              <option value="UDP">UDP</option>
              <option value="ICMP">ICMP</option>
            </select>
          </div>

          <button
            onClick={() => setFilters({ ...filters })}
            disabled={loading}
            className="p-2 border border-border-subtle hover:bg-slate-50 rounded-lg text-text-secondary transition-all"
            title="Refresh Logs"
          >
            <RotateCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          </button>

          <button
            onClick={exportCsv}
            disabled={logs.length === 0}
            className="inline-flex items-center space-x-1.5 px-3 py-1.5 bg-card border border-border-subtle hover:bg-slate-50 text-text-primary text-xs font-semibold rounded-lg shadow-sm transition-all disabled:opacity-50"
          >
            <Download className="w-3.5 h-3.5 text-primary" />
            <span>Export CSV</span>
          </button>
        </div>
      </div>

      {/* Audit Table Card */}
      <div className="bg-card border border-border-subtle rounded-card shadow-card overflow-hidden">
        <div className="px-6 py-4 border-b border-border-subtle flex items-center justify-between">
          <div className="flex items-center space-x-2">
            <FileText className="w-4 h-4 text-primary" />
            <h3 className="text-sm font-bold text-text-primary">
              Packet decisions
            </h3>
          </div>
          {!loading && !error && <span className="text-xs text-text-secondary">{logs.length} of {totalCount} shown</span>}
        </div>

        {error && (
          <div className="p-4 bg-rose-50 border-b border-rose-100 text-xs text-rose-700">
            {error}
          </div>
        )}

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-border-subtle bg-slate-50/70 text-[11px] font-semibold text-text-secondary uppercase tracking-wider">
                <th className="py-3 px-6">Timestamp</th>
                <th className="py-3 px-6">Source</th>
                <th className="py-3 px-6">Destination</th>
                <th className="py-3 px-6">Protocol</th>
                <th className="py-3 px-6">Rule</th>
                <th className="py-3 px-6">Reason</th>
                <th className="py-3 px-6 text-right">Verdict</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border-subtle">
              {loading ? (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-text-secondary">
                    Loading audit records...
                  </td>
                </tr>
              ) : logs.length > 0 ? (
                logs.map((record, index) => (
                  <tr
                    key={`${record.packetId}-${record.timestamp}-${index}`}
                    className="hover:bg-slate-50/60 transition-colors"
                  >
                    <td className="py-3 px-6 font-mono text-text-secondary whitespace-nowrap text-[11px]">
                      {record.timestamp}
                      <span className="block mt-0.5 text-text-secondary">Packet #{record.packetId}</span>
                    </td>
                    <td className="py-3 px-6 font-mono font-medium text-text-primary whitespace-nowrap">
                      {record.src}
                    </td>
                    <td className="py-3 px-6 font-mono font-medium text-text-primary whitespace-nowrap">
                      {record.dst}
                    </td>
                    <td className="py-3 px-6 font-semibold text-text-secondary whitespace-nowrap">
                      {record.protocol} [{record.direction}]
                    </td>
                    <td className="py-3 px-6 font-medium text-text-secondary whitespace-nowrap">
                      {record.rule}
                    </td>
                    <td className="py-3 px-6 text-text-secondary truncate max-w-xs">
                      {record.reason}
                    </td>
                    <td className="py-3 px-6 text-right whitespace-nowrap">
                      <span
                        className={`inline-block px-3 py-0.5 rounded-full text-[10.5px] font-bold ${getBadgeStyle(
                          record.decision
                        )}`}
                      >
                        {record.decision}
                      </span>
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-text-secondary">
                    No audit records match the selected filters.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
