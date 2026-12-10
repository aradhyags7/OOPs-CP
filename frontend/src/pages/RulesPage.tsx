import React, { useState, useEffect } from 'react';
import { 
  Plus, 
  Trash2, 
  Search, 
  ShieldCheck, 
  AlertCircle,
  Check,
  X,
  Pencil,
  Copy,
  RotateCw
} from 'lucide-react';
import { api } from '../api/client';
import type { FirewallRuleItem, RuleInput } from '../types';
import { RuleEditor } from '../components/RuleEditor';

interface RulesPageProps {
  onRefreshParent?: () => void;
}

export const RulesPage: React.FC<RulesPageProps> = ({ onRefreshParent }) => {
  const [rules, setRules] = useState<FirewallRuleItem[]>([]);
  const [defaultPolicy, setDefaultPolicy] = useState('BLOCKED');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [search, setSearch] = useState('');
  const [actionFilter, setActionFilter] = useState('ALL');
  const [editor, setEditor] = useState<{
    mode: 'add' | 'edit' | 'duplicate';
    initial: RuleInput & { id: number };
  } | null>(null);

  const fetchRules = async () => {
    try {
      const res = await api.getRules();
      setError(null);
      setRules(res.rules || []);
      setDefaultPolicy(res.defaultPolicy || 'BLOCKED');
    } catch (err: any) {
      setError(err.message || 'Failed to fetch rules from C++ engine');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    const initialFetch = window.setTimeout(fetchRules, 0);
    return () => window.clearTimeout(initialFetch);
  }, []);

  const handleToggle = async (id: number, currentEnabled: boolean) => {
    setError(null);
    try {
      await api.toggleRule(id, !currentEnabled);
      setRules(prev =>
        prev.map(r => (r.id === id ? { ...r, enabled: !currentEnabled } : r))
      );
      if (onRefreshParent) onRefreshParent();
    } catch (err: any) {
      setError(err.message || 'Failed to update rule status.');
    }
  };

  const handleDelete = async (id: number) => {
    setError(null);
    if (!window.confirm(`Are you sure you want to delete Rule #${id}?`)) return;
    try {
      await api.deleteRule(id);
      setRules(prev => prev.filter(r => r.id !== id));
      if (onRefreshParent) onRefreshParent();
    } catch (err: any) {
      setError(err.message || 'Failed to delete the rule.');
    }
  };

  const handlePriorityChange = async (id: number, newPrio: number) => {
    setError(null);
    try {
      await api.updateRulePriority(id, newPrio);
      await fetchRules();
      if (onRefreshParent) onRefreshParent();
    } catch (err: any) {
      setError(err.message || 'Failed to update priority.');
    }
  };

  const nextId = () => {
    const max = rules.reduce((highest, rule) => Math.max(highest, rule.id), 0);
    if (max <= 2147483637) return max + 10;
    let id = 1;
    const ids = new Set(rules.map(rule => rule.id));
    while (ids.has(id)) id++;
    return id;
  };

  const openAddModal = () => setEditor({
    mode: 'add',
    initial: { id: nextId(), priority: 100, action: 'ALLOW', name: '', conditions: ['PROTO TCP', 'PORT DST 443'] },
  });

  const openEditModal = (rule: FirewallRuleItem) => setEditor({
    mode: 'edit',
    initial: { ...rule, conditions: rule.conditionSpecs },
  });

  const openDuplicateModal = (rule: FirewallRuleItem) => setEditor({
    mode: 'duplicate',
    initial: { ...rule, id: nextId(), name: rule.name + ' (Copy)', conditions: rule.conditionSpecs },
  });

  const filteredRules = rules.filter(r => {
    const matchesSearch = 
      r.name.toLowerCase().includes(search.toLowerCase()) ||
      r.conditions.toLowerCase().includes(search.toLowerCase()) ||
      String(r.id).includes(search) ||
      r.action.toLowerCase().includes(search.toLowerCase());

    const matchesAction = 
      actionFilter === 'ALL' || r.action.toUpperCase() === actionFilter.toUpperCase();

    return matchesSearch && matchesAction;
  });

  const getActionBadge = (action: string) => {
    switch (action.toUpperCase()) {
      case 'ALLOW':
        return 'bg-allow-bg text-allow-text border border-allow/20';
      case 'BLOCK':
        return 'bg-block-bg text-block-text border border-block/20';
      case 'REJECT':
        return 'bg-reject-bg text-reject-text border border-reject/20';
      case 'LOG':
        return 'bg-blue-50 text-primary border border-primary/20';
      default:
        return 'bg-slate-100 text-slate-700';
    }
  };

  return (
    <div className="space-y-6">
      {/* Action Bar */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 bg-card p-4 rounded-card border border-border-subtle shadow-card">
        <div className="flex flex-1 items-center gap-3 max-w-xl">
          <div className="relative flex-1">
            <Search className="w-4 h-4 absolute left-3.5 top-1/2 -translate-y-1/2 text-text-muted" />
            <input
              type="text"
              aria-label="Search rules"
              placeholder="Search rules…"
              value={search}
              onChange={e => setSearch(e.target.value)}
              className="w-full pl-9 pr-4 py-2 bg-slate-50 border border-border-subtle rounded-lg text-xs text-text-primary placeholder:text-text-muted focus:outline-none focus:ring-1 focus:ring-primary focus:border-primary transition-all"
            />
          </div>

          <select
            aria-label="Filter by action"
            value={actionFilter}
            onChange={e => setActionFilter(e.target.value)}
            className="px-3 py-2 bg-slate-50 border border-border-subtle rounded-lg text-xs font-semibold text-text-primary focus:ring-1 focus:ring-primary"
          >
            <option value="ALL">All Actions</option>
            <option value="ALLOW">ALLOW</option>
            <option value="BLOCK">BLOCK</option>
            <option value="REJECT">REJECT</option>
            <option value="LOG">LOG</option>
          </select>
        </div>

        <div className="flex items-center space-x-3">
          <button
            onClick={() => { setLoading(true); fetchRules(); }}
            disabled={loading}
            className="p-2 border border-border-subtle hover:bg-slate-50 rounded-lg text-text-secondary transition-all"
            title="Refresh Rules from Engine"
          >
            <RotateCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          </button>

          <button
            onClick={openAddModal}
            className="inline-flex items-center space-x-2 px-3.5 py-2 rounded-lg bg-primary hover:bg-primary-hover text-white text-xs font-semibold shadow-sm transition-all"
          >
            <Plus className="w-4 h-4" />
            <span>Add rule</span>
          </button>
        </div>
      </div>

      {/* Rules Table Card */}
      <div className="bg-card border border-border-subtle rounded-card shadow-card overflow-hidden">
        <div className="px-6 py-4 border-b border-border-subtle flex items-center justify-between">
          <div className="flex items-center space-x-2">
            <ShieldCheck className="w-4 h-4 text-primary" />
            <h3 className="text-sm font-bold text-text-primary">
              Rules ({rules.length})
            </h3>
          </div>
          <span className="text-xs text-text-secondary">
            Default policy <strong className="text-text-primary">{defaultPolicy}</strong>
          </span>
        </div>

        {error && (
          <div className="p-4 bg-rose-50 border-b border-rose-100 text-xs text-rose-700 flex items-center space-x-2">
            <AlertCircle className="w-4 h-4 flex-shrink-0" />
            <span>{error}</span>
          </div>
        )}

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-border-subtle bg-slate-50/70 text-[11px] font-semibold text-text-secondary uppercase tracking-wider">
                <th className="py-3 px-6">ID</th>
                <th className="py-3 px-6">Priority</th>
                <th className="py-3 px-6">Status</th>
                <th className="py-3 px-6">Action</th>
                <th className="py-3 px-6">Rule Name</th>
                <th className="py-3 px-6">Matching Conditions</th>
                <th className="py-3 px-6 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border-subtle">
              {loading && rules.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-text-secondary">
                    Loading rules from engine...
                  </td>
                </tr>
              ) : filteredRules.length > 0 ? (
                filteredRules.map(rule => (
                  <tr
                    key={rule.id}
                    className={`hover:bg-slate-50/60 transition-colors ${
                      !rule.enabled ? 'opacity-60 bg-slate-50/40' : ''
                    }`}
                  >
                    <td className="py-3 px-6 font-mono font-semibold text-text-primary">
                      #{rule.id}
                    </td>
                    <td className="py-3 px-6">
                      <select
                        value={rule.priority}
                        onChange={e => handlePriorityChange(rule.id, Number(e.target.value))}
                        className="bg-slate-50 border border-border-subtle rounded px-2 py-1 text-xs font-mono font-medium focus:ring-1 focus:ring-primary"
                        title="Change priority (lower runs first)"
                      >
                        {[...new Set([rule.priority, 5, 10, 15, 20, 25, 30, 35, 40, 50, 60, 70, 80, 90, 100])].sort((a, b) => a - b).map(p => (
                          <option key={p} value={p}>
                            {p}
                          </option>
                        ))}
                      </select>
                    </td>
                    <td className="py-3 px-6">
                      <button
                        onClick={() => handleToggle(rule.id, rule.enabled)}
                        className={`inline-flex items-center space-x-1.5 px-2.5 py-1 rounded-full text-[11px] font-semibold transition-colors ${
                          rule.enabled
                            ? 'bg-emerald-50 text-emerald-700 hover:bg-emerald-100'
                            : 'bg-slate-100 text-slate-500 hover:bg-slate-200'
                        }`}
                        title={rule.enabled ? 'Click to Disable' : 'Click to Enable'}
                      >
                        {rule.enabled ? (
                          <>
                            <Check className="w-3 h-3" />
                            <span>Enabled</span>
                          </>
                        ) : (
                          <>
                            <X className="w-3 h-3" />
                            <span>Disabled</span>
                          </>
                        )}
                      </button>
                    </td>
                    <td className="py-3 px-6">
                      <span
                        className={`inline-block px-2.5 py-0.5 rounded-full font-bold text-[10.5px] ${getActionBadge(
                          rule.action
                        )}`}
                      >
                        {rule.action}
                      </span>
                    </td>
                    <td className="py-3 px-6 font-medium text-text-primary">
                      {rule.name}
                    </td>
                    <td className="py-3 px-6 text-text-secondary font-mono text-[11px]">
                      {rule.conditions}
                    </td>
                    <td className="py-3 px-6 text-right whitespace-nowrap">
                      <div className="flex items-center justify-end space-x-1.5">
                        <button
                          onClick={() => openEditModal(rule)}
                          className="text-text-muted hover:text-primary p-1.5 rounded transition-colors"
                          title="Edit Rule Conditions"
                        >
                          <Pencil className="w-3.5 h-3.5" />
                        </button>

                        <button
                          onClick={() => openDuplicateModal(rule)}
                          className="text-text-muted hover:text-primary p-1.5 rounded transition-colors"
                          title="Duplicate Rule"
                        >
                          <Copy className="w-3.5 h-3.5" />
                        </button>

                        <button
                          onClick={() => handleDelete(rule.id)}
                          className="text-text-muted hover:text-block p-1.5 rounded transition-colors"
                          title="Delete Rule"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-text-secondary">
                    No matching rules found.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {editor && (
        <RuleEditor
          {...editor}
          onDismiss={() => setEditor(null)}
          onSave={async (rule) => {
            if (editor.mode === 'edit') await api.editRule(rule.id, rule);
            else await api.addRule(rule);
            setEditor(null);
            await fetchRules();
            onRefreshParent?.();
          }}
        />
      )}
    </div>
  );
};
