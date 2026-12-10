import React, { lazy, Suspense, useState, useEffect, useCallback, useRef } from 'react';
import { Sidebar } from './layout/Sidebar';
import type { NavItem } from './layout/Sidebar';
import { Header } from './layout/Header';
import type { ConnectionStatus } from './layout/Header';
import { api } from './api/client';
import type { DashboardData, HealthResponse } from './types';
import { AlertCircle } from 'lucide-react';

const OverviewPage = lazy(() => import('./pages/OverviewPage').then(module => ({ default: module.OverviewPage })));
const RulesPage = lazy(() => import('./pages/RulesPage').then(module => ({ default: module.RulesPage })));
const PacketInspectorPage = lazy(() => import('./pages/PacketInspectorPage').then(module => ({ default: module.PacketInspectorPage })));
const AuditLogsPage = lazy(() => import('./pages/AuditLogsPage').then(module => ({ default: module.AuditLogsPage })));
const SimulationsPage = lazy(() => import('./pages/SimulationsPage').then(module => ({ default: module.SimulationsPage })));
const BenchmarksPage = lazy(() => import('./pages/BenchmarksPage').then(module => ({ default: module.BenchmarksPage })));

function hashTab(): NavItem {
  const tab = window.location.hash.slice(1);
  if (tab === 'rules' || tab === 'inspector' || tab === 'audit' || tab === 'simulations' || tab === 'benchmarks') return tab;
  return 'overview';
}

export const App: React.FC = () => {
  const [activeTab, setActiveTab] = useState<NavItem>(hashTab);
  const [dashboardData, setDashboardData] = useState<DashboardData | null>(null);
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [refreshing, setRefreshing] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [lastUpdated, setLastUpdated] = useState<string | null>(null);
  const [connectionStatus, setConnectionStatus] = useState<ConnectionStatus>('updating');

  // Prevent overlapping concurrent requests
  const isFetchingRef = useRef<boolean>(false);

  const navigate = (tab: NavItem) => {
    if (tab === activeTab) return;
    window.location.hash = tab;
    setActiveTab(tab);
    window.scrollTo(0, 0);
  };

  useEffect(() => {
    const updateTab = () => setActiveTab(hashTab());
    window.addEventListener('hashchange', updateTab);
    return () => window.removeEventListener('hashchange', updateTab);
  }, []);

  const fetchData = useCallback(async () => {
    if (isFetchingRef.current) return;
    isFetchingRef.current = true;

    try {
      const [healthRes, dashRes] = await Promise.all([
        api.getHealth().catch(() => null),
        api.getDashboard().catch(() => null),
      ]);

      if (healthRes?.engineConnected && dashRes) {
        setHealth(healthRes);
        setDashboardData(dashRes);
        setError(null);
        setConnectionStatus('connected');
        setLastUpdated(new Date().toLocaleTimeString());
      } else {
        setHealth(healthRes);
        setConnectionStatus('disconnected');
        setError(healthRes?.engineConnected
          ? 'The engine could not load the dashboard. Check the backend output and rules file.'
          : 'Firewall engine unavailable. Start the Control Center launcher to reconnect.');
      }
    } catch (err: any) {
      setConnectionStatus('disconnected');
      setError(err.message || 'Error communicating with engine');
    } finally {
      setLoading(false);
      setRefreshing(false);
      isFetchingRef.current = false;
    }
  }, []);

  const refresh = () => {
    if (isFetchingRef.current) return;
    setRefreshing(true);
    fetchData();
  };

  // Initial fetch on mount
  useEffect(() => {
    const initialFetch = window.setTimeout(fetchData, 0);
    return () => window.clearTimeout(initialFetch);
  }, [fetchData]);

  // Automated live polling loop (every 2.5 seconds when page is visible)
  useEffect(() => {
    let intervalId: any = null;

    const startPolling = () => {
      if (!intervalId) {
        intervalId = setInterval(() => {
          if (document.visibilityState === 'visible') {
            fetchData();
          }
        }, 2500);
      }
    };

    const stopPolling = () => {
      if (intervalId) {
        clearInterval(intervalId);
        intervalId = null;
      }
    };

    const handleVisibilityChange = () => {
      if (document.visibilityState === 'visible') {
        fetchData();
        startPolling();
      } else {
        stopPolling();
      }
    };

    startPolling();
    document.addEventListener('visibilitychange', handleVisibilityChange);

    return () => {
      stopPolling();
      document.removeEventListener('visibilitychange', handleVisibilityChange);
    };
  }, [fetchData]);

  // Tab Header Metadata
  const getHeaderInfo = () => {
    switch (activeTab) {
      case 'overview':
        return {
          title: 'Overview',
          subtitle: 'Real-time view of your firewall rule engine',
        };
      case 'rules':
        return {
          title: 'Firewall Rules',
          subtitle: 'Manage and inspect active security policies and condition chains',
        };
      case 'inspector':
        return {
          title: 'Packet Inspector',
          subtitle: 'Simulate and test individual packets against the C++ engine',
        };
      case 'audit':
        return {
          title: 'Audit Decision Logs',
          subtitle: 'Comprehensive record of evaluated network packets and rule hits',
        };
      case 'simulations':
        return {
          title: 'Demonstration Scenarios',
          subtitle: 'Run automated evaluation suites and high-volume batch benchmarks',
        };
      case 'benchmarks':
        return {
          title: 'Benchmarks',
          subtitle: 'Measure how packet volume and policy structure affect evaluation.',
        };
    }
  };

  const headerInfo = getHeaderInfo();
  const isEngineOnline = connectionStatus === 'connected';

  return (
    <div className="flex min-h-screen flex-col bg-page text-text-primary antialiased lg:flex-row">
      {/* Left Sidebar */}
      <Sidebar
        activeTab={activeTab}
        setActiveTab={navigate}
        engineConnected={isEngineOnline}
        version={health?.version || 'v1.0.0'}
      />

      {/* Main Content Area */}
      <main className="flex min-w-0 flex-1 flex-col">
        <div className="mx-auto w-full max-w-[1340px] p-4 sm:p-6 xl:p-9">
          {/* Header with Connection Pill & Live Time */}
          <Header
            title={headerInfo.title}
            subtitle={headerInfo.subtitle}
            connectionStatus={connectionStatus}
            lastUpdated={lastUpdated}
            onRefresh={refresh}
            isRefreshing={refreshing}
          />

          {/* Connection Error Banner */}
          {error && (
            <div className="mb-6 p-4 rounded-card bg-rose-50 border border-rose-200 text-rose-800 text-xs flex items-center justify-between animate-in fade-in duration-200">
              <div className="flex items-center space-x-2.5">
                <AlertCircle className="w-4 h-4 flex-shrink-0 text-rose-600" />
                <span>{error}</span>
              </div>
              <button
                onClick={refresh}
                className="px-3 py-1 bg-white border border-rose-200 rounded text-rose-700 font-semibold hover:bg-rose-100 transition-colors"
              >
                Retry Connection
              </button>
            </div>
          )}

          {/* Page Routing */}
          <Suspense fallback={<p role="status" className="py-10 text-center text-sm text-text-secondary">Loading view…</p>}>
            {activeTab === 'overview' && (
              <OverviewPage
                data={dashboardData}
                loading={loading}
                onNavigateTab={navigate}
              />
            )}

            {activeTab === 'rules' && (
              <RulesPage onRefreshParent={fetchData} />
            )}

            {activeTab === 'inspector' && (
              <PacketInspectorPage onEvaluationComplete={fetchData} />
            )}

            {activeTab === 'audit' && <AuditLogsPage />}

            {activeTab === 'simulations' && (
              <SimulationsPage onOpenBenchmarks={() => navigate('benchmarks')} />
            )}
            {activeTab === 'benchmarks' && <BenchmarksPage />}
          </Suspense>
        </div>
      </main>
    </div>
  );
};

export default App;
