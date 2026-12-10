import React from 'react';
import { 
  Shield, 
  Home, 
  List, 
  Play, 
  FileText, 
  BarChart2,
  Gauge
} from 'lucide-react';

export type NavItem = 'overview' | 'rules' | 'inspector' | 'audit' | 'simulations' | 'benchmarks';

interface SidebarProps {
  activeTab: NavItem;
  setActiveTab: (tab: NavItem) => void;
  engineConnected: boolean;
  version?: string;
}

export const Sidebar: React.FC<SidebarProps> = ({
  activeTab,
  setActiveTab,
  engineConnected,
  version = 'v1.0.0'
}) => {
  const navItems = [
    { id: 'overview' as NavItem, label: 'Overview', icon: Home },
    { id: 'rules' as NavItem, label: 'Rules', icon: List },
    { id: 'inspector' as NavItem, label: 'Packet Inspector', icon: Play },
    { id: 'audit' as NavItem, label: 'Audit Logs', icon: FileText },
    { id: 'simulations' as NavItem, label: 'Simulations', icon: BarChart2 },
    { id: 'benchmarks' as NavItem, label: 'Benchmarks', icon: Gauge },
  ];

  return (
    <aside className="shrink-0 select-none border-b border-border-subtle bg-sidebar p-3 sm:px-5 lg:sticky lg:top-0 lg:flex lg:h-screen lg:w-56 lg:flex-col lg:justify-between lg:border-b-0 lg:border-r lg:p-5 xl:w-60 xl:p-6">
      <div>
        {/* Brand Header */}
        <div className="mb-3 flex items-center space-x-3 px-1 lg:mb-9">
          <div className="w-10 h-10 rounded-lg bg-primary/10 flex items-center justify-center text-primary flex-shrink-0 shadow-sm">
            <Shield className="w-6 h-6 fill-primary/20 stroke-primary stroke-[2.2]" />
          </div>
          <div>
            <div className="font-bold text-[17px] text-text-primary tracking-tight leading-tight">Firewall</div>
            <p className="text-xs text-text-secondary font-normal">Control Center</p>
          </div>
        </div>

        {/* Navigation Items */}
        <nav aria-label="Main navigation" className="flex flex-wrap gap-1 lg:block lg:space-y-1.5">
          {navItems.map((item) => {
            const Icon = item.icon;
            const isActive = activeTab === item.id;
            return (
              <button
                key={item.id}
                onClick={() => setActiveTab(item.id)}
                aria-current={isActive ? 'page' : undefined}
                className={`flex items-center gap-1.5 rounded-lg px-2.5 py-2 text-xs font-medium transition-colors sm:text-sm lg:w-full lg:gap-3 lg:px-3.5 lg:py-2.5 ${
                  isActive
                    ? 'bg-primary-light text-primary font-semibold shadow-sm'
                    : 'text-text-secondary hover:bg-slate-200/50 hover:text-text-primary'
                }`}
              >
                <Icon
                  className={`w-4 h-4 transition-colors ${
                    isActive ? 'text-primary stroke-[2.3]' : 'text-text-secondary'
                  }`}
                />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>
      </div>

      {/* Footer Status */}
        <div className="hidden border-t border-border-subtle/80 px-1 pt-6 lg:block">
        <div className="flex items-center space-x-2">
          <span
            className={`w-2 h-2 rounded-full ${
              engineConnected ? 'bg-allow' : 'bg-text-muted'
            }`}
          />
          <span className="text-xs font-medium text-text-primary">
            {engineConnected ? 'Engine Connected' : 'Engine Disconnected'}
          </span>
        </div>
        <p className="text-[11px] text-text-muted mt-0.5 ml-4 font-mono">{version}</p>
      </div>
    </aside>
  );
};
