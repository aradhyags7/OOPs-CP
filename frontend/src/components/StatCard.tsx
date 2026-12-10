import React from 'react';
import type { LucideIcon } from 'lucide-react';

interface StatCardProps {
  title: string;
  value: string | number;
  subtext?: string;
  icon: LucideIcon;
  iconBgColor: string;
  iconColor: string;
  progressPercent?: number;
  progressBarColor?: string;
  trendText?: string;
  trendPositive?: boolean;
}

export const StatCard: React.FC<StatCardProps> = ({
  title,
  value,
  subtext,
  icon: Icon,
  iconBgColor,
  iconColor,
  progressPercent,
  progressBarColor = 'bg-primary',
  trendText,
}) => {
  return (
    <div className="flex min-w-0 flex-col justify-between rounded-card border border-border-subtle bg-card p-3 shadow-card sm:p-5">
      <div className="flex items-start justify-between">
        <div className="flex min-w-0 items-center gap-2 sm:gap-3.5">
          <div
            className={`flex h-8 w-8 shrink-0 items-center justify-center rounded-lg sm:h-10 sm:w-10 ${iconBgColor}`}
          >
            <Icon className={`w-5 h-5 ${iconColor}`} />
          </div>
          <div>
            <p className="text-xs font-medium text-text-secondary">{title}</p>
            <h3 className="mt-0.5 break-words text-xl font-bold leading-tight tracking-tight text-text-primary sm:text-[23px]">
              {typeof value === 'number' ? value.toLocaleString() : value}
            </h3>
          </div>
        </div>
      </div>

      <div className="mt-4 pt-1">
        {trendText && (
          <div className="flex items-center space-x-1 text-xs">
            <span className="font-medium text-text-secondary">{trendText}</span>
          </div>
        )}

        {subtext && !trendText && (
          <div className="flex items-center justify-between text-xs text-text-secondary mb-1.5 font-medium">
            <span>{subtext}</span>
          </div>
        )}

        {typeof progressPercent === 'number' && (
          <div className="w-full h-1.5 bg-slate-100 rounded-full overflow-hidden mt-1.5">
            <div
              className={`h-full rounded-full transition-all duration-500 ${progressBarColor}`}
              style={{ width: `${Math.min(100, Math.max(0, progressPercent))}%` }}
            />
          </div>
        )}
      </div>
    </div>
  );
};
