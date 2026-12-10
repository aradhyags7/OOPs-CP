import { ArrowRight } from 'lucide-react';
import type { PacketDecision, PacketInspectRequest } from '../types';

const decisionStyle = {
  ALLOWED: { label: 'Allowed', color: 'bg-allow-bg text-allow-text' },
  BLOCKED: { label: 'Blocked', color: 'bg-block-bg text-block-text' },
  REJECTED: { label: 'Rejected', color: 'bg-reject-bg text-reject-text' },
};

export function DecisionBadge({ decision }: { decision: PacketDecision }) {
  const { label, color } = decisionStyle[decision];
  return <span className={'inline-flex rounded-md px-2 py-1 text-xs font-semibold ' + color}>{label}</span>;
}

export function PacketRoute({ packet }: { packet: PacketInspectRequest }) {
  return (
    <span className="flex flex-wrap items-center gap-x-1.5 gap-y-0.5">
      <span>{packet.srcIP}{packet.protocol !== 'ICMP' && ':' + packet.srcPort}</span>
      <ArrowRight className="h-3.5 w-3.5 text-text-muted" aria-label="to" />
      <span>{packet.dstIP}{packet.protocol !== 'ICMP' && ':' + packet.dstPort}</span>
    </span>
  );
}
