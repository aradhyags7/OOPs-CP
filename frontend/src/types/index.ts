// TypeScript interfaces matching backend and C++ engine data contracts

export type DecisionType = 'ALLOW' | 'BLOCK' | 'REJECT';
export type ProtocolType = 'TCP' | 'UDP' | 'ICMP';
export type DirectionType = 'INBOUND' | 'OUTBOUND';

export interface SummaryStats {
  totalPackets: number;
  allowed: number;
  allowedPercent: number;
  blocked: number;
  blockedPercent: number;
  rejected: number;
  rejectedPercent: number;
  changeIndicator: string;
}

export interface RuleHitItem {
  ruleId: string;
  rawId: number;
  name: string;
  hits: number;
  label: string;
}

export interface DecisionRecord {
  timestamp: string;
  time: string;
  packetId: string;
  protocol: ProtocolType;
  direction: DirectionType;
  src: string;
  srcIP: string;
  srcPort: number;
  dst: string;
  dstIP: string;
  dstPort: number;
  payloadBytes: number;
  decision: DecisionType;
  rule: string;
  ruleId: number;
  reason: string;
}

export interface DashboardData {
  summary: SummaryStats;
  topRules: RuleHitItem[];
  recentDecisions: DecisionRecord[];
  defaultPolicy: PacketDecision;
  enabledRuleCount: number;
  engineStatus: string;
}

export interface FirewallRuleItem {
  id: number;
  priority: number;
  enabled: boolean;
  action: 'ALLOW' | 'BLOCK' | 'REJECT' | 'LOG';
  name: string;
  conditions: string;
  conditionSpecs: string[];
}

export interface RuleInput {
  priority: number;
  action: FirewallRuleItem['action'];
  name: string;
  conditions: string[];
}

export interface RulesResponse {
  status: string;
  defaultPolicy: string;
  rules: FirewallRuleItem[];
}

export interface PacketInspectRequest {
  srcIP: string;
  dstIP: string;
  srcPort: number;
  dstPort: number;
  protocol: ProtocolType;
  direction: DirectionType;
}

export type PacketDecision = 'ALLOWED' | 'BLOCKED' | 'REJECTED';

export interface PacketVerdict {
  packet: PacketInspectRequest;
  decision: PacketDecision;
  matchedRuleId: number;
  matchedRuleName: string;
  reason: string;
  loggedRuleIds: number[];
}

export interface RuleEvaluation {
  id: number;
  priority: number;
  name: string;
  action: FirewallRuleItem['action'];
  outcome: 'DISABLED' | 'NO_MATCH' | 'LOGGED' | 'TERMINAL';
  conditions: { description: string; matched: boolean }[];
}

export interface PacketInspectResponse extends PacketVerdict {
  status: string;
  packetId: number;
  remainingRules: number;
  trace: RuleEvaluation[];
}

export interface SimulationResult {
  status: string;
  scenario: string;
  elapsedSeconds: number;
  throughputPps: number;
  ruleCount: number;
  packetsProcessed: number;
  packetsAllowed: number;
  packetsBlocked: number;
  packetsRejected: number;
  defaultPolicyHits: number;
  loggingEvents: number;
  ruleHitCounts: Record<string, number>;
  observations: (PacketVerdict & { label: string })[];
  configuration?: {
    validLoaded: boolean;
    invalidRejected: boolean;
    rulesBefore: number;
    rulesAfter: number;
    diagnostic: string;
  };
}

export type BenchmarkStudy = 'volume' | 'rules' | 'position' | 'conditions' | 'traffic';

export interface BenchmarkCase {
  label: string;
  value: number;
  packetCount: number;
  ruleCount: number;
  enabledRules: number;
  rulesVisited: number;
  conditionsChecked: number;
  allowed: number;
  blocked: number;
  rejected: number;
  defaultHits: number;
  logEvents: number;
  trialSeconds: number[];
}

export interface BenchmarkResult {
  study: BenchmarkStudy;
  basePackets: number;
  trials: number;
  cases: BenchmarkCase[];
}

export interface AuditResponse {
  totalRecords: number;
  records: DecisionRecord[];
}

export interface HealthResponse {
  status: string;
  engineConnected: boolean;
  version: string;
  binary: string;
  rulesConfig: string;
}
