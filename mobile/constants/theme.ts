export type RiskVerdict = 'Safe' | 'Suspicious' | 'High Risk';

export const COLORS = {
  background: '#060A14',
  backgroundAlt: '#0B1120',
  surface: 'rgba(15, 23, 42, 0.78)',
  surfaceSolid: '#0F172A',
  surfaceElevated: 'rgba(30, 41, 59, 0.72)',
  inputBg: 'rgba(15, 23, 42, 0.9)',
  border: 'rgba(148, 163, 184, 0.16)',
  borderStrong: 'rgba(129, 140, 248, 0.36)',
  textPrimary: '#F8FAFC',
  textSecondary: '#CBD5E1',
  textMuted: '#94A3B8',
  accent: '#6366F1',
  accentViolet: '#8B5CF6',
  accentGlow: 'rgba(99, 102, 241, 0.22)',
  cyan: '#38BDF8',
  cyanMuted: 'rgba(56, 189, 248, 0.14)',
  safe: '#10B981',
  safeBg: 'rgba(16, 185, 129, 0.16)',
  safeBorder: 'rgba(16, 185, 129, 0.4)',
  suspicious: '#F59E0B',
  suspiciousBg: 'rgba(245, 158, 11, 0.16)',
  suspiciousBorder: 'rgba(245, 158, 11, 0.4)',
  highRisk: '#EF4444',
  highRiskBg: 'rgba(239, 68, 68, 0.16)',
  highRiskBorder: 'rgba(239, 68, 68, 0.42)',
} as const;

export interface VerdictStyle {
  color: string;
  bg: string;
  border: string;
  icon: 'shield-checkmark' | 'warning' | 'alert-circle';
}

export function getVerdictStyle(verdict: RiskVerdict): VerdictStyle {
  switch (verdict) {
    case 'Safe':
      return {
        color: COLORS.safe,
        bg: COLORS.safeBg,
        border: COLORS.safeBorder,
        icon: 'shield-checkmark',
      };
    case 'Suspicious':
      return {
        color: COLORS.suspicious,
        bg: COLORS.suspiciousBg,
        border: COLORS.suspiciousBorder,
        icon: 'warning',
      };
    case 'High Risk':
      return {
        color: COLORS.highRisk,
        bg: COLORS.highRiskBg,
        border: COLORS.highRiskBorder,
        icon: 'alert-circle',
      };
  }
}

export function scoreToVerdict(score: number): RiskVerdict {
  if (score >= 70) {
    return 'High Risk';
  }
  if (score >= 35) {
    return 'Suspicious';
  }
  return 'Safe';
}
