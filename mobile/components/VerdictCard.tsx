import { Ionicons } from '@expo/vector-icons';
import { useEffect, useState } from 'react';
import { ActivityIndicator, Pressable, StyleSheet, Text, View } from 'react-native';

import { COLORS, getVerdictStyle } from '../constants/theme';
import type {
  QRAnalyzeResponse,
  ScamAnalyzeResponse,
  UPIInfo,
  URLTelemetry,
} from '../services/api';
import { reportToThreatRadar } from '../services/firestore';

export type VerdictResult =
  | { kind: 'scam'; data: ScamAnalyzeResponse; reportKey: string }
  | { kind: 'qr'; data: QRAnalyzeResponse; reportKey: string; rawPayload?: string };

interface VerdictCardProps {
  result: VerdictResult;
}

function getCategoryLabel(result: VerdictResult): string {
  if (result.kind === 'scam') {
    return result.data.scam_category || 'General';
  }
  switch (result.data.payload_type) {
    case 'upi':
      return 'UPI Fraud';
    case 'url':
      return 'Phishing';
    default:
      return 'QR Text';
  }
}

function TelemetrySection({ telemetry }: { telemetry: URLTelemetry }) {
  const isNewDomain = telemetry.domain_age_days !== null && telemetry.domain_age_days < 30;
  const hasVtHits =
    telemetry.virustotal_malicious !== null && telemetry.virustotal_malicious > 0;

  return (
    <View style={styles.telemetryBox}>
      <Text style={styles.telemetryDomain} numberOfLines={1}>
        {telemetry.domain || telemetry.final_url}
      </Text>
      <Text style={styles.telemetryUrl} numberOfLines={2}>
        Destination: {telemetry.final_url}
      </Text>
      <View style={styles.chipsRow}>
        <View
          style={[
            styles.chip,
            telemetry.is_https ? styles.chipSafe : styles.chipDanger,
          ]}
        >
          <Ionicons
            name={telemetry.is_https ? 'lock-closed' : 'lock-open'}
            size={12}
            color={telemetry.is_https ? COLORS.safe : COLORS.highRisk}
          />
          <Text
            style={[
              styles.chipText,
              { color: telemetry.is_https ? COLORS.safe : COLORS.highRisk },
            ]}
          >
            {telemetry.is_https ? 'HTTPS' : 'HTTP (Insecure)'}
          </Text>
        </View>

        <View style={[styles.chip, isNewDomain && styles.chipWarn]}>
          <Ionicons
            name="calendar-outline"
            size={12}
            color={isNewDomain ? COLORS.suspicious : COLORS.textSecondary}
          />
          <Text
            style={[
              styles.chipText,
              { color: isNewDomain ? COLORS.suspicious : COLORS.textSecondary },
            ]}
          >
            {telemetry.domain_age_days !== null
              ? `Age: ${telemetry.domain_age_days}d`
              : 'Age: Unknown'}
          </Text>
        </View>

        <View style={[styles.chip, telemetry.redirect_count >= 3 && styles.chipWarn]}>
          <Ionicons
            name="git-branch-outline"
            size={12}
            color={telemetry.redirect_count >= 3 ? COLORS.suspicious : COLORS.textSecondary}
          />
          <Text
            style={[
              styles.chipText,
              {
                color:
                  telemetry.redirect_count >= 3 ? COLORS.suspicious : COLORS.textSecondary,
              },
            ]}
          >
            Redirects: {telemetry.redirect_count}
          </Text>
        </View>

        {telemetry.virustotal_malicious !== null && (
          <View style={[styles.chip, hasVtHits ? styles.chipDanger : styles.chipSafe]}>
            <Ionicons
              name="bug-outline"
              size={12}
              color={hasVtHits ? COLORS.highRisk : COLORS.safe}
            />
            <Text
              style={[
                styles.chipText,
                { color: hasVtHits ? COLORS.highRisk : COLORS.safe },
              ]}
            >
              VT Hits: {telemetry.virustotal_malicious}
            </Text>
          </View>
        )}
      </View>
    </View>
  );
}

function UPIDetailsSection({ upi }: { upi: UPIInfo }) {
  return (
    <View style={styles.subCard}>
      <View style={styles.subHeader}>
        <Ionicons name="wallet-outline" size={16} color={COLORS.cyan} />
        <Text style={styles.subTitle}>UPI Payment Metadata</Text>
      </View>
      <View style={styles.upiGrid}>
        <Text style={styles.upiRow}>
          <Text style={styles.upiLabel}>VPA: </Text>
          {upi.vpa || 'Not provided'}
        </Text>
        {upi.payee_name && (
          <Text style={styles.upiRow}>
            <Text style={styles.upiLabel}>Payee: </Text>
            {upi.payee_name}
          </Text>
        )}
        {upi.amount && (
          <Text style={styles.upiRow}>
            <Text style={styles.upiLabel}>Pre-filled Amount: </Text>
            INR {upi.amount}
          </Text>
        )}
        {upi.note && (
          <Text style={styles.upiRow}>
            <Text style={styles.upiLabel}>Note: </Text>
            {upi.note}
          </Text>
        )}
      </View>
    </View>
  );
}

export function VerdictCard({ result }: VerdictCardProps) {
  const { data } = result;
  const verdictStyle = getVerdictStyle(data.verdict);
  const categoryLabel = getCategoryLabel(result);
  const dedupedFlags = Array.from(new Set(data.red_flags));

  const telemetryList: URLTelemetry[] =
    result.kind === 'scam'
      ? result.data.url_reports
      : result.data.url_telemetry
        ? [result.data.url_telemetry]
        : [];

  const upiInfo = result.kind === 'qr' ? result.data.upi_info : null;
  const extractedText = result.kind === 'scam' ? result.data.extracted_text : result.rawPayload;
  const canReport = data.verdict === 'Suspicious' || data.verdict === 'High Risk';

  const [reporting, setReporting] = useState(false);
  const [reported, setReported] = useState(false);
  const [reportError, setReportError] = useState<string | null>(null);

  useEffect(() => {
    setReported(false);
    setReportError(null);
  }, [result.reportKey]);

  const handleReport = async () => {
    if (reporting || reported) return;
    setReporting(true);
    setReportError(null);

    try {
      const summarySource =
        result.kind === 'scam'
          ? result.data.extracted_text || dedupedFlags.join(' • ')
          : result.rawPayload || dedupedFlags.join(' • ');

      await reportToThreatRadar({
        category: categoryLabel,
        summary: summarySource,
        riskScore: data.risk_score,
        redFlags: dedupedFlags,
      });
      setReported(true);
    } catch (error) {
      setReportError(
        error instanceof Error ? error.message : 'Unable to submit anonymous threat report.'
      );
    } finally {
      setReporting(false);
    }
  };

  return (
    <View style={[styles.card, { borderColor: verdictStyle.border }]}>
      <View style={styles.topRow}>
        <View
          style={[
            styles.verdictBadge,
            { backgroundColor: verdictStyle.bg, borderColor: verdictStyle.border },
          ]}
        >
          <Ionicons name={verdictStyle.icon} size={16} color={verdictStyle.color} />
          <Text style={[styles.verdictText, { color: verdictStyle.color }]}>
            {data.verdict}
          </Text>
        </View>

        <View style={styles.categoryPill}>
          <Text style={styles.categoryText}>{categoryLabel}</Text>
        </View>
      </View>

      <View style={styles.scoreSection}>
        <View style={styles.scoreHeader}>
          <Text style={styles.scoreLabel}>Risk Score</Text>
          <Text style={[styles.scoreValue, { color: verdictStyle.color }]}>
            {data.risk_score} / 100
          </Text>
        </View>
        <View style={styles.progressTrack}>
          <View
            style={[
              styles.progressFill,
              {
                width: `${Math.min(100, Math.max(0, data.risk_score))}%`,
                backgroundColor: verdictStyle.color,
              },
            ]}
          />
        </View>
      </View>

      {Boolean(extractedText) && (
        <View style={styles.subCard}>
          <Text style={styles.subTitle}>Inspected Content</Text>
          <Text style={styles.extractedText} selectable>
            {extractedText}
          </Text>
        </View>
      )}

      {upiInfo && <UPIDetailsSection upi={upiInfo} />}

      {dedupedFlags.length > 0 && (
        <View style={styles.subCard}>
          <View style={styles.subHeader}>
            <Ionicons name="flag-outline" size={16} color={verdictStyle.color} />
            <Text style={styles.subTitle}>Red Flags Detected</Text>
          </View>
          <View style={styles.flagList}>
            {dedupedFlags.map((flag) => (
              <View key={flag} style={styles.flagItem}>
                <View style={[styles.flagDot, { backgroundColor: verdictStyle.color }]} />
                <Text style={styles.flagText}>{flag}</Text>
              </View>
            ))}
          </View>
        </View>
      )}

      {telemetryList.length > 0 && (
        <View style={styles.subCard}>
          <View style={styles.subHeader}>
            <Ionicons name="globe-outline" size={16} color={COLORS.cyan} />
            <Text style={styles.subTitle}>URL Intelligence</Text>
          </View>
          <View style={styles.telemetryList}>
            {telemetryList.map((telemetry) => (
              <TelemetrySection key={telemetry.original_url} telemetry={telemetry} />
            ))}
          </View>
        </View>
      )}

      <View
        style={[
          styles.adviceCard,
          data.verdict === 'High Risk' && styles.adviceHighRisk,
        ]}
      >
        <View style={styles.subHeader}>
          <Ionicons
            name={data.verdict === 'High Risk' ? 'call' : 'information-circle-outline'}
            size={17}
            color={data.verdict === 'High Risk' ? COLORS.highRisk : COLORS.accent}
          />
          <Text
            style={[
              styles.subTitle,
              data.verdict === 'High Risk' && { color: COLORS.highRisk },
            ]}
          >
            {data.verdict === 'High Risk' ? 'Urgent Action & 1930 Helpline' : 'Recommended Action'}
          </Text>
        </View>
        <Text style={styles.adviceText}>{data.action_advice}</Text>
        {data.verdict === 'High Risk' && (
          <View style={styles.helplineBadge}>
            <Text style={styles.helplineText}>
              India Cyber Fraud Helpline: Call 1930 • cybercrime.gov.in
            </Text>
          </View>
        )}
      </View>

      {canReport && (
        <View style={styles.reportBlock}>
          <Pressable
            style={({ pressed }) => [
              styles.reportButton,
              reported && styles.reportButtonDone,
              pressed && !reporting && !reported && styles.pressed,
            ]}
            onPress={handleReport}
            disabled={reporting || reported}
          >
            {reporting ? (
              <ActivityIndicator size="small" color={COLORS.textPrimary} />
            ) : (
              <>
                <Ionicons
                  name={reported ? 'checkmark-circle' : 'megaphone-outline'}
                  size={18}
                  color={reported ? COLORS.safe : COLORS.textPrimary}
                />
                <Text style={[styles.reportButtonText, reported && { color: COLORS.safe }]}>
                  {reported
                    ? 'Reported Anonymously to Threat Radar'
                    : 'Report Anonymously to Threat Radar'}
                </Text>
              </>
            )}
          </Pressable>
          <Text style={styles.privacyNote}>
            Phone numbers, emails, and UPI VPAs are automatically masked before publishing.
          </Text>
          {reportError && <Text style={styles.reportError}>{reportError}</Text>}
        </View>
      )}
    </View>
  );
}

const styles = StyleSheet.create({
  card: {
    backgroundColor: COLORS.surface,
    borderRadius: 20,
    borderWidth: 1,
    padding: 18,
    gap: 14,
  },
  topRow: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
    gap: 10,
    flexWrap: 'wrap',
  },
  verdictBadge: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 6,
    paddingHorizontal: 12,
    paddingVertical: 6,
    borderRadius: 999,
    borderWidth: 1,
  },
  verdictText: {
    fontSize: 13,
    fontWeight: '800',
    letterSpacing: 0.3,
    textTransform: 'uppercase',
  },
  categoryPill: {
    paddingHorizontal: 10,
    paddingVertical: 5,
    borderRadius: 999,
    backgroundColor: COLORS.surfaceElevated,
    borderWidth: 1,
    borderColor: COLORS.border,
  },
  categoryText: {
    color: COLORS.textSecondary,
    fontSize: 12,
    fontWeight: '700',
  },
  scoreSection: {
    gap: 8,
  },
  scoreHeader: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'baseline',
  },
  scoreLabel: {
    color: COLORS.textMuted,
    fontSize: 13,
    fontWeight: '600',
  },
  scoreValue: {
    fontSize: 22,
    fontWeight: '800',
  },
  progressTrack: {
    height: 8,
    borderRadius: 999,
    backgroundColor: COLORS.inputBg,
    overflow: 'hidden',
    borderWidth: 1,
    borderColor: COLORS.border,
  },
  progressFill: {
    height: '100%',
    borderRadius: 999,
  },
  subCard: {
    backgroundColor: COLORS.surfaceElevated,
    borderRadius: 14,
    borderWidth: 1,
    borderColor: COLORS.border,
    padding: 13,
    gap: 8,
  },
  subHeader: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 7,
  },
  subTitle: {
    color: COLORS.textPrimary,
    fontSize: 13,
    fontWeight: '700',
  },
  extractedText: {
    color: COLORS.textSecondary,
    fontSize: 13,
    lineHeight: 19,
  },
  upiGrid: {
    gap: 5,
  },
  upiRow: {
    color: COLORS.textSecondary,
    fontSize: 13,
  },
  upiLabel: {
    color: COLORS.textPrimary,
    fontWeight: '700',
  },
  flagList: {
    gap: 7,
  },
  flagItem: {
    flexDirection: 'row',
    alignItems: 'flex-start',
    gap: 8,
  },
  flagDot: {
    width: 6,
    height: 6,
    borderRadius: 999,
    marginTop: 7,
  },
  flagText: {
    flex: 1,
    color: COLORS.textSecondary,
    fontSize: 13,
    lineHeight: 19,
  },
  telemetryList: {
    gap: 10,
  },
  telemetryBox: {
    backgroundColor: COLORS.inputBg,
    borderRadius: 10,
    borderWidth: 1,
    borderColor: COLORS.border,
    padding: 10,
    gap: 6,
  },
  telemetryDomain: {
    color: COLORS.textPrimary,
    fontSize: 13,
    fontWeight: '700',
  },
  telemetryUrl: {
    color: COLORS.textMuted,
    fontSize: 11,
    lineHeight: 16,
  },
  chipsRow: {
    flexDirection: 'row',
    flexWrap: 'wrap',
    gap: 6,
    marginTop: 2,
  },
  chip: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 4,
    paddingHorizontal: 8,
    paddingVertical: 4,
    borderRadius: 999,
    backgroundColor: COLORS.surfaceElevated,
    borderWidth: 1,
    borderColor: COLORS.border,
  },
  chipSafe: {
    backgroundColor: COLORS.safeBg,
    borderColor: COLORS.safeBorder,
  },
  chipWarn: {
    backgroundColor: COLORS.suspiciousBg,
    borderColor: COLORS.suspiciousBorder,
  },
  chipDanger: {
    backgroundColor: COLORS.highRiskBg,
    borderColor: COLORS.highRiskBorder,
  },
  chipText: {
    fontSize: 11,
    fontWeight: '700',
  },
  adviceCard: {
    backgroundColor: COLORS.accentGlow,
    borderRadius: 14,
    borderWidth: 1,
    borderColor: COLORS.borderStrong,
    padding: 13,
    gap: 8,
  },
  adviceHighRisk: {
    backgroundColor: COLORS.highRiskBg,
    borderColor: COLORS.highRiskBorder,
  },
  adviceText: {
    color: COLORS.textPrimary,
    fontSize: 13,
    lineHeight: 20,
  },
  helplineBadge: {
    backgroundColor: COLORS.inputBg,
    borderRadius: 10,
    borderWidth: 1,
    borderColor: COLORS.highRiskBorder,
    paddingHorizontal: 10,
    paddingVertical: 7,
  },
  helplineText: {
    color: COLORS.highRisk,
    fontSize: 12,
    fontWeight: '800',
  },
  reportBlock: {
    gap: 6,
  },
  reportButton: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'center',
    gap: 8,
    backgroundColor: COLORS.accent,
    borderRadius: 14,
    paddingVertical: 13,
    paddingHorizontal: 16,
    borderWidth: 1,
    borderColor: COLORS.borderStrong,
  },
  reportButtonDone: {
    backgroundColor: COLORS.safeBg,
    borderColor: COLORS.safeBorder,
  },
  reportButtonText: {
    color: COLORS.textPrimary,
    fontSize: 14,
    fontWeight: '700',
  },
  privacyNote: {
    color: COLORS.textMuted,
    fontSize: 11,
    textAlign: 'center',
  },
  reportError: {
    color: COLORS.highRisk,
    fontSize: 12,
    textAlign: 'center',
  },
  pressed: {
    opacity: 0.88,
  },
});
