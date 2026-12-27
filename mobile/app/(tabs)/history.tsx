import { Ionicons } from '@expo/vector-icons';
import { useEffect, useState } from 'react';
import { ActivityIndicator, FlatList, StyleSheet, Text, View } from 'react-native';

import { COLORS, getVerdictStyle } from '../../constants/theme';
import { useAuth } from '../../context/AuthContext';
import { type ScanRecord, type ScanType, subscribeUserScans } from '../../services/firestore';

function formatScanType(scanType: ScanType): {
  label: string;
  icon: 'chatbox-ellipses-outline' | 'image-outline' | 'qr-code-outline';
} {
  switch (scanType) {
    case 'qr':
      return { label: 'QR Shield', icon: 'qr-code-outline' };
    case 'scam_image':
      return { label: 'Screenshot', icon: 'image-outline' };
    default:
      return { label: 'Message Scan', icon: 'chatbox-ellipses-outline' };
  }
}

function formatDateTime(date: Date | null): string {
  if (!date) return 'Just now';
  return date.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export default function ScanHistoryScreen() {
  const { user } = useAuth();

  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  useEffect(() => {
    if (!user) {
      setScans([]);
      setLoading(false);
      return;
    }

    setLoading(true);
    setErrorMessage(null);

    const unsubscribe = subscribeUserScans(
      user.uid,
      (nextScans) => {
        setScans(nextScans);
        setLoading(false);
      },
      (err) => {
        setErrorMessage(err.message);
        setLoading(false);
      }
    );

    return unsubscribe;
  }, [user]);

  return (
    <View style={styles.screen}>
      <View style={styles.container}>
        <View style={styles.headerCard}>
          <View style={styles.iconBadge}>
            <Ionicons name="time" size={20} color={COLORS.accent} />
          </View>
          <View style={styles.headerCopy}>
            <Text style={styles.title}>Personal Scan History</Text>
            <Text style={styles.subtitle}>
              Private real-time log of your Scam Shield and QR Shield checks.
            </Text>
          </View>
        </View>

        {errorMessage && (
          <View style={styles.errorBanner}>
            <Ionicons name="alert-circle" size={17} color={COLORS.highRisk} />
            <Text style={styles.errorText}>{errorMessage}</Text>
          </View>
        )}

        {loading ? (
          <View style={styles.centerState}>
            <ActivityIndicator size="large" color={COLORS.accent} />
            <Text style={styles.stateText}>Loading your scan history...</Text>
          </View>
        ) : (
          <FlatList
            data={scans}
            keyExtractor={(item) => item.id}
            contentContainerStyle={styles.listContent}
            ListEmptyComponent={
              <View style={styles.emptyCard}>
                <Ionicons name="shield-outline" size={32} color={COLORS.textMuted} />
                <Text style={styles.emptyTitle}>No Scans Recorded Yet</Text>
                <Text style={styles.emptySubtitle}>
                  Analyze a message, screenshot, or QR code and it will sync automatically here.
                </Text>
              </View>
            }
            renderItem={({ item }) => {
              const verdictStyle = getVerdictStyle(item.verdict);
              const meta = formatScanType(item.scan_type);

              return (
                <View style={styles.scanCard}>
                  <View style={styles.topRow}>
                    <View style={styles.typePill}>
                      <Ionicons name={meta.icon} size={13} color={COLORS.cyan} />
                      <Text style={styles.typeText}>
                        {meta.label} • {item.category}
                      </Text>
                    </View>
                    <View
                      style={[
                        styles.verdictBadge,
                        { backgroundColor: verdictStyle.bg, borderColor: verdictStyle.border },
                      ]}
                    >
                      <Text style={[styles.verdictText, { color: verdictStyle.color }]}>
                        {item.verdict} ({item.risk_score})
                      </Text>
                    </View>
                  </View>

                  {Boolean(item.input_preview) && (
                    <Text style={styles.previewText} numberOfLines={3}>
                      {item.input_preview}
                    </Text>
                  )}

                  {item.red_flags.length > 0 && (
                    <View style={styles.flagsWrap}>
                      {item.red_flags.slice(0, 2).map((flag) => (
                        <Text key={flag} style={styles.flagLine} numberOfLines={1}>
                          • {flag}
                        </Text>
                      ))}
                    </View>
                  )}

                  <View style={styles.footerRow}>
                    <Text style={styles.channelTag}>{item.channel.toUpperCase()}</Text>
                    <Text style={styles.timestamp}>{formatDateTime(item.created_at)}</Text>
                  </View>
                </View>
              );
            }}
          />
        )}
      </View>
    </View>
  );
}

const styles = StyleSheet.create({
  screen: {
    flex: 1,
    backgroundColor: COLORS.background,
    paddingHorizontal: 16,
    paddingTop: 16,
  },
  container: {
    flex: 1,
    width: '100%',
    maxWidth: 680,
    alignSelf: 'center',
    gap: 12,
  },
  headerCard: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 12,
    backgroundColor: COLORS.surface,
    borderRadius: 20,
    borderWidth: 1,
    borderColor: COLORS.border,
    padding: 16,
  },
  iconBadge: {
    width: 42,
    height: 42,
    borderRadius: 12,
    backgroundColor: COLORS.accentGlow,
    borderWidth: 1,
    borderColor: COLORS.borderStrong,
    alignItems: 'center',
    justifyContent: 'center',
  },
  headerCopy: {
    flex: 1,
    gap: 2,
  },
  title: {
    color: COLORS.textPrimary,
    fontSize: 18,
    fontWeight: '800',
  },
  subtitle: {
    color: COLORS.textMuted,
    fontSize: 13,
  },
  errorBanner: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 8,
    padding: 12,
    borderRadius: 12,
    backgroundColor: COLORS.highRiskBg,
    borderWidth: 1,
    borderColor: COLORS.highRiskBorder,
  },
  errorText: {
    flex: 1,
    color: COLORS.highRisk,
    fontSize: 13,
  },
  centerState: {
    flex: 1,
    alignItems: 'center',
    justifyContent: 'center',
    gap: 12,
  },
  stateText: {
    color: COLORS.textMuted,
    fontSize: 14,
  },
  listContent: {
    paddingBottom: 32,
    gap: 12,
  },
  emptyCard: {
    backgroundColor: COLORS.surface,
    borderRadius: 18,
    borderWidth: 1,
    borderColor: COLORS.border,
    padding: 28,
    alignItems: 'center',
    gap: 8,
  },
  emptyTitle: {
    color: COLORS.textPrimary,
    fontSize: 16,
    fontWeight: '700',
  },
  emptySubtitle: {
    color: COLORS.textMuted,
    fontSize: 13,
    textAlign: 'center',
    lineHeight: 19,
  },
  scanCard: {
    backgroundColor: COLORS.surface,
    borderRadius: 18,
    borderWidth: 1,
    borderColor: COLORS.border,
    padding: 16,
    gap: 10,
  },
  topRow: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
    gap: 8,
    flexWrap: 'wrap',
  },
  typePill: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 5,
    paddingHorizontal: 10,
    paddingVertical: 4,
    borderRadius: 999,
    backgroundColor: COLORS.surfaceElevated,
    borderWidth: 1,
    borderColor: COLORS.border,
  },
  typeText: {
    color: COLORS.textSecondary,
    fontSize: 12,
    fontWeight: '700',
  },
  verdictBadge: {
    paddingHorizontal: 10,
    paddingVertical: 4,
    borderRadius: 999,
    borderWidth: 1,
  },
  verdictText: {
    fontSize: 12,
    fontWeight: '700',
  },
  previewText: {
    color: COLORS.textPrimary,
    fontSize: 14,
    lineHeight: 20,
  },
  flagsWrap: {
    gap: 3,
  },
  flagLine: {
    color: COLORS.textSecondary,
    fontSize: 12,
  },
  footerRow: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    marginTop: 2,
  },
  channelTag: {
    color: COLORS.accent,
    fontSize: 11,
    fontWeight: '700',
    letterSpacing: 0.4,
  },
  timestamp: {
    color: COLORS.textMuted,
    fontSize: 12,
  },
});
