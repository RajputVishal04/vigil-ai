import { Ionicons } from '@expo/vector-icons';
import { useEffect, useMemo, useState } from 'react';
import {
  ActivityIndicator,
  FlatList,
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
  View,
} from 'react-native';

import { COLORS, getVerdictStyle, scoreToVerdict } from '../../constants/theme';
import { useAuth } from '../../context/AuthContext';
import {
  type ThreatRadarAlert,
  subscribeThreatRadar,
  upvoteThreatAlert,
} from '../../services/firestore';
import { storage } from '../../services/storage';

const CATEGORY_FILTERS = ['All', 'UPI Fraud', 'Delivery Scam', 'Job Offer', 'Phishing'] as const;
const UPVOTED_STORAGE_KEY = 'vigilai_upvoted_alerts';

function formatRelativeTime(date: Date | null): string {
  if (!date) return 'Just now';
  const diffSec = Math.max(0, Math.floor((Date.now() - date.getTime()) / 1000));
  if (diffSec < 60) return 'Just now';
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  return `${Math.floor(diffHr / 24)}d ago`;
}

export default function ThreatRadarScreen() {
  const { user } = useAuth();

  const [alerts, setAlerts] = useState<ThreatRadarAlert[]>([]);
  const [selectedCategory, setSelectedCategory] = useState<string>('All');
  const [loading, setLoading] = useState(true);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [upvotedIds, setUpvotedIds] = useState<Record<string, boolean>>({});
  const [upvotingId, setUpvotingId] = useState<string | null>(null);

  useEffect(() => {
    void storage
      .getItem(UPVOTED_STORAGE_KEY)
      .then((raw) => {
        if (!raw) return;
        const parsed = JSON.parse(raw) as unknown;
        if (parsed && typeof parsed === 'object') {
          setUpvotedIds(parsed as Record<string, boolean>);
        }
      })
      .catch(() => undefined);
  }, []);

  useEffect(() => {
    if (!user) return;
    setLoading(true);
    setErrorMessage(null);

    const unsubscribe = subscribeThreatRadar(
      (nextAlerts) => {
        setAlerts(nextAlerts);
        setLoading(false);
      },
      (err) => {
        setErrorMessage(err.message);
        setLoading(false);
      }
    );

    return unsubscribe;
  }, [user]);

  const filteredAlerts = useMemo(() => {
    if (selectedCategory === 'All') {
      return alerts;
    }
    const target = selectedCategory.toLowerCase();
    return alerts.filter((alert) => alert.category.toLowerCase() === target);
  }, [alerts, selectedCategory]);

  const handleUpvote = async (alertId: string) => {
    if (upvotedIds[alertId] || upvotingId === alertId) return;

    setUpvotingId(alertId);
    setErrorMessage(null);
    try {
      await upvoteThreatAlert(alertId);
      const next = { ...upvotedIds, [alertId]: true };
      setUpvotedIds(next);
      await storage.setItem(UPVOTED_STORAGE_KEY, JSON.stringify(next)).catch(() => undefined);
    } catch (error) {
      setErrorMessage(error instanceof Error ? error.message : 'Unable to upvote alert.');
    } finally {
      setUpvotingId(null);
    }
  };

  return (
    <View style={styles.screen}>
      <View style={styles.container}>
        <View style={styles.heroCard}>
          <View style={styles.heroHeader}>
            <View style={styles.iconBadge}>
              <Ionicons name="pulse" size={20} color={COLORS.accent} />
            </View>
            <View style={styles.heroText}>
              <Text style={styles.heroTitle}>Community Threat Radar</Text>
              <Text style={styles.heroSubtitle}>
                Live anonymized scam alerts reported by VigilAI users.
              </Text>
            </View>
          </View>

          <ScrollView
            horizontal
            showsHorizontalScrollIndicator={false}
            contentContainerStyle={styles.filterRow}
          >
            {CATEGORY_FILTERS.map((category) => {
              const active = selectedCategory === category;
              return (
                <Pressable
                  key={category}
                  style={[styles.filterChip, active && styles.filterChipActive]}
                  onPress={() => setSelectedCategory(category)}
                >
                  <Text style={[styles.filterText, active && styles.filterTextActive]}>
                    {category}
                  </Text>
                </Pressable>
              );
            })}
          </ScrollView>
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
            <Text style={styles.stateText}>Connecting to live Threat Radar...</Text>
          </View>
        ) : (
          <FlatList
            data={filteredAlerts}
            keyExtractor={(item) => item.id}
            contentContainerStyle={styles.listContent}
            ListEmptyComponent={
              <View style={styles.emptyCard}>
                <Ionicons name="radio-outline" size={32} color={COLORS.textMuted} />
                <Text style={styles.emptyTitle}>No Alerts Yet</Text>
                <Text style={styles.emptySubtitle}>
                  {selectedCategory === 'All'
                    ? 'Suspicious or High Risk scans reported anonymously will appear here in real time.'
                    : `No ${selectedCategory} alerts reported yet.`}
                </Text>
              </View>
            }
            renderItem={({ item }) => {
              const verdict = scoreToVerdict(item.risk_score);
              const verdictStyle = getVerdictStyle(verdict);
              const alreadyUpvoted = Boolean(upvotedIds[item.id]);
              const isBusy = upvotingId === item.id;

              return (
                <View style={styles.alertCard}>
                  <View style={styles.alertTopRow}>
                    <View style={styles.categoryBadge}>
                      <Text style={styles.categoryBadgeText}>{item.category}</Text>
                    </View>
                    <View
                      style={[
                        styles.riskBadge,
                        { backgroundColor: verdictStyle.bg, borderColor: verdictStyle.border },
                      ]}
                    >
                      <Text style={[styles.riskBadgeText, { color: verdictStyle.color }]}>
                        {verdict} • {item.risk_score}
                      </Text>
                    </View>
                  </View>

                  <Text style={styles.summary}>{item.summary}</Text>

                  {item.red_flags.length > 0 && (
                    <View style={styles.flagsRow}>
                      {item.red_flags.slice(0, 3).map((flag) => (
                        <View key={flag} style={styles.flagChip}>
                          <Text style={styles.flagChipText} numberOfLines={1}>
                            {flag}
                          </Text>
                        </View>
                      ))}
                    </View>
                  )}

                  <View style={styles.alertFooter}>
                    <Text style={styles.timestamp}>{formatRelativeTime(item.created_at)}</Text>

                    <Pressable
                      style={({ pressed }) => [
                        styles.upvoteButton,
                        alreadyUpvoted && styles.upvoteButtonActive,
                        pressed && !alreadyUpvoted && !isBusy && styles.pressed,
                      ]}
                      onPress={() => {
                        void handleUpvote(item.id);
                      }}
                      disabled={alreadyUpvoted || isBusy}
                    >
                      {isBusy ? (
                        <ActivityIndicator size="small" color={COLORS.textPrimary} />
                      ) : (
                        <>
                          <Ionicons
                            name={alreadyUpvoted ? 'checkmark-circle' : 'hand-left-outline'}
                            size={15}
                            color={alreadyUpvoted ? COLORS.safe : COLORS.textPrimary}
                          />
                          <Text
                            style={[
                              styles.upvoteText,
                              alreadyUpvoted && { color: COLORS.safe },
                            ]}
                          >
                            {alreadyUpvoted ? 'Received Too' : 'I received this too'} (
                            {item.report_count})
                          </Text>
                        </>
                      )}
                    </Pressable>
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
  heroCard: {
    backgroundColor: COLORS.surface,
    borderRadius: 20,
    borderWidth: 1,
    borderColor: COLORS.border,
    padding: 16,
    gap: 14,
  },
  heroHeader: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 12,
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
  heroText: {
    flex: 1,
    gap: 2,
  },
  heroTitle: {
    color: COLORS.textPrimary,
    fontSize: 18,
    fontWeight: '800',
  },
  heroSubtitle: {
    color: COLORS.textMuted,
    fontSize: 13,
  },
  filterRow: {
    flexDirection: 'row',
    gap: 8,
  },
  filterChip: {
    paddingHorizontal: 13,
    paddingVertical: 7,
    borderRadius: 999,
    backgroundColor: COLORS.inputBg,
    borderWidth: 1,
    borderColor: COLORS.border,
  },
  filterChipActive: {
    backgroundColor: COLORS.accentGlow,
    borderColor: COLORS.borderStrong,
  },
  filterText: {
    color: COLORS.textMuted,
    fontSize: 13,
    fontWeight: '600',
  },
  filterTextActive: {
    color: COLORS.textPrimary,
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
  alertCard: {
    backgroundColor: COLORS.surface,
    borderRadius: 18,
    borderWidth: 1,
    borderColor: COLORS.border,
    padding: 16,
    gap: 11,
  },
  alertTopRow: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
    gap: 8,
    flexWrap: 'wrap',
  },
  categoryBadge: {
    paddingHorizontal: 10,
    paddingVertical: 4,
    borderRadius: 999,
    backgroundColor: COLORS.surfaceElevated,
    borderWidth: 1,
    borderColor: COLORS.border,
  },
  categoryBadgeText: {
    color: COLORS.cyan,
    fontSize: 12,
    fontWeight: '700',
  },
  riskBadge: {
    paddingHorizontal: 10,
    paddingVertical: 4,
    borderRadius: 999,
    borderWidth: 1,
  },
  riskBadgeText: {
    fontSize: 12,
    fontWeight: '700',
  },
  summary: {
    color: COLORS.textPrimary,
    fontSize: 14,
    lineHeight: 20,
  },
  flagsRow: {
    flexDirection: 'row',
    flexWrap: 'wrap',
    gap: 6,
  },
  flagChip: {
    maxWidth: '100%',
    paddingHorizontal: 8,
    paddingVertical: 4,
    borderRadius: 8,
    backgroundColor: COLORS.inputBg,
    borderWidth: 1,
    borderColor: COLORS.border,
  },
  flagChipText: {
    color: COLORS.textSecondary,
    fontSize: 11,
  },
  alertFooter: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
    gap: 10,
    marginTop: 2,
    flexWrap: 'wrap',
  },
  timestamp: {
    color: COLORS.textMuted,
    fontSize: 12,
  },
  upvoteButton: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 6,
    paddingHorizontal: 12,
    paddingVertical: 8,
    borderRadius: 10,
    backgroundColor: COLORS.accentGlow,
    borderWidth: 1,
    borderColor: COLORS.borderStrong,
  },
  upvoteButtonActive: {
    backgroundColor: COLORS.safeBg,
    borderColor: COLORS.safeBorder,
  },
  upvoteText: {
    color: COLORS.textPrimary,
    fontSize: 12,
    fontWeight: '700',
  },
  pressed: {
    opacity: 0.85,
  },
});
