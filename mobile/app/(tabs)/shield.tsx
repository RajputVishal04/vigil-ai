import { Ionicons } from '@expo/vector-icons';
import * as ImagePicker from 'expo-image-picker';
import { useState } from 'react';
import {
  ActivityIndicator,
  Image,
  Platform,
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
  TextInput,
  View,
} from 'react-native';

import { VerdictCard, type VerdictResult } from '../../components/VerdictCard';
import { COLORS } from '../../constants/theme';
import { useAuth } from '../../context/AuthContext';
import { analyzeScamImage, analyzeScamText } from '../../services/api';
import { saveScanToHistory } from '../../services/firestore';

type InputMode = 'text' | 'image';
type ChannelOption = 'whatsapp' | 'sms' | 'email';

const CHANNELS: { key: ChannelOption; label: string }[] = [
  { key: 'whatsapp', label: 'WhatsApp' },
  { key: 'sms', label: 'SMS' },
  { key: 'email', label: 'Email' },
];

interface PickedImage {
  uri: string;
  mimeType?: string;
  fileName?: string;
}

export default function ScamShieldScreen() {
  const { user } = useAuth();

  const [mode, setMode] = useState<InputMode>('text');
  const [channel, setChannel] = useState<ChannelOption>('whatsapp');
  const [messageText, setMessageText] = useState('');
  const [selectedImage, setSelectedImage] = useState<PickedImage | null>(null);

  const [loading, setLoading] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [syncWarning, setSyncWarning] = useState<string | null>(null);
  const [verdictResult, setVerdictResult] = useState<VerdictResult | null>(null);

  const persistScan = async (
    scanType: 'scam_text' | 'scam_image',
    scanChannel: string,
    preview: string,
    data: Awaited<ReturnType<typeof analyzeScamText>>
  ) => {
    if (!user) return;
    try {
      await saveScanToHistory({
        uid: user.uid,
        scanType,
        channel: scanChannel,
        category: data.scam_category,
        inputPreview: preview,
        riskScore: data.risk_score,
        verdict: data.verdict,
        redFlags: data.red_flags,
        actionAdvice: data.action_advice,
      });
    } catch {
      setSyncWarning('Analysis succeeded, but saving to Firestore Scan History failed.');
    }
  };

  const handleAnalyzeText = async () => {
    const trimmed = messageText.trim();
    if (!trimmed) {
      setErrorMessage('Paste a suspicious message or link to inspect.');
      return;
    }

    setLoading(true);
    setErrorMessage(null);
    setSyncWarning(null);
    try {
      const response = await analyzeScamText(trimmed, channel);
      setVerdictResult({
        kind: 'scam',
        data: response,
        reportKey: `scam-text-${Date.now()}`,
      });
      await persistScan('scam_text', channel, response.extracted_text || trimmed, response);
    } catch (error) {
      setErrorMessage(error instanceof Error ? error.message : 'Failed to analyze message.');
    } finally {
      setLoading(false);
    }
  };

  const handlePickImage = async () => {
    setErrorMessage(null);
    if (Platform.OS !== 'web') {
      const permission = await ImagePicker.requestMediaLibraryPermissionsAsync();
      if (!permission.granted) {
        setErrorMessage('Media library permission is required to upload a screenshot.');
        return;
      }
    }

    const picked = await ImagePicker.launchImageLibraryAsync({
      mediaTypes: ['images'],
      quality: 0.85,
      allowsEditing: false,
    });

    if (picked.canceled || !picked.assets[0]) {
      return;
    }

    const asset = picked.assets[0];
    setSelectedImage({
      uri: asset.uri,
      mimeType: asset.mimeType ?? undefined,
      fileName: asset.fileName ?? undefined,
    });
    setVerdictResult(null);
  };

  const handleAnalyzeImage = async () => {
    if (!selectedImage) {
      setErrorMessage('Select a screenshot image first.');
      return;
    }

    setLoading(true);
    setErrorMessage(null);
    setSyncWarning(null);
    try {
      const response = await analyzeScamImage(
        selectedImage.uri,
        selectedImage.mimeType,
        selectedImage.fileName,
        channel
      );
      setVerdictResult({
        kind: 'scam',
        data: response,
        reportKey: `scam-img-${Date.now()}`,
      });
      await persistScan(
        'scam_image',
        channel,
        response.extracted_text || selectedImage.fileName || 'Uploaded screenshot',
        response
      );
    } catch (error) {
      setErrorMessage(error instanceof Error ? error.message : 'Failed to analyze screenshot.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <ScrollView
      style={styles.screen}
      contentContainerStyle={styles.content}
      keyboardShouldPersistTaps="handled"
    >
      <View style={styles.container}>
        <View style={styles.glassCard}>
          <View style={styles.headerRow}>
            <View style={styles.iconBadge}>
              <Ionicons name="shield-checkmark" size={20} color={COLORS.accent} />
            </View>
            <View style={styles.headerCopy}>
              <Text style={styles.title}>Multimodal Scam Shield</Text>
              <Text style={styles.subtitle}>
                Detect social engineering, fake KYC alerts, and malicious links.
              </Text>
            </View>
          </View>

          <View style={styles.segmentedControl}>
            <Pressable
              style={[styles.segment, mode === 'text' && styles.segmentActive]}
              onPress={() => {
                setMode('text');
                setErrorMessage(null);
              }}
            >
              <Ionicons
                name="chatbox-ellipses-outline"
                size={16}
                color={mode === 'text' ? COLORS.textPrimary : COLORS.textMuted}
              />
              <Text style={[styles.segmentText, mode === 'text' && styles.segmentTextActive]}>
                Paste Message
              </Text>
            </Pressable>
            <Pressable
              style={[styles.segment, mode === 'image' && styles.segmentActive]}
              onPress={() => {
                setMode('image');
                setErrorMessage(null);
              }}
            >
              <Ionicons
                name="image-outline"
                size={16}
                color={mode === 'image' ? COLORS.textPrimary : COLORS.textMuted}
              />
              <Text style={[styles.segmentText, mode === 'image' && styles.segmentTextActive]}>
                Upload Screenshot
              </Text>
            </Pressable>
          </View>

          <View style={styles.channelRow}>
            <Text style={styles.fieldLabel}>Channel</Text>
            <View style={styles.channelChips}>
              {CHANNELS.map((item) => {
                const active = channel === item.key;
                return (
                  <Pressable
                    key={item.key}
                    style={[styles.channelChip, active && styles.channelChipActive]}
                    onPress={() => setChannel(item.key)}
                  >
                    <Text
                      style={[styles.channelChipText, active && styles.channelChipTextActive]}
                    >
                      {item.label}
                    </Text>
                  </Pressable>
                );
              })}
            </View>
          </View>

          {mode === 'image' && channel === 'email' ? (
            <View style={styles.emailTipRow}>
              <Ionicons
                name="information-circle-outline"
                size={16}
                color={COLORS.cyan}
                style={styles.emailTipIcon}
              />
              <Text style={styles.emailTipText}>
                Tip: For emails, include the sender address, subject line, and any warning banners
                for accurate detection.
              </Text>
            </View>
          ) : null}

          {mode === 'text' ? (
            <View style={styles.inputSection}>
              <TextInput
                style={styles.textArea}
                value={messageText}
                onChangeText={setMessageText}
                placeholder="Paste suspicious WhatsApp, SMS, or email content here..."
                placeholderTextColor={COLORS.textMuted}
                multiline
                numberOfLines={5}
                textAlignVertical="top"
                editable={!loading}
              />
              <Pressable
                style={({ pressed }) => [
                  styles.primaryButton,
                  loading && styles.disabled,
                  pressed && !loading && styles.pressed,
                ]}
                onPress={handleAnalyzeText}
                disabled={loading}
              >
                {loading ? (
                  <ActivityIndicator color={COLORS.textPrimary} />
                ) : (
                  <>
                    <Ionicons name="scan" size={18} color={COLORS.textPrimary} />
                    <Text style={styles.primaryButtonText}>Analyze Message</Text>
                  </>
                )}
              </Pressable>
            </View>
          ) : (
            <View style={styles.inputSection}>
              <Pressable
                style={({ pressed }) => [styles.uploadBox, pressed && styles.pressed]}
                onPress={handlePickImage}
                disabled={loading}
              >
                {selectedImage ? (
                  <Image
                    source={{ uri: selectedImage.uri }}
                    style={styles.previewImage}
                    resizeMode="contain"
                  />
                ) : (
                  <View style={styles.uploadPlaceholder}>
                    <Ionicons name="cloud-upload-outline" size={32} color={COLORS.accent} />
                    <Text style={styles.uploadTitle}>Tap to select screenshot</Text>
                    <Text style={styles.uploadHint}>PNG, JPEG, or WebP up to 5 MB</Text>
                  </View>
                )}
              </Pressable>

              <View style={styles.imageActions}>
                <Pressable
                  style={({ pressed }) => [styles.secondaryButton, pressed && styles.pressed]}
                  onPress={handlePickImage}
                  disabled={loading}
                >
                  <Ionicons name="images-outline" size={16} color={COLORS.textSecondary} />
                  <Text style={styles.secondaryButtonText}>
                    {selectedImage ? 'Change Image' : 'Pick Image'}
                  </Text>
                </Pressable>

                <Pressable
                  style={({ pressed }) => [
                    styles.primaryButton,
                    styles.flexButton,
                    (!selectedImage || loading) && styles.disabled,
                    pressed && selectedImage && !loading && styles.pressed,
                  ]}
                  onPress={handleAnalyzeImage}
                  disabled={!selectedImage || loading}
                >
                  {loading ? (
                    <ActivityIndicator color={COLORS.textPrimary} />
                  ) : (
                    <>
                      <Ionicons name="sparkles-outline" size={18} color={COLORS.textPrimary} />
                      <Text style={styles.primaryButtonText}>Scan Screenshot</Text>
                    </>
                  )}
                </Pressable>
              </View>
            </View>
          )}

          {loading && (
            <View style={styles.loadingRow}>
              <ActivityIndicator size="small" color={COLORS.accent} />
              <Text style={styles.loadingText}>
                Analyzing content (first request may take ~30s while server wakes up)...
              </Text>
            </View>
          )}

          {errorMessage && (
            <View style={styles.errorBanner}>
              <Ionicons name="alert-circle" size={17} color={COLORS.highRisk} />
              <Text style={styles.errorText}>{errorMessage}</Text>
            </View>
          )}

          {syncWarning && (
            <View style={styles.warnBanner}>
              <Ionicons name="cloud-offline-outline" size={17} color={COLORS.suspicious} />
              <Text style={styles.warnText}>{syncWarning}</Text>
            </View>
          )}
        </View>

        {verdictResult && <VerdictCard result={verdictResult} />}
      </View>
    </ScrollView>
  );
}

const styles = StyleSheet.create({
  screen: {
    flex: 1,
    backgroundColor: COLORS.background,
  },
  content: {
    padding: 16,
    paddingBottom: 36,
  },
  container: {
    width: '100%',
    maxWidth: 680,
    alignSelf: 'center',
    gap: 16,
  },
  glassCard: {
    backgroundColor: COLORS.surface,
    borderRadius: 20,
    borderWidth: 1,
    borderColor: COLORS.border,
    padding: 18,
    gap: 16,
  },
  headerRow: {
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
  segmentedControl: {
    flexDirection: 'row',
    backgroundColor: COLORS.inputBg,
    borderRadius: 12,
    padding: 4,
    borderWidth: 1,
    borderColor: COLORS.border,
    gap: 4,
  },
  segment: {
    flex: 1,
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'center',
    gap: 6,
    paddingVertical: 10,
    borderRadius: 9,
  },
  segmentActive: {
    backgroundColor: COLORS.accentGlow,
    borderWidth: 1,
    borderColor: COLORS.borderStrong,
  },
  segmentText: {
    color: COLORS.textMuted,
    fontSize: 13,
    fontWeight: '600',
  },
  segmentTextActive: {
    color: COLORS.textPrimary,
  },
  channelRow: {
    gap: 8,
  },
  fieldLabel: {
    color: COLORS.textSecondary,
    fontSize: 12,
    fontWeight: '700',
    textTransform: 'uppercase',
    letterSpacing: 0.4,
  },
  channelChips: {
    flexDirection: 'row',
    gap: 8,
    flexWrap: 'wrap',
  },
  channelChip: {
    paddingHorizontal: 14,
    paddingVertical: 7,
    borderRadius: 999,
    backgroundColor: COLORS.inputBg,
    borderWidth: 1,
    borderColor: COLORS.border,
  },
  channelChipActive: {
    backgroundColor: COLORS.accentGlow,
    borderColor: COLORS.borderStrong,
  },
  channelChipText: {
    color: COLORS.textMuted,
    fontSize: 13,
    fontWeight: '600',
  },
  channelChipTextActive: {
    color: COLORS.textPrimary,
  },
  emailTipRow: {
    width: '100%',
    flexDirection: 'row',
    alignItems: 'flex-start',
    gap: 8,
    paddingHorizontal: 12,
    paddingVertical: 10,
    borderRadius: 12,
    backgroundColor: COLORS.surfaceElevated,
    borderWidth: 1,
    borderColor: COLORS.border,
  },
  emailTipIcon: {
    marginTop: 1,
  },
  emailTipText: {
    flex: 1,
    color: COLORS.textMuted,
    fontSize: 12,
    lineHeight: 17,
  },
  inputSection: {
    gap: 12,
  },
  textArea: {
    minHeight: 120,
    backgroundColor: COLORS.inputBg,
    borderWidth: 1,
    borderColor: COLORS.border,
    borderRadius: 14,
    padding: 14,
    color: COLORS.textPrimary,
    fontSize: 14,
    lineHeight: 20,
  },
  uploadBox: {
    minHeight: 180,
    borderRadius: 16,
    borderWidth: 1,
    borderStyle: 'dashed',
    borderColor: COLORS.borderStrong,
    backgroundColor: COLORS.inputBg,
    overflow: 'hidden',
    alignItems: 'center',
    justifyContent: 'center',
    padding: 12,
  },
  uploadPlaceholder: {
    alignItems: 'center',
    gap: 6,
  },
  uploadTitle: {
    color: COLORS.textPrimary,
    fontSize: 14,
    fontWeight: '700',
  },
  uploadHint: {
    color: COLORS.textMuted,
    fontSize: 12,
  },
  previewImage: {
    width: '100%',
    height: 210,
    borderRadius: 10,
  },
  imageActions: {
    flexDirection: 'row',
    gap: 10,
  },
  secondaryButton: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'center',
    gap: 6,
    paddingHorizontal: 14,
    paddingVertical: 13,
    borderRadius: 14,
    backgroundColor: COLORS.surfaceElevated,
    borderWidth: 1,
    borderColor: COLORS.border,
  },
  secondaryButtonText: {
    color: COLORS.textSecondary,
    fontSize: 13,
    fontWeight: '700',
  },
  primaryButton: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'center',
    gap: 8,
    backgroundColor: COLORS.accent,
    borderRadius: 14,
    paddingVertical: 14,
    paddingHorizontal: 16,
    borderWidth: 1,
    borderColor: COLORS.borderStrong,
  },
  flexButton: {
    flex: 1,
  },
  primaryButtonText: {
    color: COLORS.textPrimary,
    fontSize: 14,
    fontWeight: '700',
  },
  loadingRow: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 10,
  },
  loadingText: {
    flex: 1,
    color: COLORS.textSecondary,
    fontSize: 12,
    lineHeight: 17,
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
  warnBanner: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 8,
    padding: 11,
    borderRadius: 12,
    backgroundColor: COLORS.suspiciousBg,
    borderWidth: 1,
    borderColor: COLORS.suspiciousBorder,
  },
  warnText: {
    flex: 1,
    color: COLORS.suspicious,
    fontSize: 12,
  },
  disabled: {
    opacity: 0.55,
  },
  pressed: {
    opacity: 0.88,
  },
});
