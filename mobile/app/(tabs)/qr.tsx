import { Ionicons } from '@expo/vector-icons';
import { type BarcodeScanningResult, CameraView, useCameraPermissions } from 'expo-camera';
import * as ImagePicker from 'expo-image-picker';
import jsQR from 'jsqr';
import { useRef, useState } from 'react';
import {
  ActivityIndicator,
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
import { analyzeQR } from '../../services/api';
import { saveScanToHistory } from '../../services/firestore';

const SAMPLE_PAYLOADS: { label: string; payload: string }[] = [
  {
    label: 'Phishing UPI KYC',
    payload:
      'upi://pay?pa=9876543210@okicici&pn=HDFC%20KYC%20Desk&am=15000&tn=Urgent%20KYC%20verify%20to%20claim%20refund',
  },
  {
    label: 'Shortened Link',
    payload: 'https://bit.ly/3fakekyc',
  },
  {
    label: 'Safe Merchant UPI',
    payload: 'upi://pay?pa=raju.tea@okicici&pn=Raju%20Tea%20Stall&am=25&tn=Masala%20Chai',
  },
];

function qrCategoryFromType(payloadType: 'upi' | 'url' | 'text'): string {
  switch (payloadType) {
    case 'upi':
      return 'UPI Fraud';
    case 'url':
      return 'Phishing';
    default:
      return 'QR Text';
  }
}

async function decodeQrFromWebImageUri(imageUri: string): Promise<string> {
  if (typeof document === 'undefined' || typeof window === 'undefined') {
    throw new Error('Canvas QR decoding is only supported in web browsers.');
  }

  const img = await new Promise<HTMLImageElement>((resolve, reject) => {
    const element = new window.Image();
    element.crossOrigin = 'anonymous';
    element.onload = () => resolve(element);
    element.onerror = () => reject(new Error('Failed to load selected QR image.'));
    element.src = imageUri;
  });

  const width = img.naturalWidth || img.width;
  const height = img.naturalHeight || img.height;
  if (!width || !height) {
    throw new Error('Selected image has invalid dimensions.');
  }

  const canvas = document.createElement('canvas');
  canvas.width = width;
  canvas.height = height;

  const ctx = canvas.getContext('2d', { willReadFrequently: true });
  if (!ctx) {
    throw new Error('Unable to initialize canvas 2D context for QR decoding.');
  }

  // Paint a white backing so transparent PNG QR codes keep dark-on-light contrast
  ctx.fillStyle = '#ffffff';
  ctx.fillRect(0, 0, width, height);
  ctx.drawImage(img, 0, 0, width, height);

  const imageData = ctx.getImageData(0, 0, width, height);
  const decoded = jsQR(imageData.data, imageData.width, imageData.height, {
    inversionAttempts: 'attemptBoth',
  });

  if (!decoded || !decoded.data.trim()) {
    throw new Error('No QR code could be detected in the selected image.');
  }

  return decoded.data;
}

export default function QrShieldScreen() {
  const { user } = useAuth();
  const isWeb = Platform.OS === 'web';
  const [permission, requestPermission] = useCameraPermissions();

  const scanLockRef = useRef(false);
  const [useManualOnNative, setUseManualOnNative] = useState(false);
  const [scannerPaused, setScannerPaused] = useState(false);
  const [manualPayload, setManualPayload] = useState('');
  const [capturedPayload, setCapturedPayload] = useState<string | null>(null);

  const [loading, setLoading] = useState(false);
  const [decodingImage, setDecodingImage] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [syncWarning, setSyncWarning] = useState<string | null>(null);
  const [verdictResult, setVerdictResult] = useState<VerdictResult | null>(null);

  const inspectPayload = async (rawPayload: string) => {
    const trimmed = rawPayload.trim();
    if (!trimmed) {
      setErrorMessage('Enter or scan a QR payload first.');
      return;
    }

    setCapturedPayload(trimmed);
    setLoading(true);
    setErrorMessage(null);
    setSyncWarning(null);

    try {
      const response = await analyzeQR(trimmed);
      setVerdictResult({
        kind: 'qr',
        data: response,
        rawPayload: trimmed,
        reportKey: `qr-${Date.now()}`,
      });

      if (user) {
        try {
          await saveScanToHistory({
            uid: user.uid,
            scanType: 'qr',
            channel: 'qr',
            category: qrCategoryFromType(response.payload_type),
            inputPreview: trimmed,
            riskScore: response.risk_score,
            verdict: response.verdict,
            redFlags: response.red_flags,
            actionAdvice: response.action_advice,
          });
        } catch {
          setSyncWarning('QR analyzed, but saving to Firestore Scan History failed.');
        }
      }
    } catch (error) {
      setErrorMessage(error instanceof Error ? error.message : 'Failed to inspect QR payload.');
    } finally {
      setLoading(false);
    }
  };

  const handleBarcodeScanned = (event: BarcodeScanningResult) => {
    if (scanLockRef.current || !event.data) {
      return;
    }
    scanLockRef.current = true;
    setScannerPaused(true);
    // Capture payload strictly as text without ever opening URLs or UPI intents
    void inspectPayload(event.data);
  };

  const handleResetScanner = () => {
    scanLockRef.current = false;
    setScannerPaused(false);
    setVerdictResult(null);
    setCapturedPayload(null);
    setErrorMessage(null);
    setSyncWarning(null);
  };

  const handleUploadQrImage = async () => {
    if (!isWeb || loading || decodingImage) return;

    setErrorMessage(null);
    setSyncWarning(null);
    setDecodingImage(true);

    try {
      const picked = await ImagePicker.launchImageLibraryAsync({
        mediaTypes: ['images'],
        quality: 1,
        allowsEditing: false,
      });

      if (picked.canceled || !picked.assets[0]) {
        return;
      }

      const decodedPayload = await decodeQrFromWebImageUri(picked.assets[0].uri);
      setManualPayload(decodedPayload);
      await inspectPayload(decodedPayload);
    } catch (error) {
      setErrorMessage(
        error instanceof Error ? error.message : 'Unable to decode QR image.'
      );
    } finally {
      setDecodingImage(false);
    }
  };

  const showManualInput = isWeb || useManualOnNative;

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
              <Ionicons name="qr-code" size={20} color={COLORS.cyan} />
            </View>
            <View style={styles.headerCopy}>
              <Text style={styles.title}>QR &amp; UPI Shield</Text>
              <Text style={styles.subtitle}>
                Safely inspect QR payloads and UPI intents without opening links on your device.
              </Text>
            </View>
            {isWeb ? (
              <Pressable
                style={({ pressed }) => [
                  styles.uploadHeaderButton,
                  (loading || decodingImage) && styles.disabled,
                  pressed && !loading && !decodingImage && styles.pressed,
                ]}
                onPress={() => {
                  void handleUploadQrImage();
                }}
                disabled={loading || decodingImage}
              >
                {decodingImage ? (
                  <ActivityIndicator size="small" color={COLORS.cyan} />
                ) : (
                  <Ionicons name="image-outline" size={14} color={COLORS.cyan} />
                )}
                <Text style={styles.uploadHeaderText}>
                  {decodingImage ? 'Decoding...' : 'Upload QR Image'}
                </Text>
              </Pressable>
            ) : (
              <Pressable
                style={styles.modeChip}
                onPress={() => setUseManualOnNative((prev) => !prev)}
              >
                <Text style={styles.modeChipText}>
                  {useManualOnNative ? 'Camera' : 'Paste'}
                </Text>
              </Pressable>
            )}
          </View>

          {!showManualInput ? (
            <View style={styles.cameraSection}>
              {!permission ? (
                <View style={styles.permissionBox}>
                  <ActivityIndicator color={COLORS.accent} />
                  <Text style={styles.permissionText}>Checking camera permissions...</Text>
                </View>
              ) : !permission.granted ? (
                <View style={styles.permissionBox}>
                  <Ionicons name="camera-outline" size={32} color={COLORS.accent} />
                  <Text style={styles.permissionTitle}>Camera Access Required</Text>
                  <Text style={styles.permissionText}>
                    Grant camera permission to decode QR codes safely before opening links.
                  </Text>
                  <Pressable
                    style={({ pressed }) => [styles.primaryButton, pressed && styles.pressed]}
                    onPress={() => {
                      void requestPermission();
                    }}
                  >
                    <Text style={styles.primaryButtonText}>Allow Camera</Text>
                  </Pressable>
                </View>
              ) : (
                <View style={styles.cameraFrame}>
                  <CameraView
                    style={styles.camera}
                    facing="back"
                    barcodeScannerSettings={{ barcodeTypes: ['qr'] }}
                    onBarcodeScanned={scannerPaused ? undefined : handleBarcodeScanned}
                  />
                  <View style={styles.reticleOverlay} pointerEvents="none">
                    <View style={styles.reticle} />
                    <Text style={styles.reticleHint}>
                      {scannerPaused ? 'Payload captured safely' : 'Align QR code inside frame'}
                    </Text>
                  </View>
                </View>
              )}

              {scannerPaused && (
                <Pressable
                  style={({ pressed }) => [styles.secondaryButton, pressed && styles.pressed]}
                  onPress={handleResetScanner}
                >
                  <Ionicons name="refresh" size={16} color={COLORS.textPrimary} />
                  <Text style={styles.secondaryButtonText}>Scan Another QR Code</Text>
                </Pressable>
              )}
            </View>
          ) : (
            <View style={styles.manualSection}>
              <TextInput
                style={styles.input}
                value={manualPayload}
                onChangeText={setManualPayload}
                placeholder="Paste a QR payload (upi://pay?..., https://..., or raw text)"
                placeholderTextColor={COLORS.textMuted}
                multiline
                numberOfLines={3}
                textAlignVertical="top"
                autoCapitalize="none"
                editable={!loading && !decodingImage}
              />

              <View style={styles.samplesBlock}>
                <Text style={styles.samplesLabel}>Quick Test Payloads</Text>
                <View style={styles.sampleRow}>
                  {SAMPLE_PAYLOADS.map((sample) => (
                    <Pressable
                      key={sample.label}
                      style={({ pressed }) => [styles.sampleChip, pressed && styles.pressed]}
                      onPress={() => setManualPayload(sample.payload)}
                    >
                      <Text style={styles.sampleChipText}>{sample.label}</Text>
                    </Pressable>
                  ))}
                </View>
              </View>

              <Pressable
                style={({ pressed }) => [
                  styles.primaryButton,
                  (loading || decodingImage) && styles.disabled,
                  pressed && !loading && !decodingImage && styles.pressed,
                ]}
                onPress={() => {
                  void inspectPayload(manualPayload);
                }}
                disabled={loading || decodingImage}
              >
                {loading ? (
                  <ActivityIndicator color={COLORS.textPrimary} />
                ) : (
                  <>
                    <Ionicons name="shield-half-outline" size={18} color={COLORS.textPrimary} />
                    <Text style={styles.primaryButtonText}>Inspect QR Payload</Text>
                  </>
                )}
              </Pressable>
            </View>
          )}

          {capturedPayload && (
            <View style={styles.capturedBox}>
              <Text style={styles.capturedLabel}>Captured Raw Payload (Read-Only)</Text>
              <Text style={styles.capturedValue} selectable>
                {capturedPayload}
              </Text>
            </View>
          )}

          {loading && (
            <View style={styles.loadingRow}>
              <ActivityIndicator size="small" color={COLORS.accent} />
              <Text style={styles.loadingText}>
                Tracing redirects, domain age, and UPI metadata (server wake-up may take ~30s)...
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
    gap: 15,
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
    backgroundColor: COLORS.cyanMuted,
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
  modeChip: {
    paddingHorizontal: 12,
    paddingVertical: 6,
    borderRadius: 999,
    backgroundColor: COLORS.surfaceElevated,
    borderWidth: 1,
    borderColor: COLORS.border,
  },
  modeChipText: {
    color: COLORS.textSecondary,
    fontSize: 12,
    fontWeight: '700',
  },
  uploadHeaderButton: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 6,
    paddingHorizontal: 12,
    paddingVertical: 7,
    borderRadius: 999,
    backgroundColor: COLORS.cyanMuted,
    borderWidth: 1,
    borderColor: COLORS.borderStrong,
  },
  uploadHeaderText: {
    color: COLORS.cyan,
    fontSize: 12,
    fontWeight: '700',
  },
  cameraSection: {
    gap: 12,
  },
  cameraFrame: {
    height: 300,
    borderRadius: 16,
    overflow: 'hidden',
    borderWidth: 1,
    borderColor: COLORS.borderStrong,
    backgroundColor: COLORS.inputBg,
  },
  camera: {
    flex: 1,
  },
  reticleOverlay: {
    ...StyleSheet.absoluteFillObject,
    alignItems: 'center',
    justifyContent: 'center',
    gap: 14,
  },
  reticle: {
    width: 190,
    height: 190,
    borderRadius: 18,
    borderWidth: 2,
    borderColor: COLORS.cyan,
    backgroundColor: 'rgba(6, 10, 20, 0.12)',
  },
  reticleHint: {
    color: COLORS.textPrimary,
    fontSize: 12,
    fontWeight: '700',
    backgroundColor: 'rgba(6, 10, 20, 0.72)',
    paddingHorizontal: 12,
    paddingVertical: 5,
    borderRadius: 999,
    overflow: 'hidden',
  },
  permissionBox: {
    minHeight: 200,
    borderRadius: 16,
    backgroundColor: COLORS.inputBg,
    borderWidth: 1,
    borderColor: COLORS.border,
    padding: 20,
    alignItems: 'center',
    justifyContent: 'center',
    gap: 10,
  },
  permissionTitle: {
    color: COLORS.textPrimary,
    fontSize: 15,
    fontWeight: '700',
  },
  permissionText: {
    color: COLORS.textMuted,
    fontSize: 13,
    textAlign: 'center',
    lineHeight: 19,
  },
  manualSection: {
    gap: 12,
  },
  input: {
    minHeight: 92,
    backgroundColor: COLORS.inputBg,
    borderWidth: 1,
    borderColor: COLORS.border,
    borderRadius: 14,
    padding: 14,
    color: COLORS.textPrimary,
    fontSize: 14,
    lineHeight: 20,
  },
  samplesBlock: {
    gap: 8,
  },
  samplesLabel: {
    color: COLORS.textMuted,
    fontSize: 12,
    fontWeight: '600',
  },
  sampleRow: {
    flexDirection: 'row',
    flexWrap: 'wrap',
    gap: 8,
  },
  sampleChip: {
    paddingHorizontal: 11,
    paddingVertical: 6,
    borderRadius: 999,
    backgroundColor: COLORS.surfaceElevated,
    borderWidth: 1,
    borderColor: COLORS.border,
  },
  sampleChipText: {
    color: COLORS.cyan,
    fontSize: 12,
    fontWeight: '600',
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
  primaryButtonText: {
    color: COLORS.textPrimary,
    fontSize: 14,
    fontWeight: '700',
  },
  secondaryButton: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'center',
    gap: 8,
    backgroundColor: COLORS.surfaceElevated,
    borderRadius: 14,
    paddingVertical: 12,
    borderWidth: 1,
    borderColor: COLORS.borderStrong,
  },
  secondaryButtonText: {
    color: COLORS.textPrimary,
    fontSize: 13,
    fontWeight: '700',
  },
  capturedBox: {
    backgroundColor: COLORS.inputBg,
    borderRadius: 12,
    borderWidth: 1,
    borderColor: COLORS.border,
    padding: 12,
    gap: 5,
  },
  capturedLabel: {
    color: COLORS.textMuted,
    fontSize: 11,
    fontWeight: '700',
    textTransform: 'uppercase',
    letterSpacing: 0.4,
  },
  capturedValue: {
    color: COLORS.textSecondary,
    fontSize: 12,
    lineHeight: 18,
  },
  loadingRow: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 10,
  },
  loadingText: {
    flex: 1,
    color: COLORS.textSecondary,
    fontSize: 13,
    lineHeight: 18,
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
