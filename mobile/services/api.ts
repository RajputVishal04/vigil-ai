import { Platform } from 'react-native';

import type { RiskVerdict } from '../constants/theme';

export const API_BASE_URL = (
  process.env.EXPO_PUBLIC_API_URL || 'http://127.0.0.1:8000'
).replace(/\/+$/, '');

export const REQUEST_TIMEOUT_MS = 60_000;

export type Verdict = RiskVerdict;

export interface URLTelemetry {
  original_url: string;
  final_url: string;
  redirect_count: number;
  is_https: boolean;
  domain: string;
  domain_age_days: number | null;
  virustotal_malicious: number | null;
  risk_flags: string[];
}

export interface UPIInfo {
  vpa: string;
  payee_name: string | null;
  amount: string | null;
  note: string | null;
  suspicious_flags: string[];
}

export interface QRAnalyzeResponse {
  payload_type: 'upi' | 'url' | 'text';
  risk_score: number;
  verdict: Verdict;
  red_flags: string[];
  upi_info: UPIInfo | null;
  url_telemetry: URLTelemetry | null;
  action_advice: string;
}

export interface ScamAnalyzeResponse {
  risk_score: number;
  verdict: Verdict;
  scam_category: string;
  extracted_text: string;
  red_flags: string[];
  extracted_urls: string[];
  url_reports: URLTelemetry[];
  action_advice: string;
}

interface FastAPIErrorDetail {
  msg?: string;
}

interface FastAPIErrorBody {
  detail?: string | FastAPIErrorDetail[];
}

async function parseErrorMessage(response: Response): Promise<string> {
  try {
    const body = (await response.json()) as FastAPIErrorBody;
    if (typeof body.detail === 'string' && body.detail.trim()) {
      return body.detail;
    }
    if (Array.isArray(body.detail) && body.detail.length > 0) {
      return body.detail.map((item) => item.msg || 'Validation error').join('; ');
    }
  } catch {
    // Fall back to status text below
  }
  if (response.status === 429) {
    return 'Rate limit exceeded. Please wait a minute before scanning again.';
  }
  return `Request failed with status ${response.status}`;
}

/**
 * Silent, non-blocking warm-up ping on app startup to wake sleeping Render free-tier backends.
 */
export async function warmUpBackend(): Promise<void> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);

  try {
    await fetch(`${API_BASE_URL}/api/v1/health`, {
      method: 'GET',
      signal: controller.signal,
    });
  } catch {
    // Intentionally silent: warm-up must never disrupt app boot
  } finally {
    clearTimeout(timer);
  }
}

async function requestJson<T>(path: string, init: RequestInit): Promise<T> {
  const endpoint = `${API_BASE_URL}${path}`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  let response: Response;

  try {
    response = await fetch(endpoint, {
      ...init,
      signal: controller.signal,
    });
  } catch (error) {
    if (error instanceof Error && error.name === 'AbortError') {
      throw new Error(
        'The VigilAI server is waking up and timed out after 60 seconds. Please try again in a moment.'
      );
    }
    const reason = error instanceof Error ? error.message : 'Network request failed';
    throw new Error(
      `Unable to reach VigilAI backend (${API_BASE_URL}). If the server is waking up from sleep, please wait a few seconds and try again. (${reason})`
    );
  } finally {
    clearTimeout(timer);
  }

  if (!response.ok) {
    const message = await parseErrorMessage(response);
    throw new Error(message);
  }

  return (await response.json()) as T;
}

/** Analyze a decoded QR payload (UPI URI, URL, or raw text). */
export async function analyzeQR(rawPayload: string): Promise<QRAnalyzeResponse> {
  return requestJson<QRAnalyzeResponse>('/api/v1/qr/analyze', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ raw_payload: rawPayload }),
  });
}

/** Analyze suspicious message text for scams and phishing URLs. */
export async function analyzeScamText(
  text: string,
  channel: string
): Promise<ScamAnalyzeResponse> {
  return requestJson<ScamAnalyzeResponse>('/api/v1/scam/analyze-text', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ text, channel }),
  });
}

function inferImageExtension(mimeType: string): string {
  const sub = mimeType.split('/')[1]?.toLowerCase() || 'jpeg';
  if (sub === 'jpeg') return 'jpg';
  return sub;
}

/** Analyze an uploaded screenshot image cleanly across native and web. */
export async function analyzeScamImage(
  imageUri: string,
  mimeType?: string,
  fileName?: string,
  channel = 'screenshot'
): Promise<ScamAnalyzeResponse> {
  const formData = new FormData();

  if (Platform.OS === 'web') {
    const assetResponse = await fetch(imageUri);
    const blob = await assetResponse.blob();
    const resolvedMime = mimeType || blob.type || 'image/jpeg';
    const resolvedName = fileName || `screenshot.${inferImageExtension(resolvedMime)}`;
    const file = new File([blob], resolvedName, { type: resolvedMime });
    formData.append('file', file);
  } else {
    const resolvedMime = mimeType || 'image/jpeg';
    const resolvedName = fileName || `screenshot.${inferImageExtension(resolvedMime)}`;
    const nativeFile = {
      uri: imageUri,
      name: resolvedName,
      type: resolvedMime,
    };
    formData.append('file', nativeFile as unknown as Blob);
  }

  formData.append('channel', channel);

  return requestJson<ScamAnalyzeResponse>('/api/v1/scam/analyze-image', {
    method: 'POST',
    body: formData,
  });
}
