import type { User } from 'firebase/auth';
import {
  type Timestamp,
  type Unsubscribe,
  addDoc,
  collection,
  doc,
  increment,
  limit,
  onSnapshot,
  orderBy,
  query,
  serverTimestamp,
  setDoc,
  updateDoc,
  where,
} from 'firebase/firestore';

import type { Verdict } from './api';
import { db } from './firebase';

export type ScanType = 'scam_text' | 'scam_image' | 'qr';

export interface ScanRecord {
  id: string;
  uid: string;
  scan_type: ScanType;
  channel: string;
  category: string;
  input_preview: string;
  risk_score: number;
  verdict: Verdict;
  red_flags: string[];
  action_advice: string;
  created_at: Date | null;
}

export interface ThreatRadarAlert {
  id: string;
  category: string;
  summary: string;
  risk_score: number;
  red_flags: string[];
  report_count: number;
  created_at: Date | null;
}

export interface SaveScanInput {
  uid: string;
  scanType: ScanType;
  channel: string;
  category: string;
  inputPreview: string;
  riskScore: number;
  verdict: Verdict;
  redFlags: string[];
  actionAdvice: string;
}

export interface ThreatRadarReportInput {
  category: string;
  summary: string;
  riskScore: number;
  redFlags: string[];
}

const EMAIL_RE = /\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/g;
const UPI_VPA_RE = /\b[a-zA-Z0-9._-]{2,}@[a-zA-Z0-9]{2,}\b/g;
const INTL_PHONE_RE = /(?:\+?\d{1,3}[\s.-]?)?(?:\(?\d{3,5}\)?[\s.-]?)?\d{5}[\s.-]?\d{5}\b/g;
const INDIAN_MOBILE_RE = /\b[6-9]\d{9}\b/g;
const LONG_DIGIT_ID_RE = /\b\d{10,16}\b/g;

/** Strip emails, UPI VPAs, phone numbers, and long numeric IDs before public radar posting. */
export function maskPersonalInfo(input: string): string {
  const masked = input
    .replace(EMAIL_RE, '[REDACTED_EMAIL]')
    .replace(UPI_VPA_RE, '[REDACTED_UPI]')
    .replace(INTL_PHONE_RE, '[REDACTED_PHONE]')
    .replace(INDIAN_MOBILE_RE, '[REDACTED_PHONE]')
    .replace(LONG_DIGIT_ID_RE, '[REDACTED_ID]')
    .replace(/\s+/g, ' ')
    .trim();

  return masked.length > 260 ? `${masked.slice(0, 257)}...` : masked;
}

function toDateOrNull(value: unknown): Date | null {
  if (value && typeof value === 'object' && 'toDate' in value) {
    const ts = value as Timestamp;
    return typeof ts.toDate === 'function' ? ts.toDate() : null;
  }
  return null;
}

function normalizeVerdict(raw: unknown, riskScore: number): Verdict {
  if (raw === 'Safe' || raw === 'Suspicious' || raw === 'High Risk') {
    return raw;
  }
  if (riskScore >= 70) return 'High Risk';
  if (riskScore >= 35) return 'Suspicious';
  return 'Safe';
}

/** Ensure an authenticated user profile document exists in `users/{uid}`. */
export async function ensureUserProfile(user: User): Promise<void> {
  await setDoc(
    doc(db, 'users', user.uid),
    {
      email: user.email ?? '',
      updated_at: serverTimestamp(),
    },
    { merge: true }
  );
}

/** Save a personal scan result to `scans` (requires `uid` per firestore.rules). */
export async function saveScanToHistory(input: SaveScanInput): Promise<string> {
  const preview = input.inputPreview.replace(/\s+/g, ' ').trim();
  const clippedPreview = preview.length > 180 ? `${preview.slice(0, 177)}...` : preview;

  const docRef = await addDoc(collection(db, 'scans'), {
    uid: input.uid,
    scan_type: input.scanType,
    channel: input.channel,
    category: input.category,
    input_preview: clippedPreview,
    risk_score: input.riskScore,
    verdict: input.verdict,
    red_flags: input.redFlags,
    action_advice: input.actionAdvice,
    created_at: serverTimestamp(),
  });
  return docRef.id;
}

/** Anonymously report a Suspicious or High Risk finding to `threat_radar`. */
export async function reportToThreatRadar(input: ThreatRadarReportInput): Promise<string> {
  const sanitizedSummary = maskPersonalInfo(input.summary) || `${input.category} threat detected`;
  const sanitizedFlags = Array.from(
    new Set(input.redFlags.map((flag) => maskPersonalInfo(flag)).filter(Boolean))
  );

  const docRef = await addDoc(collection(db, 'threat_radar'), {
    category: input.category,
    summary: sanitizedSummary,
    risk_score: input.riskScore,
    red_flags: sanitizedFlags,
    report_count: 1,
    created_at: serverTimestamp(),
  });
  return docRef.id;
}

/** Increment `report_count` on an existing Threat Radar alert ("I received this too"). */
export async function upvoteThreatAlert(alertId: string): Promise<void> {
  await updateDoc(doc(db, 'threat_radar', alertId), {
    report_count: increment(1),
  });
}

/** Subscribe to real-time Threat Radar alerts ordered newest-first. */
export function subscribeThreatRadar(
  onData: (alerts: ThreatRadarAlert[]) => void,
  onError: (error: Error) => void
): Unsubscribe {
  const radarQuery = query(
    collection(db, 'threat_radar'),
    orderBy('created_at', 'desc'),
    limit(50)
  );

  return onSnapshot(
    radarQuery,
    (snapshot) => {
      const items: ThreatRadarAlert[] = snapshot.docs.map((docSnap) => {
        const data = docSnap.data();
        return {
          id: docSnap.id,
          category: typeof data.category === 'string' ? data.category : 'Phishing',
          summary: typeof data.summary === 'string' ? data.summary : '',
          risk_score: typeof data.risk_score === 'number' ? data.risk_score : 0,
          red_flags: Array.isArray(data.red_flags)
            ? data.red_flags.filter((item): item is string => typeof item === 'string')
            : [],
          report_count: typeof data.report_count === 'number' ? data.report_count : 1,
          created_at: toDateOrNull(data.created_at),
        };
      });
      onData(items);
    },
    (err) => onError(err)
  );
}

/** Subscribe to the current user's personal `scans` history sorted newest-first client-side. */
export function subscribeUserScans(
  uid: string,
  onData: (scans: ScanRecord[]) => void,
  onError: (error: Error) => void
): Unsubscribe {
  const scansQuery = query(
    collection(db, 'scans'),
    where('uid', '==', uid),
    limit(50)
  );

  return onSnapshot(
    scansQuery,
    (snapshot) => {
      const items: ScanRecord[] = snapshot.docs.map((docSnap) => {
        const data = docSnap.data();
        const riskScore = typeof data.risk_score === 'number' ? data.risk_score : 0;
        const scanType: ScanType =
          data.scan_type === 'qr' || data.scan_type === 'scam_image'
            ? data.scan_type
            : 'scam_text';

        return {
          id: docSnap.id,
          uid: typeof data.uid === 'string' ? data.uid : uid,
          scan_type: scanType,
          channel: typeof data.channel === 'string' ? data.channel : 'unknown',
          category: typeof data.category === 'string' ? data.category : 'General',
          input_preview: typeof data.input_preview === 'string' ? data.input_preview : '',
          risk_score: riskScore,
          verdict: normalizeVerdict(data.verdict, riskScore),
          red_flags: Array.isArray(data.red_flags)
            ? data.red_flags.filter((item): item is string => typeof item === 'string')
            : [],
          action_advice: typeof data.action_advice === 'string' ? data.action_advice : '',
          created_at: toDateOrNull(data.created_at),
        };
      });

      items.sort((a, b) => {
        const aTime = a.created_at ? a.created_at.getTime() : Date.now();
        const bTime = b.created_at ? b.created_at.getTime() : Date.now();
        return bTime - aTime;
      });

      onData(items);
    },
    (err) => onError(err)
  );
}
