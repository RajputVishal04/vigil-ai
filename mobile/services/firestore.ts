import type { User } from 'firebase/auth';
import {
  type Timestamp,
  type Unsubscribe,
  addDoc,
  arrayRemove,
  arrayUnion,
  collection,
  doc,
  increment,
  limit,
  onSnapshot,
  orderBy,
  query,
  runTransaction,
  serverTimestamp,
  setDoc,
  where,
} from 'firebase/firestore';

import { maskPersonalInfo } from './anonymize';
import type { Verdict } from './api';
import { db } from './firebase';

export { maskPersonalInfo };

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
  upvotedBy: string[];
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
    category: input.category.trim().slice(0, 60) || 'Phishing',
    summary: sanitizedSummary,
    risk_score: Math.min(100, Math.max(0, Math.round(input.riskScore))),
    red_flags: sanitizedFlags,
    report_count: 1,
    upvotedBy: [],
    created_at: serverTimestamp(),
  });
  return docRef.id;
}

/**
 * Atomically toggle a user's 1-user-1-upvote vote on a Threat Radar alert inside a transaction.
 * Supports legacy documents that predate `upvotedBy`.
 */
export async function upvoteThreatAlert(alertId: string, uid: string): Promise<void> {
  const alertRef = doc(db, 'threat_radar', alertId);

  await runTransaction(db, async (tx) => {
    const snap = await tx.get(alertRef);
    if (!snap.exists()) {
      return;
    }

    const data = snap.data();
    const existingVoters = Array.isArray(data.upvotedBy)
      ? data.upvotedBy.filter((item): item is string => typeof item === 'string')
      : [];
    const currentCount = typeof data.report_count === 'number' ? data.report_count : 1;

    if (existingVoters.includes(uid)) {
      if (currentCount > 0) {
        tx.update(alertRef, {
          upvotedBy: arrayRemove(uid),
          report_count: increment(-1),
        });
      }
      return;
    }

    tx.update(alertRef, {
      upvotedBy: arrayUnion(uid),
      report_count: increment(1),
    });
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
          upvotedBy: Array.isArray(data.upvotedBy)
            ? data.upvotedBy.filter((item): item is string => typeof item === 'string')
            : [],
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
