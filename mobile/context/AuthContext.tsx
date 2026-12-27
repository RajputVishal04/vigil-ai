import {
  type User,
  createUserWithEmailAndPassword,
  onAuthStateChanged,
  signInWithEmailAndPassword,
  signOut,
} from 'firebase/auth';
import {
  type ReactNode,
  createContext,
  useCallback,
  useContext,
  useEffect,
  useState,
} from 'react';

import { auth, isFirebaseConfigured } from '../services/firebase';
import { ensureUserProfile } from '../services/firestore';
import { storage } from '../services/storage';

const LAST_EMAIL_KEY = 'vigilai_last_email';

interface AuthContextValue {
  user: User | null;
  loading: boolean;
  lastEmail: string;
  signIn: (email: string, password: string) => Promise<void>;
  signUp: (email: string, password: string) => Promise<void>;
  logOut: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function formatFirebaseAuthError(error: unknown): string {
  if (error && typeof error === 'object' && 'code' in error) {
    const code = String((error as { code: unknown }).code);
    switch (code) {
      case 'auth/invalid-credential':
      case 'auth/user-not-found':
      case 'auth/wrong-password':
        return 'Invalid email or password. Please try again.';
      case 'auth/email-already-in-use':
        return 'An account with this email already exists.';
      case 'auth/weak-password':
        return 'Password must be at least 6 characters long.';
      case 'auth/invalid-email':
        return 'Please enter a valid email address.';
      case 'auth/too-many-requests':
        return 'Too many attempts. Please wait a moment before trying again.';
      case 'auth/network-request-failed':
        return 'Network error while reaching Firebase Auth.';
      default:
        break;
    }
  }
  return error instanceof Error ? error.message : 'Authentication failed.';
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [lastEmail, setLastEmail] = useState<string>('');

  useEffect(() => {
    void storage
      .getItem(LAST_EMAIL_KEY)
      .then((saved) => {
        if (saved) setLastEmail(saved);
      })
      .catch(() => undefined);

    if (!isFirebaseConfigured) {
      setLoading(false);
      return;
    }

    const unsubscribe = onAuthStateChanged(auth, (nextUser) => {
      setUser(nextUser);
      setLoading(false);
    });

    return unsubscribe;
  }, []);

  const signIn = useCallback(async (email: string, password: string) => {
    if (!isFirebaseConfigured) {
      throw new Error('Firebase configuration is missing. Update mobile/.env first.');
    }
    const trimmed = email.trim();
    const credential = await signInWithEmailAndPassword(auth, trimmed, password);
    setLastEmail(trimmed);
    await storage.setItem(LAST_EMAIL_KEY, trimmed).catch(() => undefined);
    await ensureUserProfile(credential.user).catch(() => undefined);
  }, []);

  const signUp = useCallback(async (email: string, password: string) => {
    if (!isFirebaseConfigured) {
      throw new Error('Firebase configuration is missing. Update mobile/.env first.');
    }
    const trimmed = email.trim();
    const credential = await createUserWithEmailAndPassword(auth, trimmed, password);
    setLastEmail(trimmed);
    await storage.setItem(LAST_EMAIL_KEY, trimmed).catch(() => undefined);
    await ensureUserProfile(credential.user).catch(() => undefined);
  }, []);

  const logOut = useCallback(async () => {
    await signOut(auth);
  }, []);

  return (
    <AuthContext.Provider value={{ user, loading, lastEmail, signIn, signUp, logOut }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used inside an AuthProvider');
  }
  return ctx;
}
