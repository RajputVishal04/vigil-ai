import AsyncStorage from '@react-native-async-storage/async-storage';
import {
  type FirebaseApp,
  type FirebaseOptions,
  getApp,
  getApps,
  initializeApp,
} from 'firebase/app';
import * as firebaseAuth from 'firebase/auth';
import {
  type Auth,
  type Persistence,
  type ReactNativeAsyncStorage,
  getAuth,
  initializeAuth,
} from 'firebase/auth';
import { type Firestore, getFirestore } from 'firebase/firestore';
import { Platform } from 'react-native';

export const firebaseConfig: FirebaseOptions = {
  apiKey: process.env.EXPO_PUBLIC_FIREBASE_API_KEY ?? '',
  authDomain: process.env.EXPO_PUBLIC_FIREBASE_AUTH_DOMAIN ?? '',
  projectId: process.env.EXPO_PUBLIC_FIREBASE_PROJECT_ID ?? '',
  storageBucket: process.env.EXPO_PUBLIC_FIREBASE_STORAGE_BUCKET ?? '',
  messagingSenderId: process.env.EXPO_PUBLIC_FIREBASE_MESSAGING_SENDER_ID ?? '',
  appId: process.env.EXPO_PUBLIC_FIREBASE_APP_ID ?? '',
};

export const isFirebaseConfigured = Boolean(
  firebaseConfig.apiKey && firebaseConfig.projectId && firebaseConfig.appId
);

export const firebaseApp: FirebaseApp =
  getApps().length === 0 ? initializeApp(firebaseConfig) : getApp();

type GetReactNativePersistenceFn = (storage: ReactNativeAsyncStorage) => Persistence;

function hasReactNativePersistence(
  mod: unknown
): mod is { getReactNativePersistence: GetReactNativePersistenceFn } {
  return (
    typeof mod === 'object' &&
    mod !== null &&
    'getReactNativePersistence' in mod &&
    typeof (mod as { getReactNativePersistence?: unknown }).getReactNativePersistence ===
      'function'
  );
}

function createAuth(app: FirebaseApp): Auth {
  if (Platform.OS === 'web') {
    return getAuth(app);
  }

  try {
    if (hasReactNativePersistence(firebaseAuth)) {
      return initializeAuth(app, {
        persistence: firebaseAuth.getReactNativePersistence(AsyncStorage),
      });
    }
    return getAuth(app);
  } catch {
    return getAuth(app);
  }
}

export const auth: Auth = createAuth(firebaseApp);
export const db: Firestore = getFirestore(firebaseApp);
