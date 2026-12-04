import { initializeApp, getApps, getApp } from 'firebase/app';
import { Auth, getAuth } from 'firebase/auth';

// Guard: only initialize when the API key is present.
// Without this check, Next.js SSR prerendering crashes when .env.local is not set.
let auth: Auth | null = null;

const apiKey = process.env.NEXT_PUBLIC_FIREBASE_API_KEY;

if (apiKey) {
  const app = getApps().length
    ? getApp()
    : initializeApp({
        apiKey,
        authDomain: process.env.NEXT_PUBLIC_FIREBASE_AUTH_DOMAIN,
        projectId: process.env.NEXT_PUBLIC_FIREBASE_PROJECT_ID,
        appId: process.env.NEXT_PUBLIC_FIREBASE_APP_ID,
      });
  auth = getAuth(app);
}

export { auth };
