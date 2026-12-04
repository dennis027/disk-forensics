/**
 * GitHub Pages build (ng build --configuration ghpages): the API is on Render, another site.
 * Browsers block third-party cookies, so sign-in uses a bearer token. If Render gives the
 * service another URL, change apiOrigin here (and in index.ghpages.html's CSP).
 */
export const environment = {
  apiOrigin: 'https://disk-forensics.onrender.com',
  authMode: 'token' as 'session' | 'token',
  /** Public demo account: must match DFIR_DEMO_USERNAME / DFIR_DEMO_PASSWORD on Render. */
  demoLogin: { username: 'demo', password: 'explore-the-evidence' } as null | { username: string; password: string },
};
