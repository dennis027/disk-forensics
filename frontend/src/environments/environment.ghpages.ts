/**
 * GitHub Pages build (ng build --configuration ghpages): the API is on Render, another site.
 * Browsers block third-party cookies, so sign-in uses a bearer token. If Render gives the
 * service another URL, change apiOrigin here (and in index.ghpages.html's CSP).
 */
export const environment = {
  apiOrigin: 'https://dfir-evidence-api.onrender.com',
  authMode: 'token' as 'session' | 'token',
};
