/** Default build: served by nginx on the same origin as the API, signed in with a session cookie. */
export const environment = {
  /** Origin of the API, without a trailing slash. Empty = same origin. */
  apiOrigin: '',
  /** 'session': HttpOnly cookie + CSRF. 'token': bearer token (cross-site hosting). */
  authMode: 'session' as 'session' | 'token',
};
