import { provideHttpClient, withInterceptors, withXsrfConfiguration } from '@angular/common/http';
import { ApplicationConfig, provideBrowserGlobalErrorListeners, provideZonelessChangeDetection } from '@angular/core';
import { provideRouter, withComponentInputBinding, withRouterConfig } from '@angular/router';
import { routes } from './app.routes';
import { authErrorInterceptor } from './core/http-errors';
import { bearerInterceptor } from './core/token';

export const appConfig: ApplicationConfig = {
  providers: [
    provideBrowserGlobalErrorListeners(),
    provideZonelessChangeDetection(),
    provideRouter(routes, withComponentInputBinding(), withRouterConfig({ paramsInheritanceStrategy: 'always' })),
    // Default build: Django's CSRF cookie/header names (the session cookie is HttpOnly + SameSite=Strict).
    // Cross-site build: bearerInterceptor sends the token instead; there is no cookie to protect.
    provideHttpClient(withXsrfConfiguration({ cookieName: 'csrftoken', headerName: 'X-CSRFToken' }),
                      withInterceptors([bearerInterceptor, authErrorInterceptor])),
  ],
};
