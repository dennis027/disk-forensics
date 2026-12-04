import { HttpErrorResponse, HttpInterceptorFn } from '@angular/common/http';
import { inject } from '@angular/core';
import { Router } from '@angular/router';
import { catchError, throwError } from 'rxjs';
import { Auth } from './auth';

/** Session expiry → back to login (keeping where the user was). */
export const authErrorInterceptor: HttpInterceptorFn = (req, next) => {
  const router = inject(Router);
  const auth = inject(Auth);
  return next(req).pipe(catchError((err: HttpErrorResponse) => {
    if ((err.status === 401 || err.status === 403) && !req.url.includes('/auth/') && auth.me() &&
        err.error?.detail?.toString().toLowerCase().includes('credentials')) {
      auth.me.set(null);
      router.navigate(['/login'], { queryParams: { next: router.url } });
    }
    return throwError(() => err);
  }));
};
