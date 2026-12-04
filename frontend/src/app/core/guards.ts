import { inject } from '@angular/core';
import { CanActivateFn, Router } from '@angular/router';
import { Auth } from './auth';

export const authGuard: CanActivateFn = async (_r, state) => {
  const auth = inject(Auth);
  const router = inject(Router);
  const me = auth.checked() ? auth.me() : await auth.load();
  return me ? true : router.createUrlTree(['/login'], { queryParams: { next: state.url } });
};

export const adminGuard: CanActivateFn = () => inject(Auth).isAdmin() || inject(Router).createUrlTree(['/cases']);
export const auditGuard: CanActivateFn = () => inject(Auth).canSeeAudit() || inject(Router).createUrlTree(['/cases']);
