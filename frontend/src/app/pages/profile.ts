import { Component, inject } from '@angular/core';
import { FormsModule } from '@angular/forms';
import { firstValueFrom } from 'rxjs';
import { Api, errorText } from '../core/api';
import { Auth } from '../core/auth';
import { Me } from '../core/models';
import { Toasts } from '../core/toast';

@Component({
  selector: 'app-profile',
  imports: [FormsModule],
  template: `
  <div class="mx-auto max-w-xl p-6">
    <h1 class="mb-4 page-title">Profile</h1>
    <form class="panel grid gap-3 p-4" (ngSubmit)="save()">
      <div><label class="label">Full name</label><input class="input" name="n" [(ngModel)]="f.full_name"></div>
      <div><label class="label">Badge / examiner ID (printed on reports)</label><input class="input" name="b" [(ngModel)]="f.badge_number"></div>
      <div><label class="label">Organisation</label><input class="input" name="o" [(ngModel)]="f.organization"></div>
      <div><label class="label">Display timezone</label>
        <select class="input" name="tz" [(ngModel)]="f.display_timezone">@for (z of zones; track z) {<option [value]="z">{{ z }}</option>}</select>
        <p class="mt-1 text-xs text-slate-500">Affects display only. All times are stored and exported in UTC.</p></div>
      <div class="flex justify-end"><button class="btn btn-primary">Save</button></div>
    </form>
  </div>`,
})
export class Profile {
  private api = inject(Api);
  private toasts = inject(Toasts);
  private auth = inject(Auth);
  f: Partial<Me> = { ...this.auth.me() };
  zones = ['UTC', ...((Intl as any).supportedValuesOf?.('timeZone') ?? [])];

  async save() {
    try {
      const me = await firstValueFrom(this.api.patch<Me>('auth/me/', {
        full_name: this.f.full_name, badge_number: this.f.badge_number, organization: this.f.organization, display_timezone: this.f.display_timezone }));
      this.auth.me.set({ ...this.auth.me()!, ...me });
      this.toasts.ok('Profile saved');
    } catch (e) { this.toasts.err(errorText(e)); }
  }
}
