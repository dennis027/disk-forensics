import { Injectable, computed, inject, signal } from '@angular/core';
import { firstValueFrom } from 'rxjs';
import { Api } from './api';
import { Case, Evidence } from './models';

/** The case currently open in the workspace, shared by all case pages. */
@Injectable()
export class CaseContext {
  private api = inject(Api);
  readonly case = signal<Case | null>(null);
  readonly evidence = signal<Evidence[]>([]);
  readonly id = computed(() => this.case()?.id ?? '');
  readonly access = computed(() => (this.case() as any)?.my_access ?? { can_write: false, can_manage: false, role: null });
  readonly canWrite = computed(() => !!this.access().can_write);
  readonly canManage = computed(() => !!this.access().can_manage);
  readonly synthetic = computed(() => !!this.case()?.is_demo || this.evidence().some((e) => e.is_synthetic));

  async load(id: string) {
    this.case.set(await firstValueFrom(this.api.get<Case>(`cases/${id}/`)));
    await this.reloadEvidence();
  }

  async reloadEvidence() {
    const page = await firstValueFrom(this.api.page<Evidence>('evidence/', { case: this.id(), page_size: 200 }));
    this.evidence.set(page.results);
  }

  evidenceLabel(id: string | null | undefined): string {
    return this.evidence().find((e) => e.id === id)?.evidence_number ?? '—';
  }
}
