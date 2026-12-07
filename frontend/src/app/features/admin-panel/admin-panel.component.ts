import { HttpClient } from '@angular/common/http';
import { Component, DestroyRef, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { EMPTY, catchError } from 'rxjs';
import {
  AdminUserSummary,
  FeaturePermission,
  PermissionCatalogItem,
  Role,
} from '../../key.models';
import { WorkbenchService } from '../../workbench.service';

@Component({
  selector: 'app-admin-panel',
  standalone: true,
  templateUrl: './admin-panel.component.html',
})
export class AdminPanelComponent {
  private readonly http = inject(HttpClient);
  private readonly workbench = inject(WorkbenchService);
  private readonly destroyRef = inject(DestroyRef);

  readonly searchEmail = signal('');
  readonly users = signal<AdminUserSummary[]>([]);
  readonly catalog = signal<PermissionCatalogItem[]>([]);
  readonly selectedUser = signal<AdminUserSummary | null>(null);
  readonly draftPermissions = signal<Set<FeaturePermission>>(new Set());
  readonly draftRole = signal<Role>('USER');

  readonly loading = signal(false);
  readonly saving = signal(false);
  readonly error = signal('');

  constructor() {
    this.loadCatalog();
    this.search();
  }

  loadCatalog(): void {
    this.http
      .get<PermissionCatalogItem[]>('/api/v1/admin/permissions')
      .pipe(
        catchError(() => EMPTY),
        takeUntilDestroyed(this.destroyRef),
      )
      .subscribe(items => this.catalog.set(items));
  }

  search(): void {
    this.loading.set(true);
    this.error.set('');
    const q = this.searchEmail().trim();
    const url = q
      ? `/api/v1/admin/users?email=${encodeURIComponent(q)}`
      : '/api/v1/admin/users';

    this.http
      .get<AdminUserSummary[]>(url)
      .pipe(
        catchError(err => {
          this.loading.set(false);
          this.error.set(this.workbench.extractErrorMessage(err, 'Failed to load users.'));
          return EMPTY;
        }),
        takeUntilDestroyed(this.destroyRef),
      )
      .subscribe(list => {
        this.users.set(list);
        this.loading.set(false);
        const current = this.selectedUser();
        if (current) {
          const updatedMatch = list.find(u => u.id === current.id) ?? null;
          if (updatedMatch) {
            this.selectUser(updatedMatch);
          } else {
            this.selectedUser.set(null);
          }
        }
      });
  }

  selectUser(user: AdminUserSummary): void {
    this.selectedUser.set(user);
    this.draftPermissions.set(new Set(user.permissions));
    this.draftRole.set(user.role);
    this.error.set('');
  }

  hasDraftPermission(permission: FeaturePermission): boolean {
    if (this.draftRole() === 'ADMIN') return true;
    return this.draftPermissions().has(permission);
  }

  togglePermission(permission: FeaturePermission, checked: boolean): void {
    const next = new Set(this.draftPermissions());
    if (checked) {
      next.add(permission);
    } else {
      next.delete(permission);
    }
    this.draftPermissions.set(next);
  }

  savePermissions(): void {
    const user = this.selectedUser();
    if (!user) return;
    this.saving.set(true);
    this.error.set('');

    const permissions =
      this.draftRole() === 'ADMIN'
        ? this.catalog().map(item => item.id)
        : Array.from(this.draftPermissions());

    this.http
      .put<AdminUserSummary>(`/api/v1/admin/users/${user.id}/permissions`, {
        permissions,
        role: this.draftRole(),
      })
      .pipe(
        catchError(err => {
          this.saving.set(false);
          this.error.set(this.workbench.extractErrorMessage(err, 'Failed to save permissions.'));
          return EMPTY;
        }),
        takeUntilDestroyed(this.destroyRef),
      )
      .subscribe(updated => {
        this.saving.set(false);
        this.users.update(list => list.map(u => (u.id === updated.id ? updated : u)));
        this.selectUser(updated);
        this.workbench.notify(`Permissions saved for ${updated.email}`);
      });
  }
}
