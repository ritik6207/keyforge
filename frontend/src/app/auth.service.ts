import { HttpClient } from '@angular/common/http';
import { Injectable, computed, inject, signal } from '@angular/core';
import { Observable, tap } from 'rxjs';
import { AuthResult, FeaturePermission, UserProfile } from './key.models';

export const AUTH_TOKEN_STORAGE_KEY = 'keyforge.auth.token';

@Injectable({ providedIn: 'root' })
export class AuthService {
  private readonly http = inject(HttpClient);

  readonly token = signal<string | null>(this.readStoredToken());
  readonly currentUser = signal<UserProfile | null>(null);
  readonly initialized = signal(false);

  readonly isAuthenticated = computed(() => this.currentUser() !== null && this.token() !== null);
  readonly isAdmin = computed(() => this.currentUser()?.role === 'ADMIN');

  hasPermission(permission: FeaturePermission): boolean {
    const user = this.currentUser();
    if (!user) return false;
    if (user.role === 'ADMIN') return true;
    return user.permissions.includes(permission);
  }

  restoreSession(): void {
    const stored = this.token();
    if (!stored) {
      this.initialized.set(true);
      return;
    }
    this.http.get<UserProfile>('/api/v1/auth/me').subscribe({
      next: user => {
        this.currentUser.set(user);
        this.initialized.set(true);
      },
      error: () => {
        this.clearSession();
        this.initialized.set(true);
      },
    });
  }

  login(email: string, password: string): Observable<AuthResult> {
    return this.http
      .post<AuthResult>('/api/v1/auth/login', { email, password })
      .pipe(tap(result => this.applySession(result)));
  }

  register(email: string, password: string): Observable<AuthResult> {
    return this.http
      .post<AuthResult>('/api/v1/auth/register', { email, password })
      .pipe(tap(result => this.applySession(result)));
  }

  refreshProfile(): Observable<UserProfile> {
    return this.http
      .get<UserProfile>('/api/v1/auth/me')
      .pipe(tap(user => this.currentUser.set(user)));
  }

  logout(): void {
    this.clearSession();
  }

  applySession(result: AuthResult): void {
    this.token.set(result.token);
    this.currentUser.set(result.user);
    this.initialized.set(true);
    try {
      sessionStorage.setItem(AUTH_TOKEN_STORAGE_KEY, result.token);
    } catch {
      // Ignore private browsing storage failures
    }
  }

  private clearSession(): void {
    this.token.set(null);
    this.currentUser.set(null);
    try {
      sessionStorage.removeItem(AUTH_TOKEN_STORAGE_KEY);
    } catch {
      // Ignore storage failures
    }
  }

  private readStoredToken(): string | null {
    try {
      return sessionStorage.getItem(AUTH_TOKEN_STORAGE_KEY);
    } catch {
      return null;
    }
  }
}
