import { Component, DestroyRef, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { EMPTY, catchError } from 'rxjs';
import { AuthService } from '../../auth.service';
import { EyeToggleComponent } from '../../shared/eye-toggle.component';
import { WorkbenchService } from '../../workbench.service';

@Component({
  selector: 'app-auth-gate',
  standalone: true,
  imports: [EyeToggleComponent],
  templateUrl: './auth-gate.component.html',
})
export class AuthGateComponent {
  private readonly auth = inject(AuthService);
  private readonly workbench = inject(WorkbenchService);
  private readonly destroyRef = inject(DestroyRef);

  readonly mode = signal<'login' | 'register'>('login');
  readonly email = signal('');
  readonly password = signal('');
  readonly showPassword = signal(false);
  readonly loading = signal(false);
  readonly error = signal('');

  fillDemo(role: 'user' | 'admin'): void {
    this.mode.set('login');
    this.error.set('');
    if (role === 'admin') {
      this.email.set('admin@keyforge.local');
      this.password.set('Admin@12345');
    } else {
      this.email.set('user@keyforge.local');
      this.password.set('User@12345');
    }
  }

  submit(event: Event): void {
    event.preventDefault();
    this.error.set('');
    const email = this.email().trim();
    const password = this.password();
    if (!email || !password) {
      this.error.set('Enter both email and password.');
      return;
    }
    this.loading.set(true);
    const req$ =
      this.mode() === 'login'
        ? this.auth.login(email, password)
        : this.auth.register(email, password);

    req$
      .pipe(
        catchError(err => {
          this.loading.set(false);
          this.error.set(
            this.workbench.extractErrorMessage(
              err,
              this.mode() === 'login' ? 'Invalid email or password.' : 'Registration failed.',
            ),
          );
          return EMPTY;
        }),
        takeUntilDestroyed(this.destroyRef),
      )
      .subscribe(res => {
        this.loading.set(false);
        this.workbench.activeTab.set('generator');
        this.workbench.notify(`Signed in as ${res.user.email}`);
      });
  }
}
