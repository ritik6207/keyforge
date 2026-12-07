import { Component, DestroyRef, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { EMPTY, catchError } from 'rxjs';
import { JwtService } from '../../jwt.service';
import { ALGORITHMS, SecretEncoding, StrengthReport } from '../../key.models';
import { EyeToggleComponent } from '../../shared/eye-toggle.component';
import { WorkbenchService } from '../../workbench.service';

@Component({
  selector: 'app-strength-checker',
  standalone: true,
  imports: [EyeToggleComponent],
  templateUrl: './strength-checker.component.html',
})
export class StrengthCheckerComponent {
  private readonly jwt = inject(JwtService);
  private readonly workbench = inject(WorkbenchService);
  private readonly destroyRef = inject(DestroyRef);

  readonly algorithms = ALGORITHMS;
  readonly checkerSecret = signal('');
  readonly checkerRevealed = signal(false);
  readonly checkerEncoding = signal<SecretEncoding>('UTF8');
  readonly checkerReport = signal<StrengthReport | null>(null);
  readonly checkerError = signal('');

  onCheckerInput(value: string): void {
    this.checkerSecret.set(value);
    this.checkSecretStrength();
  }

  selectCheckerEncoding(encoding: SecretEncoding): void {
    this.checkerEncoding.set(encoding);
    if (this.checkerSecret().trim()) {
      this.checkSecretStrength();
    }
  }

  useGeneratedKey(): void {
    const item = this.workbench.latestSymmetricKey();
    if (!item) {
      this.workbench.notify('Generate a symmetric key first.');
      return;
    }
    this.checkerSecret.set(item.key);
    this.checkerEncoding.set(item.type === 'BASE64URL' ? 'BASE64URL' : 'UTF8');
    this.checkSecretStrength();
  }

  checkSecretStrength(): void {
    const secret = this.checkerSecret();
    if (!secret.trim()) {
      this.checkerReport.set(null);
      this.checkerError.set('');
      return;
    }
    this.checkerError.set('');
    this.jwt
      .analyzeSecret(secret, this.checkerEncoding(), this.workbench.source())
      .pipe(
        catchError(err => {
          this.checkerReport.set(null);
          this.checkerError.set(
            this.workbench.extractErrorMessage(err, 'Could not analyze secret.'),
          );
          return EMPTY;
        }),
        takeUntilDestroyed(this.destroyRef),
      )
      .subscribe(report => {
        this.checkerReport.set(report);
      });
  }
}
