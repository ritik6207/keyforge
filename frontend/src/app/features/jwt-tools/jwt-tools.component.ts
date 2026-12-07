import { Component, DestroyRef, computed, effect, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { EMPTY, catchError } from 'rxjs';
import { JwtService } from '../../jwt.service';
import { DecodedJwtResult, VerifyJwtResult } from '../../key.models';
import { EyeToggleComponent } from '../../shared/eye-toggle.component';
import { WorkbenchService } from '../../workbench.service';

@Component({
  selector: 'app-jwt-tools',
  standalone: true,
  imports: [EyeToggleComponent],
  templateUrl: './jwt-tools.component.html',
})
export class JwtToolsComponent {
  private readonly jwt = inject(JwtService);
  private readonly workbench = inject(WorkbenchService);
  private readonly destroyRef = inject(DestroyRef);

  readonly jwtInput = this.workbench.jwtInput;
  readonly verifyAlg = this.workbench.verifyAlg;
  readonly verifySecret = this.workbench.verifySecret;
  readonly verifyEncoding = this.workbench.verifyEncoding;
  readonly verifyPublicKeyPem = this.workbench.verifyPublicKeyPem;

  readonly decodedJwt = signal<DecodedJwtResult | null>(null);
  readonly decodeError = signal('');
  readonly verifySecretRevealed = signal(false);
  readonly verifyResult = signal<VerifyJwtResult | null>(null);
  readonly verifyError = signal('');
  readonly verifyLoading = signal(false);

  readonly isAsymmetricVerifyAlg = computed(() => {
    const effective = this.verifyAlg() || this.decodedJwt()?.alg || '';
    return effective === 'RS256' || effective === 'ES256';
  });

  constructor() {
    effect(
      () => {
        const value = this.jwtInput();
        this.verifyResult.set(null);
        this.verifyError.set('');
        if (!value.trim()) {
          this.decodedJwt.set(null);
          this.decodeError.set('');
          return;
        }
        try {
          this.decodedJwt.set(this.jwt.decodeLocally(value));
          this.decodeError.set('');
        } catch (err) {
          this.decodedJwt.set(null);
          this.decodeError.set(err instanceof Error ? err.message : 'Invalid JWT.');
        }
      },
      { allowSignalWrites: true },
    );
  }

  onJwtInput(value: string): void {
    this.jwtInput.set(value);
  }

  useGeneratedKey(): void {
    if (this.isAsymmetricVerifyAlg()) {
      const pair = this.workbench.latestKeyPair();
      if (!pair) {
        this.workbench.notify('Generate an RS256 or ES256 key pair first.');
        return;
      }
      this.verifyPublicKeyPem.set(pair.publicKeyPem);
      this.workbench.notify(`Loaded generated ${pair.algorithm} public key`);
      return;
    }
    const item = this.workbench.latestSymmetricKey();
    if (!item) {
      this.workbench.notify('Generate a symmetric key first.');
      return;
    }
    this.verifySecret.set(item.key);
    this.verifyEncoding.set(item.type === 'BASE64URL' ? 'BASE64URL' : 'UTF8');
    this.workbench.notify('Loaded generated secret key');
  }

  verifySignature(): void {
    this.verifyResult.set(null);
    this.verifyError.set('');
    this.verifyLoading.set(true);

    this.jwt
      .verify(
        {
          token: this.jwtInput(),
          algorithm: this.verifyAlg(),
          secret: this.verifySecret(),
          secretEncoding: this.verifyEncoding(),
          publicKeyPem: this.verifyPublicKeyPem(),
        },
        this.workbench.source(),
      )
      .pipe(
        catchError(err => {
          this.verifyLoading.set(false);
          this.verifyError.set(this.workbench.extractErrorMessage(err, 'Verification failed.'));
          return EMPTY;
        }),
        takeUntilDestroyed(this.destroyRef),
      )
      .subscribe(res => {
        this.verifyResult.set(res);
        this.verifyLoading.set(false);
      });
  }

  copyJson(obj: Record<string, unknown>, message: string): void {
    void this.workbench.copyText(this.formatJson(obj), message);
  }

  formatJson(obj: Record<string, unknown>): string {
    return JSON.stringify(obj, null, 2);
  }

  formatEpoch(epochSeconds: number | null): string {
    if (epochSeconds === null) return 'Not set';
    return new Date(epochSeconds * 1000).toLocaleString();
  }

  expirySummary(decoded: DecodedJwtResult): string {
    if (decoded.exp === null) return 'No expiration (exp) claim';
    const diffSec = decoded.exp - Math.floor(Date.now() / 1000);
    if (diffSec <= 0) {
      return `Expired ${this.formatDuration(-diffSec)} ago`;
    }
    return `Valid · expires in ${this.formatDuration(diffSec)}`;
  }

  private formatDuration(totalSeconds: number): string {
    if (totalSeconds < 60) return `${totalSeconds}s`;
    const mins = Math.floor(totalSeconds / 60);
    if (mins < 60) return `${mins}m ${totalSeconds % 60}s`;
    const hours = Math.floor(mins / 60);
    if (hours < 24) return `${hours}h ${mins % 60}m`;
    const days = Math.floor(hours / 24);
    return `${days}d ${hours % 24}h`;
  }
}
