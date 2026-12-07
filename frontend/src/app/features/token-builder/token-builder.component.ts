import { Component, DestroyRef, computed, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { EMPTY, catchError } from 'rxjs';
import { JwtService } from '../../jwt.service';
import { JwtSigningAlgorithm, SecretEncoding, SignJwtResult } from '../../key.models';
import { EyeToggleComponent } from '../../shared/eye-toggle.component';
import { WorkbenchService } from '../../workbench.service';

@Component({
  selector: 'app-token-builder',
  standalone: true,
  imports: [EyeToggleComponent],
  templateUrl: './token-builder.component.html',
})
export class TokenBuilderComponent {
  private readonly jwt = inject(JwtService);
  private readonly workbench = inject(WorkbenchService);
  private readonly destroyRef = inject(DestroyRef);

  readonly expiryPresets: { label: string; seconds: number | null }[] = [
    { label: '5m', seconds: 300 },
    { label: '15m', seconds: 900 },
    { label: '1h', seconds: 3600 },
    { label: '24h', seconds: 86400 },
    { label: '7d', seconds: 604800 },
    { label: 'No expiry', seconds: null },
  ];

  readonly builderAlg = signal<JwtSigningAlgorithm>('HS256');
  readonly builderSub = signal('user-123');
  readonly builderIss = signal('keyforge.local');
  readonly builderAud = signal('');
  readonly builderCustomClaims = signal('{\n  "role": "developer"\n}');
  readonly builderExpiresIn = signal<number | null>(3600);
  readonly builderIncludeIat = signal(true);
  readonly builderSecret = signal('');
  readonly builderSecretRevealed = signal(false);
  readonly builderEncoding = signal<SecretEncoding>('UTF8');
  readonly builderPrivateKeyPem = signal('');
  readonly builderResult = signal<SignJwtResult | null>(null);
  readonly builderError = signal('');
  readonly builderLoading = signal(false);

  readonly isAsymmetric = computed(() => {
    const alg = this.builderAlg();
    return alg === 'RS256' || alg === 'ES256';
  });

  useGeneratedKey(): void {
    if (this.isAsymmetric()) {
      const pair = this.workbench.latestKeyPair();
      if (!pair) {
        this.workbench.notify('Generate an RS256 or ES256 key pair first.');
        return;
      }
      this.builderAlg.set(pair.algorithm);
      this.builderPrivateKeyPem.set(pair.privateKeyPem);
      this.workbench.notify(`Loaded generated ${pair.algorithm} private key`);
      return;
    }
    const item = this.workbench.latestSymmetricKey();
    if (!item) {
      this.workbench.notify('Generate a symmetric key first.');
      return;
    }
    this.builderSecret.set(item.key);
    this.builderEncoding.set(item.type === 'BASE64URL' ? 'BASE64URL' : 'UTF8');
    if (item.bits >= 512) this.builderAlg.set('HS512');
    else if (item.bits >= 384) this.builderAlg.set('HS384');
    else this.builderAlg.set('HS256');
    this.workbench.notify('Loaded generated secret key');
  }

  signTestToken(): void {
    this.builderError.set('');
    let claims: Record<string, unknown> = {};
    const customRaw = this.builderCustomClaims().trim();
    if (customRaw) {
      try {
        const parsed = JSON.parse(customRaw);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          this.builderError.set('Custom claims must be a JSON object.');
          return;
        }
        claims = { ...(parsed as Record<string, unknown>) };
      } catch {
        this.builderError.set('Custom claims contain invalid JSON.');
        return;
      }
    }
    if (this.builderSub().trim()) claims['sub'] = this.builderSub().trim();
    if (this.builderIss().trim()) claims['iss'] = this.builderIss().trim();
    if (this.builderAud().trim()) claims['aud'] = this.builderAud().trim();

    this.builderLoading.set(true);
    this.jwt
      .sign(
        {
          algorithm: this.builderAlg(),
          claims,
          expiresInSeconds: this.builderExpiresIn(),
          includeIat: this.builderIncludeIat(),
          secret: this.builderSecret(),
          secretEncoding: this.builderEncoding(),
          privateKeyPem: this.builderPrivateKeyPem(),
        },
        this.workbench.source(),
      )
      .pipe(
        catchError(err => {
          this.builderLoading.set(false);
          this.builderError.set(
            this.workbench.extractErrorMessage(err, 'Could not sign test token.'),
          );
          return EMPTY;
        }),
        takeUntilDestroyed(this.destroyRef),
      )
      .subscribe(res => {
        this.builderResult.set(res);
        this.builderLoading.set(false);
      });
  }

  inspectBuiltToken(): void {
    const built = this.builderResult();
    if (!built) return;
    if (this.isAsymmetric()) {
      const pair = this.workbench.latestKeyPair();
      this.workbench.openInDecoder({
        token: built.token,
        algorithm: this.builderAlg(),
        publicKeyPem: pair?.publicKeyPem,
      });
    } else {
      this.workbench.openInDecoder({
        token: built.token,
        algorithm: this.builderAlg(),
        secret: this.builderSecret(),
        secretEncoding: this.builderEncoding(),
      });
    }
  }

  copyToken(token: string): void {
    void this.workbench.copyText(token, 'JWT copied to clipboard');
  }

  formatJson(obj: Record<string, unknown>): string {
    return JSON.stringify(obj, null, 2);
  }
}
