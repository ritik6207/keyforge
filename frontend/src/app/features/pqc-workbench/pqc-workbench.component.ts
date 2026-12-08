import { Component, DestroyRef, computed, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { EMPTY, catchError } from 'rxjs';
import {
  KemDecapsulationResult,
  KemEncapsulationResult,
  PQC_ALGORITHMS,
  PqcAlgorithm,
  PqcAlgorithmInfo,
  PqcKeyPairResult,
  PqcSignatureResult,
  PqcStandardGroup,
  PqcVerifyResult,
} from '../../key.models';
import { PqcService } from '../../pqc.service';
import { WorkbenchService } from '../../workbench.service';

@Component({
  selector: 'app-pqc-workbench',
  standalone: true,
  templateUrl: './pqc-workbench.component.html',
})
export class PqcWorkbenchComponent {
  private readonly pqc = inject(PqcService);
  private readonly workbench = inject(WorkbenchService);
  private readonly destroyRef = inject(DestroyRef);

  readonly groups: { id: PqcStandardGroup; label: string; standard: string }[] = [
    { id: 'ML-KEM', label: 'ML-KEM', standard: 'FIPS 203' },
    { id: 'ML-DSA', label: 'ML-DSA', standard: 'FIPS 204' },
    { id: 'SLH-DSA', label: 'SLH-DSA', standard: 'FIPS 205' },
  ];

  readonly selectedGroup = signal<PqcStandardGroup>('ML-KEM');
  readonly selectedAlgorithm = signal<PqcAlgorithm>('ML_KEM_768');

  readonly groupAlgorithms = computed<PqcAlgorithmInfo[]>(() =>
    PQC_ALGORITHMS.filter(a => a.group === this.selectedGroup()),
  );
  readonly activeInfo = computed<PqcAlgorithmInfo>(
    () => PQC_ALGORITHMS.find(a => a.id === this.selectedAlgorithm()) ?? PQC_ALGORITHMS[1],
  );
  readonly isKem = computed(() => this.activeInfo().family === 'KEM');

  readonly keyPair = signal<PqcKeyPairResult | null>(null);
  readonly revealed = signal(false);
  readonly generating = signal(false);
  readonly keyError = signal('');

  // KEM operation state
  readonly kemOp = signal<'encapsulate' | 'decapsulate'>('encapsulate');
  readonly kemPublicKeyPem = signal('');
  readonly kemPrivateKeyPem = signal('');
  readonly kemCiphertextInput = signal('');
  readonly kemEncapResult = signal<KemEncapsulationResult | null>(null);
  readonly kemDecapResult = signal<KemDecapsulationResult | null>(null);
  readonly secretRevealed = signal(false);

  // Signature operation state
  readonly sigOp = signal<'sign' | 'verify'>('sign');
  readonly messageInput = signal('{"sub":"service-account","pqc":"ML-DSA"}');
  readonly sigPrivateKeyPem = signal('');
  readonly sigPublicKeyPem = signal('');
  readonly signatureInput = signal('');
  readonly signResult = signal<PqcSignatureResult | null>(null);
  readonly verifyResult = signal<PqcVerifyResult | null>(null);

  readonly opLoading = signal(false);
  readonly opError = signal('');

  readonly displayPrivatePem = computed(() => {
    const pair = this.keyPair();
    if (!pair) return '';
    if (this.revealed()) return pair.privateKeyPem;
    return '-----BEGIN PRIVATE KEY-----\n' + '•'.repeat(48) + '\n-----END PRIVATE KEY-----';
  });

  readonly secretsMatch = computed(() => {
    const enc = this.kemEncapResult();
    const dec = this.kemDecapResult();
    if (!enc || !dec) return null;
    return enc.sharedSecret === dec.sharedSecret;
  });

  selectGroup(group: PqcStandardGroup): void {
    this.selectedGroup.set(group);
    const matches = PQC_ALGORITHMS.filter(a => a.group === group);
    // Prefer level 3 (recommended) when switching groups
    const preferred = matches.find(a => a.nistLevel === 3) ?? matches[0];
    this.selectAlgorithm(preferred.id);
  }

  selectAlgorithm(alg: PqcAlgorithm): void {
    this.selectedAlgorithm.set(alg);
    this.keyPair.set(null);
    this.keyError.set('');
    this.kemEncapResult.set(null);
    this.kemDecapResult.set(null);
    this.signResult.set(null);
    this.verifyResult.set(null);
    this.opError.set('');
  }

  generateKeyPair(): void {
    this.generating.set(true);
    this.keyError.set('');
    this.revealed.set(false);
    this.pqc
      .generateKeyPair(this.selectedAlgorithm())
      .pipe(
        catchError(err => {
          this.generating.set(false);
          this.keyError.set(this.workbench.extractErrorMessage(err, 'Failed to generate post-quantum key pair.'));
          return EMPTY;
        }),
        takeUntilDestroyed(this.destroyRef),
      )
      .subscribe(pair => {
        this.generating.set(false);
        this.keyPair.set(pair);
        if (pair.family === 'KEM') {
          this.kemPublicKeyPem.set(pair.publicKeyPem);
          this.kemPrivateKeyPem.set(pair.privateKeyPem);
        } else {
          this.sigPublicKeyPem.set(pair.publicKeyPem);
          this.sigPrivateKeyPem.set(pair.privateKeyPem);
        }
      });
  }

  useGeneratedKeysForKem(): void {
    const pair = this.keyPair();
    if (!pair || pair.family !== 'KEM') return;
    this.kemPublicKeyPem.set(pair.publicKeyPem);
    this.kemPrivateKeyPem.set(pair.privateKeyPem);
    this.workbench.notify('Loaded generated ML-KEM keys');
  }

  useGeneratedKeysForSig(): void {
    const pair = this.keyPair();
    if (!pair || pair.family !== 'SIGNATURE') return;
    this.sigPublicKeyPem.set(pair.publicKeyPem);
    this.sigPrivateKeyPem.set(pair.privateKeyPem);
    this.workbench.notify('Loaded generated signing keys');
  }

  runEncapsulate(): void {
    this.opLoading.set(true);
    this.opError.set('');
    this.pqc
      .encapsulate(this.selectedAlgorithm(), this.kemPublicKeyPem())
      .pipe(
        catchError(err => {
          this.opLoading.set(false);
          this.opError.set(this.workbench.extractErrorMessage(err, 'Encapsulation failed.'));
          return EMPTY;
        }),
        takeUntilDestroyed(this.destroyRef),
      )
      .subscribe(res => {
        this.opLoading.set(false);
        this.kemEncapResult.set(res);
        this.kemCiphertextInput.set(res.ciphertext);
      });
  }

  runDecapsulate(): void {
    this.opLoading.set(true);
    this.opError.set('');
    this.pqc
      .decapsulate(this.selectedAlgorithm(), this.kemPrivateKeyPem(), this.kemCiphertextInput())
      .pipe(
        catchError(err => {
          this.opLoading.set(false);
          this.opError.set(this.workbench.extractErrorMessage(err, 'Decapsulation failed.'));
          return EMPTY;
        }),
        takeUntilDestroyed(this.destroyRef),
      )
      .subscribe(res => {
        this.opLoading.set(false);
        this.kemDecapResult.set(res);
      });
  }

  runSign(): void {
    this.opLoading.set(true);
    this.opError.set('');
    this.verifyResult.set(null);
    this.pqc
      .sign(this.selectedAlgorithm(), this.sigPrivateKeyPem(), this.messageInput())
      .pipe(
        catchError(err => {
          this.opLoading.set(false);
          this.opError.set(this.workbench.extractErrorMessage(err, 'Signing failed.'));
          return EMPTY;
        }),
        takeUntilDestroyed(this.destroyRef),
      )
      .subscribe(res => {
        this.opLoading.set(false);
        this.signResult.set(res);
        this.signatureInput.set(res.signature);
      });
  }

  runVerify(): void {
    this.opLoading.set(true);
    this.opError.set('');
    this.pqc
      .verify(
        this.selectedAlgorithm(),
        this.sigPublicKeyPem(),
        this.messageInput(),
        this.signatureInput(),
      )
      .pipe(
        catchError(err => {
          this.opLoading.set(false);
          this.opError.set(this.workbench.extractErrorMessage(err, 'Verification failed.'));
          return EMPTY;
        }),
        takeUntilDestroyed(this.destroyRef),
      )
      .subscribe(res => {
        this.opLoading.set(false);
        this.verifyResult.set(res);
      });
  }

  maskSecret(value: string): string {
    return this.secretRevealed() ? value : '•'.repeat(Math.min(value.length, 44));
  }

  copyText(text: string, message: string): void {
    void this.workbench.copyText(text, message);
  }

  downloadPem(kind: 'private' | 'public'): void {
    const pair = this.keyPair();
    if (!pair) return;
    const slug = pair.label.toLowerCase();
    const filename = `${slug}-${kind}.pem`;
    const content = (kind === 'private' ? pair.privateKeyPem : pair.publicKeyPem) + '\n';
    this.workbench.triggerDownload(filename, content);
    this.workbench.notify(`Downloaded ${filename}`);
  }

  downloadEnv(): void {
    const pair = this.keyPair();
    if (!pair) return;
    const escape = (pem: string) => pem.replace(/\n/g, '\\n');
    const content = [
      `PQC_ALGORITHM='${pair.label}'`,
      `PQC_STANDARD='${pair.standard}'`,
      `PQC_PRIVATE_KEY="${escape(pair.privateKeyPem)}"`,
      `PQC_PUBLIC_KEY="${escape(pair.publicKeyPem)}"`,
    ].join('\n') + '\n';
    this.workbench.triggerDownload('.env', content);
    this.workbench.notify('Downloaded .env');
  }
}
