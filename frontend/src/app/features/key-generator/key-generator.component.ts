import { Component, DestroyRef, HostListener, computed, inject, signal } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { EMPTY, Subject, catchError, switchMap } from 'rxjs';
import {
  ALGORITHMS,
  ASYMMETRIC_ALGORITHMS,
  AsymmetricAlgorithm,
  DEFAULT_ENV_LABELS,
  Format,
  KEY_TYPES,
  KeyMode,
  KeyPairResult,
  KeyResult,
  KeyType,
  LabeledKeyResult,
  MAX_BITS,
  MIN_BITS,
  SnippetLanguage,
  Source,
  buildDummyKey,
  formatEnvFile,
  formatKey,
  formatKeyPairEnvFile,
  sanitizeEnvLabel,
  strengthOf,
} from '../../key.models';
import { AuthService } from '../../auth.service';
import { KeyService } from '../../key.service';
import { WorkbenchService } from '../../workbench.service';
import { CodeSnippetsComponent } from '../code-snippets/code-snippets.component';

interface GenerateTrigger {
  mode: KeyMode;
}

@Component({
  selector: 'app-key-generator',
  standalone: true,
  imports: [CodeSnippetsComponent],
  templateUrl: './key-generator.component.html',
})
export class KeyGeneratorComponent {
  private readonly auth = inject(AuthService);
  private readonly keys = inject(KeyService);
  private readonly workbench = inject(WorkbenchService);
  private readonly destroyRef = inject(DestroyRef);
  private readonly requests = new Subject<GenerateTrigger>();

  readonly canUseAsymmetric = computed(() => this.auth.hasPermission('ASYMMETRIC_KEYPAIR'));
  readonly canUseBatch = computed(() => this.auth.hasPermission('BATCH_KEY_GENERATION'));
  readonly effectiveKeyMode = computed<KeyMode>(() =>
    this.canUseAsymmetric() ? this.keyMode() : 'symmetric',
  );
  readonly effectiveBatchEnabled = computed(() => this.canUseBatch() && this.batchEnabled());

  readonly types = KEY_TYPES;
  readonly algorithms = ALGORITHMS;
  readonly asymmetricAlgorithms = ASYMMETRIC_ALGORITHMS;
  readonly presets = [128, 192, 256, 384, 512];
  readonly ticks = [32, 128, 256, 384, 512];
  readonly formats: { id: Format; label: string }[] = [
    { id: 'raw', label: 'Key only' },
    { id: 'env', label: '.env' },
    { id: 'yaml', label: 'application.yml' },
  ];
  readonly min = MIN_BITS;
  readonly max = MAX_BITS;

  readonly source = this.workbench.source;
  readonly keyMode = signal<KeyMode>('symmetric');
  readonly bits = signal(256);
  readonly type = signal<KeyType>('ALPHANUMERIC');
  readonly asymmetricAlgorithm = signal<AsymmetricAlgorithm>('RS256');
  readonly rsaBits = signal(2048);
  readonly format = signal<Format>('raw');
  readonly batchEnabled = signal(false);
  readonly batchLabelsInput = signal(DEFAULT_ENV_LABELS.join(', '));
  readonly snippetLang = signal<SnippetLanguage>('java');

  readonly isDummyPreview = signal(true);
  readonly result = signal<KeyResult | null>(null);
  readonly batchResults = signal<LabeledKeyResult[]>([]);
  readonly keyPairResult = signal<KeyPairResult | null>(null);
  readonly showPublicJwk = signal(false);
  readonly loading = signal(false);
  readonly error = signal('');
  readonly revealed = signal(false);

  readonly strength = computed(() => strengthOf(this.bits()));
  readonly typeHint = computed(() => this.types.find(t => t.id === this.type())!.hint);
  readonly asymmetricHint = computed(
    () => this.asymmetricAlgorithms.find(a => a.id === this.asymmetricAlgorithm())!.hint,
  );
  readonly asymmetricSizes = computed(
    () => this.asymmetricAlgorithms.find(a => a.id === this.asymmetricAlgorithm())!.sizes,
  );
  readonly fill = computed(() => this.position(this.bits()));
  readonly parsedBatchLabels = computed(() => {
    const items = this.batchLabelsInput()
      .split(',')
      .map(s => s.trim())
      .filter(Boolean)
      .slice(0, 20);
    return items.length > 0 ? items : DEFAULT_ENV_LABELS;
  });

  readonly dummyKey = computed(() => buildDummyKey(this.bits(), this.type()));
  readonly dummyBatchResults = computed<LabeledKeyResult[]>(() =>
    this.parsedBatchLabels().map(label => ({
      label,
      ...buildDummyKey(this.bits(), this.type()),
    })),
  );
  readonly dummyKeyPair = computed<KeyPairResult>(() => {
    const alg = this.asymmetricAlgorithm();
    const bits = alg === 'ES256' ? 256 : this.rsaBits();
    return {
      algorithm: alg,
      bits,
      privateKeyPem:
        '-----BEGIN PRIVATE KEY-----\nDUMMY_PREVIEW_PRIVATE_KEY_CLICK_GENERATE\n-----END PRIVATE KEY-----',
      publicKeyPem:
        '-----BEGIN PUBLIC KEY-----\nDUMMY_PREVIEW_PUBLIC_KEY_CLICK_GENERATE\n-----END PUBLIC KEY-----',
      fingerprint: 'dummy-preview-kid',
      publicJwk: {
        kty: alg === 'ES256' ? 'EC' : 'RSA',
        alg,
        use: 'sig',
        kid: 'dummy-preview-kid',
      },
    };
  });

  readonly display = computed(() => {
    if (this.isDummyPreview()) {
      return formatKey(this.dummyKey().key, this.format());
    }
    const result = this.result();
    if (!result) return '';
    const key = this.revealed() ? result.key : '•'.repeat(result.key.length);
    return formatKey(key, this.format());
  });

  readonly displayPrivatePem = computed(() => {
    if (this.isDummyPreview()) {
      return this.dummyKeyPair().privateKeyPem;
    }
    const pair = this.keyPairResult();
    if (!pair) return '';
    if (this.revealed()) return pair.privateKeyPem;
    return '-----BEGIN PRIVATE KEY-----\n' + '•'.repeat(48) + '\n-----END PRIVATE KEY-----';
  });

  readonly hasGeneratedSymmetricKey = computed(
    () => !this.isDummyPreview() && (this.result() !== null || this.batchResults().length > 0),
  );

  readonly activeSymmetricStats = computed<KeyResult | null>(() => {
    if (this.isDummyPreview()) return this.dummyKey();
    return this.result() ?? this.batchResults()[0] ?? null;
  });

  readonly activeKeyPairView = computed<KeyPairResult | null>(() => {
    if (this.isDummyPreview()) return this.dummyKeyPair();
    return this.keyPairResult();
  });

  constructor() {
    this.restorePreferences();
    this.requests
      .pipe(
        // switchMap drops stale responses, so the key always matches the controls.
        switchMap(({ mode }) => {
          if (mode === 'asymmetric') {
            const alg = this.asymmetricAlgorithm();
            const size = alg === 'ES256' ? 256 : this.rsaBits();
            return this.keys.generateKeyPair(alg, size, this.source()).pipe(
              catchError(() => {
                this.loading.set(false);
                this.error.set(
                  this.source() === 'server'
                    ? 'The key server did not respond.'
                    : 'This browser could not generate a key pair.',
                );
                return EMPTY;
              }),
            );
          }
          if (this.effectiveBatchEnabled()) {
            return this.keys
              .generateBatch(this.bits(), this.type(), this.parsedBatchLabels(), this.source())
              .pipe(
                catchError(() => {
                  this.loading.set(false);
                  this.error.set(
                    this.source() === 'server'
                      ? 'The key server did not respond.'
                      : 'This browser could not generate keys.',
                  );
                  return EMPTY;
                }),
              );
          }
          return this.keys.generate(this.bits(), this.type(), this.source()).pipe(
            catchError(() => {
              this.loading.set(false);
              this.error.set(
                this.source() === 'server'
                  ? 'The key server did not respond.'
                  : 'This browser could not generate a key.',
              );
              return EMPTY;
            }),
          );
        }),
        takeUntilDestroyed(this.destroyRef),
      )
      .subscribe(output => {
        this.isDummyPreview.set(false);
        if (Array.isArray(output)) {
          this.batchResults.set(output);
          this.result.set(null);
          this.keyPairResult.set(null);
          this.workbench.latestSymmetricKey.set(output[0] ?? null);
        } else if ('privateKeyPem' in output) {
          this.keyPairResult.set(output);
          this.result.set(null);
          this.batchResults.set([]);
          this.workbench.latestKeyPair.set(output);
        } else {
          this.result.set(output);
          this.batchResults.set([]);
          this.keyPairResult.set(null);
          this.workbench.latestSymmetricKey.set(output);
        }
        this.loading.set(false);
      });
  }

  @HostListener('window:keydown', ['$event'])
  onKeydown(event: KeyboardEvent): void {
    if (this.workbench.activeTab() !== 'generator') return;
    if (event.ctrlKey || event.metaKey || event.altKey) return;
    const target = event.target as HTMLElement | null;
    if (target) {
      const tag = target.tagName;
      if (tag === 'TEXTAREA' || tag === 'SELECT' || target.isContentEditable) return;
      if (tag === 'INPUT') {
        const inputType = (target as HTMLInputElement).type;
        if (inputType !== 'range' && inputType !== 'checkbox' && inputType !== 'radio') {
          return;
        }
      }
    }
    const key = event.key.toLowerCase();
    if (key === 'g') {
      event.preventDefault();
      if (!this.loading()) this.generate();
    } else if (key === 'c') {
      if (window.getSelection()?.toString()) return;
      event.preventDefault();
      void this.copy();
    } else if (key === 'r') {
      if (this.isDummyPreview()) return;
      event.preventDefault();
      this.revealed.update(v => !v);
    }
  }

  position(bits: number): number {
    return ((bits - MIN_BITS) / (MAX_BITS - MIN_BITS)) * 100;
  }

  generate(): void {
    this.isDummyPreview.set(false);
    this.result.set(null);
    this.batchResults.set([]);
    this.keyPairResult.set(null);
    this.error.set('');
    this.loading.set(true);
    this.requests.next({ mode: this.effectiveKeyMode() });
  }

  showDummyPreview(): void {
    this.isDummyPreview.set(true);
    this.result.set(null);
    this.batchResults.set([]);
    this.keyPairResult.set(null);
    this.error.set('');
    this.loading.set(false);
  }

  selectKeyMode(mode: KeyMode): void {
    this.keyMode.set(mode);
    this.persistPreferences();
    this.showDummyPreview();
  }

  selectBits(bits: number): void {
    this.keyMode.set('symmetric');
    this.bits.set(bits);
    this.persistPreferences();
    this.showDummyPreview();
  }

  selectType(type: KeyType): void {
    this.type.set(type);
    this.persistPreferences();
    this.showDummyPreview();
  }

  selectAsymmetricAlgorithm(alg: AsymmetricAlgorithm): void {
    this.asymmetricAlgorithm.set(alg);
    this.persistPreferences();
    this.showDummyPreview();
  }

  selectRsaBits(bits: number): void {
    this.rsaBits.set(bits);
    this.persistPreferences();
    this.showDummyPreview();
  }

  selectSource(source: Source): void {
    this.source.set(source);
    this.persistPreferences();
    if (this.error()) {
      this.generate();
    } else {
      this.showDummyPreview();
    }
  }

  selectFormat(format: Format): void {
    this.format.set(format);
    this.persistPreferences();
  }

  selectSnippetLang(lang: SnippetLanguage): void {
    this.snippetLang.set(lang);
    this.persistPreferences();
  }

  toggleBatch(enabled: boolean): void {
    this.batchEnabled.set(enabled);
    this.showDummyPreview();
  }

  onSlide(event: Event): void {
    this.bits.set(Number((event.target as HTMLInputElement).value));
    this.showDummyPreview();
  }

  onSlideCommit(): void {
    this.persistPreferences();
    this.showDummyPreview();
  }

  async copy(): Promise<void> {
    if (this.isDummyPreview()) {
      this.workbench.notify('Click Generate new key first');
      return;
    }
    if (this.effectiveKeyMode() === 'asymmetric') {
      const pair = this.keyPairResult();
      if (!pair) return;
      await this.workbench.copyText(pair.privateKeyPem, 'Private key copied to clipboard');
      return;
    }
    if (this.effectiveBatchEnabled()) {
      const items = this.batchResults();
      if (!items.length) return;
      await this.workbench.copyText(formatEnvFile(items), 'All environment keys copied to clipboard');
      return;
    }
    const result = this.result();
    if (!result) return;
    await this.workbench.copyText(formatKey(result.key, this.format()), 'Copied to clipboard');
  }

  async copySingleBatchItem(item: LabeledKeyResult): Promise<void> {
    if (this.isDummyPreview()) return;
    await this.workbench.copyText(
      formatKey(item.key, this.format(), sanitizeEnvLabel(item.label)),
      `Copied ${item.label} key`,
    );
  }

  copyText(text: string, message: string): void {
    if (this.isDummyPreview()) return;
    void this.workbench.copyText(text, message);
  }

  downloadEnv(): void {
    if (this.isDummyPreview()) return;
    if (this.effectiveKeyMode() === 'asymmetric') {
      const pair = this.keyPairResult();
      if (!pair) return;
      this.workbench.triggerDownload('.env', formatKeyPairEnvFile(pair));
      this.workbench.notify('Downloaded .env');
      return;
    }
    if (this.effectiveBatchEnabled()) {
      const items = this.batchResults();
      if (!items.length) return;
      this.workbench.triggerDownload('.env', formatEnvFile(items));
      this.workbench.notify('Downloaded .env');
      return;
    }
    const result = this.result();
    if (!result) return;
    this.workbench.triggerDownload('.env', `JWT_SECRET='${result.key}'\n`);
    this.workbench.notify('Downloaded .env');
  }

  downloadPem(kind: 'private' | 'public'): void {
    if (this.isDummyPreview()) return;
    const pair = this.keyPairResult();
    if (!pair) return;
    const filename =
      kind === 'private'
        ? `${pair.algorithm.toLowerCase()}-private.pem`
        : `${pair.algorithm.toLowerCase()}-public.pem`;
    const content = (kind === 'private' ? pair.privateKeyPem : pair.publicKeyPem) + '\n';
    this.workbench.triggerDownload(filename, content);
    this.workbench.notify(`Downloaded ${filename}`);
  }

  maskKey(key: string): string {
    if (this.isDummyPreview()) return key;
    return this.revealed() ? key : '•'.repeat(key.length);
  }

  formatBatchItem(item: LabeledKeyResult): string {
    const value = this.maskKey(item.key);
    const fmt = this.format();
    if (fmt === 'raw') return value;
    if (fmt === 'env') return `${sanitizeEnvLabel(item.label)}='${value}'`;
    return `${item.label}:\n  secret: '${value}'`;
  }

  formatJson(obj: Record<string, unknown>): string {
    return JSON.stringify(obj, null, 2);
  }

  private restorePreferences(): void {
    const prefs = this.workbench.loadPreferences();
    if (prefs.type) this.type.set(prefs.type);
    if (prefs.bits) this.bits.set(prefs.bits);
    if (prefs.source) this.source.set(prefs.source);
    if (prefs.format) this.format.set(prefs.format);
    if (prefs.keyMode) this.keyMode.set(prefs.keyMode);
    if (prefs.asymmetricAlgorithm) this.asymmetricAlgorithm.set(prefs.asymmetricAlgorithm);
    if (prefs.rsaBits) this.rsaBits.set(prefs.rsaBits);
    if (prefs.snippetLang) this.snippetLang.set(prefs.snippetLang);
  }

  private persistPreferences(): void {
    this.workbench.savePreferences({
      type: this.type(),
      bits: this.bits(),
      source: this.source(),
      format: this.format(),
      keyMode: this.keyMode(),
      asymmetricAlgorithm: this.asymmetricAlgorithm(),
      rsaBits: this.rsaBits(),
      snippetLang: this.snippetLang(),
    });
  }
}
