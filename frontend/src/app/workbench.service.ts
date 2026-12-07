import { Injectable, signal } from '@angular/core';
import {
  AppTab,
  AsymmetricAlgorithm,
  Format,
  GeneratorPreferences,
  JwtSigningAlgorithm,
  KeyMode,
  KeyPairResult,
  KeyResult,
  KeyType,
  MAX_BITS,
  MIN_BITS,
  PREFS_STORAGE_KEY,
  SecretEncoding,
  SnippetLanguage,
  Source,
} from './key.models';

@Injectable({ providedIn: 'root' })
export class WorkbenchService {
  readonly activeTab = signal<AppTab>('generator');
  readonly source = signal<Source>('server');

  // Shared latest outputs for "Use generated key" across tools (in-memory only, never persisted)
  readonly latestSymmetricKey = signal<KeyResult | null>(null);
  readonly latestKeyPair = signal<KeyPairResult | null>(null);

  // Shared hand-off state from Test Token Builder -> JWT Decoder & Verifier
  readonly jwtInput = signal('');
  readonly verifyAlg = signal<JwtSigningAlgorithm | ''>('');
  readonly verifySecret = signal('');
  readonly verifyEncoding = signal<SecretEncoding>('UTF8');
  readonly verifyPublicKeyPem = signal('');

  readonly toast = signal('');
  private toastTimer?: ReturnType<typeof setTimeout>;

  notify(message: string): void {
    clearTimeout(this.toastTimer);
    this.toast.set(message);
    this.toastTimer = setTimeout(() => this.toast.set(''), 2500);
  }

  async copyText(text: string, successMessage = 'Copied to clipboard'): Promise<void> {
    try {
      await navigator.clipboard.writeText(text);
      this.notify(successMessage);
    } catch {
      this.notify('Copy was blocked. Reveal and copy it manually.');
    }
  }

  triggerDownload(filename: string, content: string): void {
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }

  extractErrorMessage(err: unknown, fallback: string): string {
    if (err && typeof err === 'object') {
      const httpErr = err as { error?: { detail?: string }; message?: string };
      if (httpErr.error?.detail) return httpErr.error.detail;
      if (httpErr.message && !httpErr.message.startsWith('Http failure')) return httpErr.message;
    }
    return fallback;
  }

  openInDecoder(opts: {
    token: string;
    algorithm: JwtSigningAlgorithm;
    secret?: string;
    secretEncoding?: SecretEncoding;
    publicKeyPem?: string;
  }): void {
    this.jwtInput.set(opts.token);
    this.verifyAlg.set(opts.algorithm);
    if (opts.publicKeyPem !== undefined) {
      this.verifyPublicKeyPem.set(opts.publicKeyPem);
    }
    if (opts.secret !== undefined) {
      this.verifySecret.set(opts.secret);
    }
    if (opts.secretEncoding !== undefined) {
      this.verifyEncoding.set(opts.secretEncoding);
    }
    this.activeTab.set('jwt');
  }

  loadPreferences(): Partial<GeneratorPreferences> {
    try {
      const raw = localStorage.getItem(PREFS_STORAGE_KEY);
      if (!raw) return {};
      const parsed = JSON.parse(raw) as Partial<GeneratorPreferences>;
      const safe: Partial<GeneratorPreferences> = {};
      if (parsed.type === 'ALPHANUMERIC' || parsed.type === 'SYMBOLS' || parsed.type === 'BASE64URL') {
        safe.type = parsed.type;
      }
      if (
        typeof parsed.bits === 'number' &&
        parsed.bits >= MIN_BITS &&
        parsed.bits <= MAX_BITS &&
        parsed.bits % 8 === 0
      ) {
        safe.bits = parsed.bits;
      }
      if (parsed.source === 'server' || parsed.source === 'browser') {
        safe.source = parsed.source;
      }
      if (parsed.format === 'raw' || parsed.format === 'env' || parsed.format === 'yaml') {
        safe.format = parsed.format;
      }
      if (parsed.keyMode === 'symmetric' || parsed.keyMode === 'asymmetric') {
        safe.keyMode = parsed.keyMode;
      }
      if (parsed.asymmetricAlgorithm === 'RS256' || parsed.asymmetricAlgorithm === 'ES256') {
        safe.asymmetricAlgorithm = parsed.asymmetricAlgorithm;
      }
      if (parsed.rsaBits === 2048 || parsed.rsaBits === 3072 || parsed.rsaBits === 4096) {
        safe.rsaBits = parsed.rsaBits;
      }
      if (
        parsed.snippetLang === 'java' ||
        parsed.snippetLang === 'spring' ||
        parsed.snippetLang === 'node' ||
        parsed.snippetLang === 'python' ||
        parsed.snippetLang === 'go'
      ) {
        safe.snippetLang = parsed.snippetLang;
      }
      return safe;
    } catch {
      return {};
    }
  }

  savePreferences(prefs: {
    type: KeyType;
    bits: number;
    source: Source;
    format: Format;
    keyMode: KeyMode;
    asymmetricAlgorithm: AsymmetricAlgorithm;
    rsaBits: number;
    snippetLang: SnippetLanguage;
  }): void {
    try {
      // Never persist generated keys, private keys, tokens or pasted secrets.
      localStorage.setItem(PREFS_STORAGE_KEY, JSON.stringify(prefs));
    } catch {
      // Ignore storage quota or private mode failures
    }
  }
}
