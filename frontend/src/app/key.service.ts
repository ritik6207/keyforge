import { HttpClient } from '@angular/common/http';
import { Injectable, inject } from '@angular/core';
import { Observable, defer, from, of, timeout } from 'rxjs';
import {
  AsymmetricAlgorithm,
  KeyPairResult,
  KeyResult,
  KeyType,
  LabeledKeyResult,
  MAX_BITS,
  MIN_BITS,
  Source,
} from './key.models';

const ALPHANUMERIC = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
// Must match SecretKeyFactory.SYMBOLS in the backend.
export const SYMBOLS = ALPHANUMERIC + '!#%&()*+,-./:;<=>?@[]^_{|}~';

@Injectable({ providedIn: 'root' })
export class KeyService {
  private readonly http = inject(HttpClient);

  generate(bits: number, type: KeyType, source: Source): Observable<KeyResult> {
    if (source === 'server') {
      return this.http.post<KeyResult>('/api/v1/keys', { bits, type }).pipe(timeout(8000));
    }
    return defer(() => of(this.generateLocally(bits, type)));
  }

  generateBatch(
    bits: number,
    type: KeyType,
    labels: string[],
    source: Source,
  ): Observable<LabeledKeyResult[]> {
    if (source === 'server') {
      return this.http
        .post<LabeledKeyResult[]>('/api/v1/keys/batch', { bits, type, labels })
        .pipe(timeout(8000));
    }
    return defer(() =>
      of(labels.map(label => ({ label, ...this.generateLocally(bits, type) }))),
    );
  }

  generateKeyPair(
    algorithm: AsymmetricAlgorithm,
    bits: number,
    source: Source,
  ): Observable<KeyPairResult> {
    if (source === 'server') {
      return this.http
        .post<KeyPairResult>('/api/v1/keypairs', { algorithm, bits })
        .pipe(timeout(12000));
    }
    return defer(() => from(this.generateKeyPairLocally(algorithm, bits)));
  }

  generateLocally(bits: number, type: KeyType): KeyResult {
    if (bits < MIN_BITS || bits > MAX_BITS || bits % 8 !== 0) {
      throw new RangeError('bits must be a multiple of 8 between 32 and 512');
    }
    if (type === 'BASE64URL') {
      const bytes = crypto.getRandomValues(new Uint8Array(bits / 8));
      const key = toBase64Url(bytes);
      return { key, bits, type, entropyBits: bits };
    }
    const alphabet = type === 'SYMBOLS' ? SYMBOLS : ALPHANUMERIC;
    const perChar = Math.log2(alphabet.length);
    const length = Math.ceil(bits / perChar);
    // Rejection sampling: discard bytes that would bias the modulo.
    const limit = 256 - (256 % alphabet.length);
    let key = '';
    while (key.length < length) {
      for (const byte of crypto.getRandomValues(new Uint8Array(length))) {
        if (byte < limit && key.length < length) key += alphabet[byte % alphabet.length];
      }
    }
    return { key, bits, type, entropyBits: Math.floor(length * perChar) };
  }

  async generateKeyPairLocally(
    algorithm: AsymmetricAlgorithm,
    bits: number,
  ): Promise<KeyPairResult> {
    const keyParams: RsaHashedKeyGenParams | EcKeyGenParams =
      algorithm === 'RS256'
        ? {
            name: 'RSASSA-PKCS1-v1_5',
            modulusLength: bits,
            publicExponent: new Uint8Array([1, 0, 1]),
            hash: 'SHA-256',
          }
        : {
            name: 'ECDSA',
            namedCurve: 'P-256',
          };

    const effectiveBits = algorithm === 'ES256' ? 256 : bits;
    const pair = await crypto.subtle.generateKey(keyParams, true, ['sign', 'verify']);
    const [pkcs8, spki, jwk] = await Promise.all([
      crypto.subtle.exportKey('pkcs8', pair.privateKey),
      crypto.subtle.exportKey('spki', pair.publicKey),
      crypto.subtle.exportKey('jwk', pair.publicKey),
    ]);

    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', spki));
    const fingerprint = toBase64Url(digest);
    const { key_ops: _ops, ext: _ext, ...cleanJwk } = jwk;
    return {
      algorithm,
      bits: effectiveBits,
      privateKeyPem: toPem('PRIVATE KEY', new Uint8Array(pkcs8)),
      publicKeyPem: toPem('PUBLIC KEY', new Uint8Array(spki)),
      fingerprint,
      publicJwk: { ...cleanJwk, use: 'sig', alg: algorithm, kid: fingerprint },
    };
  }
}

export function toBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (const b of bytes) {
    binary += String.fromCharCode(b);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function toPem(label: string, der: Uint8Array): string {
  let binary = '';
  for (const b of der) {
    binary += String.fromCharCode(b);
  }
  const b64 = btoa(binary);
  const lines = b64.match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----`;
}
