import { HttpClient } from '@angular/common/http';
import { Injectable, inject } from '@angular/core';
import { Observable, defer, from, of, timeout } from 'rxjs';
import {
  DecodedJwtResult,
  JwtSigningAlgorithm,
  SecretEncoding,
  SignJwtResult,
  Source,
  StrengthIssue,
  StrengthReport,
  VerifyJwtResult,
} from './key.models';
import { toBase64Url } from './key.service';

const COMMON_WEAK_SECRETS = new Set([
  'secret', 'mysecret', 'my-secret', 'jwt-secret', 'jwt_secret', 'jwtsecret',
  'password', 'password123', '123456', '12345678', '123456789', '1234567890',
  'abc123', 'abcd1234', 'qwerty', 'letmein', 'admin', 'changeme', 'change-me',
  'default', 'dev', 'test', 'supersecret', 'super-secret', 'topsecret',
  'your-256-bit-secret', 'your-secret-key', 'secretkey', 'secret-key',
  'keyforge', 'shhhhh', 'hello',
]);
const COMMON_TOKENS = ['secret', 'password', 'changeme', 'qwerty', 'admin', 'letmein', 'default', '123456', 'jwt'];
const KEYBOARD_ROW = 'qwertyuiopasdfghjklzxcvbnm';

export interface VerifyRequestPayload {
  token: string;
  algorithm: JwtSigningAlgorithm | '';
  secret?: string;
  secretEncoding?: SecretEncoding;
  publicKeyPem?: string;
}

export interface SignRequestPayload {
  algorithm: JwtSigningAlgorithm;
  claims: Record<string, unknown>;
  expiresInSeconds?: number | null;
  includeIat?: boolean;
  secret?: string;
  secretEncoding?: SecretEncoding;
  privateKeyPem?: string;
}

@Injectable({ providedIn: 'root' })
export class JwtService {
  private readonly http = inject(HttpClient);

  decodeLocally(token: string): DecodedJwtResult {
    const trimmed = token.trim();
    if (!trimmed) {
      throw new Error('Paste a JWT token to decode.');
    }
    const parts = trimmed.split('.');
    if (parts.length !== 3) {
      throw new Error('JWT must have 3 dot-separated parts (header.payload.signature).');
    }
    if (!parts[0] || !parts[1]) {
      throw new Error('JWT header and payload must not be empty.');
    }
    const header = parseJsonObject(decodeBase64UrlToUtf8(parts[0], 'header'), 'header');
    const payload = parseJsonObject(decodeBase64UrlToUtf8(parts[1], 'payload'), 'payload');

    const alg = typeof header['alg'] === 'string' ? header['alg'] : null;
    const typ = typeof header['typ'] === 'string' ? header['typ'] : null;
    const exp = typeof payload['exp'] === 'number' ? payload['exp'] : null;
    const iat = typeof payload['iat'] === 'number' ? payload['iat'] : null;
    const nbf = typeof payload['nbf'] === 'number' ? payload['nbf'] : null;
    const now = Math.floor(Date.now() / 1000);

    return {
      header,
      payload,
      signature: parts[2],
      alg,
      typ,
      exp,
      iat,
      nbf,
      expired: exp !== null && now >= exp,
      notYetValid: nbf !== null && now < nbf,
    };
  }

  verify(request: VerifyRequestPayload, source: Source): Observable<VerifyJwtResult> {
    if (source === 'server') {
      return this.http.post<VerifyJwtResult>('/api/v1/jwt/verify', request).pipe(timeout(8000));
    }
    return defer(() => from(this.verifyLocally(request)));
  }

  sign(request: SignRequestPayload, source: Source): Observable<SignJwtResult> {
    if (source === 'server') {
      return this.http.post<SignJwtResult>('/api/v1/jwt/sign', request).pipe(timeout(8000));
    }
    return defer(() => from(this.signLocally(request)));
  }

  analyzeSecret(secret: string, encoding: SecretEncoding, source: Source): Observable<StrengthReport> {
    if (source === 'server') {
      return this.http
        .post<StrengthReport>('/api/v1/keys/analyze', { secret, encoding })
        .pipe(timeout(8000));
    }
    return defer(() => of(this.analyzeSecretLocally(secret, encoding)));
  }

  async verifyLocally(request: VerifyRequestPayload): Promise<VerifyJwtResult> {
    const decoded = this.decodeLocally(request.token);
    const parts = request.token.trim().split('.');
    const signingInput = new TextEncoder().encode(`${parts[0]}.${parts[1]}`);
    const sigBytes = decodeBase64UrlToBytes(parts[2], 'signature');
    const headerAlg = decoded.alg;
    const targetAlg = (request.algorithm || headerAlg || '') as JwtSigningAlgorithm;
    if (!targetAlg) {
      throw new Error('Choose a signing algorithm or provide a JWT with an alg header.');
    }
    const algorithmMismatch = headerAlg !== null && headerAlg !== targetAlg;

    let valid = false;
    if (sigBytes.length > 0) {
      if (targetAlg === 'HS256' || targetAlg === 'HS384' || targetAlg === 'HS512') {
        if (!request.secret) {
          throw new Error(`Enter a secret to verify ${targetAlg}.`);
        }
        const secretBytes = decodeSecretBytes(request.secret, request.secretEncoding ?? 'UTF8');
        const key = await crypto.subtle.importKey(
          'raw',
          toArrayBuffer(secretBytes),
          { name: 'HMAC', hash: hmacHashName(targetAlg) },
          false,
          ['verify'],
        );
        valid = await crypto.subtle.verify(
          'HMAC',
          key,
          toArrayBuffer(sigBytes),
          toArrayBuffer(signingInput),
        );
      } else if (targetAlg === 'RS256' || targetAlg === 'ES256') {
        if (!request.publicKeyPem?.trim()) {
          throw new Error(`Paste a PEM public key to verify ${targetAlg}.`);
        }
        const spki = decodePemToBytes(request.publicKeyPem, 'PUBLIC KEY');
        const key = await crypto.subtle.importKey(
          'spki',
          toArrayBuffer(spki),
          targetAlg === 'RS256'
            ? { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }
            : { name: 'ECDSA', namedCurve: 'P-256' },
          false,
          ['verify'],
        );
        valid = await crypto.subtle.verify(
          targetAlg === 'RS256' ? 'RSASSA-PKCS1-v1_5' : { name: 'ECDSA', hash: 'SHA-256' },
          key,
          toArrayBuffer(sigBytes),
          toArrayBuffer(signingInput),
        );
      } else {
        throw new Error(`Unsupported JWT algorithm: ${targetAlg}`);
      }
    }

    const message = valid
      ? algorithmMismatch
        ? `Signature verified with ${targetAlg} (header declares ${headerAlg}).`
        : `Signature verified with ${targetAlg}.`
      : `Signature does not match the provided key for ${targetAlg}.`;

    return {
      valid,
      headerAlg,
      verifiedWith: targetAlg,
      algorithmMismatch,
      message,
    };
  }

  async signLocally(request: SignRequestPayload): Promise<SignJwtResult> {
    const alg = request.algorithm;
    const header: Record<string, unknown> = { alg, typ: 'JWT' };
    const payload: Record<string, unknown> = { ...(request.claims ?? {}) };
    const now = Math.floor(Date.now() / 1000);
    if ((request.includeIat ?? true) && payload['iat'] === undefined) {
      payload['iat'] = now;
    }
    if (request.expiresInSeconds && request.expiresInSeconds > 0) {
      payload['exp'] = now + request.expiresInSeconds;
    }

    const encoder = new TextEncoder();
    const headerPart = toBase64Url(encoder.encode(JSON.stringify(header)));
    const payloadPart = toBase64Url(encoder.encode(JSON.stringify(payload)));
    const signingInput = `${headerPart}.${payloadPart}`;
    const signingBytes = encoder.encode(signingInput);

    let signatureBytes: ArrayBuffer;
    if (alg === 'HS256' || alg === 'HS384' || alg === 'HS512') {
      if (!request.secret) {
        throw new Error(`Enter a signing secret for ${alg}.`);
      }
      const secretBytes = decodeSecretBytes(request.secret, request.secretEncoding ?? 'UTF8');
      const key = await crypto.subtle.importKey(
        'raw',
        toArrayBuffer(secretBytes),
        { name: 'HMAC', hash: hmacHashName(alg) },
        false,
        ['sign'],
      );
      signatureBytes = await crypto.subtle.sign('HMAC', key, toArrayBuffer(signingBytes));
    } else {
      if (!request.privateKeyPem?.trim()) {
        throw new Error(`Paste a PKCS#8 private key PEM for ${alg}.`);
      }
      const pkcs8 = decodePemToBytes(request.privateKeyPem, 'PRIVATE KEY');
      const key = await crypto.subtle.importKey(
        'pkcs8',
        toArrayBuffer(pkcs8),
        alg === 'RS256'
          ? { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }
          : { name: 'ECDSA', namedCurve: 'P-256' },
        false,
        ['sign'],
      );
      signatureBytes = await crypto.subtle.sign(
        alg === 'RS256' ? 'RSASSA-PKCS1-v1_5' : { name: 'ECDSA', hash: 'SHA-256' },
        key,
        toArrayBuffer(signingBytes),
      );
    }

    const token = `${signingInput}.${toBase64Url(new Uint8Array(signatureBytes))}`;
    return { token, header, payload };
  }

  analyzeSecretLocally(secret: string, encoding: SecretEncoding): StrengthReport {
    if (!secret.trim()) {
      throw new Error('Paste a secret to analyze.');
    }
    const bytes = decodeSecretBytes(secret, encoding);
    const bitLength = bytes.length * 8;
    const trimmed = secret.trim();
    const characterCount = secret.length;
    const uniqueCharacters = new Set(secret).size;
    const rawShannonBits =
      encoding === 'BASE64URL'
        ? Math.max(shannonPerByte(bytes) * bytes.length, shannonPerChar(trimmed) * trimmed.length)
        : shannonPerChar(secret) * characterCount;

    const issues: StrengthIssue[] = [];
    let predictable = false;
    let effectiveEntropy = Math.min(bitLength, rawShannonBits);

    if (bitLength < 128) {
      issues.push({
        code: 'TOO_SHORT_CRITICAL',
        severity: 'CRITICAL',
        message: `Only ${bitLength} bits (${bytes.length} bytes). Too short for cryptographic signing.`,
      });
    } else if (bitLength < 256) {
      issues.push({
        code: 'TOO_SHORT_JWT',
        severity: 'WARNING',
        message: `${bitLength} bits is below the 256-bit minimum required for HS256 (RFC 7518).`,
      });
    }

    const normalized = secret.trim().toLowerCase();
    if (COMMON_WEAK_SECRETS.has(normalized) || containsWeakToken(normalized)) {
      predictable = true;
      effectiveEntropy = Math.min(effectiveEntropy, 32);
      issues.push({
        code: 'COMMON_SECRET',
        severity: 'CRITICAL',
        message: 'Contains or matches a commonly guessed placeholder or default secret.',
      });
    }

    if (/(.)\1{3,}/.test(secret) || /(.{2,6})\1{2,}/.test(secret)) {
      predictable = true;
      effectiveEntropy *= 0.55;
      issues.push({
        code: 'REPEATED_PATTERN',
        severity: 'WARNING',
        message: 'Contains repeated characters or repeating patterns that reduce effective randomness.',
      });
    }

    if (hasSequentialRun(normalized, 4)) {
      predictable = true;
      effectiveEntropy *= 0.65;
      issues.push({
        code: 'SEQUENTIAL_PATTERN',
        severity: 'WARNING',
        message: 'Contains sequential characters or keyboard runs (for example 1234, abcd or qwer).',
      });
    }

    if (encoding === 'UTF8' && characterCount >= 8) {
      if (uniqueCharacters / characterCount < 0.35) {
        predictable = true;
        effectiveEntropy *= 0.7;
        issues.push({
          code: 'LOW_VARIETY',
          severity: 'WARNING',
          message: `Low character diversity (${uniqueCharacters} unique characters across ${characterCount}).`,
        });
      }
      if (/^\d+$/.test(secret)) {
        predictable = true;
        effectiveEntropy = Math.min(effectiveEntropy, characterCount * 3.32);
        issues.push({
          code: 'DIGITS_ONLY',
          severity: 'WARNING',
          message: 'Digits-only secrets carry ~3.32 bits per character instead of full random byte entropy.',
        });
      } else if (/^[a-z]+$/.test(secret) || /^[A-Z]+$/.test(secret)) {
        issues.push({
          code: 'SINGLE_CASE_LETTERS',
          severity: 'INFO',
          message: 'Single-case letters only; mixing upper, lower, digits and symbols increases density.',
        });
      } else if (/^[0-9a-fA-F]+$/.test(secret) && bitLength < 512) {
        issues.push({
          code: 'HEX_ENCODED',
          severity: 'INFO',
          message: 'Hexadecimal characters hold 4 bits per character (use 64 hex chars for 256 bits).',
        });
      }
    }

    const estimatedEntropyBits = Math.max(0, Math.floor(effectiveEntropy));
    let effectiveScoreBits = predictable
      ? Math.min(estimatedEntropyBits, 96)
      : Math.min(bitLength, Math.max(estimatedEntropyBits, Math.floor(bitLength / 2)));
    if (!predictable && rawShannonBits >= bitLength * 0.6) {
      effectiveScoreBits = bitLength;
    }

    let label: string;
    let level: number;
    if (predictable || bitLength < 128 || estimatedEntropyBits < 96) {
      label = 'Weak';
      level = 1;
    } else if (bitLength < 256 || estimatedEntropyBits < 180) {
      label = 'Moderate';
      level = 2;
    } else if (effectiveScoreBits < 384) {
      label = 'Strong';
      level = 3;
    } else {
      label = 'Very strong';
      level = 4;
    }

    if (issues.length === 0) {
      issues.push({
        code: 'LOOKS_RANDOM',
        severity: 'INFO',
        message: 'No obvious predictability patterns detected and length meets HS256 requirements.',
      });
    }

    const compatibleAlgorithms: string[] = [];
    if (!predictable && estimatedEntropyBits >= 160) {
      if (bitLength >= 256) compatibleAlgorithms.push('HS256');
      if (bitLength >= 384) compatibleAlgorithms.push('HS384');
      if (bitLength >= 512) compatibleAlgorithms.push('HS512');
    }

    return {
      byteLength: bytes.length,
      bitLength,
      characterCount,
      uniqueCharacters,
      estimatedEntropyBits,
      label,
      level,
      predictable,
      issues,
      compatibleAlgorithms,
    };
  }
}

export function decodeSecretBytes(secret: string, encoding: SecretEncoding): Uint8Array {
  if (encoding === 'BASE64URL') {
    return decodeBase64UrlToBytes(secret.trim(), 'secret');
  }
  return new TextEncoder().encode(secret);
}

function decodeBase64UrlToBytes(input: string, label: string): Uint8Array {
  if (input === '') return new Uint8Array(0);
  if (!/^[A-Za-z0-9\-_]+={0,2}$/.test(input)) {
    throw new Error(`Invalid Base64URL in ${label}.`);
  }
  const padded = input.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (input.length % 4)) % 4);
  try {
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  } catch {
    throw new Error(`Invalid Base64URL in ${label}.`);
  }
}

function decodeBase64UrlToUtf8(input: string, label: string): string {
  const bytes = decodeBase64UrlToBytes(input, label);
  return new TextDecoder().decode(bytes);
}

function parseJsonObject(json: string, label: string): Record<string, unknown> {
  try {
    const parsed = JSON.parse(json);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error(`JWT ${label} must be a JSON object.`);
    }
    return parsed as Record<string, unknown>;
  } catch (err) {
    if (err instanceof Error && err.message.startsWith('JWT ')) throw err;
    throw new Error(`Invalid JSON in JWT ${label}.`);
  }
}

function decodePemToBytes(pem: string, expectedLabel: string): Uint8Array {
  const begin = `-----BEGIN ${expectedLabel}-----`;
  const end = `-----END ${expectedLabel}-----`;
  const normalized = pem.replace(/\r\n/g, '\n').trim();
  if (!normalized.includes(begin) || !normalized.includes(end)) {
    throw new Error(`Expected PEM block starting with ${begin}.`);
  }
  const body = normalized.replace(begin, '').replace(end, '').replace(/\s+/g, '');
  try {
    const binary = atob(body);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  } catch {
    throw new Error('Invalid Base64 inside PEM block.');
  }
}

function hmacHashName(alg: 'HS256' | 'HS384' | 'HS512'): string {
  switch (alg) {
    case 'HS256': return 'SHA-256';
    case 'HS384': return 'SHA-384';
    case 'HS512': return 'SHA-512';
  }
}

function toArrayBuffer(view: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(view.byteLength);
  copy.set(view);
  return copy.buffer;
}

function containsWeakToken(normalized: string): boolean {
  if (normalized.length > 48) return false;
  return COMMON_TOKENS.some(token => normalized.includes(token) && normalized.length <= token.length + 12);
}

function hasSequentialRun(s: string, runLength: number): boolean {
  if (s.length < runLength) return false;
  let asc = 1;
  let desc = 1;
  for (let i = 1; i < s.length; i++) {
    const prev = s.charCodeAt(i - 1);
    const curr = s.charCodeAt(i);
    const isAlnum = /[a-z0-9]/.test(s[i - 1]) && /[a-z0-9]/.test(s[i]);
    if (isAlnum && curr - prev === 1) {
      asc++;
      desc = 1;
    } else if (isAlnum && prev - curr === 1) {
      desc++;
      asc = 1;
    } else {
      asc = 1;
      desc = 1;
    }
    if (asc >= runLength || desc >= runLength) return true;
  }
  for (let i = 0; i <= KEYBOARD_ROW.length - runLength; i++) {
    const slice = KEYBOARD_ROW.slice(i, i + runLength);
    if (s.includes(slice) || s.includes(slice.split('').reverse().join(''))) return true;
  }
  return false;
}

function shannonPerChar(s: string): number {
  const counts = new Map<string, number>();
  for (const ch of s) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / s.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function shannonPerByte(bytes: Uint8Array): number {
  if (bytes.length === 0) return 0;
  const counts = new Int32Array(256);
  for (const b of bytes) counts[b]++;
  let entropy = 0;
  for (const count of counts) {
    if (count > 0) {
      const p = count / bytes.length;
      entropy -= p * Math.log2(p);
    }
  }
  return entropy;
}
