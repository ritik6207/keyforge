export type KeyType = 'ALPHANUMERIC' | 'SYMBOLS' | 'BASE64URL';
export type Source = 'server' | 'browser';
export type Format = 'raw' | 'env' | 'yaml';
export type KeyMode = 'symmetric' | 'asymmetric';
export type AsymmetricAlgorithm = 'RS256' | 'ES256';
export type SymmetricAlgorithm = 'HS256' | 'HS384' | 'HS512';
export type JwtSigningAlgorithm = SymmetricAlgorithm | AsymmetricAlgorithm;
export type SecretEncoding = 'UTF8' | 'BASE64URL';
export type SnippetLanguage = 'java' | 'spring' | 'node' | 'python' | 'go';
export type AppTab = 'generator' | 'jwt' | 'builder' | 'checker' | 'pqc' | 'admin';
export type Role = 'USER' | 'ADMIN';
export type FeaturePermission =
  | 'SYMMETRIC_KEY'
  | 'BATCH_KEY_GENERATION'
  | 'ASYMMETRIC_KEYPAIR'
  | 'JWT_DECODER_VERIFIER'
  | 'TEST_TOKEN_BUILDER'
  | 'STRENGTH_CHECKER'
  | 'POST_QUANTUM_CRYPTO';

export type PqcFamily = 'KEM' | 'SIGNATURE';
export type PqcStandardGroup = 'ML-KEM' | 'ML-DSA' | 'SLH-DSA';
export type PqcAlgorithm =
  | 'ML_KEM_512'
  | 'ML_KEM_768'
  | 'ML_KEM_1024'
  | 'ML_DSA_44'
  | 'ML_DSA_65'
  | 'ML_DSA_87'
  | 'SLH_DSA_SHA2_128F'
  | 'SLH_DSA_SHA2_192F'
  | 'SLH_DSA_SHA2_256F';

export interface PqcAlgorithmInfo {
  id: PqcAlgorithm;
  label: string;
  group: PqcStandardGroup;
  family: PqcFamily;
  standard: string;
  nistLevel: number;
  description: string;
}

export interface PqcKeyPairResult {
  algorithm: PqcAlgorithm;
  label: string;
  family: PqcFamily;
  standard: string;
  nistLevel: number;
  privateKeyPem: string;
  publicKeyPem: string;
  publicKeyBytes: number;
  privateKeyBytes: number;
  fingerprint: string;
}

export interface KemEncapsulationResult {
  algorithm: PqcAlgorithm;
  sharedSecret: string;
  ciphertext: string;
  sharedSecretBytes: number;
  ciphertextBytes: number;
}

export interface KemDecapsulationResult {
  algorithm: PqcAlgorithm;
  sharedSecret: string;
  sharedSecretBytes: number;
}

export interface PqcSignatureResult {
  algorithm: PqcAlgorithm;
  signature: string;
  signatureBytes: number;
}

export interface PqcVerifyResult {
  valid: boolean;
  algorithm: PqcAlgorithm;
  label: string;
  message: string;
}

export interface UserProfile {
  id: number;
  email: string;
  role: Role;
  permissions: FeaturePermission[];
}

export interface AuthResult {
  token: string;
  user: UserProfile;
}

export interface AdminUserSummary {
  id: number;
  email: string;
  role: Role;
  permissions: FeaturePermission[];
  accessCount: number;
  totalFeatures: number;
  createdAt: string;
  updatedAt: string;
}

export interface PermissionCatalogItem {
  id: FeaturePermission;
  label: string;
  description: string;
  defaultForUser: boolean;
}

export interface KeyResult {
  key: string;
  bits: number;
  type: KeyType;
  entropyBits: number;
}

export interface LabeledKeyResult extends KeyResult {
  label: string;
}

export interface KeyPairResult {
  algorithm: AsymmetricAlgorithm;
  bits: number;
  privateKeyPem: string;
  publicKeyPem: string;
  fingerprint: string;
  publicJwk: Record<string, unknown>;
}

export interface StrengthIssue {
  code: string;
  severity: 'CRITICAL' | 'WARNING' | 'INFO';
  message: string;
}

export interface StrengthReport {
  byteLength: number;
  bitLength: number;
  characterCount: number;
  uniqueCharacters: number;
  estimatedEntropyBits: number;
  label: string;
  level: number;
  predictable: boolean;
  issues: StrengthIssue[];
  compatibleAlgorithms: string[];
}

export interface DecodedJwtResult {
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
  signature: string;
  alg: string | null;
  typ: string | null;
  exp: number | null;
  iat: number | null;
  nbf: number | null;
  expired: boolean;
  notYetValid: boolean;
}

export interface VerifyJwtResult {
  valid: boolean;
  headerAlg: string | null;
  verifiedWith: string;
  algorithmMismatch: boolean;
  message: string;
}

export interface SignJwtResult {
  token: string;
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
}

export interface GeneratorPreferences {
  type: KeyType;
  bits: number;
  source: Source;
  format: Format;
  keyMode: KeyMode;
  asymmetricAlgorithm: AsymmetricAlgorithm;
  rsaBits: number;
  snippetLang: SnippetLanguage;
}

export const PREFS_STORAGE_KEY = 'keyforge.preferences.v1';

export const MIN_BITS = 32;
export const MAX_BITS = 512;
export const DEFAULT_ENV_LABELS = ['dev', 'staging', 'production'];

export const KEY_TYPES: { id: KeyType; label: string; hint: string }[] = [
  { id: 'ALPHANUMERIC', label: 'Standard', hint: 'Letters and numbers. Works everywhere.' },
  { id: 'SYMBOLS', label: 'Enhanced', hint: 'Adds special characters for a shorter key.' },
  { id: 'BASE64URL', label: 'Base64URL', hint: 'Random bytes, encoded. Decode before signing.' },
];

export const ALGORITHMS = [
  { name: 'HS256' as SymmetricAlgorithm, bits: 256, hash: 'SHA-256', text: 'The most widely used symmetric algorithm for JWT signing.' },
  { name: 'HS384' as SymmetricAlgorithm, bits: 384, hash: 'SHA-384', text: 'A longer signature for stricter security requirements.' },
  { name: 'HS512' as SymmetricAlgorithm, bits: 512, hash: 'SHA-512', text: 'The largest signature, for highly sensitive applications.' },
];

export const ASYMMETRIC_ALGORITHMS: {
  id: AsymmetricAlgorithm;
  label: string;
  hint: string;
  sizes: number[];
}[] = [
  { id: 'RS256', label: 'RS256 (RSA)', hint: 'RSA PKCS#1 v1.5 with SHA-256. Widely supported across identity providers.', sizes: [2048, 3072, 4096] },
  { id: 'ES256', label: 'ES256 (ECDSA P-256)', hint: 'Compact elliptic-curve P-256 keys and fast SHA-256 signatures.', sizes: [256] },
];

export const PQC_ALGORITHMS: PqcAlgorithmInfo[] = [
  { id: 'ML_KEM_512', label: 'ML-KEM-512', group: 'ML-KEM', family: 'KEM', standard: 'FIPS 203', nistLevel: 1, description: 'Module-Lattice Key Encapsulation (128-bit quantum security level).' },
  { id: 'ML_KEM_768', label: 'ML-KEM-768', group: 'ML-KEM', family: 'KEM', standard: 'FIPS 203', nistLevel: 3, description: 'Module-Lattice Key Encapsulation (192-bit quantum security level, recommended).' },
  { id: 'ML_KEM_1024', label: 'ML-KEM-1024', group: 'ML-KEM', family: 'KEM', standard: 'FIPS 203', nistLevel: 5, description: 'Module-Lattice Key Encapsulation (256-bit quantum security level).' },
  { id: 'ML_DSA_44', label: 'ML-DSA-44', group: 'ML-DSA', family: 'SIGNATURE', standard: 'FIPS 204', nistLevel: 2, description: 'Module-Lattice Digital Signature (NIST security level 2).' },
  { id: 'ML_DSA_65', label: 'ML-DSA-65', group: 'ML-DSA', family: 'SIGNATURE', standard: 'FIPS 204', nistLevel: 3, description: 'Module-Lattice Digital Signature (NIST security level 3, recommended).' },
  { id: 'ML_DSA_87', label: 'ML-DSA-87', group: 'ML-DSA', family: 'SIGNATURE', standard: 'FIPS 204', nistLevel: 5, description: 'Module-Lattice Digital Signature (NIST security level 5).' },
  { id: 'SLH_DSA_SHA2_128F', label: 'SLH-DSA-SHA2-128f', group: 'SLH-DSA', family: 'SIGNATURE', standard: 'FIPS 205', nistLevel: 1, description: 'Stateless Hash-Based Signature using SHA-2 (level 1, fast variant).' },
  { id: 'SLH_DSA_SHA2_192F', label: 'SLH-DSA-SHA2-192f', group: 'SLH-DSA', family: 'SIGNATURE', standard: 'FIPS 205', nistLevel: 3, description: 'Stateless Hash-Based Signature using SHA-2 (level 3, fast variant).' },
  { id: 'SLH_DSA_SHA2_256F', label: 'SLH-DSA-SHA2-256f', group: 'SLH-DSA', family: 'SIGNATURE', standard: 'FIPS 205', nistLevel: 5, description: 'Stateless Hash-Based Signature using SHA-2 (level 5, fast variant).' },
];

export const SNIPPET_LANGUAGES: { id: SnippetLanguage; label: string }[] = [
  { id: 'java', label: 'Java' },
  { id: 'spring', label: 'Spring Security' },
  { id: 'node', label: 'Node.js' },
  { id: 'python', label: 'Python' },
  { id: 'go', label: 'Go' },
];

export function strengthOf(bits: number): { label: string; level: number } {
  if (bits < 128) return { label: 'Weak', level: 1 };
  if (bits < 256) return { label: 'Moderate', level: 2 };
  if (bits < 384) return { label: 'Strong', level: 3 };
  return { label: 'Very strong', level: 4 };
}

export function formatKey(key: string, format: Format, envVarName = 'JWT_SECRET'): string {
  // Generated keys never contain quotes, so single quoting is safe.
  switch (format) {
    case 'env': return `${envVarName}='${key}'`;
    case 'yaml': return `jwt:\n  secret: '${key}'`;
    default: return key;
  }
}

export function sanitizeEnvLabel(label: string): string {
  const cleaned = label.trim().toUpperCase().replace(/[^A-Z0-9]+/g, '_').replace(/^_+|_+$/g, '');
  return cleaned ? `JWT_SECRET_${cleaned}` : 'JWT_SECRET';
}

export function formatEnvFile(items: LabeledKeyResult[]): string {
  return items
    .map(item => `${sanitizeEnvLabel(item.label)}='${item.key}'`)
    .join('\n') + '\n';
}

export function formatKeyPairEnvFile(pair: KeyPairResult): string {
  const escapeNewlines = (pem: string) => pem.replace(/\n/g, '\\n');
  return [
    `JWT_ALGORITHM='${pair.algorithm}'`,
    `JWT_PRIVATE_KEY="${escapeNewlines(pair.privateKeyPem)}"`,
    `JWT_PUBLIC_KEY="${escapeNewlines(pair.publicKeyPem)}"`,
  ].join('\n') + '\n';
}

export function expectedKeyLength(bits: number, type: KeyType): number {
  if (type === 'BASE64URL') {
    return Math.ceil(((bits / 8) * 4) / 3);
  }
  const alphabetSize = type === 'SYMBOLS' ? 88 : 62;
  return Math.ceil(bits / Math.log2(alphabetSize));
}

export function buildDummyKey(bits: number, type: KeyType): KeyResult {
  const length = expectedKeyLength(bits, type);
  const seed =
    type === 'SYMBOLS'
      ? 'Dummy!Preview#Key_0123456789'
      : type === 'BASE64URL'
        ? 'Dummy_Preview-Key_0123456789'
        : 'DummyPreviewKey0123456789';
  let key = '';
  while (key.length < length) {
    key += seed;
  }
  return {
    key: key.slice(0, length),
    bits,
    type,
    entropyBits: bits,
  };
}
