import { AsymmetricAlgorithm, KeyType, SnippetLanguage } from './key.models';

export interface SnippetOptions {
  language: SnippetLanguage;
  mode: 'symmetric' | 'asymmetric';
  bits: number;
  keyType: KeyType;
  asymmetricAlgorithm: AsymmetricAlgorithm;
}

export function buildCodeSnippet(opts: SnippetOptions): string {
  if (opts.mode === 'asymmetric') {
    return buildAsymmetricSnippet(opts.language, opts.asymmetricAlgorithm);
  }
  return buildSymmetricSnippet(opts.language, opts.bits, opts.keyType);
}

function buildSymmetricSnippet(language: SnippetLanguage, bits: number, keyType: KeyType): string {
  const hash = bits >= 512 ? 512 : bits >= 384 ? 384 : 256;
  const alg = `HS${hash}`;
  const isB64 = keyType === 'BASE64URL';

  switch (language) {
    case 'java': {
      const bytes = isB64
        ? 'Base64.getUrlDecoder().decode(secret)'
        : 'secret.getBytes(StandardCharsets.UTF_8)';
      return `var key = new SecretKeySpec(\n    ${bytes},\n    "HmacSHA${hash}");`;
    }
    case 'spring': {
      const bytes = isB64
        ? 'Base64.getUrlDecoder().decode(secret)'
        : 'secret.getBytes(StandardCharsets.UTF_8)';
      return [
        '@Bean',
        'JwtDecoder jwtDecoder(@Value("${jwt.secret}") String secret) {',
        `    var key = new SecretKeySpec(${bytes}, "HmacSHA${hash}");`,
        '    return NimbusJwtDecoder.withSecretKey(key)',
        `        .macAlgorithm(MacAlgorithm.${alg})`,
        '        .build();',
        '}',
      ].join('\n');
    }
    case 'node': {
      const keyExpr = isB64
        ? "Buffer.from(process.env.JWT_SECRET, 'base64url')"
        : "new TextEncoder().encode(process.env.JWT_SECRET)";
      return [
        "import { jwtVerify } from 'jose';",
        '',
        `const secret = ${keyExpr};`,
        `const { payload } = await jwtVerify(token, secret, { algorithms: ['${alg}'] });`,
      ].join('\n');
    }
    case 'python': {
      const keyLine = isB64
        ? [
            'import base64, os, jwt',
            '',
            'raw = os.environ["JWT_SECRET"]',
            'secret = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))',
          ]
        : [
            'import os, jwt',
            '',
            'secret = os.environ["JWT_SECRET"]',
          ];
      return [
        ...keyLine,
        `payload = jwt.decode(token, secret, algorithms=["${alg}"])`,
      ].join('\n');
    }
    case 'go': {
      const secretLines = isB64
        ? [
            'secret, err := base64.RawURLEncoding.DecodeString(os.Getenv("JWT_SECRET"))',
            'if err != nil { log.Fatal(err) }',
          ]
        : [
            'secret := []byte(os.Getenv("JWT_SECRET"))',
          ];
      return [
        ...secretLines,
        'token, err := jwt.Parse(tokenString, func(t *jwt.Token) (any, error) {',
        '    return secret, nil',
        `}, jwt.WithValidMethods([]string{"${alg}"}))`,
      ].join('\n');
    }
  }
}

function buildAsymmetricSnippet(language: SnippetLanguage, alg: AsymmetricAlgorithm): string {
  const isRsa = alg === 'RS256';

  switch (language) {
    case 'java': {
      const specType = isRsa ? 'RSA' : 'EC';
      return [
        'String b64 = publicKeyPem',
        '    .replace("-----BEGIN PUBLIC KEY-----", "")',
        '    .replace("-----END PUBLIC KEY-----", "")',
        '    .replaceAll("\\\\s+", "");',
        'var spec = new X509EncodedKeySpec(Base64.getDecoder().decode(b64));',
        `var publicKey = KeyFactory.getInstance("${specType}").generatePublic(spec);`,
      ].join('\n');
    }
    case 'spring': {
      if (isRsa) {
        return [
          '@Bean',
          'JwtDecoder jwtDecoder(@Value("${jwt.public-key}") RSAPublicKey publicKey) {',
          '    return NimbusJwtDecoder.withPublicKey(publicKey).build();',
          '}',
        ].join('\n');
      }
      return [
        '@Bean',
        'JwtDecoder jwtDecoder(@Value("${jwt.public-key}") ECPublicKey publicKey) {',
        '    return NimbusJwtDecoder.withPublicKey(publicKey)',
        '        .signatureAlgorithm(SignatureAlgorithm.ES256)',
        '        .build();',
        '}',
      ].join('\n');
    }
    case 'node': {
      return [
        "import { importSPKI, jwtVerify } from 'jose';",
        '',
        `const publicKey = await importSPKI(process.env.JWT_PUBLIC_KEY, '${alg}');`,
        `const { payload } = await jwtVerify(token, publicKey, { algorithms: ['${alg}'] });`,
      ].join('\n');
    }
    case 'python': {
      return [
        'import os, jwt',
        '',
        'public_key = os.environ["JWT_PUBLIC_KEY"]',
        `payload = jwt.decode(token, public_key, algorithms=["${alg}"])`,
      ].join('\n');
    }
    case 'go': {
      const parseFn = isRsa ? 'jwt.ParseRSAPublicKeyFromPEM' : 'jwt.ParseECPublicKeyFromPEM';
      return [
        `pubKey, err := ${parseFn}([]byte(os.Getenv("JWT_PUBLIC_KEY")))`,
        'if err != nil { log.Fatal(err) }',
        'token, err := jwt.Parse(tokenString, func(t *jwt.Token) (any, error) {',
        '    return pubKey, nil',
        `}, jwt.WithValidMethods([]string{"${alg}"}))`,
      ].join('\n');
    }
  }
}
