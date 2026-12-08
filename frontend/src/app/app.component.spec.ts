import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { TestBed } from '@angular/core/testing';
import { AppComponent } from './app.component';
import { AuthService } from './auth.service';
import { AdminPanelComponent } from './features/admin-panel/admin-panel.component';
import { AuthGateComponent } from './features/auth/auth-gate.component';
import { CodeSnippetsComponent } from './features/code-snippets/code-snippets.component';
import { JwtToolsComponent } from './features/jwt-tools/jwt-tools.component';
import { KeyGeneratorComponent } from './features/key-generator/key-generator.component';
import { PqcWorkbenchComponent } from './features/pqc-workbench/pqc-workbench.component';
import { StrengthCheckerComponent } from './features/strength-checker/strength-checker.component';
import { TokenBuilderComponent } from './features/token-builder/token-builder.component';
import { JwtService } from './jwt.service';
import {
  KeyType,
  PREFS_STORAGE_KEY,
  SnippetLanguage,
  buildDummyKey,
  formatEnvFile,
  formatKey,
  strengthOf,
} from './key.models';
import { KeyService } from './key.service';
import { buildCodeSnippet } from './snippets';
import { WorkbenchService } from './workbench.service';

describe('KeyForge', () => {
  let http: HttpTestingController;
  let auth: AuthService;

  beforeEach(() => {
    localStorage.clear();
    sessionStorage.clear();
    TestBed.configureTestingModule({ providers: [provideHttpClient(), provideHttpClientTesting()] });
    http = TestBed.inject(HttpTestingController);
    auth = TestBed.inject(AuthService);
    auth.applySession({
      token: 'test-token',
      user: {
        id: 1,
        email: 'admin@keyforge.local',
        role: 'ADMIN',
        permissions: [
          'SYMMETRIC_KEY',
          'BATCH_KEY_GENERATION',
          'ASYMMETRIC_KEYPAIR',
          'JWT_DECODER_VERIFIER',
          'TEST_TOKEN_BUILDER',
          'STRENGTH_CHECKER',
          'POST_QUANTUM_CRYPTO',
        ],
      },
    });
  });

  afterEach(() => {
    http.verify();
    localStorage.clear();
    sessionStorage.clear();
  });

  it('meets the requested strength for every type and size', () => {
    const service = TestBed.inject(KeyService);
    for (const type of ['ALPHANUMERIC', 'SYMBOLS', 'BASE64URL'] as KeyType[]) {
      for (let bits = 32; bits <= 512; bits += 8) {
        const result = service.generateLocally(bits, type);
        expect(result.entropyBits).toBeGreaterThanOrEqual(bits);
        expect(result.key.length * 8).toBeGreaterThanOrEqual(bits);
        expect(result.key).not.toMatch(/["'`$\\]/);
      }
    }
    expect(() => service.generateLocally(33, 'SYMBOLS')).toThrowError(RangeError);
  });

  it('labels strength and formats output and .env files', () => {
    expect([64, 128, 256, 384].map(b => strengthOf(b).label)).toEqual(['Weak', 'Moderate', 'Strong', 'Very strong']);
    expect(formatKey('abc', 'env')).toBe("JWT_SECRET='abc'");
    const env = formatEnvFile([
      { label: 'dev', key: 'k1', bits: 256, type: 'ALPHANUMERIC', entropyBits: 256 },
      { label: 'production', key: 'k2', bits: 256, type: 'ALPHANUMERIC', entropyBits: 256 },
    ]);
    expect(env).toContain("JWT_SECRET_DEV='k1'");
    expect(env).toContain("JWT_SECRET_PRODUCTION='k2'");
    expect(buildDummyKey(256, 'ALPHANUMERIC').key.length).toBe(43);
  });

  it('restricts default USER role to Symmetric Single key and hides Test Token Builder and Admin Panel', () => {
    auth.applySession({
      token: 'user-token',
      user: {
        id: 2,
        email: 'user@keyforge.local',
        role: 'USER',
        permissions: ['SYMMETRIC_KEY'],
      },
    });

    const appFixture = TestBed.createComponent(AppComponent);
    appFixture.detectChanges();
    http.expectOne('/api/v1/auth/me').flush({
      id: 2,
      email: 'user@keyforge.local',
      role: 'USER',
      permissions: ['SYMMETRIC_KEY'],
    });

    const app = appFixture.componentInstance;
    expect(app.visibleTabs().map(t => t.id)).toEqual(['generator']);

    const genFixture = TestBed.createComponent(KeyGeneratorComponent);
    genFixture.detectChanges();
    const generator = genFixture.componentInstance;
    expect(generator.canUseAsymmetric()).toBeFalse();
    expect(generator.canUseBatch()).toBeFalse();
    expect(generator.effectiveKeyMode()).toBe('symmetric');
    expect(generator.effectiveBatchEnabled()).toBeFalse();
  });

  it('searches users by email and updates feature permissions in AdminPanelComponent', () => {
    const adminFixture = TestBed.createComponent(AdminPanelComponent);
    const admin = adminFixture.componentInstance;

    http.expectOne('/api/v1/admin/permissions').flush([
      { id: 'SYMMETRIC_KEY', label: 'Symmetric key generator', description: '...', defaultForUser: true },
      { id: 'BATCH_KEY_GENERATION', label: 'Multi-environment batch keys', description: '...', defaultForUser: false },
      { id: 'TEST_TOKEN_BUILDER', label: 'Test token builder', description: '...', defaultForUser: false },
    ]);
    http.expectOne('/api/v1/admin/users').flush([
      {
        id: 2,
        email: 'user@keyforge.local',
        role: 'USER',
        permissions: ['SYMMETRIC_KEY'],
        accessCount: 1,
        totalFeatures: 6,
        createdAt: '2026-12-07T00:00:00Z',
        updatedAt: '2026-12-07T00:00:00Z',
      },
    ]);

    admin.searchEmail.set('user@');
    admin.search();
    http.expectOne('/api/v1/admin/users?email=user%40').flush([
      {
        id: 2,
        email: 'user@keyforge.local',
        role: 'USER',
        permissions: ['SYMMETRIC_KEY'],
        accessCount: 1,
        totalFeatures: 6,
        createdAt: '2026-12-07T00:00:00Z',
        updatedAt: '2026-12-07T00:00:00Z',
      },
    ]);

    admin.selectUser(admin.users()[0]);
    admin.togglePermission('TEST_TOKEN_BUILDER', true);
    admin.savePermissions();

    const saveReq = http.expectOne('/api/v1/admin/users/2/permissions');
    expect(saveReq.request.method).toBe('PUT');
    expect(saveReq.request.body.permissions).toContain('TEST_TOKEN_BUILDER');
    saveReq.flush({
      id: 2,
      email: 'user@keyforge.local',
      role: 'USER',
      permissions: ['SYMMETRIC_KEY', 'TEST_TOKEN_BUILDER'],
      accessCount: 2,
      totalFeatures: 6,
      createdAt: '2026-12-07T00:00:00Z',
      updatedAt: '2026-12-07T00:00:00Z',
    });
    expect(admin.selectedUser()?.accessCount).toBe(2);
  });

  it('shows a dummy key on preset or strength changes and calls /api/v1/keys only on Generate', () => {
    const generator = TestBed.createComponent(KeyGeneratorComponent).componentInstance;
    http.expectNone('/api/v1/keys');
    expect(generator.isDummyPreview()).toBeTrue();
    expect(generator.display()).toContain('DummyPreviewKey');

    generator.selectBits(512);
    http.expectNone('/api/v1/keys');
    expect(generator.isDummyPreview()).toBeTrue();
    expect(generator.display().length).toBe(86);

    generator.onSlide({ target: { value: '128' } } as unknown as Event);
    generator.onSlideCommit();
    http.expectNone('/api/v1/keys');
    expect(generator.isDummyPreview()).toBeTrue();
    expect(generator.display().length).toBe(22);

    generator.generate();
    http.expectOne('/api/v1/keys').flush({ key: 'real-server-key', bits: 128, type: 'ALPHANUMERIC', entropyBits: 128 });
    expect(generator.isDummyPreview()).toBeFalse();
    expect(generator.result()?.key).toBe('real-server-key');
    expect(generator.display()).toMatch(/^•+$/);

    generator.selectBits(384);
    http.expectNone('/api/v1/keys');
    expect(generator.isDummyPreview()).toBeTrue();
    expect(generator.result()).toBeNull();
  });

  it('ignores a stale server response when Generate is triggered rapidly', () => {
    const generator = TestBed.createComponent(KeyGeneratorComponent).componentInstance;
    generator.generate();
    const first = http.expectOne('/api/v1/keys');
    generator.generate();
    expect(first.cancelled).toBeTrue();
    http.expectOne('/api/v1/keys').flush({ key: 'new', bits: 256, type: 'ALPHANUMERIC', entropyBits: 256 });
    expect(generator.result()?.key).toBe('new');
  });

  it('shows an error, keeps no key, and recovers in browser mode', () => {
    const generator = TestBed.createComponent(KeyGeneratorComponent).componentInstance;
    generator.generate();
    http.expectOne('/api/v1/keys').flush('down', { status: 503, statusText: 'Unavailable' });
    expect(generator.result()).toBeNull();
    expect(generator.error()).toContain('did not respond');
    generator.selectSource('browser');
    expect(generator.isDummyPreview()).toBeFalse();
    expect(generator.result()?.key.length).toBe(43);
    expect(generator.display()).toMatch(/^•+$/);
  });

  it('remembers key type and size in localStorage without ever storing keys', () => {
    const generator = TestBed.createComponent(KeyGeneratorComponent).componentInstance;
    generator.selectSource('browser');
    generator.selectType('SYMBOLS');
    generator.selectBits(384);
    generator.generate();

    const saved = localStorage.getItem(PREFS_STORAGE_KEY);
    expect(saved).toBeTruthy();
    expect(saved).toContain('"type":"SYMBOLS"');
    expect(saved).toContain('"bits":384');
    expect(saved).not.toContain(generator.result()!.key);

    const restored = TestBed.createComponent(KeyGeneratorComponent).componentInstance;
    expect(restored.type()).toBe('SYMBOLS');
    expect(restored.bits()).toBe(384);
    expect(restored.source()).toBe('browser');
  });

  it('generates multi-environment batch keys and supports keyboard shortcuts', () => {
    const generator = TestBed.createComponent(KeyGeneratorComponent).componentInstance;
    generator.selectSource('browser');
    generator.toggleBatch(true);
    expect(generator.isDummyPreview()).toBeTrue();

    generator.generate();
    expect(generator.isDummyPreview()).toBeFalse();
    expect(generator.batchResults().length).toBe(3);
    expect(generator.batchResults().map(b => b.label)).toEqual(['dev', 'staging', 'production']);

    const firstDevKey = generator.batchResults()[0].key;
    generator.onKeydown(new KeyboardEvent('keydown', { key: 'r' }));
    expect(generator.revealed()).toBeTrue();
    generator.onKeydown(new KeyboardEvent('keydown', { key: 'g' }));
    expect(generator.batchResults()[0].key).not.toBe(firstDevKey);
  });

  it('switches tabs in AppComponent shell and shares generated keys across components', () => {
    const randomKey = 'K9mP2xQ7vL4nR8wZ3jB6cT1yF5hD0gN2sA7uE4pM9qV';
    const fixture = TestBed.createComponent(AppComponent);
    fixture.detectChanges();
    http.expectOne('/api/v1/auth/me').flush(auth.currentUser()!);

    const workbench = TestBed.inject(WorkbenchService);
    workbench.latestSymmetricKey.set({
      key: randomKey,
      bits: 256,
      type: 'ALPHANUMERIC',
      entropyBits: 256,
    });
    workbench.source.set('browser');

    workbench.activeTab.set('checker');
    fixture.detectChanges();
    const checker = TestBed.createComponent(StrengthCheckerComponent).componentInstance;
    checker.useGeneratedKey();
    expect(checker.checkerReport()?.compatibleAlgorithms).toContain('HS256');

    workbench.activeTab.set('builder');
    fixture.detectChanges();
    const builder = TestBed.createComponent(TokenBuilderComponent).componentInstance;
    builder.useGeneratedKey();
    expect(builder.builderSecret()).toBe(randomKey);

    workbench.activeTab.set('jwt');
    fixture.detectChanges();
    const jwtTools = TestBed.createComponent(JwtToolsComponent).componentInstance;
    jwtTools.useGeneratedKey();
    expect(jwtTools.verifySecret()).toBe(randomKey);
  });

  it('generates RS256 and ES256 key pairs and signs/verifies JWTs locally', async () => {
    const keyService = TestBed.inject(KeyService);
    const jwtService = TestBed.inject(JwtService);

    const hmacSecret = 'my-strong-testing-secret-with-plenty-of-bytes-123456';
    const signedHs = await jwtService.signLocally({
      algorithm: 'HS256',
      claims: { sub: 'alice', role: 'admin' },
      expiresInSeconds: 3600,
      secret: hmacSecret,
      secretEncoding: 'UTF8',
    });
    const decoded = jwtService.decodeLocally(signedHs.token);
    expect(decoded.alg).toBe('HS256');
    expect(decoded.payload['sub']).toBe('alice');
    expect(decoded.expired).toBeFalse();

    const verifiedOk = await jwtService.verifyLocally({
      token: signedHs.token,
      algorithm: 'HS256',
      secret: hmacSecret,
      secretEncoding: 'UTF8',
    });
    expect(verifiedOk.valid).toBeTrue();

    const verifiedBad = await jwtService.verifyLocally({
      token: signedHs.token,
      algorithm: 'HS256',
      secret: 'wrong-secret',
      secretEncoding: 'UTF8',
    });
    expect(verifiedBad.valid).toBeFalse();

    const esPair = await keyService.generateKeyPairLocally('ES256', 256);
    expect(esPair.privateKeyPem).toContain('BEGIN PRIVATE KEY');
    expect(esPair.publicKeyPem).toContain('BEGIN PUBLIC KEY');
    const signedEs = await jwtService.signLocally({
      algorithm: 'ES256',
      claims: { sub: 'svc' },
      expiresInSeconds: 600,
      privateKeyPem: esPair.privateKeyPem,
    });
    const verifiedEs = await jwtService.verifyLocally({
      token: signedEs.token,
      algorithm: 'ES256',
      publicKeyPem: esPair.publicKeyPem,
    });
    expect(verifiedEs.valid).toBeTrue();
  });

  it('checks secret strength and builds snippets for all languages', () => {
    const jwtService = TestBed.inject(JwtService);
    const weak = jwtService.analyzeSecretLocally('password123', 'UTF8');
    expect(weak.predictable).toBeTrue();
    expect(weak.label).toBe('Weak');

    const keyService = TestBed.inject(KeyService);
    const strongKey = keyService.generateLocally(256, 'BASE64URL').key;
    const strong = jwtService.analyzeSecretLocally(strongKey, 'BASE64URL');
    expect(strong.predictable).toBeFalse();
    expect(strong.compatibleAlgorithms).toContain('HS256');

    const snippetsFixture = TestBed.createComponent(CodeSnippetsComponent);
    snippetsFixture.componentRef.setInput('language', 'node');
    snippetsFixture.detectChanges();
    expect(snippetsFixture.componentInstance.snippet()).toContain('jose');

    for (const lang of ['java', 'spring', 'node', 'python', 'go'] as SnippetLanguage[]) {
      const sym = buildCodeSnippet({
        language: lang,
        mode: 'symmetric',
        bits: 256,
        keyType: 'BASE64URL',
        asymmetricAlgorithm: 'RS256',
      });
      expect(sym.length).toBeGreaterThan(20);
      const asym = buildCodeSnippet({
        language: lang,
        mode: 'asymmetric',
        bits: 256,
        keyType: 'ALPHANUMERIC',
        asymmetricAlgorithm: 'ES256',
      });
      if (lang === 'java') {
        expect(asym).toContain('KeyFactory.getInstance("EC")');
      } else {
        expect(asym).toContain('ES256');
      }
    }
  });

  it('toggles password visibility using only an eye symbol button in AuthGateComponent', () => {
    const fixture = TestBed.createComponent(AuthGateComponent);
    fixture.detectChanges();
    const el = fixture.nativeElement as HTMLElement;
    const input = el.querySelector('#auth-password') as HTMLInputElement;
    const eyeBtn = el.querySelector('.eye-btn') as HTMLButtonElement;

    expect(input.type).toBe('password');
    expect(eyeBtn.textContent?.trim()).toBe('');
    expect(eyeBtn.querySelector('svg')).toBeTruthy();
    expect(eyeBtn.getAttribute('aria-label')).toBe('Show password');

    eyeBtn.click();
    fixture.detectChanges();
    expect(input.type).toBe('text');
    expect(eyeBtn.getAttribute('aria-label')).toBe('Hide password');
  });

  it('shows Post-Quantum tab for ADMIN and enabled USER, and hides it for default USER', () => {
    const adminApp = TestBed.createComponent(AppComponent);
    adminApp.detectChanges();
    http.expectOne('/api/v1/auth/me').flush(auth.currentUser()!);
    expect(adminApp.componentInstance.visibleTabs().map(t => t.id)).toContain('pqc');

    auth.applySession({
      token: 'user-token',
      user: {
        id: 2,
        email: 'user@keyforge.local',
        role: 'USER',
        permissions: ['SYMMETRIC_KEY', 'POST_QUANTUM_CRYPTO'],
      },
    });
    const enabledUserApp = TestBed.createComponent(AppComponent);
    enabledUserApp.detectChanges();
    http.expectOne('/api/v1/auth/me').flush(auth.currentUser()!);
    expect(enabledUserApp.componentInstance.visibleTabs().map(t => t.id)).toEqual(['generator', 'pqc']);
  });

  it('generates PQC key pairs and runs KEM and signature flows in PqcWorkbenchComponent', () => {
    const fixture = TestBed.createComponent(PqcWorkbenchComponent);
    const pqc = fixture.componentInstance;
    fixture.detectChanges();

    pqc.generateKeyPair();
    http.expectOne('/api/v1/pqc/keypairs').flush({
      algorithm: 'ML_KEM_768',
      label: 'ML-KEM-768',
      family: 'KEM',
      standard: 'FIPS 203',
      nistLevel: 3,
      privateKeyPem: '-----BEGIN PRIVATE KEY-----\nPRIV\n-----END PRIVATE KEY-----',
      publicKeyPem: '-----BEGIN PUBLIC KEY-----\nPUB\n-----END PUBLIC KEY-----',
      publicKeyBytes: 1184,
      privateKeyBytes: 2400,
      fingerprint: 'pqc-kid-123',
    });

    pqc.runEncapsulate();
    http.expectOne('/api/v1/pqc/kem/encapsulate').flush({
      algorithm: 'ML_KEM_768',
      sharedSecret: 'secret-b64url',
      ciphertext: 'ct-b64url',
      sharedSecretBytes: 32,
      ciphertextBytes: 1088,
    });
    pqc.runDecapsulate();
    http.expectOne('/api/v1/pqc/kem/decapsulate').flush({
      algorithm: 'ML_KEM_768',
      sharedSecret: 'secret-b64url',
      sharedSecretBytes: 32,
    });
    expect(pqc.secretsMatch()).toBeTrue();

    pqc.selectGroup('ML-DSA');
    expect(pqc.selectedAlgorithm()).toBe('ML_DSA_65');
    pqc.generateKeyPair();
    http.expectOne('/api/v1/pqc/keypairs').flush({
      algorithm: 'ML_DSA_65',
      label: 'ML-DSA-65',
      family: 'SIGNATURE',
      standard: 'FIPS 204',
      nistLevel: 3,
      privateKeyPem: '-----BEGIN PRIVATE KEY-----\nDSA_PRIV\n-----END PRIVATE KEY-----',
      publicKeyPem: '-----BEGIN PUBLIC KEY-----\nDSA_PUB\n-----END PUBLIC KEY-----',
      publicKeyBytes: 1952,
      privateKeyBytes: 4032,
      fingerprint: 'dsa-kid-456',
    });
    pqc.runSign();
    http.expectOne('/api/v1/pqc/sign').flush({
      algorithm: 'ML_DSA_65',
      signature: 'sig-b64url',
      signatureBytes: 3309,
    });
    pqc.runVerify();
    http.expectOne('/api/v1/pqc/verify').flush({
      valid: true,
      algorithm: 'ML_DSA_65',
      label: 'ML-DSA-65',
      message: 'Post-quantum signature verified with ML-DSA-65.',
    });
    expect(pqc.verifyResult()?.valid).toBeTrue();
  });
});
