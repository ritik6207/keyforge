import { HttpClient } from '@angular/common/http';
import { Injectable, inject } from '@angular/core';
import { Observable, timeout } from 'rxjs';
import {
  KemDecapsulationResult,
  KemEncapsulationResult,
  PqcAlgorithm,
  PqcKeyPairResult,
  PqcSignatureResult,
  PqcVerifyResult,
} from './key.models';

@Injectable({ providedIn: 'root' })
export class PqcService {
  private readonly http = inject(HttpClient);

  generateKeyPair(algorithm: PqcAlgorithm): Observable<PqcKeyPairResult> {
    return this.http
      .post<PqcKeyPairResult>('/api/v1/pqc/keypairs', { algorithm })
      .pipe(timeout(15000));
  }

  encapsulate(algorithm: PqcAlgorithm, publicKeyPem: string): Observable<KemEncapsulationResult> {
    return this.http
      .post<KemEncapsulationResult>('/api/v1/pqc/kem/encapsulate', { algorithm, publicKeyPem })
      .pipe(timeout(15000));
  }

  decapsulate(
    algorithm: PqcAlgorithm,
    privateKeyPem: string,
    ciphertext: string,
  ): Observable<KemDecapsulationResult> {
    return this.http
      .post<KemDecapsulationResult>('/api/v1/pqc/kem/decapsulate', {
        algorithm,
        privateKeyPem,
        ciphertext,
      })
      .pipe(timeout(15000));
  }

  sign(algorithm: PqcAlgorithm, privateKeyPem: string, message: string): Observable<PqcSignatureResult> {
    return this.http
      .post<PqcSignatureResult>('/api/v1/pqc/sign', { algorithm, privateKeyPem, message })
      .pipe(timeout(15000));
  }

  verify(
    algorithm: PqcAlgorithm,
    publicKeyPem: string,
    message: string,
    signature: string,
  ): Observable<PqcVerifyResult> {
    return this.http
      .post<PqcVerifyResult>('/api/v1/pqc/verify', { algorithm, publicKeyPem, message, signature })
      .pipe(timeout(15000));
  }
}
