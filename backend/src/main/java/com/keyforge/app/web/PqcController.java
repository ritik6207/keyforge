package com.keyforge.app.web;

import com.keyforge.app.core.PqcAlgorithm;
import com.keyforge.app.core.PqcAlgorithm.Family;
import com.keyforge.app.core.PqcToolbox;
import com.keyforge.app.core.PqcToolbox.GeneratedPqcKeyPair;
import com.keyforge.app.core.PqcToolbox.KemDecapsulationResult;
import com.keyforge.app.core.PqcToolbox.KemEncapsulationResult;
import com.keyforge.app.core.PqcToolbox.PqcSignatureResult;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.util.Arrays;
import java.util.List;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/pqc")
@PreAuthorize("hasAuthority('PERM_POST_QUANTUM_CRYPTO')")
public class PqcController {

    private final PqcToolbox pqcToolbox = new PqcToolbox();

    @GetMapping("/algorithms")
    public ResponseEntity<List<PqcAlgorithmInfo>> algorithms() {
        List<PqcAlgorithmInfo> items = Arrays.stream(PqcAlgorithm.values())
                .map(a -> new PqcAlgorithmInfo(
                        a,
                        a.jcaName(),
                        a.family(),
                        a.standard(),
                        a.nistLevel(),
                        a.description()))
                .toList();
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(items);
    }

    @PostMapping("/keypairs")
    public ResponseEntity<GeneratedPqcKeyPair> generateKeyPair(@Valid @RequestBody PqcKeyPairRequest request) {
        var pair = pqcToolbox.generateKeyPair(request.algorithm());
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(pair);
    }

    @PostMapping("/kem/encapsulate")
    public ResponseEntity<KemEncapsulationResult> encapsulate(@Valid @RequestBody KemEncapsulateRequest request) {
        var result = pqcToolbox.encapsulate(request.algorithm(), request.publicKeyPem());
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(result);
    }

    @PostMapping("/kem/decapsulate")
    public ResponseEntity<KemDecapsulationResult> decapsulate(@Valid @RequestBody KemDecapsulateRequest request) {
        var result = pqcToolbox.decapsulate(request.algorithm(), request.privateKeyPem(), request.ciphertext());
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(result);
    }

    @PostMapping("/sign")
    public ResponseEntity<PqcSignatureResult> sign(@Valid @RequestBody PqcSignRequest request) {
        var result = pqcToolbox.signMessage(request.algorithm(), request.privateKeyPem(), request.message());
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(result);
    }

    @PostMapping("/verify")
    public ResponseEntity<PqcVerifyResponse> verify(@Valid @RequestBody PqcVerifyRequest request) {
        boolean valid = pqcToolbox.verifyMessage(
                request.algorithm(), request.publicKeyPem(), request.message(), request.signature());
        String msg = valid
                ? "Post-quantum signature verified with " + request.algorithm().jcaName() + "."
                : "Signature does not match the provided " + request.algorithm().jcaName() + " public key.";
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(new PqcVerifyResponse(valid, request.algorithm(), request.algorithm().jcaName(), msg));
    }

    public record PqcAlgorithmInfo(
            PqcAlgorithm id,
            String label,
            Family family,
            String standard,
            int nistLevel,
            String description) {
    }

    public record PqcKeyPairRequest(@NotNull PqcAlgorithm algorithm) {
    }

    public record KemEncapsulateRequest(
            @NotNull PqcAlgorithm algorithm,
            @NotBlank @Size(max = 32768) String publicKeyPem) {
        @Override
        public String toString() {
            return "KemEncapsulateRequest[algorithm=" + algorithm + "]";
        }
    }

    public record KemDecapsulateRequest(
            @NotNull PqcAlgorithm algorithm,
            @NotBlank @Size(max = 32768) String privateKeyPem,
            @NotBlank @Size(max = 32768) String ciphertext) {
        @Override
        public String toString() {
            return "KemDecapsulateRequest[algorithm=" + algorithm + ", privateKeyPem=<redacted>]";
        }
    }

    public record PqcSignRequest(
            @NotNull PqcAlgorithm algorithm,
            @NotBlank @Size(max = 32768) String privateKeyPem,
            @NotBlank @Size(max = 131072) String message) {
        @Override
        public String toString() {
            return "PqcSignRequest[algorithm=" + algorithm + ", privateKeyPem=<redacted>, message=<redacted>]";
        }
    }

    public record PqcVerifyRequest(
            @NotNull PqcAlgorithm algorithm,
            @NotBlank @Size(max = 32768) String publicKeyPem,
            @NotBlank @Size(max = 131072) String message,
            @NotBlank @Size(max = 131072) String signature) {
        @Override
        public String toString() {
            return "PqcVerifyRequest[algorithm=" + algorithm + ", message=<redacted>]";
        }
    }

    public record PqcVerifyResponse(
            boolean valid,
            PqcAlgorithm algorithm,
            String label,
            String message) {
    }
}
