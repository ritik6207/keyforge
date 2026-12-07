package com.keyforge.app.web;

import com.keyforge.app.core.AsymmetricAlgorithm;
import com.keyforge.app.core.AsymmetricKeyFactory;
import com.keyforge.app.core.JwtAlgorithm;
import com.keyforge.app.core.KeyType;
import com.keyforge.app.core.SecretKeyFactory;
import com.keyforge.app.core.SecretStrengthAnalyzer;
import com.keyforge.app.core.SecretStrengthAnalyzer.SecretEncoding;
import com.keyforge.app.core.SecretStrengthAnalyzer.StrengthReport;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1")
public class KeyController {

    private static final List<String> DEFAULT_ENV_LABELS = List.of("dev", "staging", "production");

    private final SecretKeyFactory factory = new SecretKeyFactory();
    private final AsymmetricKeyFactory asymmetricFactory = new AsymmetricKeyFactory();
    private final SecretStrengthAnalyzer strengthAnalyzer = new SecretStrengthAnalyzer();

    @PostMapping("/keys")
    public ResponseEntity<KeyResponse> generate(@Valid @RequestBody KeyRequest request) {
        var generated = factory.generate(request.bits(), request.type());
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(new KeyResponse(generated.key(), request.bits(), request.type(), generated.entropyBits()));
    }

    @PostMapping("/keys/batch")
    public ResponseEntity<List<LabeledKeyResponse>> generateBatch(@Valid @RequestBody BatchKeyRequest request) {
        List<String> labels = resolveBatchLabels(request);
        var generated = factory.generateBatch(request.bits(), request.type(), labels.size());
        var response = new ArrayList<LabeledKeyResponse>(labels.size());
        for (int i = 0; i < labels.size(); i++) {
            var item = generated.get(i);
            response.add(new LabeledKeyResponse(
                    labels.get(i), item.key(), request.bits(), request.type(), item.entropyBits()));
        }
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(List.copyOf(response));
    }

    @PostMapping("/keypairs")
    public ResponseEntity<KeyPairResponse> generateKeyPair(@Valid @RequestBody KeyPairRequest request) {
        var pair = asymmetricFactory.generate(request.algorithm(), request.bits());
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(new KeyPairResponse(
                        pair.algorithm(),
                        pair.bits(),
                        pair.privateKeyPem(),
                        pair.publicKeyPem(),
                        pair.fingerprint(),
                        pair.publicJwk()));
    }

    @PostMapping("/keys/analyze")
    public ResponseEntity<StrengthReport> analyzeSecret(@Valid @RequestBody AnalyzeSecretRequest request) {
        var report = strengthAnalyzer.analyze(request.secret(), request.encoding());
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(report);
    }

    @GetMapping("/algorithms")
    public List<AlgorithmResponse> algorithms() {
        return Arrays.stream(JwtAlgorithm.values())
                .map(a -> new AlgorithmResponse(a.name(), a.description(), a.minimumBits()))
                .toList();
    }

    private static List<String> resolveBatchLabels(BatchKeyRequest request) {
        List<String> provided = request.labels();
        if (provided != null && !provided.isEmpty()) {
            if (request.count() != null && request.count() != provided.size()) {
                throw new IllegalArgumentException("count must match labels length when both are provided");
            }
            var sanitized = provided.stream()
                    .map(s -> s == null ? "" : s.trim())
                    .filter(s -> !s.isEmpty())
                    .toList();
            if (sanitized.size() != provided.size()) {
                throw new IllegalArgumentException("labels must not contain blank values");
            }
            return sanitized;
        }
        int count = request.count() == null ? DEFAULT_ENV_LABELS.size() : request.count();
        if (count == DEFAULT_ENV_LABELS.size()) {
            return DEFAULT_ENV_LABELS;
        }
        var labels = new ArrayList<String>(count);
        for (int i = 1; i <= count; i++) {
            labels.add("key-" + i);
        }
        return List.copyOf(labels);
    }

    public record KeyRequest(
            @NotNull @Min(SecretKeyFactory.MIN_BITS) @Max(SecretKeyFactory.MAX_BITS) Integer bits,
            @NotNull KeyType type) {
    }

    public record BatchKeyRequest(
            @NotNull @Min(SecretKeyFactory.MIN_BITS) @Max(SecretKeyFactory.MAX_BITS) Integer bits,
            @NotNull KeyType type,
            @Min(1) @Max(SecretKeyFactory.MAX_BATCH_SIZE) Integer count,
            @Size(min = 1, max = SecretKeyFactory.MAX_BATCH_SIZE) List<String> labels) {
    }

    public record KeyResponse(String key, int bits, KeyType type, int entropyBits) {
        @Override
        public String toString() {
            return "KeyResponse[key=<redacted>, bits=" + bits + ", type=" + type + "]";
        }
    }

    public record LabeledKeyResponse(String label, String key, int bits, KeyType type, int entropyBits) {
        @Override
        public String toString() {
            return "LabeledKeyResponse[label=" + label + ", key=<redacted>, bits=" + bits + ", type=" + type + "]";
        }
    }

    public record KeyPairRequest(
            @NotNull AsymmetricAlgorithm algorithm,
            Integer bits) {
    }

    public record KeyPairResponse(
            AsymmetricAlgorithm algorithm,
            int bits,
            String privateKeyPem,
            String publicKeyPem,
            String fingerprint,
            Map<String, Object> publicJwk) {
        @Override
        public String toString() {
            return "KeyPairResponse[algorithm=" + algorithm
                    + ", bits=" + bits
                    + ", privateKeyPem=<redacted>"
                    + ", fingerprint=" + fingerprint + "]";
        }
    }

    public record AnalyzeSecretRequest(
            @NotBlank @Size(max = 4096) String secret,
            SecretEncoding encoding) {
        @Override
        public String toString() {
            return "AnalyzeSecretRequest[secret=<redacted>, encoding=" + encoding + "]";
        }
    }

    public record AlgorithmResponse(String name, String description, int minimumBits) {
    }
}
