package com.keyforge.app.web;

import com.keyforge.app.core.AsymmetricAlgorithm;
import com.keyforge.app.core.JwtAlgorithm;
import com.keyforge.app.core.PqcAlgorithm;
import com.keyforge.app.core.PqcToolbox;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Mac;
import org.springframework.boot.health.contributor.Health;
import org.springframework.boot.health.contributor.HealthIndicator;
import org.springframework.stereotype.Component;

/** Verifies JCA cryptographic primitives (SecureRandom, HmacSHA256, BouncyCastle PQC) are available at runtime. */
@Component("crypto")
public class CryptoHealthIndicator implements HealthIndicator {

    @Override
    public Health health() {
        try {
            SecureRandom random = new SecureRandom();
            byte[] probe = new byte[16];
            random.nextBytes(probe);
            Mac.getInstance("HmacSHA256");
            KeyPairGenerator.getInstance("ML-KEM-768", PqcToolbox.provider());
            KeyPairGenerator.getInstance("ML-DSA-65", PqcToolbox.provider());
            return Health.up()
                    .withDetail("rngAlgorithm", random.getAlgorithm())
                    .withDetail("symmetricAlgorithms", Arrays.stream(JwtAlgorithm.values()).map(Enum::name).toList())
                    .withDetail("asymmetricAlgorithms", Arrays.stream(AsymmetricAlgorithm.values()).map(Enum::name).toList())
                    .withDetail("pqcAlgorithms", Arrays.stream(PqcAlgorithm.values()).map(PqcAlgorithm::jcaName).toList())
                    .build();
        } catch (NoSuchAlgorithmException ex) {
            return Health.down(ex).build();
        }
    }
}
