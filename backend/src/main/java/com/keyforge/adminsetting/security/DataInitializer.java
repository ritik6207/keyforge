package com.keyforge.adminsetting.security;

import com.keyforge.adminsetting.model.FeaturePermission;
import com.keyforge.adminsetting.model.Role;
import com.keyforge.adminsetting.model.UserAccount;
import com.keyforge.adminsetting.repo.UserAccountRepository;
import com.keyforge.app.config.KeyForgeProperties;
import java.util.EnumSet;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

/** Seeds initial ADMIN and default USER accounts in PostgreSQL if not yet present. */
@Component
public class DataInitializer implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(DataInitializer.class);

    private final UserAccountRepository repository;
    private final PasswordEncoder passwordEncoder;
    private final KeyForgeProperties.Security securityProps;

    public DataInitializer(
            UserAccountRepository repository,
            PasswordEncoder passwordEncoder,
            KeyForgeProperties properties) {
        this.repository = repository;
        this.passwordEncoder = passwordEncoder;
        this.securityProps = properties.security();
    }

    @Override
    public void run(ApplicationArguments args) {
        seedAccount(
                securityProps.seedAdminEmail(),
                securityProps.seedAdminPassword(),
                Role.ADMIN,
                EnumSet.allOf(FeaturePermission.class));
        seedAccount(
                securityProps.seedUserEmail(),
                securityProps.seedUserPassword(),
                Role.USER,
                FeaturePermission.defaultUserPermissions());
    }

    private void seedAccount(
            String email,
            String rawPassword,
            Role role,
            java.util.Set<FeaturePermission> permissions) {
        String normalized = UserAccount.normalizeEmail(email);
        if (repository.existsByEmailIgnoreCase(normalized)) {
            return;
        }
        repository.save(new UserAccount(normalized, passwordEncoder.encode(rawPassword), role, permissions));
        log.info("Seeded {} account: {}", role, normalized);
    }
}
