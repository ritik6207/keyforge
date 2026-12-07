package com.keyforge.adminsetting.service;

import com.keyforge.adminsetting.model.FeaturePermission;
import com.keyforge.adminsetting.model.Role;
import com.keyforge.adminsetting.model.UserAccount;
import com.keyforge.adminsetting.repo.UserAccountRepository;
import com.keyforge.adminsetting.security.AuthTokenService;
import com.keyforge.adminsetting.security.UserPrincipal;
import java.util.Comparator;
import java.util.List;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AuthService {

    private final UserAccountRepository repository;
    private final PasswordEncoder passwordEncoder;
    private final AuthTokenService tokenService;

    public AuthService(
            UserAccountRepository repository,
            PasswordEncoder passwordEncoder,
            AuthTokenService tokenService) {
        this.repository = repository;
        this.passwordEncoder = passwordEncoder;
        this.tokenService = tokenService;
    }

    @Transactional
    public AuthResult register(String rawEmail, String rawPassword) {
        String email = UserAccount.normalizeEmail(rawEmail);
        if (email == null || email.isBlank()) {
            throw new IllegalArgumentException("Email is required");
        }
        if (repository.existsByEmailIgnoreCase(email)) {
            throw new IllegalArgumentException("An account with that email already exists");
        }
        var account = new UserAccount(
                email,
                passwordEncoder.encode(rawPassword),
                Role.USER,
                FeaturePermission.defaultUserPermissions());
        UserAccount saved = repository.save(account);
        return new AuthResult(tokenService.issueToken(saved), toProfile(saved));
    }

    @Transactional(readOnly = true)
    public AuthResult login(String rawEmail, String rawPassword) {
        String email = UserAccount.normalizeEmail(rawEmail);
        UserAccount account = repository.findByEmailIgnoreCase(email)
                .orElseThrow(() -> new BadCredentialsException("Invalid email or password"));
        if (!passwordEncoder.matches(rawPassword, account.getPasswordHash())) {
            throw new BadCredentialsException("Invalid email or password");
        }
        return new AuthResult(tokenService.issueToken(account), toProfile(account));
    }

    @Transactional(readOnly = true)
    public UserProfile currentUser(UserPrincipal principal) {
        UserAccount account = repository.findById(principal.id())
                .orElseThrow(() -> new IllegalArgumentException("User account no longer exists"));
        return toProfile(account);
    }

    public static UserProfile toProfile(UserAccount account) {
        List<FeaturePermission> perms = account.effectivePermissions().stream()
                .sorted(Comparator.comparingInt(Enum::ordinal))
                .toList();
        return new UserProfile(account.getId(), account.getEmail(), account.getRole(), perms);
    }

    public record UserProfile(Long id, String email, Role role, List<FeaturePermission> permissions) {
    }

    public record AuthResult(String token, UserProfile user) {
        @Override
        public String toString() {
            return "AuthResult[token=<redacted>, user=" + user + "]";
        }
    }
}
