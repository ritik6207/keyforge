package com.keyforge.adminsetting.service;

import com.keyforge.adminsetting.model.FeaturePermission;
import com.keyforge.adminsetting.model.Role;
import com.keyforge.adminsetting.model.UserAccount;
import com.keyforge.adminsetting.repo.UserAccountRepository;
import java.time.Instant;
import java.util.Arrays;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AdminUserService {

    private final UserAccountRepository repository;

    public AdminUserService(UserAccountRepository repository) {
        this.repository = repository;
    }

    @Transactional(readOnly = true)
    public List<AdminUserSummary> searchByEmail(String emailQuery) {
        List<UserAccount> users = (emailQuery == null || emailQuery.isBlank())
                ? repository.findAllByOrderByEmailAsc()
                : repository.findByEmailContainingIgnoreCaseOrderByEmailAsc(emailQuery.trim());
        return users.stream().map(AdminUserService::toSummary).toList();
    }

    @Transactional
    public AdminUserSummary updatePermissions(
            Long userId, Set<FeaturePermission> permissions, Role requestedRole, String actingAdminEmail) {
        UserAccount target = repository.findById(userId)
                .orElseThrow(() -> new IllegalArgumentException("User not found: " + userId));

        if (requestedRole != null) {
            if (target.getEmail().equalsIgnoreCase(actingAdminEmail) && requestedRole != Role.ADMIN) {
                throw new IllegalArgumentException("You cannot remove your own ADMIN role");
            }
            target.setRole(requestedRole);
        }

        if (target.getRole() == Role.ADMIN) {
            target.replacePermissions(EnumSet.allOf(FeaturePermission.class));
        } else {
            target.replacePermissions(permissions == null ? Set.of() : permissions);
        }

        UserAccount saved = repository.save(target);
        return toSummary(saved);
    }

    public List<PermissionCatalogItem> permissionCatalog() {
        return Arrays.stream(FeaturePermission.values())
                .map(p -> new PermissionCatalogItem(p.name(), p.label(), p.description(), p.defaultForUser()))
                .toList();
    }

    private static AdminUserSummary toSummary(UserAccount account) {
        List<FeaturePermission> effective = account.effectivePermissions().stream()
                .sorted(Comparator.comparingInt(Enum::ordinal))
                .toList();
        return new AdminUserSummary(
                account.getId(),
                account.getEmail(),
                account.getRole(),
                effective,
                effective.size(),
                FeaturePermission.values().length,
                account.getCreatedAt(),
                account.getUpdatedAt());
    }

    public record AdminUserSummary(
            Long id,
            String email,
            Role role,
            List<FeaturePermission> permissions,
            int accessCount,
            int totalFeatures,
            Instant createdAt,
            Instant updatedAt) {
    }

    public record PermissionCatalogItem(
            String id,
            String label,
            String description,
            boolean defaultForUser) {
    }
}
