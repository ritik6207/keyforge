package com.keyforge.adminsetting.model;

import jakarta.persistence.CollectionTable;
import jakarta.persistence.Column;
import jakarta.persistence.ElementCollection;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.PrePersist;
import jakarta.persistence.PreUpdate;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.EnumSet;
import java.util.Locale;
import java.util.Set;

@Entity
@Table(name = "users")
public class UserAccount {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, unique = true, length = 255)
    private String email;

    @Column(name = "password_hash", nullable = false, length = 255)
    private String passwordHash;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 32)
    private Role role = Role.USER;

    @ElementCollection(fetch = FetchType.EAGER)
    @CollectionTable(name = "user_permissions", joinColumns = @JoinColumn(name = "user_id"))
    @Enumerated(EnumType.STRING)
    @Column(name = "permission", nullable = false, length = 64)
    private Set<FeaturePermission> permissions = EnumSet.noneOf(FeaturePermission.class);

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    protected UserAccount() {
    }

    public UserAccount(String email, String passwordHash, Role role, Set<FeaturePermission> permissions) {
        this.email = normalizeEmail(email);
        this.passwordHash = passwordHash;
        this.role = role == null ? Role.USER : role;
        this.permissions = permissions == null || permissions.isEmpty()
                ? EnumSet.noneOf(FeaturePermission.class)
                : EnumSet.copyOf(permissions);
    }

    @PrePersist
    void onCreate() {
        Instant now = Instant.now();
        this.createdAt = now;
        this.updatedAt = now;
        this.email = normalizeEmail(this.email);
    }

    @PreUpdate
    void onUpdate() {
        this.updatedAt = Instant.now();
        this.email = normalizeEmail(this.email);
    }

    public static String normalizeEmail(String email) {
        return email == null ? null : email.trim().toLowerCase(Locale.ROOT);
    }

    public Long getId() {
        return id;
    }

    public String getEmail() {
        return email;
    }

    public String getPasswordHash() {
        return passwordHash;
    }

    public Role getRole() {
        return role;
    }

    public void setRole(Role role) {
        this.role = role;
    }

    public Set<FeaturePermission> getPermissions() {
        return permissions;
    }

    public void replacePermissions(Set<FeaturePermission> updated) {
        this.permissions.clear();
        if (updated != null) {
            this.permissions.addAll(updated);
        }
    }

    public Set<FeaturePermission> effectivePermissions() {
        if (role == Role.ADMIN) {
            return EnumSet.allOf(FeaturePermission.class);
        }
        return permissions.isEmpty()
                ? Set.of()
                : EnumSet.copyOf(permissions);
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public Instant getUpdatedAt() {
        return updatedAt;
    }

    @Override
    public String toString() {
        return "UserAccount[id=" + id + ", email=" + email + ", role=" + role + "]";
    }
}
