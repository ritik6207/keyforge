package com.keyforge.adminsetting.security;

import com.keyforge.adminsetting.model.FeaturePermission;
import com.keyforge.adminsetting.model.Role;
import com.keyforge.adminsetting.model.UserAccount;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Set;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;

public final class UserPrincipal implements UserDetails {

    private final Long id;
    private final String email;
    private final String passwordHash;
    private final Role role;
    private final Set<FeaturePermission> effectivePermissions;
    private final Collection<? extends GrantedAuthority> authorities;

    public UserPrincipal(UserAccount account) {
        this.id = account.getId();
        this.email = account.getEmail();
        this.passwordHash = account.getPasswordHash();
        this.role = account.getRole();
        this.effectivePermissions = account.effectivePermissions();

        var list = new ArrayList<GrantedAuthority>(1 + effectivePermissions.size());
        list.add(new SimpleGrantedAuthority("ROLE_" + role.name()));
        for (FeaturePermission permission : effectivePermissions) {
            list.add(new SimpleGrantedAuthority("PERM_" + permission.name()));
        }
        this.authorities = java.util.List.copyOf(list);
    }

    public Long id() {
        return id;
    }

    public String email() {
        return email;
    }

    public Role role() {
        return role;
    }

    public Set<FeaturePermission> effectivePermissions() {
        return effectivePermissions;
    }

    @Override
    public Collection<? extends GrantedAuthority> getAuthorities() {
        return authorities;
    }

    @Override
    public String getPassword() {
        return passwordHash;
    }

    @Override
    public String getUsername() {
        return email;
    }

    @Override
    public String toString() {
        return "UserPrincipal[id=" + id + ", email=" + email + ", role=" + role + "]";
    }
}
