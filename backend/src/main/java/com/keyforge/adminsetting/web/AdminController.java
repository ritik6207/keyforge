package com.keyforge.adminsetting.web;

import com.keyforge.adminsetting.model.FeaturePermission;
import com.keyforge.adminsetting.model.Role;
import com.keyforge.adminsetting.security.UserPrincipal;
import com.keyforge.adminsetting.service.AdminUserService;
import com.keyforge.adminsetting.service.AdminUserService.AdminUserSummary;
import com.keyforge.adminsetting.service.AdminUserService.PermissionCatalogItem;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import java.util.List;
import java.util.Set;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/admin")
public class AdminController {

    private final AdminUserService adminUserService;

    public AdminController(AdminUserService adminUserService) {
        this.adminUserService = adminUserService;
    }

    @GetMapping("/users")
    public ResponseEntity<List<AdminUserSummary>> searchUsers(
            @RequestParam(name = "email", required = false) String email) {
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(adminUserService.searchByEmail(email));
    }

    @PutMapping("/users/{id}/permissions")
    public ResponseEntity<AdminUserSummary> updatePermissions(
            @PathVariable Long id,
            @Valid @RequestBody UpdatePermissionsRequest request,
            @AuthenticationPrincipal UserPrincipal actingAdmin) {
        AdminUserSummary updated = adminUserService.updatePermissions(
                id, request.permissions(), request.role(), actingAdmin.email());
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(updated);
    }

    @GetMapping("/permissions")
    public List<PermissionCatalogItem> permissions() {
        return adminUserService.permissionCatalog();
    }

    public record UpdatePermissionsRequest(
            @NotNull Set<FeaturePermission> permissions,
            Role role) {
    }
}
