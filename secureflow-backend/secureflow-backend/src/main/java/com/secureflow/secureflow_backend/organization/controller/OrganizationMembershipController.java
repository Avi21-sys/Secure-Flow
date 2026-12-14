package com.secureflow.secureflow_backend.organization.controller;

import com.secureflow.secureflow_backend.common.response.ApiResponse;
import com.secureflow.secureflow_backend.common.security.SecurityUtils;
import com.secureflow.secureflow_backend.organization.dto.AddOrganizationMemberRequest;
import com.secureflow.secureflow_backend.organization.dto.OrganizationMembershipResponse;
import com.secureflow.secureflow_backend.organization.dto.UpdateOrganizationMemberRequest;
import com.secureflow.secureflow_backend.organization.service.OrganizationMembershipService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/v1/organizations/{organizationId}/members")
@RequiredArgsConstructor
public class OrganizationMembershipController {

    private final OrganizationMembershipService membershipService;

    @PostMapping
    @PreAuthorize("@organizationMembershipService.isUserAdminOfOrganization(authentication.principal.id, #organizationId)")
    public ResponseEntity<ApiResponse<OrganizationMembershipResponse>> addMember(
            @PathVariable Long organizationId,
            @RequestBody AddOrganizationMemberRequest request
    ) {
        Long currentUserId = SecurityUtils.getCurrentUserId();
        OrganizationMembershipResponse response = membershipService.addMember(organizationId, request, currentUserId);
        return ResponseEntity.ok(ApiResponse.<OrganizationMembershipResponse>builder()
                .success(true)
                .message("Member added successfully")
                .data(response)
                .build());
    }

    @GetMapping
    @PreAuthorize("@organizationMembershipService.isUserMemberOfOrganization(authentication.principal.id, #organizationId)")
    public ResponseEntity<ApiResponse<List<OrganizationMembershipResponse>>> getMembers(
            @PathVariable Long organizationId
    ) {
        Long currentUserId = SecurityUtils.getCurrentUserId();
        List<OrganizationMembershipResponse> response = membershipService.getMembers(organizationId, currentUserId);
        return ResponseEntity.ok(ApiResponse.<List<OrganizationMembershipResponse>>builder()
                .success(true)
                .message("Members retrieved successfully")
                .data(response)
                .build());
    }

    @GetMapping("/me")
    @PreAuthorize("@organizationMembershipService.isUserMemberOfOrganization(authentication.principal.id, #organizationId)")
    public ResponseEntity<ApiResponse<OrganizationMembershipResponse>> getMyMembership(
            @PathVariable Long organizationId
    ) {
        Long currentUserId = SecurityUtils.getCurrentUserId();
        OrganizationMembershipResponse response = membershipService.getMyMembership(organizationId, currentUserId);
        return ResponseEntity.ok(ApiResponse.<OrganizationMembershipResponse>builder()
                .success(true)
                .message("Membership retrieved successfully")
                .data(response)
                .build());
    }

    @PutMapping("/{userId}")
    @PreAuthorize("@organizationMembershipService.isUserAdminOfOrganization(authentication.principal.id, #organizationId)")
    public ResponseEntity<ApiResponse<OrganizationMembershipResponse>> updateMember(
            @PathVariable Long organizationId,
            @PathVariable Long userId,
            @RequestBody UpdateOrganizationMemberRequest request
    ) {
        Long currentUserId = SecurityUtils.getCurrentUserId();
        OrganizationMembershipResponse response = membershipService.updateMember(organizationId, userId, request, currentUserId);
        return ResponseEntity.ok(ApiResponse.<OrganizationMembershipResponse>builder()
                .success(true)
                .message("Member updated successfully")
                .data(response)
                .build());
    }

    @DeleteMapping("/{userId}")
    @PreAuthorize("@organizationMembershipService.isUserAdminOfOrganization(authentication.principal.id, #organizationId) or authentication.principal.id == #userId")
    public ResponseEntity<ApiResponse<Void>> removeMember(
            @PathVariable Long organizationId,
            @PathVariable Long userId
    ) {
        Long currentUserId = SecurityUtils.getCurrentUserId();
        membershipService.removeMember(organizationId, userId, currentUserId);
        return ResponseEntity.ok(ApiResponse.<Void>builder()
                .success(true)
                .message("Member removed successfully")
                .data(null)
                .build());
    }
}