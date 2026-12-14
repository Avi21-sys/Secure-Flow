package com.secureflow.secureflow_backend.project.controller;

import com.secureflow.secureflow_backend.common.response.ApiResponse;
import com.secureflow.secureflow_backend.common.security.SecurityUtils;
import com.secureflow.secureflow_backend.project.dto.AddProjectMemberRequest;
import com.secureflow.secureflow_backend.project.dto.ProjectMembershipResponse;
import com.secureflow.secureflow_backend.project.dto.UpdateProjectMemberRequest;
import com.secureflow.secureflow_backend.project.service.ProjectMembershipService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/v1/projects/{projectId}/members")
@RequiredArgsConstructor
public class ProjectMembershipController {

    private final ProjectMembershipService membershipService;

    @PostMapping
    @PreAuthorize("@projectMembershipService.isUserAdminOfProject(authentication.principal.id, #projectId)")
    public ResponseEntity<ApiResponse<ProjectMembershipResponse>> addMember(
            @PathVariable Long projectId,
            @RequestBody AddProjectMemberRequest request
    ) {
        Long currentUserId = SecurityUtils.getCurrentUserId();
        ProjectMembershipResponse response = membershipService.addMember(projectId, request, currentUserId);
        return ResponseEntity.ok(ApiResponse.<ProjectMembershipResponse>builder()
                .success(true)
                .message("Member added successfully")
                .data(response)
                .build());
    }

    @GetMapping
    @PreAuthorize("@projectMembershipService.isUserMemberOfProject(authentication.principal.id, #projectId)")
    public ResponseEntity<ApiResponse<List<ProjectMembershipResponse>>> getMembers(
            @PathVariable Long projectId
    ) {
        Long currentUserId = SecurityUtils.getCurrentUserId();
        List<ProjectMembershipResponse> response = membershipService.getMembers(projectId, currentUserId);
        return ResponseEntity.ok(ApiResponse.<List<ProjectMembershipResponse>>builder()
                .success(true)
                .message("Members retrieved successfully")
                .data(response)
                .build());
    }

    @GetMapping("/me")
    @PreAuthorize("@projectMembershipService.isUserMemberOfProject(authentication.principal.id, #projectId)")
    public ResponseEntity<ApiResponse<ProjectMembershipResponse>> getMyMembership(
            @PathVariable Long projectId
    ) {
        Long currentUserId = SecurityUtils.getCurrentUserId();
        ProjectMembershipResponse response = membershipService.getMyMembership(projectId, currentUserId);
        return ResponseEntity.ok(ApiResponse.<ProjectMembershipResponse>builder()
                .success(true)
                .message("Membership retrieved successfully")
                .data(response)
                .build());
    }

    @PutMapping("/{userId}")
    @PreAuthorize("@projectMembershipService.isUserAdminOfProject(authentication.principal.id, #projectId)")
    public ResponseEntity<ApiResponse<ProjectMembershipResponse>> updateMember(
            @PathVariable Long projectId,
            @PathVariable Long userId,
            @RequestBody UpdateProjectMemberRequest request
    ) {
        Long currentUserId = SecurityUtils.getCurrentUserId();
        ProjectMembershipResponse response = membershipService.updateMember(projectId, userId, request, currentUserId);
        return ResponseEntity.ok(ApiResponse.<ProjectMembershipResponse>builder()
                .success(true)
                .message("Member updated successfully")
                .data(response)
                .build());
    }

    @DeleteMapping("/{userId}")
    @PreAuthorize("@projectMembershipService.isUserAdminOfProject(authentication.principal.id, #projectId) or authentication.principal.id == #userId")
    public ResponseEntity<ApiResponse<Void>> removeMember(
            @PathVariable Long projectId,
            @PathVariable Long userId
    ) {
        Long currentUserId = SecurityUtils.getCurrentUserId();
        membershipService.removeMember(projectId, userId, currentUserId);
        return ResponseEntity.ok(ApiResponse.<Void>builder()
                .success(true)
                .message("Member removed successfully")
                .data(null)
                .build());
    }
}