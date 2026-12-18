package com.secureflow.secureflow_backend.project.service;

import com.secureflow.secureflow_backend.project.dto.AddProjectMemberRequest;
import com.secureflow.secureflow_backend.project.dto.ProjectMembershipResponse;
import com.secureflow.secureflow_backend.project.dto.UpdateProjectMemberRequest;
import com.secureflow.secureflow_backend.project.entity.ProjectMembership;
import com.secureflow.secureflow_backend.project.entity.ProjectRole;

import java.util.List;
import java.util.Set;

public interface ProjectMembershipService {

    ProjectMembershipResponse addMember(Long projectId, AddProjectMemberRequest request, Long currentUserId);

    void addMemberInternal(Long projectId, ProjectMembership membership);

    List<ProjectMembershipResponse> getMembers(Long projectId, Long currentUserId);

    ProjectMembershipResponse updateMember(Long projectId, Long userId, UpdateProjectMemberRequest request, Long currentUserId);

    void removeMember(Long projectId, Long userId, Long currentUserId);

    ProjectMembershipResponse getMyMembership(Long projectId, Long currentUserId);

    List<Long> getUserProjectIds(Long userId);

    boolean isUserMemberOfProject(Long userId, Long projectId);

    boolean isUserAdminOfProject(Long userId, Long projectId);

    boolean isUserOwnerOfProject(Long userId, Long projectId);

    /**
     * Get user IDs of project members with OWNER or ADMIN role.
     * Used for vulnerability status change notifications.
     */
    Set<Long> getProjectOwnerAndAdminUserIds(Long projectId);
}