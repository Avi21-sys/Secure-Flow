package com.secureflow.secureflow_backend.project.service;

import com.secureflow.secureflow_backend.project.dto.AddProjectMemberRequest;
import com.secureflow.secureflow_backend.project.dto.ProjectMembershipResponse;
import com.secureflow.secureflow_backend.project.dto.UpdateProjectMemberRequest;
import com.secureflow.secureflow_backend.project.entity.ProjectMembership;

import java.util.List;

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
}