package com.secureflow.secureflow_backend.project.service;

import com.secureflow.secureflow_backend.common.exception.ResourceNotFoundException;
import com.secureflow.secureflow_backend.common.exception.ConflictException;
import com.secureflow.secureflow_backend.common.exception.ForbiddenException;
import com.secureflow.secureflow_backend.notification.entity.NotificationType;
import com.secureflow.secureflow_backend.notification.service.NotificationService;
import com.secureflow.secureflow_backend.organization.service.OrganizationMembershipService;
import com.secureflow.secureflow_backend.project.dto.AddProjectMemberRequest;
import com.secureflow.secureflow_backend.project.dto.ProjectMembershipResponse;
import com.secureflow.secureflow_backend.project.dto.UpdateProjectMemberRequest;
import com.secureflow.secureflow_backend.project.entity.Project;
import com.secureflow.secureflow_backend.project.entity.ProjectMembership;
import com.secureflow.secureflow_backend.project.entity.ProjectRole;
import com.secureflow.secureflow_backend.project.repository.ProjectMembershipRepository;
import com.secureflow.secureflow_backend.project.repository.ProjectRepository;
import com.secureflow.secureflow_backend.user.entity.User;
import com.secureflow.secureflow_backend.user.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

@Service("projectMembershipService")
@RequiredArgsConstructor
public class ProjectMembershipServiceImpl implements ProjectMembershipService {

    private final ProjectMembershipRepository membershipRepository;
    private final ProjectRepository projectRepository;
    private final UserRepository userRepository;
    private final OrganizationMembershipService organizationMembershipService;
    private final NotificationService notificationService;

    @Override
    @Transactional
    public ProjectMembershipResponse addMember(Long projectId, AddProjectMemberRequest request, Long currentUserId) {
        Project project = projectRepository.findById(projectId)
                .orElseThrow(() -> new ResourceNotFoundException("Project not found with id: " + projectId));

        validateProjectAdminAccess(currentUserId, projectId);

        User user = userRepository.findById(request.getUserId())
                .orElseThrow(() -> new ResourceNotFoundException("User not found with id: " + request.getUserId()));

        if (!organizationMembershipService.isUserMemberOfOrganization(request.getUserId(), project.getOrganization().getId())) {
            throw new ForbiddenException("User must be a member of the project's organization first");
        }

        if (membershipRepository.existsByUserIdAndProjectId(request.getUserId(), projectId)) {
            throw new ConflictException("User is already a member of this project");
        }

        // Prevent ADMIN from granting OWNER role - only OWNER can grant OWNER
        if (request.getRole() == ProjectRole.OWNER && !isUserOwnerOfProject(currentUserId, projectId)) {
            throw new ForbiddenException("Only project owner can assign OWNER role");
        }

        ProjectMembership membership = ProjectMembership.builder()
                .user(user)
                .project(project)
                .role(request.getRole())
                .build();

        ProjectMembership saved = membershipRepository.save(membership);

        // Send project member added notification (exclude self-addition)
        if (!request.getUserId().equals(currentUserId)) {
            String message = String.format("You have been added to project: %s", project.getName());
            notificationService.createNotification(
                    request.getUserId(),
                    message,
                    NotificationType.PROJECT_MEMBER_ADDED,
                    projectId,
                    "PROJECT"
            );
        }

        return mapToResponse(saved);
    }

    @Override
    @Transactional
    public void addMemberInternal(Long projectId, ProjectMembership membership) {
        Project project = projectRepository.findById(projectId)
                .orElseThrow(() -> new ResourceNotFoundException("Project not found with id: " + projectId));

        if (membershipRepository.existsByUserIdAndProjectId(membership.getUser().getId(), projectId)) {
            return; // Already a member, skip
        }

        membership.setProject(project);
        membershipRepository.save(membership);
    }

    @Override
    @Transactional(readOnly = true)
    public List<ProjectMembershipResponse> getMembers(Long projectId, Long currentUserId) {
        validateProjectMemberAccess(currentUserId, projectId);

        return membershipRepository.findByProjectId(projectId)
                .stream()
                .map(this::mapToResponse)
                .collect(Collectors.toList());
    }

    @Override
    @Transactional
    public ProjectMembershipResponse updateMember(Long projectId, Long userId, UpdateProjectMemberRequest request, Long currentUserId) {
        validateProjectAdminAccess(currentUserId, projectId);

        ProjectMembership membership = membershipRepository.findByUserIdAndProjectId(userId, projectId)
                .orElseThrow(() -> new ResourceNotFoundException("Membership not found for user " + userId + " in project " + projectId));

        if (membership.getRole() == ProjectRole.OWNER && request.getRole() != ProjectRole.OWNER) {
            // Check if this is the last OWNER - use pessimistic locking to prevent race conditions
            List<ProjectMembership> owners = membershipRepository.findByProjectIdAndRoleForUpdate(projectId, ProjectRole.OWNER);
            if (owners.size() <= 1) {
                throw new ForbiddenException("Cannot demote the last project owner");
            }
        }

        // Prevent ADMIN from granting OWNER role - only OWNER can grant OWNER
        if (request.getRole() == ProjectRole.OWNER && !isUserOwnerOfProject(currentUserId, projectId)) {
            throw new ForbiddenException("Only project owner can assign OWNER role");
        }

        membership.setRole(request.getRole());
        ProjectMembership saved = membershipRepository.save(membership);
        return mapToResponse(saved);
    }

    @Override
    @Transactional
    public void removeMember(Long projectId, Long userId, Long currentUserId) {
        ProjectMembership membership = membershipRepository.findByUserIdAndProjectId(userId, projectId)
                .orElseThrow(() -> new ResourceNotFoundException("Membership not found for user " + userId + " in project " + projectId));

        if (membership.getRole() == ProjectRole.OWNER) {
            // Check if this is the last OWNER - use pessimistic locking to prevent race conditions
            List<ProjectMembership> owners = membershipRepository.findByProjectIdAndRoleForUpdate(projectId, ProjectRole.OWNER);
            if (owners.size() <= 1) {
                throw new ForbiddenException("Cannot remove the last project owner");
            }
        }

        boolean isSelfRemoval = currentUserId.equals(userId);
        boolean isAdmin = isUserAdminOfProject(currentUserId, projectId);

        if (!isSelfRemoval && !isAdmin) {
            throw new ForbiddenException("You can only remove yourself or must be an admin");
        }

        membershipRepository.deleteByUserIdAndProjectId(userId, projectId);
    }

    @Override
    @Transactional(readOnly = true)
    public ProjectMembershipResponse getMyMembership(Long projectId, Long currentUserId) {
        return membershipRepository.findByUserIdAndProjectId(currentUserId, projectId)
                .map(this::mapToResponse)
                .orElseThrow(() -> new ResourceNotFoundException("You are not a member of this project"));
    }

    @Override
    @Transactional(readOnly = true)
    public List<Long> getUserProjectIds(Long userId) {
        return membershipRepository.findByUserId(userId)
                .stream()
                .map(m -> m.getProject().getId())
                .collect(Collectors.toList());
    }

    @Override
    @Transactional(readOnly = true)
    public boolean isUserMemberOfProject(Long userId, Long projectId) {
        return membershipRepository.existsByUserIdAndProjectId(userId, projectId);
    }

    @Override
    @Transactional(readOnly = true)
    public boolean isUserAdminOfProject(Long userId, Long projectId) {
        return membershipRepository.findByUserIdAndProjectIdAndRoleIn(userId, projectId,
                List.of(ProjectRole.OWNER, ProjectRole.ADMIN)).isPresent();
    }

    @Override
    @Transactional(readOnly = true)
    public boolean isUserOwnerOfProject(Long userId, Long projectId) {
        return membershipRepository.findByUserIdAndProjectIdAndRoleIn(userId, projectId,
                List.of(ProjectRole.OWNER)).isPresent();
    }

    @Override
    @Transactional(readOnly = true)
    public Set<Long> getProjectOwnerAndAdminUserIds(Long projectId) {
        List<ProjectMembership> members = membershipRepository.findByProjectId(projectId);
        return members.stream()
                .filter(m -> m.getRole() == ProjectRole.OWNER || m.getRole() == ProjectRole.ADMIN)
                .map(m -> m.getUser().getId())
                .collect(Collectors.toSet());
    }

    private void validateProjectMemberAccess(Long userId, Long projectId) {
        if (!isUserMemberOfProject(userId, projectId)) {
            throw new ForbiddenException("You are not a member of this project");
        }
    }

    private void validateProjectAdminAccess(Long userId, Long projectId) {
        if (!isUserAdminOfProject(userId, projectId)) {
            throw new ForbiddenException("You must be an admin or owner of this project");
        }
    }

    private ProjectMembershipResponse mapToResponse(ProjectMembership membership) {
        return ProjectMembershipResponse.builder()
                .id(membership.getId())
                .userId(membership.getUser().getId())
                .userName(membership.getUser().getName())
                .userEmail(membership.getUser().getEmail())
                .projectId(membership.getProject().getId())
                .projectName(membership.getProject().getName())
                .role(membership.getRole())
                .joinedAt(membership.getJoinedAt().toString())
                .build();
    }
}