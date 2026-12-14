package com.secureflow.secureflow_backend.project.service;

import com.secureflow.secureflow_backend.audit.entity.AuditAction;
import com.secureflow.secureflow_backend.audit.service.AuditService;
import com.secureflow.secureflow_backend.common.exception.ForbiddenException;
import com.secureflow.secureflow_backend.common.exception.ResourceNotFoundException;
import com.secureflow.secureflow_backend.common.security.SecurityUtils;
import com.secureflow.secureflow_backend.organization.entity.Organization;
import com.secureflow.secureflow_backend.organization.repository.OrganizationRepository;
import com.secureflow.secureflow_backend.project.dto.CreateProjectRequest;
import com.secureflow.secureflow_backend.project.dto.ProjectResponse;
import com.secureflow.secureflow_backend.project.entity.Project;
import com.secureflow.secureflow_backend.project.entity.ProjectMembership;
import com.secureflow.secureflow_backend.project.entity.ProjectRole;
import com.secureflow.secureflow_backend.project.repository.ProjectRepository;
import com.secureflow.secureflow_backend.organization.service.OrganizationMembershipService;
import com.secureflow.secureflow_backend.user.entity.User;
import com.secureflow.secureflow_backend.user.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Service("projectService")
@RequiredArgsConstructor
public class ProjectServiceImpl implements ProjectService{

    private final ProjectRepository projectRepository;
    private final OrganizationRepository organizationRepository;
    private final AuditService auditService;
    private final OrganizationMembershipService organizationMembershipService;
    private final UserRepository userRepository;
    private final ProjectMembershipService projectMembershipService;

    @Override
    @Transactional
    public ProjectResponse createProject(CreateProjectRequest request) {
        Long currentUserId = SecurityUtils.getCurrentUserId();

        Organization organization = organizationRepository.findById(request.getOrganizationId())
                .orElseThrow(() ->
                        new ResourceNotFoundException("Organization not found")
                );

        if (!organizationMembershipService.isUserMemberOfOrganization(currentUserId, request.getOrganizationId())) {
            throw new ForbiddenException("You must be a member of the organization to create projects");
        }

        Project project = Project.builder()
                .name(request.getName())
                .description(request.getDescription())
                .applicationUrl(request.getApplicationUrl())
                .organization(organization)
                .build();

        Project savedProject = projectRepository.save(project);

        // Auto-add creator as project OWNER
        User currentUser = userRepository.findById(currentUserId)
                .orElseThrow(() -> new ResourceNotFoundException("User not found with id: " + currentUserId));

        ProjectMembership ownerMembership = ProjectMembership.builder()
                .user(currentUser)
                .project(savedProject)
                .role(ProjectRole.OWNER)
                .build();

        projectMembershipService.addMemberInternal(savedProject.getId(), ownerMembership);

        auditService.logActivity(
                currentUserId,
                AuditAction.CREATE,
                "PROJECT",
                savedProject.getId(),
                "Created project: "
                        + savedProject.getName()
        );

        return mapToResponse(savedProject);
    }

    @Override
    public List<ProjectResponse> getAllProjects() {
        Long currentUserId = SecurityUtils.getCurrentUserId();

        return projectRepository.findByUserId(currentUserId)
                .stream()
                .map(this::mapToResponse)
                .toList();
    }

    @Override
    @Transactional(readOnly = true)
    public ProjectResponse getProjectById(Long id) {
        Long currentUserId = SecurityUtils.getCurrentUserId();

        // Check membership via service method to avoid lazy loading issues
        if (!projectMembershipService.isUserMemberOfProject(currentUserId, id)) {
            throw new ForbiddenException("You do not have access to this project");
        }

        Project project = projectRepository.findById(id)
                .orElseThrow(() ->
                        new ResourceNotFoundException("Project not found")
                );

        return mapToResponse(project);
    }

    @Override
    public List<ProjectResponse> getProjectsByOrganization(Long organizationId) {
        Long currentUserId = SecurityUtils.getCurrentUserId();

        if (!organizationMembershipService.isUserMemberOfOrganization(currentUserId, organizationId)) {
            throw new ForbiddenException("You do not have access to this organization");
        }

        return projectRepository.findByOrganizationId(organizationId)
                .stream()
                .map(this::mapToResponse)
                .toList();
    }

    @Override
    public boolean isUserMemberOfAnyProject(Long userId) {
        return !projectMembershipService.getUserProjectIds(userId).isEmpty();
    }

    private ProjectResponse mapToResponse(Project project) {

        return ProjectResponse.builder()
                .id(project.getId())
                .name(project.getName())
                .description(project.getDescription())
                .applicationUrl(project.getApplicationUrl())
                .status(project.getStatus())
                .organizationId(project.getOrganization().getId())
                .organizationName(project.getOrganization().getName())
                .build();
    }
}
