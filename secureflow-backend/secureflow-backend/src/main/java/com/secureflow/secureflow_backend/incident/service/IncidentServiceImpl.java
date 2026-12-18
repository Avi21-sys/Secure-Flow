package com.secureflow.secureflow_backend.incident.service;

import com.secureflow.secureflow_backend.audit.entity.AuditAction;
import com.secureflow.secureflow_backend.audit.service.AuditService;
import com.secureflow.secureflow_backend.common.exception.ForbiddenException;
import com.secureflow.secureflow_backend.common.exception.ResourceNotFoundException;
import com.secureflow.secureflow_backend.common.security.SecurityUtils;
import com.secureflow.secureflow_backend.common.util.PaginationUtils;
import com.secureflow.secureflow_backend.incident.dto.CreateIncidentRequest;
import com.secureflow.secureflow_backend.incident.dto.IncidentResponse;
import com.secureflow.secureflow_backend.incident.dto.UpdateIncidentRequest;
import com.secureflow.secureflow_backend.incident.entity.Incident;
import com.secureflow.secureflow_backend.incident.entity.IncidentSeverity;
import com.secureflow.secureflow_backend.incident.entity.IncidentStatus;
import com.secureflow.secureflow_backend.incident.repository.IncidentRepository;
import com.secureflow.secureflow_backend.incident.specification.IncidentSpecification;
import com.secureflow.secureflow_backend.notification.entity.NotificationType;
import com.secureflow.secureflow_backend.notification.service.NotificationService;
import com.secureflow.secureflow_backend.project.service.ProjectMembershipService;
import com.secureflow.secureflow_backend.user.entity.User;
import com.secureflow.secureflow_backend.user.repository.UserRepository;
import com.secureflow.secureflow_backend.common.dto.PagedResponse;
import com.secureflow.secureflow_backend.vulnerability.entity.Vulnerability;
import com.secureflow.secureflow_backend.vulnerability.repository.VulnerabilityRespository;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

@Service
@RequiredArgsConstructor
public class IncidentServiceImpl implements IncidentService {

    private final IncidentRepository incidentRepository;

    private final VulnerabilityRespository vulnerabilityRepository;

    private final UserRepository userRepository;

    private final ProjectMembershipService projectMembershipService;

    private final AuditService auditService;

    private final NotificationService notificationService;


    @Override
    @Transactional
    public IncidentResponse createIncident(
            CreateIncidentRequest request
    ) {
        Long currentUserId = SecurityUtils.getCurrentUserId();


        Vulnerability vulnerability =
                vulnerabilityRepository.findById(
                                request.getVulnerabilityId()
                        )
                        .orElseThrow(() ->
                                new ResourceNotFoundException("Vulnerability not found")
                        );

        if (!projectMembershipService.isUserMemberOfProject(currentUserId, vulnerability.getProject().getId())) {
            throw new ForbiddenException("You must be a member of the project to create incidents");
        }

        User assignedUser = null;


        if(request.getAssignedToId() != null){

            assignedUser =
                    userRepository.findById(
                                    request.getAssignedToId()
                            )
                            .orElseThrow(() ->
                                    new ResourceNotFoundException(
                                            "User not found"
                                    )
                            );

        }


        Incident incident = Incident.builder()

                .title(request.getTitle())

                .description(request.getDescription())

                .severity(request.getSeverity())

                .vulnerability(vulnerability)

                .assignedTo(assignedUser)

                .build();


        Incident savedIncident =
                incidentRepository.save(incident);

        auditService.logActivity(

                currentUserId,

                AuditAction.CREATE,

                "INCIDENT",

                savedIncident.getId(),

                "Created incident: "
                        + savedIncident.getTitle()

        );

        // Send incident creation notifications
        sendIncidentCreationNotifications(savedIncident, currentUserId, vulnerability);


        return mapToResponse(savedIncident);

    }


    @Override
    @Transactional(readOnly = true)
    public List<IncidentResponse> getAllIncidents(){
        Long currentUserId = SecurityUtils.getCurrentUserId();


        return incidentRepository.findByUserId(currentUserId)

                .stream()

                .map(this::mapToResponse)

                .toList();

    }


    @Override
    @Transactional(readOnly = true)
    public IncidentResponse getIncidentById(Long id){
        Long currentUserId = SecurityUtils.getCurrentUserId();


        Incident incident =
                incidentRepository.findById(id)

                        .orElseThrow(() ->
                                new ResourceNotFoundException(
                                        "Incident not found"
                                )
                        );

        if (!projectMembershipService.isUserMemberOfProject(currentUserId, incident.getVulnerability().getProject().getId())) {
            throw new ForbiddenException("You do not have access to this incident");
        }


        return mapToResponse(incident);

    }

    @Override
    @Transactional(readOnly = true)
    public PagedResponse<IncidentResponse> getIncidents(
            int page,
            int size,
            String sortBy,
            String sortDir,
            IncidentStatus status,
            IncidentSeverity severity,
            Long vulnerabilityId,
            Long assignedToId
    ) {
        Long currentUserId = SecurityUtils.getCurrentUserId();
        int validPage = PaginationUtils.validatePage(page);
        int validSize = PaginationUtils.validateSize(size);

        String validSortBy = PaginationUtils.validateSortField(
                sortBy,
                getAllowedSortFields(),
                "createdAt"
        );

        Sort.Direction direction =
                PaginationUtils.validateSortDirection(sortDir);

        Pageable pageable = PageRequest.of(
                validPage,
                validSize,
                Sort.by(direction, validSortBy)
        );

        var specification = IncidentSpecification.filter(
                status,
                severity,
                vulnerabilityId,
                assignedToId
        );

        // Add user access filter
        specification = specification.and((root, query, criteriaBuilder) ->
                root.join("vulnerability").join("project").join("memberships").get("user").get("id").in(currentUserId)
        );

        Page<Incident> incidentPage =
                incidentRepository.findAll(specification, pageable);

        List<IncidentResponse> content = incidentPage.getContent()
                .stream()
                .map(this::mapToResponse)
                .toList();

        return PagedResponse.<IncidentResponse>builder()
                .content(content)
                .page(incidentPage.getNumber())
                .size(incidentPage.getSize())
                .totalElements(incidentPage.getTotalElements())
                .totalPages(incidentPage.getTotalPages())
                .first(incidentPage.isFirst())
                .last(incidentPage.isLast())
                .build();
    }


    @Override
    @Transactional(readOnly = true)
    public List<IncidentResponse> getByVulnerability(
            Long vulnerabilityId
    ){
        Long currentUserId = SecurityUtils.getCurrentUserId();

        Vulnerability vulnerability = vulnerabilityRepository.findById(vulnerabilityId)
                .orElseThrow(() -> new ResourceNotFoundException("Vulnerability not found"));

        if (!projectMembershipService.isUserMemberOfProject(currentUserId, vulnerability.getProject().getId())) {
            throw new ForbiddenException("You do not have access to this vulnerability's incidents");
        }


        return incidentRepository
                .findByVulnerabilityId(vulnerabilityId)

                .stream()

                .map(this::mapToResponse)

                .toList();

    }


    @Override
    public void deleteIncident(Long id){
        Long currentUserId = SecurityUtils.getCurrentUserId();

        Incident incident =
                incidentRepository.findById(id)
                        .orElseThrow(() ->
                                new ResourceNotFoundException(
                                        "Incident not found"
                                )
                        );

        if (!projectMembershipService.isUserMemberOfProject(currentUserId, incident.getVulnerability().getProject().getId())) {
            throw new ForbiddenException("You must be a member of the project to delete this incident");
        }


        incidentRepository.delete(incident);

        auditService.logActivity(

                currentUserId,

                AuditAction.DELETE,

                "INCIDENT",

                id,

                "Deleted incident: "
                        + incident.getTitle()

        );


    }

    @Override
    public IncidentResponse updateIncident(
            Long id,
            UpdateIncidentRequest request
    ) {
        Long currentUserId = SecurityUtils.getCurrentUserId();


        Incident incident =
                incidentRepository.findById(id)
                        .orElseThrow(() ->
                                new ResourceNotFoundException(
                                        "Incident not found with id: " + id
                                )
                        );

        if (!projectMembershipService.isUserMemberOfProject(currentUserId, incident.getVulnerability().getProject().getId())) {
            throw new ForbiddenException("You must be a member of the project to update this incident");
        }


        incident.setStatus(request.getStatus());


        if(request.getAssignedToId() != null){

            User user =
                    userRepository.findById(
                                    request.getAssignedToId()
                            )
                            .orElseThrow(() ->
                                    new ResourceNotFoundException(
                                            "User not found"
                                    )
                            );

            incident.setAssignedTo(user);
        }


        if(request.getResolutionNotes() != null){

            incident.setResolutionNotes(
                    request.getResolutionNotes()
            );
        }


        if(request.getStatus()
                == IncidentStatus.RESOLVED
        ){

            incident.setResolvedAt(
                    LocalDateTime.now()
            );

        }


        Incident updated =
                incidentRepository.save(incident);

        auditService.logActivity(

                currentUserId,

                AuditAction.UPDATE,

                "INCIDENT",

                updated.getId(),

                "Updated incident status to "
                        + updated.getStatus()

        );

        return mapToResponse(updated);
    }

    private String validateIncidentSortField(String sortBy) {
        List<String> allowedFields = List.of(
                "id",
                "title",
                "severity",
                "status",
                "createdAt",
                "resolvedAt"
        );

        if (sortBy == null || !allowedFields.contains(sortBy)) {
            return "createdAt";
        }

        return sortBy;
    }

    private List<String> getAllowedSortFields() {
        return List.of(
                "id",
                "title",
                "severity",
                "status",
                "createdAt",
                "resolvedAt"
        );
    }

    private IncidentResponse mapToResponse(
            Incident incident
    ){


        return IncidentResponse.builder()

                .id(incident.getId())

                .title(incident.getTitle())

                .description(incident.getDescription())

                .severity(incident.getSeverity())

                .status(incident.getStatus())

                .vulnerabilityId(
                        incident.getVulnerability().getId()
                )

                .vulnerabilityTitle(
                        incident.getVulnerability().getTitle()
                )

                .assignedUserId(
                        incident.getAssignedTo() != null ?
                                incident.getAssignedTo().getId()
                                :
                                null
                )

                .assignedUserName(
                        incident.getAssignedTo() != null ?
                                incident.getAssignedTo().getName()
                                :
                                null
                )

                .createdAt(
                        incident.getCreatedAt()
                )

                .resolvedAt(
                        incident.getResolvedAt()
                )

                .resolutionNotes(incident.getResolutionNotes())

                .build();


    }

    /**
     * Sends notifications for incident creation.
     * Called after successful save to ensure notifications are within the same transaction.
     */
    private void sendIncidentCreationNotifications(Incident incident, Long currentUserId, Vulnerability vulnerability) {
        Set<Long> recipientIds = new HashSet<>();

        // Add incident assignee if present
        if (incident.getAssignedTo() != null && !incident.getAssignedTo().getId().equals(currentUserId)) {
            recipientIds.add(incident.getAssignedTo().getId());
        }

        // Add related vulnerability assignee if present
        if (vulnerability.getAssignedTo() != null && !vulnerability.getAssignedTo().getId().equals(currentUserId)) {
            recipientIds.add(vulnerability.getAssignedTo().getId());
        }

        // Add project OWNER and ADMIN members
        Set<Long> ownerAdminIds = projectMembershipService.getProjectOwnerAndAdminUserIds(vulnerability.getProject().getId());
        for (Long ownerAdminId : ownerAdminIds) {
            if (!ownerAdminId.equals(currentUserId)) {
                recipientIds.add(ownerAdminId);
            }
        }

        // Send notification to each unique recipient
        String message = String.format("Incident '%s' created for vulnerability: %s",
                incident.getTitle(), vulnerability.getTitle());

        for (Long recipientId : recipientIds) {
            notificationService.createNotification(
                    recipientId,
                    message,
                    NotificationType.INCIDENT_CREATED,
                    incident.getId(),
                    "INCIDENT"
            );
        }
    }
}