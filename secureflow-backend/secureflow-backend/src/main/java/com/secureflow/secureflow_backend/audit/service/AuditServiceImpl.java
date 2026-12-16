package com.secureflow.secureflow_backend.audit.service;

import com.secureflow.secureflow_backend.audit.dto.AuditResponse;
import com.secureflow.secureflow_backend.audit.dto.CreateAuditRequest;
import com.secureflow.secureflow_backend.audit.entity.AuditAction;
import com.secureflow.secureflow_backend.audit.entity.AuditLog;
import com.secureflow.secureflow_backend.audit.repository.AuditRepository;
import com.secureflow.secureflow_backend.audit.specification.AuditSpecification;
import com.secureflow.secureflow_backend.common.exception.ForbiddenException;
import com.secureflow.secureflow_backend.organization.entity.OrganizationMembership;
import com.secureflow.secureflow_backend.common.exception.InvalidRequestException;
import com.secureflow.secureflow_backend.common.exception.ResourceNotFoundException;
import jakarta.persistence.criteria.Root;
import jakarta.persistence.criteria.Subquery;
import com.secureflow.secureflow_backend.common.security.SecurityUtils;
import com.secureflow.secureflow_backend.common.util.PaginationUtils;
import com.secureflow.secureflow_backend.organization.service.OrganizationMembershipService;
import com.secureflow.secureflow_backend.user.entity.User;
import com.secureflow.secureflow_backend.user.repository.UserRepository;
import com.secureflow.secureflow_backend.common.dto.PagedResponse;
import lombok.RequiredArgsConstructor;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.List;

@Service
@RequiredArgsConstructor
public class AuditServiceImpl implements AuditService{

    private final AuditRepository auditRepository;

    private final UserRepository userRepository;

    private final OrganizationMembershipService organizationMembershipService;

    @Override
    public AuditResponse createAudit(CreateAuditRequest request){

        User user = userRepository.findById(request.getUserId())
                .orElseThrow(() ->
                        new ResourceNotFoundException("User not found with id: " + request.getUserId()));

        AuditLog audit = AuditLog.builder()
                .user(user)
                .action(request.getAction())
                .entityName(request.getEntityName())
                .entityId(request.getEntityId())
                .description(request.getDescription())
                .build();

        AuditLog saved = auditRepository.save(audit);

        return mapToResponse(saved);
    }

    @Override
    @Transactional(readOnly = true)
    public List<AuditResponse> getAllAudits() {
        Long currentUserId = SecurityUtils.getCurrentUserId();
        List<Long> orgIds = organizationMembershipService.getUserOrganizationIds(currentUserId);

        if (orgIds.isEmpty()) {
            throw new ForbiddenException("You do not have access to audit logs");
        }

        // Scope all audits to the caller's authorized organizations
        var specification = AuditSpecification.filter(null, null, null, null, null);
        specification = specification.and((root, query, criteriaBuilder) -> {
            query.distinct(true);
            Subquery<Long> subquery = query.subquery(Long.class);
            Root<OrganizationMembership> om = subquery.from(OrganizationMembership.class);
            subquery.select(om.get("user").get("id"))
                    .where(criteriaBuilder.in(om.get("organization").get("id")).value(orgIds));
            return criteriaBuilder.in(root.join("user").get("id")).value(subquery);
        });

        return auditRepository.findAll(specification).stream()
                .map(this::mapToResponse)
                .toList();
    }

    @Override
    @Transactional(readOnly = true)
    public PagedResponse<AuditResponse> getAuditLogs(
            int page,
            int size,
            String sortBy,
            String sortDir,
            AuditAction action,
            String entityName,
            Long userId,
            LocalDateTime startDate,
            LocalDateTime endDate
    ) {
        Long currentUserId = SecurityUtils.getCurrentUserId();

        if (startDate != null && endDate != null
                && startDate.isAfter(endDate)) {
            throw new InvalidRequestException(
                    "startDate must not be after endDate"
            );
        }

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

        // Filter by user's organization memberships
        List<Long> orgIds = organizationMembershipService.getUserOrganizationIds(currentUserId);
        if (orgIds.isEmpty()) {
            // User has no organization memberships, return empty results
            return PagedResponse.<AuditResponse>builder()
                    .content(List.of())
                    .page(0)
                    .size(validSize)
                    .totalElements(0)
                    .totalPages(0)
                    .first(true)
                    .last(true)
                    .build();
        }

        var specification = AuditSpecification.filter(
                action,
                entityName,
                userId,
                startDate,
                endDate
        );

        // Scope to user's authorized organizations
        specification = specification.and((root, query, criteriaBuilder) -> {
            query.distinct(true);
            Subquery<Long> subquery = query.subquery(Long.class);
            Root<OrganizationMembership> om = subquery.from(OrganizationMembership.class);
            subquery.select(om.get("user").get("id"))
                    .where(criteriaBuilder.in(om.get("organization").get("id")).value(orgIds));
            return criteriaBuilder.in(root.join("user").get("id")).value(subquery);
        });

        // If userId is provided, validate access
        if (userId != null) {
            List<Long> targetUserOrgIds = organizationMembershipService.getUserOrganizationIds(userId);
            boolean hasCommonOrg = targetUserOrgIds.stream().anyMatch(orgIds::contains);
            if (!hasCommonOrg) {
                throw new ForbiddenException("You do not have access to audit logs for this user");
            }
        }

        Page<AuditLog> auditPage =
                auditRepository.findAll(specification, pageable);

        List<AuditResponse> content = auditPage.getContent()
                .stream()
                .map(this::mapToResponse)
                .toList();

        return PagedResponse.<AuditResponse>builder()
                .content(content)
                .page(auditPage.getNumber())
                .size(auditPage.getSize())
                .totalElements(auditPage.getTotalElements())
                .totalPages(auditPage.getTotalPages())
                .first(auditPage.isFirst())
                .last(auditPage.isLast())
                .build();
    }

    @Override
    @Transactional(readOnly = true)
    public List<AuditResponse> getUserAudits(Long userId) {
        Long currentUserId = SecurityUtils.getCurrentUserId();
        List<Long> currentOrgIds = organizationMembershipService.getUserOrganizationIds(currentUserId);
        List<Long> targetOrgIds = organizationMembershipService.getUserOrganizationIds(userId);

        boolean hasCommonOrg = targetOrgIds.stream().anyMatch(currentOrgIds::contains);
        if (!hasCommonOrg) {
            throw new ForbiddenException("You do not have access to audit logs for this user");
        }

        return auditRepository.findByUserId(userId).stream()
                .map(this::mapToResponse)
                .toList();
    }

    @Override
    @Transactional(readOnly = true)
    public List<AuditResponse> getEntityAudits(String entityName) {
        Long currentUserId = SecurityUtils.getCurrentUserId();
        List<Long> orgIds = organizationMembershipService.getUserOrganizationIds(currentUserId);

        if (orgIds.isEmpty()) {
            throw new ForbiddenException("You do not have access to entity audit logs");
        }

        // Scope entity audits to the caller's authorized organizations by joining
        // through the user's organization memberships. AuditLog -> User -> OrganizationMembership -> Organization
        var specification = AuditSpecification.filter(null, entityName, null, null, null);
        specification = specification.and((root, query, criteriaBuilder) -> {
            query.distinct(true);
            Subquery<Long> subquery = query.subquery(Long.class);
            Root<OrganizationMembership> om = subquery.from(OrganizationMembership.class);
            subquery.select(om.get("user").get("id"))
                    .where(criteriaBuilder.in(om.get("organization").get("id")).value(orgIds));
            return criteriaBuilder.in(root.join("user").get("id")).value(subquery);
        });

        return auditRepository.findAll(specification).stream()
                .map(this::mapToResponse)
                .toList();
    }

    @Override
    public void logActivity(
            Long userId,
            AuditAction action,
            String entityName,
            Long entityId,
            String description
    ){

        CreateAuditRequest request =
                CreateAuditRequest.builder()

                        .userId(userId)

                        .action(action)

                        .entityName(entityName)

                        .entityId(entityId)

                        .description(description)

                        .build();


        createAudit(request);

    }

    private String validateAuditSortField(String sortBy) {
        List<String> allowedFields = List.of(
                "id",
                "action",
                "entityName",
                "entityId",
                "createdAt"
        );

        if (sortBy == null || !allowedFields.contains(sortBy)) {
            return "createdAt";
        }

        return sortBy;
    }

    private List<String> getAllowedSortFields() {
        return List.of(
                "id",
                "action",
                "entityName",
                "entityId",
                "createdAt"
        );
    }

    private AuditResponse mapToResponse(AuditLog audit){

        return AuditResponse.builder()
                .id(audit.getId())

                .userId(
                        audit.getUser().getId()
                )

                .username(
                        audit.getUser().getName()
                )

                .action(
                        audit.getAction()
                )

                .entityName(
                        audit.getEntityName()
                )

                .entityId(
                        audit.getEntityId()
                )

                .description(
                        audit.getDescription()
                )

                .createdAt(
                        audit.getCreatedAt()
                )

                .build();
    }
}
