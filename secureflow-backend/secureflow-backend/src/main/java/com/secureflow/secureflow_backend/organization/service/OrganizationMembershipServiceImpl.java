package com.secureflow.secureflow_backend.organization.service;

import com.secureflow.secureflow_backend.common.exception.ResourceNotFoundException;
import com.secureflow.secureflow_backend.common.exception.ConflictException;
import com.secureflow.secureflow_backend.common.exception.ForbiddenException;
import com.secureflow.secureflow_backend.notification.entity.NotificationType;
import com.secureflow.secureflow_backend.notification.service.NotificationService;
import com.secureflow.secureflow_backend.organization.dto.AddOrganizationMemberRequest;
import com.secureflow.secureflow_backend.organization.dto.OrganizationMembershipResponse;
import com.secureflow.secureflow_backend.organization.dto.UpdateOrganizationMemberRequest;
import com.secureflow.secureflow_backend.organization.entity.Organization;
import com.secureflow.secureflow_backend.organization.entity.OrganizationMembership;
import com.secureflow.secureflow_backend.organization.entity.OrganizationRole;
import com.secureflow.secureflow_backend.organization.repository.OrganizationMembershipRepository;
import com.secureflow.secureflow_backend.organization.repository.OrganizationRepository;
import com.secureflow.secureflow_backend.user.entity.User;
import com.secureflow.secureflow_backend.user.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.stream.Collectors;

@Service("organizationMembershipService")
@RequiredArgsConstructor
public class OrganizationMembershipServiceImpl implements OrganizationMembershipService {

    private final OrganizationMembershipRepository membershipRepository;
    private final OrganizationRepository organizationRepository;
    private final UserRepository userRepository;
    private final NotificationService notificationService;

    @Override
    @Transactional
    public OrganizationMembershipResponse addMember(Long organizationId, AddOrganizationMemberRequest request, Long currentUserId) {
        Organization organization = organizationRepository.findById(organizationId)
                .orElseThrow(() -> new ResourceNotFoundException("Organization not found with id: " + organizationId));

        validateOrganizationAdminAccess(currentUserId, organizationId);

        User user = userRepository.findById(request.getUserId())
                .orElseThrow(() -> new ResourceNotFoundException("User not found with id: " + request.getUserId()));

        if (membershipRepository.existsByUserIdAndOrganizationId(request.getUserId(), organizationId)) {
            throw new ConflictException("User is already a member of this organization");
        }

        // Prevent ADMIN from granting OWNER role - only OWNER can grant OWNER
        if (request.getRole() == OrganizationRole.OWNER && !isUserOwnerOfOrganization(currentUserId, organizationId)) {
            throw new ForbiddenException("Only organization owner can assign OWNER role");
        }

        OrganizationMembership membership = OrganizationMembership.builder()
                .user(user)
                .organization(organization)
                .role(request.getRole())
                .build();

        OrganizationMembership saved = membershipRepository.save(membership);

        // Send organization member added notification (exclude self-addition)
        if (!request.getUserId().equals(currentUserId)) {
            String message = String.format("You have been added to organization: %s", organization.getName());
            notificationService.createNotification(
                    request.getUserId(),
                    message,
                    NotificationType.ORGANIZATION_MEMBER_ADDED,
                    organizationId,
                    "ORGANIZATION"
            );
        }

        return mapToResponse(saved);
    }

    @Override
    @Transactional
    public void addMemberInternal(Long organizationId, OrganizationMembership membership) {
        Organization organization = organizationRepository.findById(organizationId)
                .orElseThrow(() -> new ResourceNotFoundException("Organization not found with id: " + organizationId));

        if (membershipRepository.existsByUserIdAndOrganizationId(membership.getUser().getId(), organizationId)) {
            return; // Already a member, skip
        }

        membership.setOrganization(organization);
        membershipRepository.save(membership);
    }

    @Override
    @Transactional(readOnly = true)
    public List<OrganizationMembershipResponse> getMembers(Long organizationId, Long currentUserId) {
        validateOrganizationMemberAccess(currentUserId, organizationId);

        return membershipRepository.findByOrganizationId(organizationId)
                .stream()
                .map(this::mapToResponse)
                .collect(Collectors.toList());
    }

    @Override
    @Transactional
    public OrganizationMembershipResponse updateMember(Long organizationId, Long userId, UpdateOrganizationMemberRequest request, Long currentUserId) {
        validateOrganizationAdminAccess(currentUserId, organizationId);

        OrganizationMembership membership = membershipRepository.findByUserIdAndOrganizationId(userId, organizationId)
                .orElseThrow(() -> new ResourceNotFoundException("Membership not found for user " + userId + " in organization " + organizationId));

        if (membership.getRole() == OrganizationRole.OWNER && request.getRole() != OrganizationRole.OWNER) {
            // Check if this is the last OWNER - use pessimistic locking to prevent race conditions
            List<OrganizationMembership> owners = membershipRepository.findByOrganizationIdAndRoleForUpdate(organizationId, OrganizationRole.OWNER);
            if (owners.size() <= 1) {
                throw new ForbiddenException("Cannot demote the last organization owner");
            }
        }

        // Prevent ADMIN from granting OWNER role - only OWNER can grant OWNER
        if (request.getRole() == OrganizationRole.OWNER && !isUserOwnerOfOrganization(currentUserId, organizationId)) {
            throw new ForbiddenException("Only organization owner can assign OWNER role");
        }

        membership.setRole(request.getRole());
        OrganizationMembership saved = membershipRepository.save(membership);
        return mapToResponse(saved);
    }

    @Override
    @Transactional
    public void removeMember(Long organizationId, Long userId, Long currentUserId) {
        OrganizationMembership membership = membershipRepository.findByUserIdAndOrganizationId(userId, organizationId)
                .orElseThrow(() -> new ResourceNotFoundException("Membership not found for user " + userId + " in organization " + organizationId));

        if (membership.getRole() == OrganizationRole.OWNER) {
            // Check if this is the last OWNER - use pessimistic locking to prevent race conditions
            List<OrganizationMembership> owners = membershipRepository.findByOrganizationIdAndRoleForUpdate(organizationId, OrganizationRole.OWNER);
            if (owners.size() <= 1) {
                throw new ForbiddenException("Cannot remove the last organization owner");
            }
        }

        boolean isSelfRemoval = currentUserId.equals(userId);
        boolean isAdmin = isUserAdminOfOrganization(currentUserId, organizationId);

        if (!isSelfRemoval && !isAdmin) {
            throw new ForbiddenException("You can only remove yourself or must be an admin");
        }

        membershipRepository.deleteByUserIdAndOrganizationId(userId, organizationId);
    }

    @Override
    @Transactional(readOnly = true)
    public OrganizationMembershipResponse getMyMembership(Long organizationId, Long currentUserId) {
        return membershipRepository.findByUserIdAndOrganizationId(currentUserId, organizationId)
                .map(this::mapToResponse)
                .orElseThrow(() -> new ResourceNotFoundException("You are not a member of this organization"));
    }

    @Override
    @Transactional(readOnly = true)
    public List<Long> getUserOrganizationIds(Long userId) {
        return membershipRepository.findByUserId(userId)
                .stream()
                .map(m -> m.getOrganization().getId())
                .collect(Collectors.toList());
    }

    @Override
    @Transactional(readOnly = true)
    public boolean isUserMemberOfOrganization(Long userId, Long organizationId) {
        return membershipRepository.existsByUserIdAndOrganizationId(userId, organizationId);
    }

    @Override
    @Transactional(readOnly = true)
    public boolean isUserAdminOfOrganization(Long userId, Long organizationId) {
        return membershipRepository.findByUserIdAndOrganizationIdAndRoleIn(userId, organizationId,
                List.of(OrganizationRole.OWNER, OrganizationRole.ADMIN)).isPresent();
    }

    @Override
    @Transactional(readOnly = true)
    public boolean isUserOwnerOfOrganization(Long userId, Long organizationId) {
        return membershipRepository.findByUserIdAndOrganizationIdAndRoleIn(userId, organizationId,
                List.of(OrganizationRole.OWNER)).isPresent();
    }

    private void validateOrganizationMemberAccess(Long userId, Long organizationId) {
        if (!isUserMemberOfOrganization(userId, organizationId)) {
            throw new ForbiddenException("You are not a member of this organization");
        }
    }

    private void validateOrganizationAdminAccess(Long userId, Long organizationId) {
        if (!isUserAdminOfOrganization(userId, organizationId)) {
            throw new ForbiddenException("You must be an admin or owner of this organization");
        }
    }

    private OrganizationMembershipResponse mapToResponse(OrganizationMembership membership) {
        return OrganizationMembershipResponse.builder()
                .id(membership.getId())
                .userId(membership.getUser().getId())
                .userName(membership.getUser().getName())
                .userEmail(membership.getUser().getEmail())
                .organizationId(membership.getOrganization().getId())
                .organizationName(membership.getOrganization().getName())
                .role(membership.getRole())
                .joinedAt(membership.getJoinedAt().toString())
                .build();
    }
}