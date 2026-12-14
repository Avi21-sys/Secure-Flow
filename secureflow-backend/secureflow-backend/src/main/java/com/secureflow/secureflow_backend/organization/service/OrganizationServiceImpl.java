package com.secureflow.secureflow_backend.organization.service;

import com.secureflow.secureflow_backend.common.exception.ResourceNotFoundException;
import com.secureflow.secureflow_backend.organization.dto.CreateOrganizationRequest;
import com.secureflow.secureflow_backend.organization.dto.OrganizationResponse;
import com.secureflow.secureflow_backend.organization.entity.Organization;
import com.secureflow.secureflow_backend.organization.entity.OrganizationMembership;
import com.secureflow.secureflow_backend.organization.entity.OrganizationRole;
import com.secureflow.secureflow_backend.organization.repository.OrganizationRepository;
import com.secureflow.secureflow_backend.common.security.SecurityUtils;
import com.secureflow.secureflow_backend.organization.service.OrganizationMembershipService;
import com.secureflow.secureflow_backend.user.entity.User;
import com.secureflow.secureflow_backend.user.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

import java.util.List;

@Service("organizationService")
@RequiredArgsConstructor
public class OrganizationServiceImpl implements OrganizationService{

    private final OrganizationRepository organizationRepository;
    private final OrganizationMembershipService organizationMembershipService;
    private final UserRepository userRepository;

    @Override
    public OrganizationResponse createOrganization(CreateOrganizationRequest request) {
        Organization organization = Organization.builder()
                .name(request.getName())
                .industry(request.getIndustry())
                .email(request.getEmail())
                .phone(request.getPhone())
                .website(request.getWebsite())
                .address(request.getAddress())
                .build();

        Organization savedOrganization = organizationRepository.save(organization);

        // Auto-add creator as owner
        Long currentUserId = SecurityUtils.getCurrentUserId();
        User currentUser = userRepository.findById(currentUserId)
                .orElseThrow(() -> new ResourceNotFoundException("User not found with id: " + currentUserId));

        OrganizationMembership ownerMembership = OrganizationMembership.builder()
                .user(currentUser)
                .role(OrganizationRole.OWNER)
                .build();

        organizationMembershipService.addMemberInternal(savedOrganization.getId(), ownerMembership);

        return mapToResponse(savedOrganization);

    }

    @Override
    public List<OrganizationResponse> getAllOrganizations() {
        Long currentUserId = SecurityUtils.getCurrentUserId();
        return organizationRepository.findByUserId(currentUserId)
                .stream()
                .map(this::mapToResponse)
                .toList();
    }

    @Override
    public OrganizationResponse getOrganizationById(Long id){
        Organization organization = organizationRepository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("Organization not found with id: " + id));

        Long currentUserId = SecurityUtils.getCurrentUserId();
        if (!organizationMembershipService.isUserMemberOfOrganization(currentUserId, id)) {
            throw new com.secureflow.secureflow_backend.common.exception.ForbiddenException("You do not have access to this organization");
        }

        return mapToResponse(organization);
    }

    @Override
    public boolean isUserMemberOfAnyOrganization(Long userId) {
        return !organizationMembershipService.getUserOrganizationIds(userId).isEmpty();
    }

    private OrganizationResponse mapToResponse(Organization organization) {
        return OrganizationResponse.builder()
                .id(organization.getId())
                .name(organization.getName())
                .industry(organization.getIndustry())
                .email(organization.getEmail())
                .phone(organization.getPhone())
                .website(organization.getWebsite())
                .address(organization.getAddress())
                .build();
    }
}
