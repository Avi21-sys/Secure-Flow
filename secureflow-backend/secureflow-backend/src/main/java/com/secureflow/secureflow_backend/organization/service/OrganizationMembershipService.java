package com.secureflow.secureflow_backend.organization.service;

import com.secureflow.secureflow_backend.organization.dto.AddOrganizationMemberRequest;
import com.secureflow.secureflow_backend.organization.dto.OrganizationMembershipResponse;
import com.secureflow.secureflow_backend.organization.dto.UpdateOrganizationMemberRequest;
import com.secureflow.secureflow_backend.organization.entity.OrganizationMembership;

import java.util.List;

public interface OrganizationMembershipService {

    OrganizationMembershipResponse addMember(Long organizationId, AddOrganizationMemberRequest request, Long currentUserId);

    List<OrganizationMembershipResponse> getMembers(Long organizationId, Long currentUserId);

    OrganizationMembershipResponse updateMember(Long organizationId, Long userId, UpdateOrganizationMemberRequest request, Long currentUserId);

    void removeMember(Long organizationId, Long userId, Long currentUserId);

    OrganizationMembershipResponse getMyMembership(Long organizationId, Long currentUserId);

    List<Long> getUserOrganizationIds(Long userId);

    boolean isUserMemberOfOrganization(Long userId, Long organizationId);

    boolean isUserAdminOfOrganization(Long userId, Long organizationId);

    boolean isUserOwnerOfOrganization(Long userId, Long organizationId);

    void addMemberInternal(Long organizationId, OrganizationMembership membership);
}