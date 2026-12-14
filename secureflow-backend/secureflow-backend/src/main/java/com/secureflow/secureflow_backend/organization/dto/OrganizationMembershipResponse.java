package com.secureflow.secureflow_backend.organization.dto;

import com.secureflow.secureflow_backend.organization.entity.OrganizationRole;
import lombok.*;

@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class OrganizationMembershipResponse {

    private Long id;

    private Long userId;

    private String userName;

    private String userEmail;

    private Long organizationId;

    private String organizationName;

    private OrganizationRole role;

    private String joinedAt;
}