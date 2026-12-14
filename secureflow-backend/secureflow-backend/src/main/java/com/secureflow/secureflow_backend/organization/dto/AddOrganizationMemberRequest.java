package com.secureflow.secureflow_backend.organization.dto;

import com.secureflow.secureflow_backend.organization.entity.OrganizationRole;
import jakarta.validation.constraints.NotNull;
import lombok.*;

@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class AddOrganizationMemberRequest {

    @NotNull(message = "User ID is required")
    private Long userId;

    @NotNull(message = "Role is required")
    private OrganizationRole role;
}