package com.secureflow.secureflow_backend.project.dto;

import com.secureflow.secureflow_backend.project.entity.ProjectRole;
import jakarta.validation.constraints.NotNull;
import lombok.*;

@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class UpdateProjectMemberRequest {

    @NotNull(message = "Role is required")
    private ProjectRole role;
}