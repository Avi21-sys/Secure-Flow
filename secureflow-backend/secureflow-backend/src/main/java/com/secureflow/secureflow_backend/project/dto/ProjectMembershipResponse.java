package com.secureflow.secureflow_backend.project.dto;

import com.secureflow.secureflow_backend.project.entity.ProjectRole;
import lombok.*;

@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class ProjectMembershipResponse {

    private Long id;

    private Long userId;

    private String userName;

    private String userEmail;

    private Long projectId;

    private String projectName;

    private ProjectRole role;

    private String joinedAt;
}