
package com.secureflow.secureflow_backend.project.repository;

import com.secureflow.secureflow_backend.project.entity.Project;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;

public interface ProjectRepository extends JpaRepository<Project, Long> {

    List<Project> findByOrganizationId(Long organizationId);

    @Query("""
           SELECT p.id
           FROM Project p
           WHERE p.organization.id = :organizationId
           """)
    List<Long> findProjectIdsByOrganizationId(
            @Param("organizationId") Long organizationId
    );

    @Query("SELECT DISTINCT p FROM Project p JOIN p.memberships pm WHERE pm.user.id = :userId")
    List<Project> findByUserId(Long userId);

    @Query("SELECT DISTINCT p FROM Project p JOIN p.memberships pm WHERE pm.user.id = :userId AND pm.role IN :roles")
    List<Project> findByUserIdAndRoleIn(Long userId, List<com.secureflow.secureflow_backend.project.entity.ProjectRole> roles);

    long countByIdIn(List<Long> projectIds);
}
