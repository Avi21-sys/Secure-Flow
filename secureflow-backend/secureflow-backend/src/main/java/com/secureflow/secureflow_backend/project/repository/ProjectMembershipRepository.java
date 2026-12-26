package com.secureflow.secureflow_backend.project.repository;

import com.secureflow.secureflow_backend.project.entity.ProjectMembership;
import com.secureflow.secureflow_backend.project.entity.ProjectRole;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

import jakarta.persistence.LockModeType;

@Repository
public interface ProjectMembershipRepository extends JpaRepository<ProjectMembership, Long> {

    Optional<ProjectMembership> findByUserIdAndProjectId(Long userId, Long projectId);

    List<ProjectMembership> findByUserId(Long userId);

    List<ProjectMembership> findByProjectId(Long projectId);

    @Query("SELECT pm FROM ProjectMembership pm WHERE pm.user.id = :userId AND pm.project.id = :projectId AND pm.role IN :roles")
    Optional<ProjectMembership> findByUserIdAndProjectIdAndRoleIn(Long userId, Long projectId, List<ProjectRole> roles);

    boolean existsByUserIdAndProjectId(Long userId, Long projectId);

    @Query("""
           SELECT pm.project.id
           FROM ProjectMembership pm
           WHERE pm.user.id = :userId
           """)
    List<Long> findProjectIdsByUserId(@Param("userId") Long userId);

    void deleteByUserIdAndProjectId(Long userId, Long projectId);

    long countByProjectIdAndRole(Long projectId, ProjectRole role);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("SELECT pm FROM ProjectMembership pm WHERE pm.project.id = :projectId AND pm.role = :role")
    List<ProjectMembership> findByProjectIdAndRoleForUpdate(Long projectId, ProjectRole role);
}