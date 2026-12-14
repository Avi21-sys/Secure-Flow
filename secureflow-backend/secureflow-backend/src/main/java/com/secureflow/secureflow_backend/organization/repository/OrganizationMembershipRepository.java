package com.secureflow.secureflow_backend.organization.repository;

import com.secureflow.secureflow_backend.organization.entity.OrganizationMembership;
import com.secureflow.secureflow_backend.organization.entity.OrganizationRole;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

import jakarta.persistence.LockModeType;

@Repository
public interface OrganizationMembershipRepository extends JpaRepository<OrganizationMembership, Long> {

    Optional<OrganizationMembership> findByUserIdAndOrganizationId(Long userId, Long organizationId);

    List<OrganizationMembership> findByUserId(Long userId);

    List<OrganizationMembership> findByOrganizationId(Long organizationId);

    @Query("SELECT om FROM OrganizationMembership om WHERE om.user.id = :userId AND om.organization.id = :organizationId AND om.role IN :roles")
    Optional<OrganizationMembership> findByUserIdAndOrganizationIdAndRoleIn(Long userId, Long organizationId, List<OrganizationRole> roles);

    boolean existsByUserIdAndOrganizationId(Long userId, Long organizationId);

    void deleteByUserIdAndOrganizationId(Long userId, Long organizationId);

    long countByOrganizationIdAndRole(Long organizationId, OrganizationRole role);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("SELECT om FROM OrganizationMembership om WHERE om.organization.id = :organizationId AND om.role = :role")
    List<OrganizationMembership> findByOrganizationIdAndRoleForUpdate(Long organizationId, OrganizationRole role);
}