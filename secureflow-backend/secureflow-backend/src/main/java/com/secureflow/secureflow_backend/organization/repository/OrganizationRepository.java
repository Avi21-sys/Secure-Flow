package com.secureflow.secureflow_backend.organization.repository;

import com.secureflow.secureflow_backend.organization.entity.Organization;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;

public interface OrganizationRepository
        extends JpaRepository<Organization, Long> {

    @Query("SELECT DISTINCT o FROM Organization o JOIN o.memberships om WHERE om.user.id = :userId")
    List<Organization> findByUserId(Long userId);

    @Query("SELECT DISTINCT o FROM Organization o JOIN o.memberships om WHERE om.user.id = :userId AND om.role IN :roles")
    List<Organization> findByUserIdAndRoleIn(Long userId, List<com.secureflow.secureflow_backend.organization.entity.OrganizationRole> roles);
}