package com.secureflow.secureflow_backend.incident.repository;

import com.secureflow.secureflow_backend.incident.entity.Incident;
import com.secureflow.secureflow_backend.incident.entity.IncidentStatus;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;

public interface IncidentRepository extends JpaRepository<Incident, Long>, JpaSpecificationExecutor<Incident> {

    List<Incident> findByVulnerabilityId(Long vulnerabilityId);

    List<Incident> findByStatus(IncidentStatus status);

    long countByStatus(IncidentStatus status);

    long countByVulnerabilityProjectId(Long projectId);

    long countByVulnerabilityProjectIdAndStatus(
            Long projectId,
            IncidentStatus status
    );

    @Query("SELECT DISTINCT i FROM Incident i JOIN i.vulnerability v JOIN v.project p JOIN p.memberships pm WHERE pm.user.id = :userId")
    List<Incident> findByUserId(Long userId);

    @Query("SELECT DISTINCT i FROM Incident i JOIN i.vulnerability v JOIN v.project p JOIN p.memberships pm WHERE pm.user.id = :userId AND v.project.id = :projectId")
    List<Incident> findByUserIdAndProjectId(Long userId, Long projectId);

    
    @Query("SELECT COUNT(i) FROM Incident i JOIN i.vulnerability v JOIN v.project p JOIN p.memberships pm WHERE pm.user.id = :userId")
    long countByUserId(Long userId);

    long countByVulnerabilityProjectIdIn(List<Long> projectIds);

    long countByVulnerabilityProjectIdInAndStatus(List<Long> projectIds, IncidentStatus status);
}
