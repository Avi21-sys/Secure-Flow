package com.secureflow.secureflow_backend.incident.repository;

import com.secureflow.secureflow_backend.dashboard.dto.IncidentAgingProjectionDto;
import com.secureflow.secureflow_backend.dashboard.dto.IncidentCountsProjectionDto;
import com.secureflow.secureflow_backend.incident.entity.Incident;
import com.secureflow.secureflow_backend.incident.entity.IncidentStatus;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.LocalDateTime;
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

    @Query("SELECT COUNT(i) FROM Incident i WHERE i.vulnerability.project.id IN :projectIds AND i.createdAt >= :startDate AND i.createdAt < :endDate")
    long countByVulnerabilityProjectIdInAndCreatedAtBetween(
            @Param("projectIds") List<Long> projectIds,
            @Param("startDate") LocalDateTime startDate,
            @Param("endDate") LocalDateTime endDate
    );

    @Query("SELECT COUNT(i) FROM Incident i WHERE i.vulnerability.project.id IN :projectIds AND i.status = :status AND i.createdAt >= :startDate AND i.createdAt < :endDate")
    long countByVulnerabilityProjectIdInAndStatusAndCreatedAtBetween(
            @Param("projectIds") List<Long> projectIds,
            @Param("status") IncidentStatus status,
            @Param("startDate") LocalDateTime startDate,
            @Param("endDate") LocalDateTime endDate
    );

    @Query("SELECT i.createdAt, i.resolvedAt FROM Incident i WHERE i.vulnerability.project.id IN :projectIds AND i.createdAt IS NOT NULL AND i.resolvedAt IS NOT NULL AND i.resolvedAt >= i.createdAt")
    List<Object[]> findResolvedTimestampsByVulnerabilityProjectIdIn(
            @Param("projectIds") List<Long> projectIds
    );

    @Query("SELECT i.createdAt, i.resolvedAt FROM Incident i WHERE i.vulnerability.project.id IN :projectIds AND i.createdAt IS NOT NULL AND i.resolvedAt IS NOT NULL AND i.resolvedAt >= i.createdAt AND i.createdAt >= :startDate AND i.createdAt < :endDate")
    List<Object[]> findResolvedTimestampsByVulnerabilityProjectIdInAndCreatedAtBetween(
            @Param("projectIds") List<Long> projectIds,
            @Param("startDate") LocalDateTime startDate,
            @Param("endDate") LocalDateTime endDate
    );

    @Query("SELECT i.createdAt FROM Incident i WHERE i.vulnerability.project.id IN :projectIds AND i.createdAt >= :startDate AND i.createdAt < :endDate")
    List<LocalDateTime> findOpenedTimestampsByVulnerabilityProjectIdInAndCreatedAtBetween(
            @Param("projectIds") List<Long> projectIds,
            @Param("startDate") LocalDateTime startDate,
            @Param("endDate") LocalDateTime endDate
    );

    @Query("SELECT i.createdAt FROM Incident i WHERE i.vulnerability.project.id IN :projectIds")
    List<LocalDateTime> findOpenedTimestampsByVulnerabilityProjectIdIn(
            @Param("projectIds") List<Long> projectIds
    );

    @Query("SELECT i.resolvedAt FROM Incident i WHERE i.vulnerability.project.id IN :projectIds AND i.resolvedAt IS NOT NULL AND i.resolvedAt >= i.createdAt AND i.resolvedAt >= :startDate AND i.resolvedAt < :endDate")
    List<LocalDateTime> findResolvedTimestampsByVulnerabilityProjectIdInAndResolvedAtBetween(
            @Param("projectIds") List<Long> projectIds,
            @Param("startDate") LocalDateTime startDate,
            @Param("endDate") LocalDateTime endDate
    );

    @Query("SELECT i.resolvedAt FROM Incident i WHERE i.vulnerability.project.id IN :projectIds AND i.resolvedAt IS NOT NULL AND i.resolvedAt >= i.createdAt")
    List<LocalDateTime> findResolvedAtTimestampsByVulnerabilityProjectIdIn(
            @Param("projectIds") List<Long> projectIds
    );

    @Query("""
        SELECT NEW com.secureflow.secureflow_backend.dashboard.dto.IncidentAgingProjectionDto(
            i.createdAt, i.severity
        )
        FROM Incident i
        WHERE i.vulnerability.project.id IN :projectIds
        AND i.status NOT IN :resolvedStatuses
        AND (:startDate IS NULL OR i.createdAt >= :startDate)
        AND (:endDate IS NULL OR i.createdAt < :endDate)
        """)
    List<IncidentAgingProjectionDto> findUnresolvedSeverityByProjectIdsInAndDateRange(
            @Param("projectIds") List<Long> projectIds,
            @Param("resolvedStatuses") List<IncidentStatus> resolvedStatuses,
            @Param("startDate") LocalDateTime startDate,
            @Param("endDate") LocalDateTime endDate
    );

    @Query("SELECT NEW com.secureflow.secureflow_backend.dashboard.dto.IncidentCountsProjectionDto(" +
            "COUNT(i), " +
            "COUNT(CASE WHEN i.status = :openStatus THEN 1 END), " +
            "COUNT(CASE WHEN i.status = :resolvedStatus THEN 1 END)" +
            ") " +
            "FROM Incident i " +
            "WHERE i.vulnerability.project.id IN :projectIds")
    IncidentCountsProjectionDto countByVulnerabilityProjectIdInAllTime(
            @Param("projectIds") List<Long> projectIds,

            @Param("openStatus") IncidentStatus openStatus,

            @Param("resolvedStatus") IncidentStatus resolvedStatus

    );

    @Query("SELECT NEW com.secureflow.secureflow_backend.dashboard.dto.IncidentCountsProjectionDto(" +
            "COUNT(i), " +
            "COUNT(CASE WHEN i.status = :openStatus THEN 1 END), " +
            "COUNT(CASE WHEN i.status = :resolvedStatus THEN 1 END)" +
            ") " +
            "FROM Incident i " +
            "WHERE i.vulnerability.project.id IN :projectIds " +
            "AND i.createdAt >= :startDate AND i.createdAt < :endDate")
    IncidentCountsProjectionDto countByVulnerabilityProjectIdInAndStatusAndDateRange(
            @Param("projectIds") List<Long> projectIds,

            @Param("openStatus") IncidentStatus openStatus,

            @Param("resolvedStatus") IncidentStatus resolvedStatus,

            @Param("startDate") LocalDateTime startDate,

            @Param("endDate") LocalDateTime endDate

    );
}
