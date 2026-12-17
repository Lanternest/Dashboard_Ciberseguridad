package com.iesmb.cybersec.repository;

import com.iesmb.cybersec.dto.projection.OsCountProjection;
import com.iesmb.cybersec.model.entity.ServerAsset;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface ServerAssetRepository extends JpaRepository<ServerAsset, Long> {

    Optional<ServerAsset> findByHostname(String hostname);

    Optional<ServerAsset> findByIpAddress(String ipAddress);

    boolean existsByHostname(String hostname);

    boolean existsByIpAddress(String ipAddress);

    @Query(value = "SELECT s.* FROM servers s WHERE s.is_exposed = 1 ORDER BY s.hostname ASC", nativeQuery = true)
    List<ServerAsset> findExposedServersNative();

    @Query(value = "SELECT s.* FROM servers s WHERE s.is_outdated_os = 1 ORDER BY s.operating_system ASC, s.os_version ASC", nativeQuery = true)
    List<ServerAsset> findOutdatedOsServersNative();

    @Query(value = "SELECT s.* FROM servers s WHERE s.is_exposed = 1 AND s.is_outdated_os = 1 ORDER BY s.hostname ASC", nativeQuery = true)
    List<ServerAsset> findExposedAndOutdatedServersNative();

    @Query(value = "SELECT DISTINCT s.* FROM servers s " +
                   "INNER JOIN vulnerability_findings vf ON s.id = vf.server_id " +
                   "INNER JOIN cves c ON vf.cve_id = c.id " +
                   "WHERE s.is_exposed = 1 AND c.severity = 'CRITICAL' AND vf.status = 'DETECTED' " +
                   "ORDER BY s.hostname ASC", nativeQuery = true)
    List<ServerAsset> findExposedServersWithCriticalVulnerabilitiesNative();

    @Query(value = "SELECT operating_system AS osName, COUNT(*) AS count FROM servers GROUP BY operating_system ORDER BY count DESC", nativeQuery = true)
    List<OsCountProjection> countServersByOsNative();

    @Query(value = "SELECT s.* FROM servers s WHERE s.ip_address LIKE CONCAT(:ipPrefix, '%') ORDER BY s.ip_address ASC", nativeQuery = true)
    List<ServerAsset> findByIpSubnetNative(@Param("ipPrefix") String ipPrefix);
}
