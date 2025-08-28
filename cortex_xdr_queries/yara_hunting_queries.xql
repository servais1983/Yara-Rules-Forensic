-- Requêtes XQL pour correlation hunting avancé
-- Auteur: Forensic Team
-- Version: 1.0
-- Description: Requêtes de hunting pour corrélation des détections Yara

-- ============================================================================
-- 1. CORRELATION TEMPORELLE DES DÉTECTIONS YARA
-- ============================================================================

-- Requête pour correlation hunting
dataset = xdr_data
| filter event_type = "yara_detection" or event_type = "process_creation" or event_type = "network_connection"
| alter detection_time = _time
| bin detection_time span = 5m
| stats 
    yara_detections = countif(event_type = "yara_detection"),
    process_creations = countif(event_type = "process_creation"),
    network_connections = countif(event_type = "network_connection"),
    unique_processes = count_distinct(process_name),
    unique_network_destinations = count_distinct(remote_ip)
    by detection_time, agent_hostname
| where yara_detections > 0 and (process_creations > 10 or network_connections > 20)
| sort by detection_time desc

-- ============================================================================
-- 2. HUNTING POUR CAMPAGNES APT BASÉES SUR YARA
-- ============================================================================

-- Hunting pour campagnes APT basées sur Yara
dataset = xdr_data  
| filter event_type = "yara_detection"
| alter rule_family = regextract(yara_rule_name, "(\w+)_.*")
| stats 
    detection_count = count(),
    unique_hosts = count_distinct(agent_hostname),
    rule_variants = count_distinct(yara_rule_name),
    first_seen = min(_time),
    last_seen = max(_time)
    by rule_family
| where detection_count > 5 and unique_hosts > 3
| sort by detection_count desc

-- ============================================================================
-- 3. CORRELATION COMPORTEMENTALE AVANCÉE
-- ============================================================================

-- Correlation comportementale avec détections Yara critiques
dataset = xdr_data
| filter event_type = "yara_detection" and yara_rule_name =~ ".*(APT|Bootkit|Critical).*"
| join type=left 
    dataset = xdr_data
    | filter event_type = "process_creation" or event_type = "network_connection" or event_type = "registry_modification"
    | alter correlation_time = _time
    on agent_hostname
| where abs(_time - correlation_time) < 300  -- 5 minutes window
| stats 
    yara_rules = collect_distinct(yara_rule_name),
    process_activities = countif(event_type = "process_creation"),
    network_activities = countif(event_type = "network_connection"),
    registry_activities = countif(event_type = "registry_modification"),
    suspicious_processes = collect_distinct(process_name),
    network_destinations = collect_distinct(remote_ip)
    by agent_hostname, _time
| where process_activities > 5 or network_activities > 10
| sort by _time desc

-- ============================================================================
-- 4. DÉTECTION DE POLYMORPHISME ET ÉVASION
-- ============================================================================

-- Détection de malware polymorphique
dataset = xdr_data
| filter event_type = "yara_detection" and yara_rule_name =~ ".*Polymorphic.*"
| join type=inner
    dataset = xdr_data
    | filter event_type = "file_creation" or event_type = "file_modification"
    | alter file_time = _time
    on agent_hostname, file_path
| where abs(_time - file_time) < 600  -- 10 minutes window
| stats 
    polymorphic_detections = count(),
    file_operations = countif(event_type = "file_creation" or event_type = "file_modification"),
    unique_files = count_distinct(file_path),
    file_hashes = collect_distinct(file_hash)
    by agent_hostname, yara_rule_name
| where polymorphic_detections > 1 and file_operations > 3
| sort by polymorphic_detections desc

-- ============================================================================
-- 5. ANALYSE DE PERSISTANCE AVANCÉE
-- ============================================================================

-- Détection de mécanismes de persistance avancés
dataset = xdr_data
| filter event_type = "yara_detection" and yara_rule_name =~ ".*Persistence.*"
| join type=left
    dataset = xdr_data
    | filter event_type = "registry_modification" and registry_key_path =~ ".*Run.*"
    | alter reg_time = _time
    on agent_hostname
| where abs(_time - reg_time) < 1800  -- 30 minutes window
| stats 
    persistence_detections = count(),
    registry_modifications = countif(event_type = "registry_modification"),
    registry_keys = collect_distinct(registry_key_path),
    registry_values = collect_distinct(registry_value)
    by agent_hostname, yara_rule_name
| where persistence_detections > 0 and registry_modifications > 0
| sort by persistence_detections desc

-- ============================================================================
-- 6. CORRELATION RÉSEAU ET EXFILTRATION
-- ============================================================================

-- Détection d'exfiltration de données
dataset = xdr_data
| filter event_type = "yara_detection" and yara_rule_name =~ ".*(DNS_Tunneling|Network_Beaconing).*"
| join type=inner
    dataset = xdr_data
    | filter event_type = "network_connection"
    | alter net_time = _time
    on agent_hostname
| where abs(_time - net_time) < 300  -- 5 minutes window
| stats 
    exfiltration_detections = count(),
    network_connections = countif(event_type = "network_connection"),
    unique_destinations = count_distinct(remote_ip),
    destination_ports = collect_distinct(remote_port),
    connection_volumes = sum(bytes_sent + bytes_received)
    by agent_hostname, yara_rule_name
| where exfiltration_detections > 0 and network_connections > 5
| sort by connection_volumes desc

-- ============================================================================
-- 7. ANALYSE TEMPORELLE ET PATTERNS
-- ============================================================================

-- Analyse des patterns temporels de détection
dataset = xdr_data
| filter event_type = "yara_detection"
| alter hour_of_day = hour(_time),
       day_of_week = dayofweek(_time),
       detection_hour = _time
| bin detection_hour span = 1h
| stats 
    detection_count = count(),
    unique_rules = count_distinct(yara_rule_name),
    unique_hosts = count_distinct(agent_hostname),
    critical_detections = countif(yara_rule_name =~ ".*Critical.*"),
    high_detections = countif(yara_rule_name =~ ".*High.*")
    by detection_hour, hour_of_day, day_of_week
| where detection_count > 10
| sort by detection_count desc

-- ============================================================================
-- 8. CORRELATION CROSS-ENDPOINT
-- ============================================================================

-- Détection de campagnes multi-endpoints
dataset = xdr_data
| filter event_type = "yara_detection"
| stats 
    total_detections = count(),
    unique_hosts = count_distinct(agent_hostname),
    rule_distribution = collect_distinct(yara_rule_name),
    first_detection = min(_time),
    last_detection = max(_time),
    campaign_duration = max(_time) - min(_time)
    by yara_rule_name
| where unique_hosts > 5 and total_detections > 10
| sort by unique_hosts desc, total_detections desc

-- ============================================================================
-- 9. ANALYSE DE COMPORTEMENT ANOMAL
-- ============================================================================

-- Détection de comportements anomaux post-détection Yara
dataset = xdr_data
| filter event_type = "yara_detection"
| join type=left
    dataset = xdr_data
    | filter event_type = "process_creation" and parent_process_name =~ ".*(explorer|svchost|services).*"
    | alter proc_time = _time
    on agent_hostname
| where abs(_time - proc_time) < 600  -- 10 minutes window
| stats 
    yara_detections = count(),
    suspicious_processes = countif(event_type = "process_creation"),
    process_names = collect_distinct(process_name),
    parent_processes = collect_distinct(parent_process_name),
    command_lines = collect_distinct(command_line)
    by agent_hostname, yara_rule_name
| where yara_detections > 0 and suspicious_processes > 3
| sort by suspicious_processes desc

-- ============================================================================
-- 10. CORRELATION AVEC THREAT INTELLIGENCE
-- ============================================================================

-- Correlation avec des indicateurs de menace connus
dataset = xdr_data
| filter event_type = "yara_detection"
| join type=left
    dataset = xdr_data
    | filter event_type = "network_connection" and remote_ip in ("192.168.1.100", "10.0.0.50", "172.16.0.25")
    | alter ti_time = _time
    on agent_hostname
| where abs(_time - ti_time) < 1800  -- 30 minutes window
| stats 
    yara_detections = count(),
    ti_connections = countif(event_type = "network_connection"),
    malicious_ips = collect_distinct(remote_ip),
    connection_ports = collect_distinct(remote_port)
    by agent_hostname, yara_rule_name
| where yara_detections > 0 and ti_connections > 0
| sort by ti_connections desc

-- ============================================================================
-- 11. ANALYSE DE PERSISTANCE RÉGISTRE
-- ============================================================================

-- Détection de modifications de registre suspectes
dataset = xdr_data
| filter event_type = "yara_detection" and yara_rule_name =~ ".*Persistence.*"
| join type=inner
    dataset = xdr_data
    | filter event_type = "registry_modification" 
      and (registry_key_path =~ ".*Run.*" or registry_key_path =~ ".*RunOnce.*" or registry_key_path =~ ".*Services.*")
    | alter reg_time = _time
    on agent_hostname
| where abs(_time - reg_time) < 3600  -- 1 heure window
| stats 
    persistence_detections = count(),
    registry_changes = countif(event_type = "registry_modification"),
    registry_keys = collect_distinct(registry_key_path),
    registry_values = collect_distinct(registry_value),
    modification_types = collect_distinct(registry_operation)
    by agent_hostname, yara_rule_name
| where persistence_detections > 0 and registry_changes > 0
| sort by registry_changes desc

-- ============================================================================
-- 12. DÉTECTION DE LATERAL MOVEMENT
-- ============================================================================

-- Détection de mouvement latéral après détection Yara
dataset = xdr_data
| filter event_type = "yara_detection"
| join type=left
    dataset = xdr_data
    | filter event_type = "network_connection" and remote_ip =~ "192\.168\..*|10\..*|172\.(1[6-9]|2[0-9]|3[01])\..*"
    | alter lateral_time = _time
    on agent_hostname
| where abs(_time - lateral_time) < 7200  -- 2 heures window
| stats 
    yara_detections = count(),
    lateral_connections = countif(event_type = "network_connection"),
    internal_ips = collect_distinct(remote_ip),
    connection_ports = collect_distinct(remote_port),
    connection_protocols = collect_distinct(protocol)
    by agent_hostname, yara_rule_name
| where yara_detections > 0 and lateral_connections > 5
| sort by lateral_connections desc
