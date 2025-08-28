# Script de réponse automatisée Cortex XDR
# Exécuté automatiquement lors des détections critiques

param(
    [Parameter(Mandatory=$true)]
    [string]$DetectionID,
    
    [Parameter(Mandatory=$true)]
    [string]$FilePath,
    
    [Parameter(Mandatory=$true)]
    [string]$YaraRule,
    
    [Parameter(Mandatory=$false)]
    [int]$ProcessID = 0
)

# Configuration
$ResponseConfig = @{
    QuarantinePath = "C:\Quarantine\Yara"
    LogPath = "C:\Logs\YaraResponse"
    MaxMemoryDumpSize = 2GB
    AlertWebhook = "https://your-siem/api/cortex-alerts"
}

function Invoke-YaraResponse {
    param($DetectionData)
    
    # 1. Logging initial
    $ResponseLog = @{
        Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        DetectionID = $DetectionData.ID
        YaraRule = $DetectionData.Rule
        FilePath = $DetectionData.File
        Severity = Get-RuleSeverity $DetectionData.Rule
    }
    
    Write-EventLog -LogName "Application" -Source "YaraResponse" -EventID 1001 `
                   -Message "Yara Detection Response Initiated: $($DetectionData.Rule)"
    
    # 2. Isolation immédiate si critique
    if ($ResponseLog.Severity -eq "CRITICAL") {
        Write-Host "[CRITICAL] Initiating immediate response for $($DetectionData.Rule)" -ForegroundColor Red
        
        # Quarantaine du fichier
        $QuarantineResult = Move-ToQuarantine -FilePath $DetectionData.File
        $ResponseLog.QuarantineStatus = $QuarantineResult.Status
        
        # Terminer le processus si actif
        if ($ProcessID -gt 0) {
            $ProcessResult = Stop-SuspiciousProcess -PID $ProcessID
            $ResponseLog.ProcessTerminated = $ProcessResult
        }
        
        # Isolation réseau temporaire
        $NetworkIsolation = Enable-EndpointIsolation -Duration "1h"
        $ResponseLog.NetworkIsolated = $NetworkIsolation
    }
    
    # 3. Collecte d'artefacts enrichie
    $ArtifactCollection = @{}
    
    # Dump mémoire intelligent
    if ($ProcessID -gt 0) {
        $MemoryDump = Collect-ProcessMemory -PID $ProcessID -MaxSize $ResponseConfig.MaxMemoryDumpSize
        $ArtifactCollection.MemoryDump = $MemoryDump
    }
    
    # Timeline d'activité
    $Timeline = Get-FileTimeline -Path (Split-Path $DetectionData.File) -Hours 24
    $ArtifactCollection.Timeline = $Timeline
    
    # Connexions réseau
    $NetworkConnections = Get-ProcessNetworkActivity -PID $ProcessID
    $ArtifactCollection.NetworkActivity = $NetworkConnections
    
    # Analyse comportementale
    $BehavioralAnalysis = Invoke-BehavioralAnalysis -FilePath $DetectionData.File
    $ArtifactCollection.BehavioralProfile = $BehavioralAnalysis
    
    # 4. Corrélation avec CTI
    $ThreatIntelligence = Get-ThreatIntelCorrelation -Hash $BehavioralAnalysis.SHA256
    $ResponseLog.ThreatIntel = $ThreatIntelligence
    
    # 5. Notification enrichie
    $AlertPayload = @{
        detection_id = $DetectionID
        yara_rule = $YaraRule  
        file_path = $FilePath
        severity = $ResponseLog.Severity
        response_actions = $ResponseLog
        artifacts = $ArtifactCollection
        threat_intel = $ThreatIntelligence
        timestamp = $ResponseLog.Timestamp
    } | ConvertTo-Json -Depth 5
    
    # Envoi vers SIEM/SOAR
    Invoke-RestMethod -Uri $ResponseConfig.AlertWebhook -Method POST `
                      -ContentType "application/json" -Body $AlertPayload
    
    # 6. Rapport de réponse
    Generate-ResponseReport -ResponseData $ResponseLog -ArtifactData $ArtifactCollection
    
    return $ResponseLog
}

function Get-RuleSeverity {
    param([string]$RuleName)
    
    $CriticalRules = @("APT", "Bootkit", "Process_Hollowing")
    $HighRules = @("Polymorphic", "DNS_Tunneling", "Fileless")
    
    foreach ($critical in $CriticalRules) {
        if ($RuleName -match $critical) { return "CRITICAL" }
    }
    
    foreach ($high in $HighRules) {
        if ($RuleName -match $high) { return "HIGH" }
    }
    
    return "MEDIUM"
}

function Move-ToQuarantine {
    param([string]$FilePath)
    
    try {
        # Créer le dossier de quarantaine s'il n'existe pas
        if (!(Test-Path $ResponseConfig.QuarantinePath)) {
            New-Item -ItemType Directory -Path $ResponseConfig.QuarantinePath -Force | Out-Null
        }
        
        # Générer un nom unique pour le fichier en quarantaine
        $FileName = [System.IO.Path]::GetFileName($FilePath)
        $FileHash = (Get-FileHash $FilePath -Algorithm MD5).Hash
        $QuarantineFileName = "$($FileHash)_$($FileName)"
        $QuarantineFullPath = Join-Path $ResponseConfig.QuarantinePath $QuarantineFileName
        
        # Déplacer le fichier
        Move-Item -Path $FilePath -Destination $QuarantineFullPath -Force
        
        return @{
            Status = "SUCCESS"
            OriginalPath = $FilePath
            QuarantinePath = $QuarantineFullPath
            Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        }
    }
    catch {
        return @{
            Status = "FAILED"
            Error = $_.Exception.Message
            Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        }
    }
}

function Stop-SuspiciousProcess {
    param([int]$PID)
    
    try {
        $Process = Get-Process -Id $PID -ErrorAction Stop
        
        # Collecter des informations avant la terminaison
        $ProcessInfo = @{
            ProcessName = $Process.ProcessName
            StartTime = $Process.StartTime
            WorkingSet = $Process.WorkingSet
            CommandLine = (Get-WmiObject Win32_Process -Filter "ProcessId = $PID").CommandLine
        }
        
        # Terminer le processus
        Stop-Process -Id $PID -Force
        
        return @{
            Status = "TERMINATED"
            ProcessInfo = $ProcessInfo
            Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        }
    }
    catch {
        return @{
            Status = "FAILED"
            Error = $_.Exception.Message
            Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        }
    }
}

function Enable-EndpointIsolation {
    param([string]$Duration)
    
    try {
        # Implémentation de l'isolation réseau
        # Ceci est un exemple - adapter selon votre infrastructure
        
        # Bloquer les connexions sortantes
        New-NetFirewallRule -DisplayName "Yara_Isolation_Outbound" `
                           -Direction Outbound `
                           -Action Block `
                           -Enabled True
        
        # Bloquer les connexions entrantes
        New-NetFirewallRule -DisplayName "Yara_Isolation_Inbound" `
                           -Direction Inbound `
                           -Action Block `
                           -Enabled True
        
        # Programmer la fin de l'isolation
        $EndTime = (Get-Date).AddHours(1)
        $Job = Register-ScheduledJob -Name "Yara_Isolation_End" `
                                    -ScriptBlock {
                                        Remove-NetFirewallRule -DisplayName "Yara_Isolation_*"
                                    } `
                                    -Trigger (New-JobTrigger -At $EndTime -Once)
        
        return @{
            Status = "ENABLED"
            EndTime = $EndTime
            Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        }
    }
    catch {
        return @{
            Status = "FAILED"
            Error = $_.Exception.Message
            Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        }
    }
}

function Collect-ProcessMemory {
    param([int]$PID, [long]$MaxSize)
    
    try {
        $Process = Get-Process -Id $PID -ErrorAction Stop
        
        # Vérifier la taille mémoire
        if ($Process.WorkingSet -gt $MaxSize) {
            return @{
                Status = "SKIPPED"
                Reason = "Memory size exceeds limit"
                WorkingSet = $Process.WorkingSet
                MaxSize = $MaxSize
            }
        }
        
        # Collecter le dump mémoire (exemple avec ProcDump)
        $DumpPath = Join-Path $ResponseConfig.LogPath "memory_dump_$($PID)_$(Get-Date -Format 'yyyyMMdd_HHmmss').dmp"
        
        # Utiliser procdump si disponible, sinon utiliser la méthode native
        if (Get-Command "procdump.exe" -ErrorAction SilentlyContinue) {
            & procdump.exe -ma $PID $DumpPath
        } else {
            # Méthode native PowerShell (limitée)
            $Process = Get-Process -Id $PID
            $ProcessInfo = @{
                ProcessName = $Process.ProcessName
                WorkingSet = $Process.WorkingSet
                VirtualMemorySize = $Process.VirtualMemorySize
                StartTime = $Process.StartTime
            }
            
            $ProcessInfo | ConvertTo-Json | Out-File -FilePath $DumpPath.Replace('.dmp', '.json')
        }
        
        return @{
            Status = "COLLECTED"
            DumpPath = $DumpPath
            WorkingSet = $Process.WorkingSet
            Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        }
    }
    catch {
        return @{
            Status = "FAILED"
            Error = $_.Exception.Message
            Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        }
    }
}

function Get-FileTimeline {
    param([string]$Path, [int]$Hours)
    
    try {
        $StartTime = (Get-Date).AddHours(-$Hours)
        
        # Collecter les événements de timeline
        $Timeline = @()
        
        # Fichiers modifiés
        $Files = Get-ChildItem -Path $Path -Recurse -ErrorAction SilentlyContinue | 
                Where-Object { $_.LastWriteTime -gt $StartTime }
        
        foreach ($File in $Files) {
            $Timeline += @{
                Type = "FileModified"
                Path = $File.FullName
                Timestamp = $File.LastWriteTime
                Size = $File.Length
            }
        }
        
        # Événements de sécurité
        $SecurityEvents = Get-WinEvent -FilterHashtable @{
            LogName = 'Security'
            StartTime = $StartTime
        } -ErrorAction SilentlyContinue | Select-Object -First 100
        
        foreach ($Event in $SecurityEvents) {
            $Timeline += @{
                Type = "SecurityEvent"
                EventID = $Event.Id
                Timestamp = $Event.TimeCreated
                Message = $Event.Message
            }
        }
        
        return @{
            Status = "COLLECTED"
            Timeline = $Timeline
            Count = $Timeline.Count
            StartTime = $StartTime
            EndTime = Get-Date
        }
    }
    catch {
        return @{
            Status = "FAILED"
            Error = $_.Exception.Message
            Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        }
    }
}

function Get-ProcessNetworkActivity {
    param([int]$PID)
    
    try {
        # Collecter les connexions réseau actives
        $Connections = netstat -ano | Where-Object { $_ -match "\s+$PID\s+" }
        
        $NetworkActivity = @()
        foreach ($Connection in $Connections) {
            $Parts = $Connection -split '\s+'
            if ($Parts.Count -ge 5) {
                $NetworkActivity += @{
                    Protocol = $Parts[0]
                    LocalAddress = $Parts[1]
                    ForeignAddress = $Parts[2]
                    State = $Parts[3]
                    PID = $Parts[4]
                }
            }
        }
        
        return @{
            Status = "COLLECTED"
            Connections = $NetworkActivity
            Count = $NetworkActivity.Count
            Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        }
    }
    catch {
        return @{
            Status = "FAILED"
            Error = $_.Exception.Message
            Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        }
    }
}

function Invoke-BehavioralAnalysis {
    param([string]$FilePath)
    
    try {
        # Analyse statique avancée
        $StaticAnalysis = @{
            FileHash = @{
                MD5 = (Get-FileHash $FilePath -Algorithm MD5).Hash
                SHA256 = (Get-FileHash $FilePath -Algorithm SHA256).Hash
            }
            FileInfo = @{
                Size = (Get-Item $FilePath).Length
                CreationTime = (Get-Item $FilePath).CreationTime
                LastWriteTime = (Get-Item $FilePath).LastWriteTime
                Attributes = (Get-Item $FilePath).Attributes
            }
        }
        
        # Analyse PE si c'est un exécutable
        if ([System.IO.Path]::GetExtension($FilePath) -eq ".exe") {
            try {
                $PEInfo = Get-PEInformation -FilePath $FilePath
                $StaticAnalysis.PEInfo = $PEInfo
            }
            catch {
                $StaticAnalysis.PEInfo = @{ Error = $_.Exception.Message }
            }
        }
        
        # Analyse des chaînes de caractères
        $Strings = Get-Strings -FilePath $FilePath
        $StaticAnalysis.Strings = $Strings
        
        # Calcul du score de risque
        $RiskScore = Calculate-RiskScore -StaticAnalysis $StaticAnalysis
        
        return @{
            Static = $StaticAnalysis
            RiskScore = $RiskScore
            Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        }
    }
    catch {
        return @{
            Status = "FAILED"
            Error = $_.Exception.Message
            Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        }
    }
}

function Get-PEInformation {
    param([string]$FilePath)
    
    try {
        # Lecture des informations PE basiques
        $Bytes = [System.IO.File]::ReadAllBytes($FilePath)
        
        # Vérifier la signature PE
        if ($Bytes[0] -eq 0x4D -and $Bytes[1] -eq 0x5A) {
            $PEOffset = [System.BitConverter]::ToUInt32($Bytes, 60)
            
            if ($PEOffset -lt $Bytes.Length - 4) {
                $PESignature = [System.BitConverter]::ToUInt32($Bytes, $PEOffset)
                
                if ($PESignature -eq 0x00004550) {  # "PE\0\0"
                    return @{
                        IsValidPE = $true
                        PEOffset = $PEOffset
                        Machine = [System.BitConverter]::ToUInt16($Bytes, $PEOffset + 4)
                        NumberOfSections = [System.BitConverter]::ToUInt16($Bytes, $PEOffset + 6)
                        TimeDateStamp = [System.BitConverter]::ToUInt32($Bytes, $PEOffset + 8)
                    }
                }
            }
        }
        
        return @{ IsValidPE = $false }
    }
    catch {
        return @{ Error = $_.Exception.Message }
    }
}

function Get-Strings {
    param([string]$FilePath)
    
    try {
        $Content = [System.IO.File]::ReadAllText($FilePath, [System.Text.Encoding]::ASCII)
        
        # Extraire les chaînes ASCII imprimables
        $Strings = [regex]::Matches($Content, '[ -~]{4,}') | ForEach-Object { $_.Value }
        
        # Filtrer les chaînes intéressantes
        $InterestingStrings = $Strings | Where-Object {
            $_ -match '(http|https|ftp|dns|api|\.com|\.org|\.net|\.ru|\.cn)' -or
            $_ -match '(CreateProcess|VirtualAlloc|WriteProcessMemory|LoadLibrary)' -or
            $_ -match '(HKEY_|SOFTWARE\\|SYSTEM\\|CurrentVersion\\)' -or
            $_ -match '(powershell|cmd|wscript|cscript|rundll32)'
        }
        
        return @{
            TotalStrings = $Strings.Count
            InterestingStrings = $InterestingStrings
            Count = $InterestingStrings.Count
        }
    }
    catch {
        return @{ Error = $_.Exception.Message }
    }
}

function Calculate-RiskScore {
    param($StaticAnalysis)
    
    $Score = 0
    
    # Score basé sur les chaînes intéressantes
    if ($StaticAnalysis.Strings.InterestingStrings) {
        $Score += $StaticAnalysis.Strings.InterestingStrings.Count * 5
    }
    
    # Score basé sur la taille du fichier
    if ($StaticAnalysis.FileInfo.Size -gt 10MB) {
        $Score += 10
    }
    
    # Score basé sur les informations PE
    if ($StaticAnalysis.PEInfo.IsValidPE) {
        $Score += 20
    }
    
    # Normaliser le score (0-100)
    $Score = [Math]::Min($Score, 100)
    
    return @{
        Score = $Score
        Level = if ($Score -gt 80) { "HIGH" } elseif ($Score -gt 50) { "MEDIUM" } else { "LOW" }
    }
}

function Get-ThreatIntelCorrelation {
    param([string]$Hash)
    
    try {
        # Exemple d'intégration avec des APIs de Threat Intelligence
        # Adapter selon vos sources de CTI
        
        $CTIResults = @{
            Sources = @()
            Matches = @()
            Reputation = "UNKNOWN"
        }
        
        # VirusTotal (exemple)
        try {
            $VTResponse = Invoke-RestMethod -Uri "https://www.virustotal.com/vtapi/v2/file/report" `
                                           -Method POST `
                                           -Body @{ apikey = "YOUR_VT_API_KEY"; resource = $Hash }
            
            if ($VTResponse.response_code -eq 1) {
                $CTIResults.Sources += "VirusTotal"
                $CTIResults.Matches += @{
                    Source = "VirusTotal"
                    Positives = $VTResponse.positives
                    Total = $VTResponse.total
                    ScanDate = $VTResponse.scan_date
                }
                
                if ($VTResponse.positives -gt 0) {
                    $CTIResults.Reputation = "MALICIOUS"
                }
            }
        }
        catch {
            # Ignorer les erreurs d'API
        }
        
        return $CTIResults
    }
    catch {
        return @{ Error = $_.Exception.Message }
    }
}

function Generate-ResponseReport {
    param($ResponseData, $ArtifactData)
    
    try {
        $ReportPath = Join-Path $ResponseConfig.LogPath "yara_response_report_$(Get-Date -Format 'yyyyMMdd_HHmmss').json"
        
        $Report = @{
            ResponseData = $ResponseData
            ArtifactData = $ArtifactData
            GeneratedAt = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
            Version = "1.0"
        }
        
        $Report | ConvertTo-Json -Depth 10 | Out-File -FilePath $ReportPath
        
        Write-Host "Rapport de réponse généré: $ReportPath" -ForegroundColor Green
    }
    catch {
        Write-Error "Erreur lors de la génération du rapport: $($_.Exception.Message)"
    }
}

# Exécution principale
try {
    # Créer les dossiers de log s'ils n'existent pas
    if (!(Test-Path $ResponseConfig.LogPath)) {
        New-Item -ItemType Directory -Path $ResponseConfig.LogPath -Force | Out-Null
    }
    
    $DetectionData = @{
        ID = $DetectionID
        Rule = $YaraRule
        File = $FilePath
        PID = $ProcessID
    }
    
    $Result = Invoke-YaraResponse -DetectionData $DetectionData
    
    Write-Host "Yara Response completed successfully" -ForegroundColor Green
    Write-Host "Response ID: $($Result.ResponseID)" -ForegroundColor Yellow
    
} catch {
    Write-Error "Yara Response failed: $($_.Exception.Message)"
    Write-EventLog -LogName "Application" -Source "YaraResponse" -EventID 1002 `
                   -Message "Yara Response Error: $($_.Exception.Message)" -EntryType Error
}
