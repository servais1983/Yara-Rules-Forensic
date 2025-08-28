/*
   APT Detection Rules - Critical Level
   Author: Forensic Team
   Version: 1.0
   Description: Advanced Persistent Threat detection patterns
*/

rule APT_Process_Hollowing_Critical {
    meta:
        author = "Forensic Team"
        description = "Detects process hollowing techniques used by APT groups"
        severity = "CRITICAL"
        mitre_technique = "T1055.012"
        threat_level = "APT"
        tags = "process_hollowing,apt,critical"
    
    strings:
        $s1 = "NtUnmapViewOfSection" wide ascii
        $s2 = "NtWriteVirtualMemory" wide ascii
        $s3 = "NtResumeThread" wide ascii
        $s4 = "CreateProcessA" wide ascii
        $s5 = "SUSPENDED" wide ascii
        $s6 = "PROCESS_ALL_ACCESS" wide ascii
        $s7 = "THREAD_ALL_ACCESS" wide ascii
        
        // Suspicious API combinations
        $api_pattern1 = { 68 ?? ?? ?? ?? 68 ?? ?? ?? ?? 6A 00 6A 00 6A 00 6A 00 68 ?? ?? ?? ?? 68 ?? ?? ?? ?? }
        $api_pattern2 = { 8B 45 ?? 50 8B 45 ?? 50 6A 00 6A 00 6A 00 6A 00 68 ?? ?? ?? ?? }
        
        // Process hollowing signatures
        $hollow_sig1 = "CreateProcess" fullword wide ascii
        $hollow_sig2 = "VirtualAllocEx" fullword wide ascii
        $hollow_sig3 = "WriteProcessMemory" fullword wide ascii
        $hollow_sig4 = "SetThreadContext" fullword wide ascii
        
    condition:
        uint16(0) == 0x5A4D and
        (
            // Multiple API calls pattern
            (count of ($s1, $s2, $s3, $s4) >= 3) or
            // Process hollowing sequence
            (all of ($hollow_sig1, $hollow_sig2, $hollow_sig3, $hollow_sig4)) or
            // Suspicious API patterns
            (any of ($api_pattern1, $api_pattern2)) or
            // Access rights combination
            (all of ($s5, $s6, $s7))
        ) and
        filesize < 10MB
}

rule APT_Bootkit_Detection {
    meta:
        author = "Forensic Team"
        description = "Detects bootkit components and MBR modifications"
        severity = "CRITICAL"
        mitre_technique = "T1542.001"
        threat_level = "APT"
        tags = "bootkit,mbr,apt,critical"
    
    strings:
        // MBR manipulation
        $mbr_sig1 = "\\\\.\\PhysicalDrive" wide ascii
        $mbr_sig2 = "\\\\.\\Harddisk" wide ascii
        $mbr_sig3 = "CreateFileA" wide ascii
        $mbr_sig4 = "WriteFile" wide ascii
        
        // Boot sector patterns
        $boot_pattern1 = { 33 C0 8E D0 BC 00 7C 8E C0 8E D8 BE 00 7C BF 00 06 B9 00 02 FC F3 A4 }
        $boot_pattern2 = { EB 3C 90 4D 53 44 4F 53 35 2E 30 00 02 01 01 00 02 E0 00 40 0B F0 09 00 }
        
        // Kernel mode operations
        $kernel_sig1 = "NtLoadDriver" wide ascii
        $kernel_sig2 = "NtSetSystemInformation" wide ascii
        $kernel_sig3 = "IoCreateDevice" wide ascii
        
        // Suspicious driver patterns
        $driver_pattern1 = "\\SystemRoot\\system32\\drivers\\" wide ascii
        $driver_pattern2 = "\\??\\" wide ascii
        
    condition:
        uint16(0) == 0x5A4D and
        (
            // MBR manipulation detection
            (all of ($mbr_sig1, $mbr_sig2, $mbr_sig3, $mbr_sig4)) or
            // Boot sector patterns
            (any of ($boot_pattern1, $boot_pattern2)) or
            // Kernel mode operations
            (count of ($kernel_sig1, $kernel_sig2, $kernel_sig3) >= 2) or
            // Driver manipulation
            (all of ($driver_pattern1, $driver_pattern2))
        )
}

rule APT_Fileless_Malware_Critical {
    meta:
        author = "Forensic Team"
        description = "Detects fileless malware techniques and PowerShell abuse"
        severity = "CRITICAL"
        mitre_technique = "T1059.001"
        threat_level = "APT"
        tags = "fileless,powershell,apt,critical"
    
    strings:
        // PowerShell execution patterns
        $ps1 = "powershell.exe" wide ascii
        $ps2 = "-enc" wide ascii
        $ps3 = "-e" wide ascii
        $ps4 = "Invoke-Expression" wide ascii
        $ps5 = "IEX" wide ascii
        
        // Base64 encoded payloads
        $b64_pattern1 = /[A-Za-z0-9+/]{50,}={0,2}/
        $b64_pattern2 = "JAB" wide ascii  // PowerShell variable start
        
        // WMI abuse
        $wmi1 = "WmiPrvSE.exe" wide ascii
        $wmi2 = "Get-WmiObject" wide ascii
        $wmi3 = "Invoke-WmiMethod" wide ascii
        
        // Registry persistence
        $reg1 = "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" wide ascii
        $reg2 = "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" wide ascii
        
        // Memory injection
        $mem1 = "VirtualAlloc" wide ascii
        $mem2 = "WriteProcessMemory" wide ascii
        $mem3 = "CreateRemoteThread" wide ascii
        
    condition:
        (
            // PowerShell abuse
            (all of ($ps1, $ps2, $ps3)) or
            (all of ($ps4, $ps5)) or
            // Base64 encoded content
            (count of ($b64_pattern1) > 3) or
            // WMI abuse
            (all of ($wmi1, $wmi2, $wmi3)) or
            // Registry persistence
            (all of ($reg1, $reg2)) or
            // Memory injection
            (all of ($mem1, $mem2, $mem3))
        ) and
        filesize < 5MB
}

rule APT_Network_Beaconing {
    meta:
        author = "Forensic Team"
        description = "Detects network beaconing and C2 communication patterns"
        severity = "CRITICAL"
        mitre_technique = "T1071"
        threat_level = "APT"
        tags = "beaconing,c2,apt,critical"
    
    strings:
        // HTTP beaconing
        $http1 = "GET /" wide ascii
        $http2 = "POST /" wide ascii
        $http3 = "User-Agent:" wide ascii
        $http4 = "Host:" wide ascii
        
        // DNS tunneling indicators
        $dns1 = "nslookup" wide ascii
        $dns2 = "dig" wide ascii
        $dns3 = "DnsQuery" wide ascii
        
        // Suspicious domains/IPs patterns
        $suspicious_domain = /[a-z0-9]{20,}\.(com|net|org|info|biz)/
        $suspicious_ip = /(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.)/
        
        // Encrypted communication
        $ssl1 = "SSL_connect" wide ascii
        $ssl2 = "TLS" wide ascii
        $ssl3 = "OpenSSL" wide ascii
        
        // Custom protocols
        $custom1 = "XOR" wide ascii
        $custom2 = "RC4" wide ascii
        $custom3 = "AES" wide ascii
        
    condition:
        (
            // HTTP beaconing
            (all of ($http1, $http2, $http3, $http4)) or
            // DNS tunneling
            (all of ($dns1, $dns2, $dns3)) or
            // Suspicious network patterns
            (count of ($suspicious_domain) > 2) or
            (count of ($suspicious_ip) > 3) or
            // Encrypted communication
            (all of ($ssl1, $ssl2, $ssl3)) or
            // Custom encryption
            (all of ($custom1, $custom2, $custom3))
        )
}
