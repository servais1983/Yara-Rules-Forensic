/*
   Advanced Persistence Detection Rules - Medium Level
   Author: Forensic Team
   Version: 1.0
   Description: Advanced persistence mechanisms and anti-forensics techniques
*/

rule Persistence_Advanced_Detection {
    meta:
        author = "Forensic Team"
        description = "Detects advanced persistence mechanisms and registry modifications"
        severity = "MEDIUM"
        mitre_technique = "T1547"
        threat_level = "PERSISTENCE"
        tags = "persistence,registry,medium"
    
    strings:
        // Registry persistence locations
        $reg_run1 = "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" wide ascii
        $reg_run2 = "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" wide ascii
        $reg_run3 = "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce" wide ascii
        $reg_run4 = "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce" wide ascii
        
        // Advanced registry locations
        $reg_advanced1 = "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run" wide ascii
        $reg_advanced2 = "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\Run" wide ascii
        $reg_advanced3 = "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StartupApproved\\StartupFolder" wide ascii
        
        // Scheduled tasks
        $schtask1 = "schtasks.exe" wide ascii
        $schtask2 = "SCHTASKS /CREATE" wide ascii
        $schtask3 = "SCHTASKS /CHANGE" wide ascii
        $schtask4 = "Task Scheduler" wide ascii
        
        // WMI persistence
        $wmi_persist1 = "WmiPrvSE.exe" wide ascii
        $wmi_persist2 = "Register-WmiEvent" wide ascii
        $wmi_persist3 = "WMI_Event_Consumer" wide ascii
        $wmi_persist4 = "ActiveScriptEventConsumer" wide ascii
        
        // COM persistence
        $com_persist1 = "HKEY_CLASSES_ROOT\\CLSID" wide ascii
        $com_persist2 = "InprocServer32" wide ascii
        $com_persist3 = "LocalServer32" wide ascii
        $com_persist4 = "TreatAs" wide ascii
        
        // Service persistence
        $service1 = "sc.exe" wide ascii
        $service2 = "SC CREATE" wide ascii
        $service3 = "SC START" wide ascii
        $service4 = "New-Service" wide ascii
        
        // DLL hijacking
        $dll_hijack1 = "LoadLibrary" wide ascii
        $dll_hijack2 = "DllMain" wide ascii
        $dll_hijack3 = "DLL_PROCESS_ATTACH" wide ascii
        $dll_hijack4 = "kernel32.dll" wide ascii
        
    condition:
        (
            // Registry persistence
            (count of ($reg_run1, $reg_run2, $reg_run3, $reg_run4) >= 2) or
            (count of ($reg_advanced1, $reg_advanced2, $reg_advanced3) >= 2) or
            // Scheduled tasks
            (all of ($schtask1, $schtask2, $schtask3, $schtask4)) or
            // WMI persistence
            (all of ($wmi_persist1, $wmi_persist2, $wmi_persist3, $wmi_persist4)) or
            // COM persistence
            (all of ($com_persist1, $com_persist2, $com_persist3, $com_persist4)) or
            // Service persistence
            (all of ($service1, $service2, $service3, $service4)) or
            // DLL hijacking
            (all of ($dll_hijack1, $dll_hijack2, $dll_hijack3, $dll_hijack4))
        ) and
        filesize < 15MB
}

rule Anti_Debug_Detection {
    meta:
        author = "Forensic Team"
        description = "Detects anti-debugging and anti-analysis techniques"
        severity = "MEDIUM"
        mitre_technique = "T1059"
        threat_level = "ANTI_DEBUG"
        tags = "anti_debug,anti_analysis,medium"
    
    strings:
        // Debug detection APIs
        $debug_api1 = "IsDebuggerPresent" wide ascii
        $debug_api2 = "CheckRemoteDebuggerPresent" wide ascii
        $debug_api3 = "NtQueryInformationProcess" wide ascii
        $debug_api4 = "GetTickCount" wide ascii
        
        // Timing checks
        $timing1 = "QueryPerformanceCounter" wide ascii
        $timing2 = "GetSystemTime" wide ascii
        $timing3 = "timeGetTime" wide ascii
        $timing4 = "RDTSC" wide ascii
        
        // Hardware breakpoint detection
        $hw_bp1 = "CONTEXT_DEBUG_REGISTERS" wide ascii
        $hw_bp2 = "Dr0" wide ascii
        $hw_bp3 = "Dr1" wide ascii
        $hw_bp4 = "Dr2" wide ascii
        $hw_bp5 = "Dr3" wide ascii
        
        // VM detection
        $vm_detect1 = "VMware" wide ascii
        $vm_detect2 = "VirtualBox" wide ascii
        $vm_detect3 = "VBoxGuest" wide ascii
        $vm_detect4 = "VBoxMouse" wide ascii
        $vm_detect5 = "VBoxService" wide ascii
        
        // Sandbox detection
        $sandbox1 = "Sandbox" wide ascii
        $sandbox2 = "Cuckoo" wide ascii
        $sandbox3 = "Anubis" wide ascii
        $sandbox4 = "JoeBox" wide ascii
        
        // Process monitoring detection
        $proc_mon1 = "Process Monitor" wide ascii
        $proc_mon2 = "Procmon" wide ascii
        $proc_mon3 = "Wireshark" wide ascii
        $proc_mon4 = "Fiddler" wide ascii
        
        // Anti-analysis strings
        $anti_analysis1 = "ANALYSIS" wide ascii
        $anti_analysis2 = "DEBUG" wide ascii
        $anti_analysis3 = "MONITOR" wide ascii
        $anti_analysis4 = "TRACE" wide ascii
        
    condition:
        (
            // Debug detection
            (count of ($debug_api1, $debug_api2, $debug_api3, $debug_api4) >= 3) or
            // Timing checks
            (count of ($timing1, $timing2, $timing3, $timing4) >= 3) or
            // Hardware breakpoint detection
            (count of ($hw_bp1, $hw_bp2, $hw_bp3, $hw_bp4, $hw_bp5) >= 4) or
            // VM detection
            (count of ($vm_detect1, $vm_detect2, $vm_detect3, $vm_detect4, $vm_detect5) >= 3) or
            // Sandbox detection
            (any of ($sandbox1, $sandbox2, $sandbox3, $sandbox4)) or
            // Process monitoring detection
            (count of ($proc_mon1, $proc_mon2, $proc_mon3, $proc_mon4) >= 2) or
            // Anti-analysis
            (count of ($anti_analysis1, $anti_analysis2, $anti_analysis3, $anti_analysis4) >= 3)
        ) and
        filesize < 10MB
}

rule VM_Evasion_Detection {
    meta:
        author = "Forensic Team"
        description = "Detects virtual machine and sandbox evasion techniques"
        severity = "MEDIUM"
        mitre_technique = "T1497"
        threat_level = "VM_EVASION"
        tags = "vm_evasion,sandbox,medium"
    
    strings:
        // VM vendor strings
        $vm_vendor1 = "VMware, Inc." wide ascii
        $vm_vendor2 = "VMware" wide ascii
        $vm_vendor3 = "innotek GmbH" wide ascii
        $vm_vendor4 = "VirtualBox" wide ascii
        $vm_vendor5 = "Microsoft Corporation" wide ascii
        $vm_vendor6 = "Microsoft" wide ascii
        
        // VM device names
        $vm_device1 = "VBoxGuest" wide ascii
        $vm_device2 = "VBoxMouse" wide ascii
        $vm_device3 = "VBoxService" wide ascii
        $vm_device4 = "VBoxSF" wide ascii
        $vm_device5 = "VBoxVideo" wide ascii
        $vm_device6 = "vmci" wide ascii
        $vm_device7 = "vmscsi" wide ascii
        $vm_device8 = "vmscsi" wide ascii
        
        // VM registry keys
        $vm_reg1 = "HARDWARE\\DEVICEMAP\\Scsi\\Scsi Port 0\\Scsi Bus 0\\Target Id 0\\Logical Unit Id 0" wide ascii
        $vm_reg2 = "HARDWARE\\Description\\System\\SystemBiosVersion" wide ascii
        $vm_reg3 = "HARDWARE\\Description\\System\\VideoBiosVersion" wide ascii
        $vm_reg4 = "SOFTWARE\\VMware, Inc.\\VMware Tools" wide ascii
        
        // VM file paths
        $vm_path1 = "C:\\Program Files\\VMware\\" wide ascii
        $vm_path2 = "C:\\Program Files\\Oracle\\VirtualBox Guest Additions\\" wide ascii
        $vm_path3 = "C:\\Program Files\\Common Files\\VMware\\" wide ascii
        $vm_path4 = "C:\\Program Files\\VMware\\VMware Tools\\" wide ascii
        
        // VM processes
        $vm_proc1 = "vmtoolsd.exe" wide ascii
        $vm_proc2 = "VBoxService.exe" wide ascii
        $vm_proc3 = "VBoxTray.exe" wide ascii
        $vm_proc4 = "vmwaretray.exe" wide ascii
        $vm_proc5 = "vmwareuser.exe" wide ascii
        
        // Sandbox indicators
        $sandbox1 = "Cuckoo" wide ascii
        $sandbox2 = "Anubis" wide ascii
        $sandbox3 = "JoeBox" wide ascii
        $sandbox4 = "ThreatExpert" wide ascii
        $sandbox5 = "Comodo" wide ascii
        
        // User interaction checks
        $user_check1 = "GetAsyncKeyState" wide ascii
        $user_check2 = "GetKeyState" wide ascii
        $user_check3 = "GetKeyboardState" wide ascii
        $user_check4 = "mouse_event" wide ascii
        
    condition:
        (
            // VM vendor detection
            (count of ($vm_vendor1, $vm_vendor2, $vm_vendor3, $vm_vendor4, $vm_vendor5, $vm_vendor6) >= 2) or
            // VM device detection
            (count of ($vm_device1, $vm_device2, $vm_device3, $vm_device4, $vm_device5, $vm_device6, $vm_device7, $vm_device8) >= 4) or
            // VM registry detection
            (count of ($vm_reg1, $vm_reg2, $vm_reg3, $vm_reg4) >= 2) or
            // VM path detection
            (any of ($vm_path1, $vm_path2, $vm_path3, $vm_path4)) or
            // VM process detection
            (count of ($vm_proc1, $vm_proc2, $vm_proc3, $vm_proc4, $vm_proc5) >= 2) or
            // Sandbox detection
            (any of ($sandbox1, $sandbox2, $sandbox3, $sandbox4, $sandbox5)) or
            // User interaction checks
            (count of ($user_check1, $user_check2, $user_check3, $user_check4) >= 3)
        ) and
        filesize < 15MB
}
