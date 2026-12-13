# Extracted from JosephMcEvoy/windows-security-health-dashboard, MIT license.
# Source revision: 2ef448cf10975ac51527d8676ebcef5a47ee7227 (v1.5.0).
# Copyright (c) 2026 Joseph McEvoy. See WindowsSecurityHealth.LICENSE.
# Only the collector and finding helpers are included; no upstream UI/startup code.
# Local changes: local collector variable; explicit collection errors; native exit
# checks; domain-controller applicability; locale-independent secure-channel exit code;
# do not diagnose unconfigured ASR when its source is missing.

$LazySecurityCollector = {
    param([int]$LookbackDays = 7, [int]$MaxEvents = 1200)

    $ErrorActionPreference = 'Stop'
    $since = (Get-Date).AddDays(-[math]::Abs($LookbackDays))
    $script:errors = @()
    $data = @{}

    function Add-CollectorError {
        param([string]$Area, [string]$Message)
        $script:errors += [pscustomobject]@{ Area = $Area; Message = $Message }
    }

    function Trunc {
        param([string]$s, [int]$n = 300)
        if ([string]::IsNullOrEmpty($s)) { return '' }
        $s = ($s -replace '\s+', ' ').Trim()
        if ($s.Length -gt $n) { return ($s.Substring(0, $n) + ' ...') }
        return $s
    }

    function Get-EventsSafe {
        # -Oldest is REQUIRED for Analytic/Debug channels (e.g. the SmartScreen
        # app-reputation channel); Get-WinEvent refuses to query them otherwise.
        param([string]$LogName, [int[]]$Ids, [int]$Max = 800, [switch]$Oldest)
        try {
            $channel = Get-WinEvent -ListLog $LogName -ErrorAction Stop
            if (-not $channel.IsEnabled) {
                Add-CollectorError "EventLog: $LogName" 'Channel is disabled; no events does not mean no activity.'
                return @()
            }
            $fh = @{ LogName = $LogName; StartTime = $since }
            if ($Ids -and $Ids.Count -gt 0) { $fh['Id'] = $Ids }
            if ($Oldest) { @(Get-WinEvent -FilterHashtable $fh -MaxEvents $Max -Oldest -ErrorAction Stop) }
            else { @(Get-WinEvent -FilterHashtable $fh -MaxEvents $Max -ErrorAction Stop) }
        }
        catch {
            if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') {
                Add-CollectorError -Area "EventLog: $LogName" -Message $_.Exception.Message
            }
            @()
        }
    }

    function Get-EvData {
        # Parse an event's EventData into a hashtable of Name -> value.
        param($Ev)
        $h = @{}
        try {
            $x = [xml]$Ev.ToXml()
            foreach ($d in $x.Event.EventData.Data) {
                if ($d.Name) { $h[$d.Name] = [string]$d.'#text' }
            }
        }
        catch { Add-CollectorError 'Event data' $_.Exception.Message }
        $h
    }

    function Resolve-Sid {
        param($Sid)
        if (-not $Sid) { return '' }
        try { return ($Sid.Translate([System.Security.Principal.NTAccount])).Value }
        catch { return [string]$Sid.Value }
    }

    function Get-RegValue {
        param([string]$Path, [string]$Name)
        try { return (Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop).$Name }
        catch {
            if ($_.CategoryInfo.Category -notin @('ObjectNotFound', 'InvalidArgument')) {
                Add-CollectorError "Registry: $Path\$Name" $_.Exception.Message
            }
            return $null
        }
    }

    # ----------------------------------------------------------------- Meta
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem
        if (-not $os -or -not $cs) { throw 'OS or computer system information was not returned.' }
        $data.Meta = [pscustomobject]@{
            ComputerName = $env:COMPUTERNAME
            OS           = $os.Caption
            Version      = $os.Version
            Build        = $os.BuildNumber
            LastBoot     = $os.LastBootUpTime
            UptimeDays   = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalDays, 1)
            Domain       = $cs.Domain
            PartOfDomain = [bool]$cs.PartOfDomain
            DomainRole   = $cs.DomainRole
            Manufacturer = $cs.Manufacturer
            Model        = $cs.Model
            ScanTime     = Get-Date
            LookbackDays = $LookbackDays
        }
    }
    catch { Add-CollectorError 'Meta/OS' $_.Exception.Message }

    # ------------------------------------------------------------- Services
    try {
        $filter = "Name='WinDefend' OR Name='WdNisSvc' OR Name='Sense' OR Name='wscsvc' OR " +
                  "Name='SecurityHealthService' OR Name='mpssvc' OR Name='EventLog' OR " +
                  "Name='wuauserv' OR Name='gpsvc' OR Name='WinRM' OR Name='DiagTrack'"
        $data.Services = @(Get-CimInstance -ClassName Win32_Service -Filter $filter | ForEach-Object {
            [pscustomobject]@{
                Name        = $_.Name
                DisplayName = $_.DisplayName
                State       = $_.State
                StartMode   = $_.StartMode
            }
        })
    }
    catch { Add-CollectorError 'Services' $_.Exception.Message }

    # ------------------------------------------------------ Defender status
    try {
        $mp = Get-MpComputerStatus
        if (-not $mp) { throw 'Microsoft Defender returned no status.' }
        $data.DefenderStatus = [pscustomobject]@{
            AMRunningMode                 = [string]$mp.AMRunningMode
            AMServiceEnabled              = $mp.AMServiceEnabled
            AntivirusEnabled              = $mp.AntivirusEnabled
            AntispywareEnabled            = $mp.AntispywareEnabled
            RealTimeProtectionEnabled     = $mp.RealTimeProtectionEnabled
            BehaviorMonitorEnabled        = $mp.BehaviorMonitorEnabled
            IoavProtectionEnabled         = $mp.IoavProtectionEnabled
            OnAccessProtectionEnabled     = $mp.OnAccessProtectionEnabled
            NISEnabled                    = $mp.NISEnabled
            IsTamperProtected             = $mp.IsTamperProtected
            TamperProtectionSource        = [string]$mp.TamperProtectionSource
            AMEngineVersion               = [string]$mp.AMEngineVersion
            AMProductVersion              = [string]$mp.AMProductVersion
            AMServiceVersion              = [string]$mp.AMServiceVersion
            AntivirusSignatureVersion     = [string]$mp.AntivirusSignatureVersion
            AntivirusSignatureLastUpdated = $mp.AntivirusSignatureLastUpdated
            AntivirusSignatureAge         = $mp.AntivirusSignatureAge
            NISSignatureVersion           = [string]$mp.NISSignatureVersion
            NISSignatureLastUpdated       = $mp.NISSignatureLastUpdated
            QuickScanEndTime              = $mp.QuickScanEndTime
            QuickScanAge                  = $mp.QuickScanAge
            FullScanEndTime               = $mp.FullScanEndTime
            FullScanAge                   = $mp.FullScanAge
            DefenderSignaturesOutOfDate   = $mp.DefenderSignaturesOutOfDate
            RebootRequired                = $mp.RebootRequired
        }
    }
    catch { Add-CollectorError 'Defender status (Get-MpComputerStatus)' $_.Exception.Message }

    # -------------------------------------------------- Defender preferences
    $pref = $null
    try {
        $pref = Get-MpPreference
        if (-not $pref) { throw 'Microsoft Defender returned no preferences.' }
        $data.DefenderPrefs = [pscustomobject]@{
            DisableRealtimeMonitoring          = $pref.DisableRealtimeMonitoring
            DisableBehaviorMonitoring          = $pref.DisableBehaviorMonitoring
            DisableIOAVProtection              = $pref.DisableIOAVProtection
            DisableScriptScanning              = $pref.DisableScriptScanning
            MAPSReporting                      = $pref.MAPSReporting
            SubmitSamplesConsent               = $pref.SubmitSamplesConsent
            CloudBlockLevel                    = $pref.CloudBlockLevel
            CloudExtendedTimeout               = $pref.CloudExtendedTimeout
            PUAProtection                      = $pref.PUAProtection
            EnableNetworkProtection            = $pref.EnableNetworkProtection
            EnableControlledFolderAccess       = $pref.EnableControlledFolderAccess
            SignatureUpdateInterval            = $pref.SignatureUpdateInterval
            SignatureFallbackOrder             = [string]$pref.SignatureFallbackOrder
            CheckForSignaturesBeforeRunningScan = $pref.CheckForSignaturesBeforeRunningScan
            ScanScheduleQuickScanTime          = [string]$pref.ScanScheduleQuickScanTime
            DisableCatchupQuickScan            = $pref.DisableCatchupQuickScan
            DisableArchiveScanning             = $pref.DisableArchiveScanning
            DisableRemovableDriveScanning      = $pref.DisableRemovableDriveScanning
            DisableEmailScanning               = $pref.DisableEmailScanning
        }

        $excl = @()
        foreach ($p in @($pref.ExclusionPath))      { if ($p) { $excl += [pscustomobject]@{ Type = 'Path';      Value = [string]$p } } }
        foreach ($p in @($pref.ExclusionExtension)) { if ($p) { $excl += [pscustomobject]@{ Type = 'Extension'; Value = [string]$p } } }
        foreach ($p in @($pref.ExclusionProcess))   { if ($p) { $excl += [pscustomobject]@{ Type = 'Process';   Value = [string]$p } } }
        foreach ($p in @($pref.ExclusionIpAddress)) { if ($p) { $excl += [pscustomobject]@{ Type = 'IpAddress'; Value = [string]$p } } }
        foreach ($p in @($pref.AttackSurfaceReductionOnlyExclusions))        { if ($p) { $excl += [pscustomobject]@{ Type = 'ASR exclusion'; Value = [string]$p } } }
        foreach ($p in @($pref.ControlledFolderAccessAllowedApplications))   { if ($p) { $excl += [pscustomobject]@{ Type = 'CFA allowed app'; Value = [string]$p } } }
        foreach ($p in @($pref.ControlledFolderAccessProtectedFolders))      { if ($p) { $excl += [pscustomobject]@{ Type = 'CFA protected folder'; Value = [string]$p } } }
        $data.DefenderExclusions = $excl
    }
    catch { Add-CollectorError 'Defender preferences (Get-MpPreference)' $_.Exception.Message }

    # -------------------------------------------------------------- ASR rules
    try {
        if (-not $pref) { throw 'Defender preferences are unavailable; ASR configuration could not be assessed.' }
        $asrNames = @{
            '56a863a9-875e-4185-98a7-b882c64b5ce5' = 'Block abuse of exploited vulnerable signed drivers'
            '7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c' = 'Block Adobe Reader from creating child processes'
            'd4f940ab-401b-4efc-aadc-ad5f3c50688a' = 'Block all Office applications from creating child processes'
            '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2' = 'Block credential stealing from LSASS'
            'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550' = 'Block executable content from email client and webmail'
            '01443614-cd74-433a-b99e-2ecdc07bfc25' = 'Block executables unless they meet prevalence, age, or trusted-list criteria'
            '5beb7efe-fd9a-4556-801d-275e5ffc04cc' = 'Block execution of potentially obfuscated scripts'
            'd3e037e1-3eb8-44c8-a917-57927947596d' = 'Block JavaScript/VBScript from launching downloaded executable content'
            '3b576869-a4ec-4529-8536-b80a7769e899' = 'Block Office applications from creating executable content'
            '75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84' = 'Block Office applications from injecting code into other processes'
            '26190899-1602-49e8-8b27-eb1d0a1ce869' = 'Block Office communication apps from creating child processes'
            'e6db77e5-3df2-4cf1-b95a-636979351e5b' = 'Block persistence through WMI event subscription'
            'd1e49aac-8f56-4280-b9ba-993a6d77406c' = 'Block process creations from PSExec and WMI commands'
            '33ddedf1-c6e0-47cb-833e-de6133960387' = 'Block rebooting machine in Safe Mode'
            'b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4' = 'Block untrusted/unsigned processes that run from USB'
            'c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb' = 'Block use of copied or impersonated system tools'
            'a8f5898e-1dc8-49a9-9878-85004b8a61e6' = 'Block webshell creation for servers'
            '92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b' = 'Block Win32 API calls from Office macros'
            'c1db55ab-c21a-4637-bb3f-a12568109d35' = 'Use advanced protection against ransomware'
        }
        $asrModes = @{ 0 = 'Disabled'; 1 = 'Block'; 2 = 'Audit'; 5 = 'Not configured'; 6 = 'Warn' }
        $asr = @()
        if ($pref -and $pref.AttackSurfaceReductionRules_Ids) {
            $ids  = @($pref.AttackSurfaceReductionRules_Ids)
            $acts = @($pref.AttackSurfaceReductionRules_Actions)
            for ($i = 0; $i -lt $ids.Count; $i++) {
                $g = ([string]$ids[$i]).ToLower()
                $name = $asrNames[$g]
                if (-not $name) { $name = '(unknown rule)' }
                $modeCode = 5
                if ($i -lt $acts.Count) { $modeCode = [int]$acts[$i] }
                $mode = $asrModes[$modeCode]
                if (-not $mode) { $mode = "Code $modeCode" }
                $asr += [pscustomobject]@{ Rule = $name; Mode = $mode; Guid = $g }
            }
        }
        $data.AsrRules = $asr
    }
    catch { Add-CollectorError 'ASR rules' $_.Exception.Message }

    # ---------------------------------------------------------------- Threats
    try {
        $sevMap = @{ 0 = 'Unknown'; 1 = 'Low'; 2 = 'Moderate'; 4 = 'High'; 5 = 'Severe' }
        $threatInfo = @{}
        foreach ($t in @(Get-MpThreat -ErrorAction Stop)) {
            $threatInfo[[string]$t.ThreatID] = [pscustomobject]@{
                Name     = [string]$t.ThreatName
                Severity = $sevMap[[int]$t.SeverityID]
            }
        }
        $data.Threats = @(Get-MpThreatDetection -ErrorAction Stop |
            Sort-Object InitialDetectionTime -Descending |
            Select-Object -First 200 |
            ForEach-Object {
                $ti = $threatInfo[[string]$_.ThreatID]
                $tn = ''; $sv = ''
                if ($ti) { $tn = $ti.Name; $sv = $ti.Severity }
                [pscustomobject]@{
                    Time          = $_.InitialDetectionTime
                    Threat        = $tn
                    Severity      = $sv
                    User          = [string]$_.DomainUser
                    Process       = [string]$_.ProcessName
                    ActionSuccess = $_.ActionSuccess
                    Resources     = (Trunc (([string[]]@($_.Resources)) -join '; ') 900)
                }
            })
    }
    catch { Add-CollectorError 'Defender threats' $_.Exception.Message }

    # -------------------------------------------------------- Defender events
    try {
        # id -> @(category, action-class)
        $dmap = @{
            1000 = @('Scan started', 'Info');                1001 = @('Scan finished', 'Info')
            1002 = @('Scan stopped before finishing', 'Info'); 1005 = @('Scan failed', 'Alert')
            1006 = @('Malware detected', 'Detected');        1007 = @('Action taken on malware', 'Blocked')
            1008 = @('Action on malware FAILED', 'Alert');   1009 = @('Item restored from quarantine', 'Info')
            1010 = @('Restore from quarantine failed', 'Alert'); 1011 = @('Item deleted from quarantine', 'Info')
            1015 = @('Suspicious behavior detected', 'Detected')
            1116 = @('Malware detected', 'Detected');        1117 = @('Action taken on malware', 'Blocked')
            1118 = @('Remediation action failed', 'Alert');  1119 = @('Critical remediation failure', 'Alert')
            1121 = @('ASR rule triggered (block)', 'Blocked'); 1122 = @('ASR rule triggered (audit)', 'Audited')
            1123 = @('Controlled Folder Access block', 'Blocked'); 1124 = @('Controlled Folder Access audit', 'Audited')
            1125 = @('Network Protection (audit)', 'Audited'); 1126 = @('Network Protection block', 'Blocked')
            1127 = @('Controlled Folder Access sector block', 'Blocked')
            1150 = @('Endpoint health report', 'Info');      1151 = @('Endpoint health report', 'Info')
            2000 = @('Signatures updated', 'Info');          2001 = @('Signature update FAILED', 'Alert')
            2003 = @('Engine update failed', 'Alert');       2010 = @('Dynamic signatures retrieved', 'Info')
            3002 = @('Real-time protection feature failure', 'Alert')
            5000 = @('Real-time protection enabled', 'Info'); 5001 = @('Real-time protection DISABLED', 'Alert')
            5004 = @('Real-time protection config changed', 'Info')
            5007 = @('Defender configuration changed', 'Info')
            5010 = @('Malware scanning DISABLED', 'Alert');  5012 = @('Antivirus DISABLED', 'Alert')
            5013 = @('Tamper Protection blocked a change', 'Blocked')
        }
        $data.DefenderEvents = @(Get-EventsSafe -LogName 'Microsoft-Windows-Windows Defender/Operational' -Max $MaxEvents |
            ForEach-Object {
                $m = $dmap[[int]$_.Id]
                $cat = 'Other'; $act = 'Info'
                if ($m) { $cat = $m[0]; $act = $m[1] }
                [pscustomobject]@{
                    Time     = $_.TimeCreated
                    Id       = $_.Id
                    Source   = 'Defender'
                    Category = $cat
                    Action   = $act
                    Detail   = (Trunc $_.Message 900)
                }
            })
    }
    catch { Add-CollectorError 'Defender event log' $_.Exception.Message }

    # --------------------------------------------------------------- Firewall
    try {
        $data.FirewallProfiles = @(Get-NetFirewallProfile | ForEach-Object {
            [pscustomobject]@{
                Profile               = [string]$_.Name
                Enabled               = [string]$_.Enabled
                DefaultInboundAction  = [string]$_.DefaultInboundAction
                DefaultOutboundAction = [string]$_.DefaultOutboundAction
                NotifyOnListen        = [string]$_.NotifyOnListen
                LogAllowed            = [string]$_.LogAllowed
                LogBlocked            = [string]$_.LogBlocked
                LogFileName           = [string]$_.LogFileName
            }
        })
    }
    catch { Add-CollectorError 'Firewall profiles' $_.Exception.Message }

    try {
        $ruleGroups = Get-NetFirewallRule | Where-Object { $_.Enabled -eq 'True' } |
            Group-Object Direction, Action
        $data.FirewallRuleSummary = @($ruleGroups | ForEach-Object {
            $parts = $_.Name -split ',\s*'
            [pscustomobject]@{
                Direction = $parts[0]
                Action    = $parts[1]
                EnabledRules = $_.Count
            }
        })
    }
    catch { Add-CollectorError 'Firewall rule summary' $_.Exception.Message }

    try {
        $fwMap = @{
            2004 = 'Firewall rule ADDED'; 2005 = 'Firewall rule MODIFIED'; 2006 = 'Firewall rule DELETED'
            2010 = 'Network profile changed on interface'; 2033 = 'All firewall rules deleted'
        }
        $data.FirewallChanges = @(Get-EventsSafe -LogName 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall' -Ids @(2004, 2005, 2006, 2010, 2033) -Max 500 |
            ForEach-Object {
                $d = Get-EvData $_
                $rn = ''
                if ($d.ContainsKey('RuleName')) { $rn = $d['RuleName'] }
                [pscustomobject]@{
                    Time     = $_.TimeCreated
                    Id       = $_.Id
                    Source   = 'Firewall'
                    Category = [string]$fwMap[[int]$_.Id]
                    Action   = 'Info'
                    Detail   = (Trunc ("$rn $($d['ApplicationPath'])").Trim() 600)
                }
            })
    }
    catch { Add-CollectorError 'Firewall change events' $_.Exception.Message }

    try {
        # 5152 = packet blocked, 5157 = connection blocked (needs Filtering Platform auditing)
        $protoMap = @{ '1' = 'ICMP'; '6' = 'TCP'; '17' = 'UDP' }
        $blockedRaw = Get-EventsSafe -LogName 'Security' -Ids @(5152, 5157) -Max 1000
        $parsed = @($blockedRaw | ForEach-Object {
            $d = Get-EvData $_
            $dir = 'Unknown'
            if ($d['Direction'] -eq '%%14592') { $dir = 'Inbound' }
            elseif ($d['Direction'] -eq '%%14593') { $dir = 'Outbound' }
            $proto = $protoMap[[string]$d['Protocol']]
            if (-not $proto) { $proto = [string]$d['Protocol'] }
            [pscustomobject]@{
                Time        = $_.TimeCreated
                Application = [string]$d['Application']
                Direction   = $dir
                Remote      = "$($d['DestAddress']):$($d['DestPort'])"
                Local       = "$($d['SourceAddress']):$($d['SourcePort'])"
                Protocol    = $proto
            }
        })
        $data.FirewallBlockedCount = $parsed.Count
        $data.FirewallBlocked = @($parsed | Group-Object Application, Direction, Remote, Protocol |
            Sort-Object Count -Descending | Select-Object -First 40 | ForEach-Object {
                $f = $_.Group[0]
                [pscustomobject]@{
                    Count       = $_.Count
                    LastSeen    = ($_.Group | Sort-Object Time -Descending | Select-Object -First 1).Time
                    Application = $f.Application
                    Direction   = $f.Direction
                    Remote      = $f.Remote
                    Protocol    = $f.Protocol
                }
            })
    }
    catch { Add-CollectorError 'Firewall blocked connections (5152/5157)' $_.Exception.Message }

    # --------------------------------------------------------------- AppLocker
    try {
        $data.AppLockerPolicy = @()
        $polXml = $null
        $polXml = [xml](Get-AppLockerPolicy -Effective -Xml -ErrorAction Stop)
        if ($polXml -and $polXml.AppLockerPolicy) {
            $data.AppLockerPolicy = @($polXml.AppLockerPolicy.RuleCollection | ForEach-Object {
                $mode = [string]$_.EnforcementMode
                if (-not $mode) { $mode = 'NotConfigured' }
                $ruleCount = 0
                if ($_.ChildNodes) { $ruleCount = @($_.ChildNodes | Where-Object { $_.NodeType -eq 'Element' }).Count }
                [pscustomobject]@{
                    Collection  = [string]$_.Type
                    Enforcement = $mode
                    Rules       = $ruleCount
                }
            })
        }
    }
    catch { Add-CollectorError 'AppLocker policy' $_.Exception.Message }

    try {
        $alMap = @{
            8002 = @('Exe/Dll allowed', 'Allowed');   8003 = @('Exe/Dll would be blocked (audit)', 'Audited')
            8004 = @('Exe/Dll BLOCKED', 'Blocked');   8005 = @('Script/MSI allowed', 'Allowed')
            8006 = @('Script/MSI would be blocked (audit)', 'Audited'); 8007 = @('Script/MSI BLOCKED', 'Blocked')
            8020 = @('Packaged app allowed', 'Allowed'); 8021 = @('Packaged app audited', 'Audited')
            8022 = @('Packaged app BLOCKED', 'Blocked'); 8023 = @('Packaged app install allowed', 'Allowed')
            8024 = @('Packaged app install audited', 'Audited'); 8025 = @('Packaged app install BLOCKED', 'Blocked')
        }
        $alLogs = @(
            'Microsoft-Windows-AppLocker/EXE and DLL',
            'Microsoft-Windows-AppLocker/MSI and Script',
            'Microsoft-Windows-AppLocker/Packaged app-Execution'
        )
        $alEvents = @()
        foreach ($log in $alLogs) {
            $alEvents += @(Get-EventsSafe -LogName $log -Max 400 | ForEach-Object {
                $m = $alMap[[int]$_.Id]
                if ($m) {
                    [pscustomobject]@{
                        Time     = $_.TimeCreated
                        Id       = $_.Id
                        Source   = 'AppLocker'
                        Category = $m[0]
                        Action   = $m[1]
                        User     = (Resolve-Sid $_.UserId)
                        Detail   = (Trunc $_.Message 900)
                    }
                }
            })
        }
        $data.AppLockerEvents = $alEvents
    }
    catch { Add-CollectorError 'AppLocker events' $_.Exception.Message }

    # ---------------------------------------------------- WDAC / Device Guard
    try {
        $dg = Get-CimInstance -Namespace 'root\Microsoft\Windows\DeviceGuard' -ClassName 'Win32_DeviceGuard'
        if (-not $dg) { throw 'Device Guard returned no state.' }
        $svcNames = @{ 1 = 'Credential Guard'; 2 = 'HVCI (memory integrity)'; 3 = 'System Guard'; 4 = 'SMM firmware protection' }
        $vbsMap = @{ 0 = 'Not enabled'; 1 = 'Enabled, not running'; 2 = 'Enabled and running' }
        $ciMap  = @{ 0 = 'Off'; 1 = 'Audit mode'; 2 = 'Enforced' }
        $running    = @(); $configured = @()
        foreach ($c in @($dg.SecurityServicesRunning))    { if ($svcNames[[int]$c]) { $running += $svcNames[[int]$c] } }
        foreach ($c in @($dg.SecurityServicesConfigured)) { if ($svcNames[[int]$c]) { $configured += $svcNames[[int]$c] } }
        $data.DeviceGuard = [pscustomobject]@{
            VirtualizationBasedSecurity = [string]$vbsMap[[int]$dg.VirtualizationBasedSecurityStatus]
            ServicesConfigured          = ($configured -join ', ')
            ServicesRunning             = ($running -join ', ')
            KernelModeCodeIntegrity     = [string]$ciMap[[int]$dg.CodeIntegrityPolicyEnforcementStatus]
            UserModeCodeIntegrity       = [string]$ciMap[[int]$dg.UsermodeCodeIntegrityPolicyEnforcementStatus]
        }
    }
    catch { Add-CollectorError 'Device Guard / WDAC state' $_.Exception.Message }

    try {
        $ciEvtMap = @{
            3076 = @('Code Integrity would block (audit)', 'Audited')
            3077 = @('Code Integrity BLOCKED file', 'Blocked')
            3033 = @('Code Integrity blocked (requirements not met)', 'Blocked')
        }
        $data.CodeIntegrityEvents = @(Get-EventsSafe -LogName 'Microsoft-Windows-CodeIntegrity/Operational' -Ids @(3076, 3077, 3033) -Max 400 |
            ForEach-Object {
                $m = $ciEvtMap[[int]$_.Id]
                [pscustomobject]@{
                    Time     = $_.TimeCreated
                    Id       = $_.Id
                    Source   = 'WDAC'
                    Category = $m[0]
                    Action   = $m[1]
                    Detail   = (Trunc $_.Message 900)
                }
            })
    }
    catch { Add-CollectorError 'Code Integrity events' $_.Exception.Message }

    # ------------------------------------------- Platform security settings
    try {
        $secureBoot = 'N/A (BIOS or unsupported)'
        try { if (Confirm-SecureBootUEFI) { $secureBoot = 'On' } else { $secureBoot = 'Off' } }
        catch { Add-CollectorError 'Secure Boot' $_.Exception.Message }
        $tpmPresent = $null; $tpmReady = $null
        try { $tpm = Get-Tpm; $tpmPresent = $tpm.TpmPresent; $tpmReady = $tpm.TpmReady }
        catch { Add-CollectorError 'TPM' $_.Exception.Message }
        $data.SecuritySettings = [pscustomobject]@{
            LsaRunAsPPL           = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL'
            SmartScreenExplorer   = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' 'SmartScreenEnabled'
            SmartScreenPolicy     = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'EnableSmartScreen'
            UacEnabled            = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA'
            UacAdminPromptBehavior = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'ConsentPromptBehaviorAdmin'
            SecureBoot            = $secureBoot
            TpmPresent            = $tpmPresent
            TpmReady              = $tpmReady
        }
    }
    catch { Add-CollectorError 'Platform security settings' $_.Exception.Message }

    # ----------------------------------- SmartScreen / Smart App Control state
    try {
        $sacMap = @{ 0 = 'Off'; 1 = 'On (enforcement)'; 2 = 'Evaluation mode' }
        $sacRaw = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' 'VerifiedAndReputablePolicyState'
        $sac = 'Not present (pre-Windows 11 or unsupported)'
        if ($null -ne $sacRaw) {
            $sac = [string]$sacMap[[int]$sacRaw]
            if (-not $sac) { $sac = "Unknown value ($sacRaw)" }
        }

        # The channel that records the "Windows protected your PC" app-reputation
        # prompt is an Analytic/Debug channel and is DISABLED BY DEFAULT. If it is
        # off, zero events means "not logged", not "nothing was blocked" - so we
        # report the channel state explicitly rather than showing a false zero.
        $ssLog = 'Microsoft-Windows-SmartScreen/Debug'
        $ssEnabled = $false
        $ssRecords = $null
        try {
            $li = Get-WinEvent -ListLog $ssLog -ErrorAction Stop
            $ssEnabled = [bool]$li.IsEnabled
            $ssRecords = $li.RecordCount
        }
        catch { Add-CollectorError 'SmartScreen channel state' $_.Exception.Message }

        $shellLevel = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'ShellSmartScreenLevel'
        if (-not $shellLevel) { $shellLevel = '(not set - Warn, user can override)' }

        $data.SmartScreen = [pscustomobject]@{
            AppReputationLog        = $ssLog
            AppReputationLogEnabled = $ssEnabled
            AppReputationRecords    = $ssRecords
            EnableLoggingCommand    = "wevtutil sl $ssLog /e:true"
            ShellSmartScreen        = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' 'SmartScreenEnabled'
            PolicyEnableSmartScreen = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'EnableSmartScreen'
            PolicyShellLevel        = $shellLevel
            EdgeSmartScreen         = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' 'SmartScreenEnabled'
            EdgeSmartScreenPua      = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' 'SmartScreenPuaEnabled'
            SmartAppControl         = $sac
            SmartAppControlNote     = 'Smart App Control blocks surface as Code Integrity 3077 (enforced) / 3076 (evaluation) on the AppLocker/WDAC tab.'
        }
    }
    catch { Add-CollectorError 'SmartScreen / Smart App Control state' $_.Exception.Message }

    # ------------------------------------ SmartScreen app-reputation prompts
    try {
        $ssEvents = @()
        if ($data.SmartScreen -and $data.SmartScreen.AppReputationLogEnabled) {
            # EventData element names on this channel vary by Windows build, so
            # probe several and always keep the rendered message as ground truth.
            $raw = @(Get-EventsSafe -LogName 'Microsoft-Windows-SmartScreen/Debug' -Max 600 -Oldest)
            $ssEvents = @($raw | Sort-Object TimeCreated -Descending | Select-Object -First 300 | ForEach-Object {
                $dd = Get-EvData $_
                $file = ''
                foreach ($k in @('FileName', 'Path', 'FilePath', 'ImageName', 'TargetPath', 'Name')) {
                    if ($dd.ContainsKey($k) -and $dd[$k]) { $file = [string]$dd[$k]; break }
                }
                $url = ''
                foreach ($k in @('Url', 'HostUrl', 'DownloadUrl', 'SourceUrl', 'ReferrerUrl')) {
                    if ($dd.ContainsKey($k) -and $dd[$k]) { $url = [string]$dd[$k]; break }
                }
                $decision = ''
                foreach ($k in @('Experience', 'SmartScreenEnforcement', 'ResponseCategory', 'Decision', 'Status', 'Reason')) {
                    if ($dd.ContainsKey($k) -and $dd[$k]) { $decision = [string]$dd[$k]; break }
                }
                $act = 'Blocked'
                if ($decision -match 'Allow|Permit|Safe|Known|None') { $act = 'Allowed' }
                $cat = 'SmartScreen app reputation prompt'
                if ($decision) { $cat = "SmartScreen: $decision" }
                $parts = @()
                if ($file) { $parts += "File: $file" }
                if ($url) { $parts += "From: $url" }
                $parts += (Trunc $_.Message 500)
                [pscustomobject]@{
                    Time     = $_.TimeCreated
                    Id       = $_.Id
                    Source   = 'SmartScreen'
                    Category = $cat
                    Action   = $act
                    Detail   = (Trunc ($parts -join '  |  ') 900)
                }
            })
        }
        $data.SmartScreenEvents = $ssEvents
    }
    catch { Add-CollectorError 'SmartScreen app reputation events' $_.Exception.Message }

    # --------------------------------------------------------------- BitLocker
    try {
        $data.BitLocker = @(Get-BitLockerVolume -ErrorAction Stop | ForEach-Object {
            $kp = ''
            if ($_.KeyProtector) { $kp = (@($_.KeyProtector | ForEach-Object { [string]$_.KeyProtectorType }) -join ', ') }
            [pscustomobject]@{
                MountPoint       = [string]$_.MountPoint
                VolumeType       = [string]$_.VolumeType
                ProtectionStatus = [string]$_.ProtectionStatus
                VolumeStatus     = [string]$_.VolumeStatus
                EncryptionMethod = [string]$_.EncryptionMethod
                PercentEncrypted = $_.EncryptionPercentage
                KeyProtectors    = $kp
            }
        })
    }
    catch { Add-CollectorError 'BitLocker' $_.Exception.Message }

    # ---------------------------------------- Microsoft Defender for Endpoint
    try {
        $mdePath = 'HKLM:\SOFTWARE\Microsoft\Windows Advanced Threat Protection\Status'
        $onboard = Get-RegValue $mdePath 'OnboardingState'
        $lastConnRaw = Get-RegValue $mdePath 'LastConnected'
        $lastConn = $null
        if ($lastConnRaw) {
            try { $lastConn = [datetime]::FromFileTime([int64]$lastConnRaw) }
            catch { Add-CollectorError 'MDE last connected' $_.Exception.Message }
        }
        $data.MDE = [pscustomobject]@{
            Onboarded     = ($onboard -eq 1)
            OnboardingState = $onboard
            OrgId         = [string](Get-RegValue $mdePath 'OrgId')
            LastConnected = $lastConn
        }
    }
    catch { Add-CollectorError 'MDE onboarding state' $_.Exception.Message }


    # ------------------------------------------------- PowerShell logging state
    try {
        $psPol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
        $sbl = Get-RegValue "$psPol\ScriptBlockLogging" 'EnableScriptBlockLogging'
        $mod = Get-RegValue "$psPol\ModuleLogging" 'EnableModuleLogging'
        $tr  = Get-RegValue "$psPol\Transcription" 'EnableTranscripting'
        # PowerShell 2.0 is a downgrade-attack path: it predates script block
        # logging and AMSI, so an attacker can run "powershell -v 2" to go dark.
        $v2Feature = 'Unknown'
        try {
            $f = Get-WindowsOptionalFeature -Online -FeatureName 'MicrosoftWindowsPowerShellV2' -ErrorAction Stop
            $v2Feature = [string]$f.State
        }
        catch {
            try {
                $f2 = Get-WindowsFeature -Name 'PowerShell-V2' -ErrorAction Stop
                if ($f2.Installed) { $v2Feature = 'Enabled' } else { $v2Feature = 'Disabled' }
            }
            catch { Add-CollectorError 'PowerShell v2 feature' $_.Exception.Message }
        }
        $data.PsLogging = [pscustomobject]@{
            ScriptBlockLogging        = $(if ($sbl -eq 1) { 'Enabled' } elseif ($null -eq $sbl) { 'Not configured' } else { 'Disabled' })
            ScriptBlockInvocationLog  = Get-RegValue "$psPol\ScriptBlockLogging" 'EnableScriptBlockInvocationLogging'
            ModuleLogging             = $(if ($mod -eq 1) { 'Enabled' } elseif ($null -eq $mod) { 'Not configured' } else { 'Disabled' })
            Transcription             = $(if ($tr -eq 1) { 'Enabled' } elseif ($null -eq $tr) { 'Not configured' } else { 'Disabled' })
            TranscriptOutputDirectory = Get-RegValue "$psPol\Transcription" 'OutputDirectory'
            PowerShellV2Feature       = $v2Feature
            PowerShellV2EngineKey     = (Test-Path 'HKLM:\SOFTWARE\Microsoft\PowerShell\1\PowerShellEngine')
        }
    }
    catch { Add-CollectorError 'PowerShell logging state' $_.Exception.Message }

    # ------------------------------------------------------------------- LAPS
    try {
        # Windows LAPS reads these roots in order; the first root with any value
        # set wins, and settings are never inherited across roots.
        $lapsRoots = @(
            @{ Name = 'LAPS CSP (Intune)';    Path = 'HKLM:\SOFTWARE\Microsoft\Policies\LAPS' }
            @{ Name = 'LAPS Group Policy';    Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS' }
            @{ Name = 'LAPS local config';    Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS\Config' }
            @{ Name = 'Legacy LAPS (AdmPwd)'; Path = 'HKLM:\SOFTWARE\Policies\Microsoft Services\AdmPwd' }
        )
        $activeRoot = $null
        foreach ($r in $lapsRoots) {
            if (Test-Path $r.Path) {
                $props = Get-ItemProperty -Path $r.Path -ErrorAction Stop
                if ($props) {
                    $real = @($props.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' })
                    if ($real.Count -gt 0) { $activeRoot = $r; break }
                }
            }
        }
        $backupMap = @{ 0 = 'Disabled'; 1 = 'Microsoft Entra ID'; 2 = 'Active Directory' }
        if ($activeRoot) {
            $bd = Get-RegValue $activeRoot.Path 'BackupDirectory'
            $bdText = 'Not set'
            if ($null -ne $bd) {
                $bdText = [string]$backupMap[[int]$bd]
                if (-not $bdText) { $bdText = "Unknown ($bd)" }
            }
            $legacyEnabled = Get-RegValue $activeRoot.Path 'AdmPwdEnabled'
            $data.Laps = [pscustomobject]@{
                Configured               = $true
                ActivePolicySource       = $activeRoot.Name
                PolicyKey                = $activeRoot.Path
                BackupDirectory          = $bdText
                LegacyAdmPwdEnabled      = $legacyEnabled
                AdministratorAccountName = Get-RegValue $activeRoot.Path 'AdministratorAccountName'
                PasswordAgeDays          = Get-RegValue $activeRoot.Path 'PasswordAgeDays'
                PasswordLength           = Get-RegValue $activeRoot.Path 'PasswordLength'
                PasswordComplexity       = Get-RegValue $activeRoot.Path 'PasswordComplexity'
                ExpirationProtection     = Get-RegValue $activeRoot.Path 'PasswordExpirationProtectionEnabled'
                ADPasswordEncryption     = Get-RegValue $activeRoot.Path 'ADPasswordEncryptionEnabled'
                PostAuthActions          = Get-RegValue $activeRoot.Path 'PostAuthenticationActions'
            }
        }
        else {
            $data.Laps = [pscustomobject]@{
                Configured         = $false
                ActivePolicySource = 'None - no LAPS policy found in any of the four policy roots'
                PolicyKey          = ''
                BackupDirectory    = 'Not configured'
            }
        }
    }
    catch { Add-CollectorError 'LAPS' $_.Exception.Message }

    # ------------------------------------------------- Exploit Protection (system)
    try {
        $pm = Get-ProcessMitigation -System -ErrorAction Stop
        $data.ExploitProtection = [pscustomobject]@{
            DEP                    = [string]$pm.Dep.Enable
            DEP_Emulation          = [string]$pm.Dep.EmulateAtlThunks
            ASLR_BottomUp          = [string]$pm.Aslr.BottomUp
            ASLR_ForceRelocate     = [string]$pm.Aslr.ForceRelocateImages
            ASLR_HighEntropy       = [string]$pm.Aslr.HighEntropy
            ControlFlowGuard       = [string]$pm.Cfg.Enable
            CFG_SuppressExports    = [string]$pm.Cfg.SuppressExports
            SEHOP                  = [string]$pm.SEHOP.Enable
            SEHOP_TelemetryOnly    = [string]$pm.SEHOP.TelemetryOnly
            Heap_TerminateOnError  = [string]$pm.Heap.TerminateOnError
        }
    }
    catch { Add-CollectorError 'Exploit Protection (Get-ProcessMitigation)' $_.Exception.Message }

    # ---------------------------------------------- Windows Update currency
    try {
        $auRes = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\Results'
        $pending = @()
        if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $pending += 'Windows Update' }
        if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $pending += 'Component Based Servicing' }
        $pfro = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' 'PendingFileRenameOperations'
        if ($pfro) { $pending += 'Pending file rename' }
        $lastDetect = Get-RegValue "$auRes\Detect" 'LastSuccessTime'
        $lastInstall = Get-RegValue "$auRes\Install" 'LastSuccessTime'
        $detectAge = $null
        if ($lastDetect) {
            try { $detectAge = [math]::Round(((Get-Date) - [datetime]$lastDetect).TotalDays, 1) }
            catch { Add-CollectorError 'Windows Update last detection' $_.Exception.Message }
        }
        $data.UpdateStatus = [pscustomobject]@{
            LastDetectSuccess  = $lastDetect
            LastDetectAgeDays  = $detectAge
            LastInstallSuccess = $lastInstall
            RebootPending      = ($pending.Count -gt 0)
            RebootPendingFrom  = ($pending -join ', ')
        }
    }
    catch { Add-CollectorError 'Windows Update currency' $_.Exception.Message }

    # --------------------------------------- Permissive inbound firewall rules
    try {
        $permissive = @()
        $inRules = @(Get-NetFirewallRule -Enabled True -Direction Inbound -Action Allow -ErrorAction Stop)
        if ($inRules.Count -gt 0) {
            # Bulk-fetch the filters once and join by InstanceID; querying filters
            # per rule turns a 2-second job into a 2-minute one.
            $portOf = @{}; foreach ($f in Get-NetFirewallPortFilter) { $portOf[$f.InstanceID] = $f }
            $addrOf = @{}; foreach ($f in Get-NetFirewallAddressFilter) { $addrOf[$f.InstanceID] = $f }
            $appOf  = @{}; foreach ($f in Get-NetFirewallApplicationFilter) { $appOf[$f.InstanceID] = $f }
            foreach ($r in $inRules) {
                $pf = $portOf[$r.InstanceID]; $af = $addrOf[$r.InstanceID]
                $ap = $appOf[$r.InstanceID]
                if (-not $pf -or -not $af) { continue }
                $remote = (@($af.RemoteAddress) -join ',')
                $lport  = (@($pf.LocalPort) -join ',')
                $proto  = [string]$pf.Protocol
                $anyRemote = ($remote -eq 'Any' -or $remote -eq '*')
                $anyPort   = ($lport -eq 'Any' -or $lport -eq '*')
                $anyProto  = ($proto -eq 'Any')
                if ($anyRemote -and ($anyPort -or $anyProto)) {
                    $prog = 'Any'
                    if ($ap -and $ap.Program) { $prog = [string]$ap.Program }
                    $permissive += [pscustomobject]@{
                        Rule        = (Trunc ([string]$r.DisplayName) 90)
                        Profile     = [string]$r.Profile
                        Protocol    = $proto
                        LocalPort   = $lport
                        RemoteAddr  = $remote
                        Program     = (Trunc $prog 90)
                        Scoped      = $(if ($prog -eq 'Any') { 'No - any program' } else { 'Program-scoped' })
                        Group       = (Trunc ([string]$r.DisplayGroup) 60)
                    }
                }
            }
        }
        $data.FirewallPermissiveCount = $permissive.Count
        $data.FirewallPermissive = @($permissive | Sort-Object Scoped, Rule | Select-Object -First 80)
    }
    catch { Add-CollectorError 'Permissive firewall rules' $_.Exception.Message }


    # ------------------------------------------------------ Persistence triage
    try {
        # Paths a non-admin can typically write to. A service or scheduled task
        # launching from one of these is a classic privilege-escalation and
        # persistence pattern worth a human look.
        $writable = @(
            "$env:SystemDrive\Users\", "$env:SystemDrive\ProgramData\", "$env:SystemDrive\Temp\",
            "$env:windir\Temp\", "$env:SystemDrive\PerfLogs\", "$env:PUBLIC\", "$env:SystemDrive\Intel\",
            "$env:SystemDrive\Windows\Tasks\", "$env:SystemDrive\Windows\Tracing\"
        )
        function Test-WritablePath {
            param([string]$Path)
            if (-not $Path) { return $false }
            foreach ($w in $writable) { if ($Path -like "$w*") { return $true } }
            return $false
        }
        function Get-ExePath {
            # Pull the executable out of a service PathName / task action.
            param([string]$Cmd)
            if (-not $Cmd) { return '' }
            $c = $Cmd.Trim()
            if ($c.StartsWith('"')) {
                $end = $c.IndexOf('"', 1)
                if ($end -gt 1) { return $c.Substring(1, $end - 1) }
                return $c.Trim('"')
            }
            $m = [regex]::Match($c, '^(.*?\.(exe|bat|cmd|ps1|vbs|js|scr|dll))(\s|$)', 'IgnoreCase')
            if ($m.Success) { return $m.Groups[1].Value }
            $sp = $c.IndexOf(' ')
            if ($sp -gt 0) { return $c.Substring(0, $sp) }
            return $c
        }

        $svcFindings = @()
        foreach ($svc in @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop)) {
            $pathName = [string]$svc.PathName
            if (-not $pathName) { continue }
            $exe = Get-ExePath $pathName
            $reasons = @()
            # Unquoted path containing a space: Windows will try each prefix in
            # turn, so C:\Program.exe would run instead of C:\Program Files\...
            if (-not $pathName.Trim().StartsWith('"') -and $exe -match '\s' -and $pathName -match '^[A-Za-z]:\\') {
                $reasons += 'Unquoted path with spaces'
            }
            if (Test-WritablePath $exe) { $reasons += 'Runs from a user-writable location' }
            if ($reasons.Count -gt 0) {
                $svcFindings += [pscustomobject]@{
                    Service   = [string]$svc.Name
                    Display   = (Trunc ([string]$svc.DisplayName) 60)
                    State     = [string]$svc.State
                    StartMode = [string]$svc.StartMode
                    RunAs     = [string]$svc.StartName
                    Concern   = ($reasons -join '; ')
                    Path      = (Trunc $pathName 220)
                }
            }
        }
        $data.SuspectServices = @($svcFindings | Sort-Object Concern, Service)

        $taskFindings = @()
        try {
            foreach ($t in @(Get-ScheduledTask -ErrorAction Stop)) {
                # Skip the thousands of inbox Microsoft tasks; they are noise here.
                if ([string]$t.TaskPath -like '\Microsoft\*') { continue }
                if ([string]$t.State -eq 'Disabled') { continue }
                foreach ($act in @($t.Actions)) {
                    $ex = [string]$act.Execute
                    if (-not $ex) { continue }
                    $exp = Get-ExePath ([System.Environment]::ExpandEnvironmentVariables($ex))
                    if (-not (Test-WritablePath $exp)) { continue }
                    $last = $null; $lastResult = $null
                    try {
                        $ti = Get-ScheduledTaskInfo -TaskName $t.TaskName -TaskPath $t.TaskPath -ErrorAction Stop
                        $last = $ti.LastRunTime; $lastResult = $ti.LastTaskResult
                    }
                    catch { Add-CollectorError 'Scheduled task last run' $_.Exception.Message }
                    $taskFindings += [pscustomobject]@{
                        Task       = (Trunc ("$($t.TaskPath)$($t.TaskName)") 80)
                        State      = [string]$t.State
                        RunAs      = [string]$t.Principal.UserId
                        RunLevel   = [string]$t.Principal.RunLevel
                        Author     = (Trunc ([string]$t.Author) 40)
                        LastRun    = $last
                        LastResult = $lastResult
                        Concern    = 'Runs from a user-writable location'
                        Command    = (Trunc "$ex $($act.Arguments)" 220)
                    }
                }
            }
        }
        catch { Add-CollectorError 'Scheduled task triage' $_.Exception.Message }
        $data.SuspectTasks = @($taskFindings | Sort-Object Task)
    }
    catch { Add-CollectorError 'Persistence triage' $_.Exception.Message }

    # ------------------------------------------------------------ Audit policy
    try {
        $apRaw = auditpol /get /category:* /r
        if ($LASTEXITCODE -ne 0) { throw "auditpol failed with exit code $LASTEXITCODE." }
        $data.AuditPolicy = @($apRaw | ConvertFrom-Csv | ForEach-Object {
            [pscustomobject]@{
                Subcategory = [string]$_.Subcategory
                Setting     = [string]$_.'Inclusion Setting'
            }
        })
    }
    catch { Add-CollectorError 'Audit policy (auditpol)' $_.Exception.Message }

    # -------------------------------------------- Identity / account change events
    try {
        $idMap = @{
            4720 = 'User account CREATED';        4722 = 'User account enabled'
            4723 = 'Password change attempted';   4724 = 'Password RESET by admin/other'
            4725 = 'User account disabled';       4726 = 'User account DELETED'
            4728 = 'Member added to GLOBAL group'; 4732 = 'Member added to LOCAL group'
            4756 = 'Member added to UNIVERSAL group'
            4740 = 'Account LOCKED OUT';          4767 = 'Account unlocked'
            4719 = 'AUDIT POLICY CHANGED';        1102 = 'SECURITY LOG CLEARED'
        }
        $data.IdentityEvents = @(Get-EventsSafe -LogName 'Security' -Ids @(4720, 4722, 4723, 4724, 4725, 4726, 4728, 4732, 4756, 4740, 4767, 4719, 1102) -Max 500 |
            ForEach-Object {
                $d = Get-EvData $_
                $act = 'Audited'
                if ($_.Id -eq 1102) { $act = 'Alert' }
                $target = [string]$d['TargetUserName']
                $member = [string]$d['MemberName']
                $subj   = [string]$d['SubjectUserName']
                $detail = "Target: $target"
                if ($member) { $detail += "  Member: $member" }
                if ($subj)   { $detail += "  By: $subj" }
                [pscustomobject]@{
                    Time     = $_.TimeCreated
                    Id       = $_.Id
                    Source   = 'Security'
                    Category = [string]$idMap[[int]$_.Id]
                    Action   = $act
                    Detail   = (Trunc $detail 600)
                }
            })
    }
    catch { Add-CollectorError 'Identity change events' $_.Exception.Message }

    # ------------------------------------------------------------------ Logons
    try {
        $ltMap = @{
            '2' = 'Interactive'; '3' = 'Network'; '4' = 'Batch'; '5' = 'Service'; '7' = 'Unlock'
            '8' = 'NetworkCleartext'; '9' = 'NewCredentials'; '10' = 'RemoteInteractive (RDP)'; '11' = 'CachedInteractive'
        }
        $failed = @(Get-EventsSafe -LogName 'Security' -Ids @(4625) -Max 1000 | ForEach-Object {
            $d = Get-EvData $_
            $lt = $ltMap[[string]$d['LogonType']]
            if (-not $lt) { $lt = [string]$d['LogonType'] }
            [pscustomobject]@{
                Time        = $_.TimeCreated
                Account     = "$($d['TargetDomainName'])\$($d['TargetUserName'])"
                LogonType   = $lt
                SourceIP    = [string]$d['IpAddress']
                Workstation = [string]$d['WorkstationName']
                Status      = [string]$d['Status']
            }
        })
        $data.FailedLogonCount = $failed.Count
        $data.FailedLogons = @($failed | Select-Object -First 60)
        $data.FailedLogonTop = @($failed | Group-Object Account | Sort-Object Count -Descending |
            Select-Object -First 12 | ForEach-Object {
                [pscustomobject]@{ Account = $_.Name; Failures = $_.Count }
            })
    }
    catch { Add-CollectorError 'Failed logons (4625)' $_.Exception.Message }

    try {
        $ltMap2 = @{
            '2' = 'Interactive'; '3' = 'Network'; '4' = 'Batch'; '5' = 'Service'; '7' = 'Unlock'
            '8' = 'NetworkCleartext'; '9' = 'NewCredentials'; '10' = 'RemoteInteractive (RDP)'; '11' = 'CachedInteractive'
        }
        $success = @(Get-EventsSafe -LogName 'Security' -Ids @(4624) -Max 1200 | ForEach-Object {
            $d = Get-EvData $_
            $lt = $ltMap2[[string]$d['LogonType']]
            if (-not $lt) { $lt = [string]$d['LogonType'] }
            [pscustomobject]@{
                Time    = $_.TimeCreated
                Account = "$($d['TargetDomainName'])\$($d['TargetUserName'])"
                Type    = $lt
            }
        })
        $data.LogonSummary = @($success | Group-Object Type | Sort-Object Count -Descending | ForEach-Object {
            $grp = @($_.Group | Sort-Object Time -Descending)
            [pscustomobject]@{
                LogonType   = $_.Name
                Count       = $_.Count
                UniqueAccounts = @($_.Group | Select-Object -ExpandProperty Account -Unique).Count
                MostRecent  = $grp[0].Time
                LastAccount = $grp[0].Account
            }
        })
    }
    catch { Add-CollectorError 'Logon summary (4624)' $_.Exception.Message }

    # ------------------------------------------- Device identity (dsregcmd)
    try {
        $dsRows = @()
        $dsRaw = & "$env:windir\System32\dsregcmd.exe" /status
        if ($LASTEXITCODE -ne 0) { throw "dsregcmd failed with exit code $LASTEXITCODE." }
        if ($dsRaw) {
            $wanted = @(
                'AzureAdJoined', 'EnterpriseJoined', 'DomainJoined', 'DomainName', 'WorkplaceJoined',
                'DeviceId', 'TenantName', 'TenantId', 'AzureAdPrt', 'AzureAdPrtUpdateTime',
                'WamDefaultSet', 'MdmUrl', 'MdmComplianceUrl', 'KeySignTest', 'DeviceAuthStatus'
            )
            foreach ($line in $dsRaw) {
                if ($line -match '^\s*([A-Za-z][A-Za-z0-9 ]*?)\s*:\s(.+)$') {
                    $k = ($Matches[1] -replace '\s', '')
                    $v = $Matches[2].Trim()
                    if ($wanted -contains $k) {
                        $dsRows += [pscustomobject]@{ Property = $k; Value = $v }
                    }
                }
            }
        }
        $data.DsRegStatus = $dsRows
    }
    catch { Add-CollectorError 'dsregcmd /status' $_.Exception.Message }

    # ----------------------------------------------- Domain secure channel
    try {
        $data.SecureChannel = [pscustomobject]@{ Checked = $false; Healthy = $null; Detail = 'Not domain joined' }
        if ($data.Meta -and $data.Meta.DomainRole -in @(4, 5)) {
            $data.SecureChannel.Detail = 'Not assessed on domain controllers; use the Active Directory checks.'
        }
        elseif ($data.Meta -and $data.Meta.PartOfDomain) {
            # nltest writes to stderr precisely when the channel is broken; with
            # EAP=Stop the 2>&1 redirect would turn that into a terminating error
            # and we'd never reach the "broken" verdict. Relax EAP for this call.
            $prevEap = $ErrorActionPreference
            $ErrorActionPreference = 'Continue'
            try {
                $sc = & "$env:windir\System32\nltest.exe" "/sc_query:$($data.Meta.Domain)" 2>&1
                $scExitCode = $LASTEXITCODE
            } finally { $ErrorActionPreference = $prevEap }
            $scText = ($sc | Out-String).Trim()
            $healthy = $scExitCode -eq 0
            $dc = ''
            foreach ($line in $sc) {
                if ($line -match 'Trusted DC Name\s+(.+)$') { $dc = $Matches[1].Trim() }
            }
            $data.SecureChannel = [pscustomobject]@{
                Checked = $true
                Healthy = $healthy
                Detail  = (Trunc "DC: $dc  $scText" 600)
            }
        }
    }
    catch { Add-CollectorError 'Secure channel (nltest)' $_.Exception.Message }

    # ------------------------------------------------- Local admins and users
    try {
        $admins = @()
        try {
            $admins = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | ForEach-Object {
                [pscustomobject]@{
                    Member = [string]$_.Name
                    Type   = [string]$_.ObjectClass
                    Source = [string]$_.PrincipalSource
                }
            })
        }
        catch {
            # Get-LocalGroupMember chokes on orphaned SIDs on some builds; fall back to net.exe
            $grpName = 'Administrators'
            $grpName = (Get-LocalGroup -ErrorAction Stop | Where-Object { $_.SID.Value -eq 'S-1-5-32-544' }).Name
            if (-not $grpName) { throw 'Could not resolve the local Administrators group.' }
            $net = net localgroup "$grpName"
            if ($LASTEXITCODE -ne 0) { throw "Local administrator inventory failed with exit code $LASTEXITCODE." }
            $inList = $false
            foreach ($line in $net) {
                if ($line -match '^-{5,}') { $inList = $true; continue }
                if ($line -match 'command completed') { $inList = $false; continue }
                if ($inList -and $line.Trim()) {
                    $admins += [pscustomobject]@{ Member = $line.Trim(); Type = ''; Source = '(via net.exe)' }
                }
            }
        }
        $data.LocalAdmins = $admins
    }
    catch { Add-CollectorError 'Local administrators' $_.Exception.Message }

    try {
        $data.LocalUsers = @(Get-LocalUser | ForEach-Object {
            [pscustomobject]@{
                Name             = [string]$_.Name
                Enabled          = $_.Enabled
                LastLogon        = $_.LastLogon
                PasswordLastSet  = $_.PasswordLastSet
                PasswordRequired = $_.PasswordRequired
                Description      = (Trunc ([string]$_.Description) 80)
            }
        })
    }
    catch { Add-CollectorError 'Local users' $_.Exception.Message }

    # ------------------------------------------------------- Active sessions
    try {
        $q = & "$env:windir\System32\quser.exe"
        if ($LASTEXITCODE -ne 0) { throw "quser returned exit code $LASTEXITCODE; no sessions or source unavailable." }
        $sessions = @()
        if ($q) { $sessions = @($q | ForEach-Object { [string]$_ }) }
        $data.Sessions = $sessions
    }
    catch {
        Add-CollectorError 'Sessions' $_.Exception.Message
        $data.Sessions = @('Session inventory unavailable; see collection errors.')
    }

    # ------------------------------------------------------------ Group Policy
    try {
        $gpText = (& "$env:windir\System32\gpresult.exe" /r /scope:computer 2>&1 | Out-String)
        if ($LASTEXITCODE -ne 0) { throw "gpresult failed with exit code $LASTEXITCODE." }
        if ($gpText.Length -gt 15000) { $gpText = $gpText.Substring(0, 15000) + "`n... (truncated)" }
        $applied = @()
        $inSection = $false
        foreach ($line in ($gpText -split "`r?`n")) {
            if ($line -match 'Applied Group Policy Objects') { $inSection = $true; continue }
            if ($inSection) {
                $t = $line.Trim()
                if ($t -match '^-{3,}$') { continue }
                if (-not $t -or $line -match 'The following GPOs|was filtered out|^The computer') { $inSection = $false; continue }
                $applied += $t
            }
        }
        $lastRefresh = $null
        try {
            $gpEvt = Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-GroupPolicy/Operational'; Id = @(8000, 8001, 8004, 8005) } -MaxEvents 1 -ErrorAction Stop
            if ($gpEvt) { $lastRefresh = $gpEvt.TimeCreated }
        }
        catch { Add-CollectorError 'Group Policy last refresh' $_.Exception.Message }
        $data.Gpo = [pscustomobject]@{
            AppliedGpos = [string[]]$applied
            LastRefresh = $lastRefresh
            RawText     = $gpText
        }
    }
    catch { Add-CollectorError 'Group Policy (gpresult)' $_.Exception.Message }

    # -------------------------------------------------- MDM (Intune) enrollment
    try {
        $mdm = @()
        $enrollRoot = 'HKLM:\SOFTWARE\Microsoft\Enrollments'
        if (Test-Path $enrollRoot) {
            foreach ($k in @(Get-ChildItem $enrollRoot -ErrorAction Stop)) {
                $p = Get-ItemProperty -Path $k.PSPath -ErrorAction Stop
                if ($p -and $p.UPN) {
                    $mdm += [pscustomobject]@{
                        UPN             = [string]$p.UPN
                        Provider        = [string]$p.ProviderID
                        EnrollmentState = $p.EnrollmentState
                        DiscoveryUrl    = (Trunc ([string]$p.DiscoveryServiceFullURL) 100)
                    }
                }
            }
        }
        $data.MdmEnrollment = $mdm
    }
    catch { Add-CollectorError 'MDM enrollment' $_.Exception.Message }

    # ---------------------------------------------------------------- Hotfixes
    try {
        $data.Hotfixes = @(Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 12 | ForEach-Object {
            [pscustomobject]@{
                HotFixID    = [string]$_.HotFixID
                Description = [string]$_.Description
                InstalledOn = $_.InstalledOn
                InstalledBy = [string]$_.InstalledBy
            }
        })
    }
    catch { Add-CollectorError 'Hotfixes' $_.Exception.Message }

    $data.Errors = @($script:errors)
    $data
}

function Format-Value {
    param($v)
    if ($null -eq $v) { return '' }
    if ($v -is [datetime]) { return $v.ToString('yyyy-MM-dd HH:mm') }
    if ($v -is [System.Array] -or $v -is [System.Collections.IEnumerable] -and $v -isnot [string]) {
        return (@($v | ForEach-Object { [string]$_ }) -join ', ')
    }
    return [string]$v
}

function New-NVRows {
    # Turn any object's properties into Setting/Value rows for a two-column grid.
    param($obj)
    if (-not $obj) { return @() }
    @($obj.PSObject.Properties | ForEach-Object {
        [pscustomobject]@{ Setting = $_.Name; Value = (Format-Value $_.Value) }
    })
}

function Get-Section {
    param($data, [string]$key)
    if ($data -and $data.ContainsKey($key)) { return $data[$key] }
    return $null
}

function Get-ArrSection {
    # Array-context accessor: missing/null sections come back as an empty array,
    # never as @($null) (which would break .Count logic).
    param($data, [string]$key)
    $v = Get-Section $data $key
    if ($null -eq $v) { return @() }
    return @($v | Where-Object { $null -ne $_ })
}

function New-Findings {
    # Derive prioritized "attention items" from the collected data.
    param($d)
    $f = New-Object System.Collections.Generic.List[object]
    function AddF([string]$sev, [string]$area, [string]$text) {
        $f.Add([pscustomobject]@{ Severity = $sev; Area = $area; Finding = $text })
    }

    $st  = Get-Section $d 'DefenderStatus'
    $pf  = Get-Section $d 'DefenderPrefs'
    $meta = Get-Section $d 'Meta'

    if ($st) {
        if ($st.AntivirusEnabled -eq $false) { AddF 'Critical' 'Defender' 'Defender antivirus is DISABLED.' }
        if ($st.RealTimeProtectionEnabled -eq $false) { AddF 'Critical' 'Defender' 'Real-time protection is OFF.' }
        if ($st.AMRunningMode -match 'Passive') { AddF 'Info' 'Defender' "Defender is in passive mode ($($st.AMRunningMode)) - another AV is primary." }
        if ($st.IsTamperProtected -eq $false) { AddF 'Warning' 'Defender' 'Tamper Protection is not enabled.' }
        # Note: these ages are uint32; Defender reports 4294967295 when "never".
        $sigAge = $st.AntivirusSignatureAge
        if ($null -ne $sigAge -and [int64]$sigAge -lt 4294967295) {
            if ([int64]$sigAge -gt 7) { AddF 'Critical' 'Defender' "Signatures are $sigAge days old (last sync: $(Format-Value $st.AntivirusSignatureLastUpdated))." }
            elseif ([int64]$sigAge -gt 3) { AddF 'Warning' 'Defender' "Signatures are $sigAge days old (last sync: $(Format-Value $st.AntivirusSignatureLastUpdated))." }
        }
        if ($null -ne $st.QuickScanAge) {
            if ([int64]$st.QuickScanAge -ge 4294967295) { AddF 'Warning' 'Defender' 'No quick scan has ever completed on this device.' }
            elseif ([int64]$st.QuickScanAge -gt 7) { AddF 'Warning' 'Defender' "No quick scan in $($st.QuickScanAge) days." }
        }
        if ($st.RebootRequired -eq $true) { AddF 'Warning' 'Defender' 'Defender reports a reboot is required to complete remediation.' }
    }
    if ($pf) {
        if ($pf.MAPSReporting -eq 0) { AddF 'Warning' 'Defender' 'Cloud-delivered protection (MAPS) is disabled.' }
        if ($pf.SubmitSamplesConsent -eq 2) { AddF 'Info' 'Defender' 'Sample submission set to "Never send".' }
        if ($pf.PUAProtection -eq 0) { AddF 'Info' 'Defender' 'PUA (potentially unwanted app) protection is disabled.' }
        if ($pf.EnableNetworkProtection -eq 0) { AddF 'Info' 'Defender' 'Network Protection is disabled.' }
        elseif ($pf.EnableNetworkProtection -eq 2) { AddF 'Info' 'Defender' 'Network Protection is in audit mode (not blocking).' }
        if ($pf.EnableControlledFolderAccess -eq 0) { AddF 'Info' 'Defender' 'Controlled Folder Access is disabled.' }
        if ($pf.DisableScriptScanning -eq $true) { AddF 'Warning' 'Defender' 'Script scanning is disabled.' }
    }
    $excl = @(Get-ArrSection $d 'DefenderExclusions')
    $realExcl = @($excl | Where-Object { $_.Type -in @('Path', 'Extension', 'Process', 'IpAddress') })
    if ($realExcl.Count -gt 0) { AddF 'Info' 'Defender' "$($realExcl.Count) Defender exclusion(s) configured - review the Defender tab." }

    $asr = @(Get-ArrSection $d 'AsrRules')
    if ($d.ContainsKey('AsrRules') -and $null -ne $d.AsrRules -and $asr.Count -eq 0) {
        AddF 'Warning' 'ASR' 'No Attack Surface Reduction rules are configured.'
    }
    else {
        $auditCount = @($asr | Where-Object { $_.Mode -eq 'Audit' }).Count
        if ($auditCount -gt 0) { AddF 'Info' 'ASR' "$auditCount ASR rule(s) are audit-only (not blocking)." }
    }

    $threats = @(Get-ArrSection $d 'Threats')
    if ($threats.Count -gt 0) { AddF 'Warning' 'Detections' "$($threats.Count) Defender threat detection(s) on record - see Detections tab." }

    foreach ($p in @(Get-ArrSection $d 'FirewallProfiles')) {
        if ($p.Enabled -ne 'True') { AddF 'Critical' 'Firewall' "Firewall profile '$($p.Profile)' is DISABLED." }
        elseif ($p.DefaultInboundAction -eq 'Allow') { AddF 'Warning' 'Firewall' "Profile '$($p.Profile)' default inbound action is ALLOW." }
    }
    $fwChanges = @(Get-ArrSection $d 'FirewallChanges')
    $deleted = @($fwChanges | Where-Object { $_.Id -in @(2006, 2033) })
    if ($deleted.Count -gt 0) { AddF 'Info' 'Firewall' "$($deleted.Count) firewall rule deletion event(s) in window." }

    $mde = Get-Section $d 'MDE'
    if ($mde) {
        if (-not $mde.Onboarded) { AddF 'Warning' 'MDE' 'Not onboarded to Microsoft Defender for Endpoint.' }
        elseif ($mde.LastConnected -and $mde.LastConnected -lt (Get-Date).AddDays(-2)) {
            AddF 'Warning' 'MDE' "MDE sensor last connected $(Format-Value $mde.LastConnected) - may be offline."
        }
    }

    $bl = @(Get-ArrSection $d 'BitLocker')
    foreach ($v in $bl) {
        if ($v.VolumeType -eq 'OperatingSystem' -and $v.ProtectionStatus -ne 'On') {
            AddF 'Warning' 'BitLocker' "OS volume $($v.MountPoint) BitLocker protection is $($v.ProtectionStatus)."
        }
    }

    $idEvents = @(Get-ArrSection $d 'IdentityEvents')
    if (@($idEvents | Where-Object { $_.Id -eq 1102 }).Count -gt 0) { AddF 'Critical' 'Security log' 'The Security event log was CLEARED during the window.' }
    if (@($idEvents | Where-Object { $_.Id -eq 4719 }).Count -gt 0) { AddF 'Warning' 'Audit policy' 'Audit policy was changed during the window.' }
    $lockouts = @($idEvents | Where-Object { $_.Id -eq 4740 }).Count
    if ($lockouts -gt 0) { AddF 'Info' 'Identity' "$lockouts account lockout(s) in window." }
    $grpAdds = @($idEvents | Where-Object { $_.Id -in @(4728, 4732, 4756) }).Count
    if ($grpAdds -gt 0) { AddF 'Info' 'Identity' "$grpAdds group-membership addition(s) in window - verify they were expected." }

    $failedCount = Get-Section $d 'FailedLogonCount'
    if ($failedCount -ge 25) { AddF 'Warning' 'Identity' "High volume of failed logons in window ($failedCount)." }

    $ss = Get-Section $d 'SecuritySettings'
    if ($ss) {
        if ($ss.UacEnabled -eq 0) { AddF 'Critical' 'Platform' 'UAC is DISABLED (EnableLUA = 0).' }
        if (-not ($ss.LsaRunAsPPL -in @(1, 2))) { AddF 'Info' 'Platform' 'LSA protection (RunAsPPL) is not enabled.' }
        if ($ss.SmartScreenExplorer -eq 'Off' -or $ss.SmartScreenPolicy -eq 0) { AddF 'Warning' 'Platform' 'SmartScreen is off.' }
        if ($ss.SecureBoot -eq 'Off') { AddF 'Info' 'Platform' 'Secure Boot is off.' }
    }

    $ssn = Get-Section $d 'SmartScreen'
    if ($ssn) {
        if (-not $ssn.AppReputationLogEnabled) {
            AddF 'Info' 'SmartScreen' ("App-reputation prompts (the 'Windows protected your PC' dialog) are NOT being recorded on this host: " +
                "the $($ssn.AppReputationLog) channel is analytic and is disabled by default. Zero SmartScreen events means 'not logged', " +
                "not 'nothing blocked'. Enable with: $($ssn.EnableLoggingCommand)")
        }
        else {
            $ssc = @(Get-ArrSection $d 'SmartScreenEvents').Count
            if ($ssc -gt 0) { AddF 'Warning' 'SmartScreen' "$ssc SmartScreen app-reputation event(s) in window - Events tab, Source = SmartScreen." }
        }
        if ($ssn.SmartAppControl -match 'Evaluation') {
            AddF 'Info' 'SmartScreen' 'Smart App Control is in evaluation mode - it is not blocking. Its would-block events appear as Code Integrity 3076.'
        }
        elseif ($ssn.SmartAppControl -match 'enforcement') {
            AddF 'Info' 'SmartScreen' 'Smart App Control is enforcing. Its blocks appear as Code Integrity 3077 on the AppLocker/WDAC tab.'
        }
    }

    $psl = Get-Section $d 'PsLogging'
    if ($psl) {
        if ($psl.ScriptBlockLogging -ne 'Enabled') { AddF 'Warning' 'PS logging' 'PowerShell script block logging is not enabled - malicious PowerShell will leave almost no forensic trace.' }
        if ($psl.ModuleLogging -ne 'Enabled') { AddF 'Info' 'PS logging' 'PowerShell module logging is not enabled.' }
        if ($psl.Transcription -ne 'Enabled') { AddF 'Info' 'PS logging' 'PowerShell transcription is not enabled.' }
        if ($psl.PowerShellV2Feature -eq 'Enabled') {
            AddF 'Warning' 'PS logging' 'PowerShell 2.0 engine is INSTALLED. It predates AMSI and script block logging, so "powershell -v 2" bypasses both. Remove the optional feature.'
        }
    }

    $lp = Get-Section $d 'Laps'
    if ($lp -and $meta.DomainRole -notin @(4, 5)) {
        if (-not $lp.Configured) { AddF 'Warning' 'LAPS' 'No LAPS policy found. The local administrator password is not being managed or rotated.' }
        elseif ($lp.BackupDirectory -eq 'Disabled' -or $lp.BackupDirectory -eq 'Not set') {
            AddF 'Warning' 'LAPS' "LAPS policy is present ($($lp.ActivePolicySource)) but BackupDirectory is '$($lp.BackupDirectory)', so passwords are not being backed up anywhere."
        }
    }

    $ep = Get-Section $d 'ExploitProtection'
    if ($ep) {
        if ($ep.ControlFlowGuard -eq 'OFF') { AddF 'Warning' 'Exploit Protection' 'System-wide Control Flow Guard is OFF.' }
        if ($ep.DEP -eq 'OFF') { AddF 'Critical' 'Exploit Protection' 'System-wide DEP is OFF.' }
        if ($ep.SEHOP -eq 'OFF') { AddF 'Info' 'Exploit Protection' 'System-wide SEHOP is OFF.' }
    }

    $us = Get-Section $d 'UpdateStatus'
    if ($us) {
        if ($us.RebootPending) { AddF 'Warning' 'Updates' "A reboot is pending ($($us.RebootPendingFrom)) - patches are not fully applied until it happens." }
        if ($null -ne $us.LastDetectAgeDays -and [double]$us.LastDetectAgeDays -gt 14) {
            AddF 'Warning' 'Updates' "Windows Update has not successfully checked in for $($us.LastDetectAgeDays) days."
        }
    }

    $permCount = Get-Section $d 'FirewallPermissiveCount'
    if ($permCount -and [int]$permCount -gt 0) {
        $unscoped = @(@(Get-ArrSection $d 'FirewallPermissive') | Where-Object { $_.Scoped -like 'No*' }).Count
        $sev = 'Info'
        if ($unscoped -gt 0) { $sev = 'Warning' }
        AddF $sev 'Firewall' "$permCount enabled inbound Allow rule(s) accept traffic from any address on any port/protocol ($unscoped of them not scoped to a program)."
    }

    $ss2 = @(Get-ArrSection $d 'SuspectServices')
    $unq = @($ss2 | Where-Object { $_.Concern -like '*Unquoted*' }).Count
    $wrt = @($ss2 | Where-Object { $_.Concern -like '*writable*' }).Count
    if ($wrt -gt 0) { AddF 'Warning' 'Persistence' "$wrt service(s) run from a user-writable location - see the Persistence tab." }
    if ($unq -gt 0) { AddF 'Info' 'Persistence' "$unq service(s) have an unquoted path containing spaces (privilege-escalation pattern)." }
    $tk = @(Get-ArrSection $d 'SuspectTasks').Count
    if ($tk -gt 0) { AddF 'Warning' 'Persistence' "$tk non-Microsoft scheduled task(s) launch from a user-writable location." }

    $sc = Get-Section $d 'SecureChannel'
    if ($sc -and $sc.Checked -and $sc.Healthy -eq $false) { AddF 'Critical' 'Identity' 'Domain secure channel is BROKEN (nltest /sc_query failed).' }

    foreach ($svc in @(Get-ArrSection $d 'Services')) {
        if ($svc.Name -in @('WinDefend', 'mpssvc', 'EventLog') -and $svc.State -ne 'Running') {
            AddF 'Critical' 'Services' "Service '$($svc.DisplayName)' ($($svc.Name)) is $($svc.State)."
        }
        if ($svc.Name -eq 'Sense' -and $svc.State -ne 'Running' -and $mde -and $mde.Onboarded) {
            AddF 'Warning' 'Services' 'MDE sensor service (Sense) is not running despite onboarding.'
        }
    }

    $alAudit = @(@(Get-ArrSection $d 'AppLockerEvents') | Where-Object { $_.Action -eq 'Audited' }).Count
    if ($alAudit -gt 0) { AddF 'Info' 'AppLocker' "$alAudit AppLocker audit event(s) - would be blocked under enforcement." }
    $ciAudit = @(@(Get-ArrSection $d 'CodeIntegrityEvents') | Where-Object { $_.Action -eq 'Audited' }).Count
    if ($ciAudit -gt 0) { AddF 'Info' 'WDAC' "$ciAudit Code Integrity audit event(s) - would be blocked under enforcement." }

    $gpo = Get-Section $d 'Gpo'
    if ($meta -and $meta.PartOfDomain -and $gpo -and $gpo.LastRefresh -and $gpo.LastRefresh -lt (Get-Date).AddDays(-1)) {
        AddF 'Warning' 'Policy' "Group Policy has not refreshed since $(Format-Value $gpo.LastRefresh)."
    }
    if ($meta -and $meta.UptimeDays -gt 30) { AddF 'Info' 'System' "No reboot in $($meta.UptimeDays) days." }

    $errs = @(Get-ArrSection $d 'Errors')
    if ($errs.Count -gt 0) { AddF 'Info' 'Collection' "$($errs.Count) collector(s) reported errors - see the Collection errors tab." }

    if ($f.Count -eq 0) { AddF 'Good' 'Overall' 'No attention items - security posture looks healthy.' }

    $sevOrder = @{ Critical = 0; Warning = 1; Info = 2; Good = 3 }
    @($f | Sort-Object { $sevOrder[$_.Severity] })
}
