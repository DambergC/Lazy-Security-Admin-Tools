function Get-LazySecurityAreas {
    @(
        @{ Name = 'Defender'; Sections = @('DefenderStatus','DefenderPrefs','DefenderExclusions','Threats','DefenderEvents'); Findings = @('Defender','Detections'); Errors = 'Defender|Get-Mp' }
        @{ Name = 'Attack surface reduction'; Sections = @('AsrRules'); Findings = @('ASR'); Errors = 'ASR|Defender preferences' }
        @{ Name = 'Firewall'; Sections = @('FirewallProfiles','FirewallRuleSummary','FirewallChanges','FirewallBlocked','FirewallPermissive'); Findings = @('Firewall'); Errors = 'Firewall|EventLog: Security' }
        @{ Name = 'AppLocker and WDAC'; Sections = @('AppLockerPolicy','AppLockerEvents','DeviceGuard','CodeIntegrityEvents'); Findings = @('AppLocker','WDAC'); Errors = 'AppLocker|Device Guard|Code.?Integrity|WDAC' }
        @{ Name = 'Platform and encryption'; Sections = @('SecuritySettings','BitLocker'); Findings = @('Platform','BitLocker'); Errors = 'Platform|BitLocker|Secure Boot|TPM' }
        @{ Name = 'SmartScreen'; Sections = @('SmartScreen','SmartScreenEvents'); Findings = @('SmartScreen'); Errors = 'SmartScreen' }
        @{ Name = 'Defender for Endpoint'; Sections = @('MDE'); Findings = @('MDE'); Errors = 'MDE' }
        @{ Name = 'PowerShell hardening'; Sections = @('PsLogging'); Findings = @('PS logging'); Errors = 'PowerShell' }
        @{ Name = 'LAPS policy'; Sections = @('Laps'); Findings = @('LAPS'); Errors = 'LAPS' }
        @{ Name = 'Exploit protection'; Sections = @('ExploitProtection'); Findings = @('Exploit Protection'); Errors = 'Exploit Protection' }
        @{ Name = 'Update policy'; Sections = @('UpdateStatus','Hotfixes'); Findings = @('Updates','System'); Errors = 'Windows Update|Hotfixes|Meta/OS' }
        @{ Name = 'Persistence'; Sections = @('SuspectServices','SuspectTasks'); Findings = @('Persistence'); Errors = 'Persistence|Scheduled task' }
        @{ Name = 'Identity and logons'; Sections = @('DsRegStatus','SecureChannel','LocalAdmins','LocalUsers','Sessions','IdentityEvents','FailedLogonCount','FailedLogons','FailedLogonTop','LogonSummary'); Findings = @('Identity','Security log','Audit policy'); Errors = 'dsregcmd|Secure channel|Local admin|Local users|Sessions|Identity|logon|EventLog: Security|Event data' }
        @{ Name = 'Policy'; Sections = @('AuditPolicy','Gpo','MdmEnrollment'); Findings = @('Policy'); Errors = 'Audit policy|Group Policy|MDM' }
        @{ Name = 'Security services'; Sections = @('Services'); Findings = @('Services'); Errors = '^Services$' }
    )
}

function ConvertTo-LazySecurityRows {
    param([hashtable] $Data, [string[]] $Sections)

    foreach ($section in $Sections) {
        if (-not $Data.ContainsKey($section)) { continue }
        $index = 0
        foreach ($item in @($Data[$section] | Where-Object { $null -ne $_ })) {
            $index++
            if ($item -is [string] -or $item.GetType().IsPrimitive) {
                [pscustomobject]@{ Section = $section; Record = $index; Setting = 'Value'; Value = [string]$item }
            } else {
                foreach ($property in $item.PSObject.Properties) {
                    if ($property.Name -in @('PSComputerName','RunspaceId','PSShowComputerName')) { continue }
                    $value = $property.Value
                    if ($value -is [datetime]) { $value = $value.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss') + ' UTC' }
                    elseif ($null -ne $value -and $value -isnot [string] -and $value -is [Collections.IEnumerable]) {
                        $value = (@($value) | ForEach-Object { [string]$_ }) -join ', '
                    }
                    [pscustomobject]@{ Section = $section; Record = $index; Setting = $property.Name; Value = [string]$value }
                }
            }
        }
    }
}

function ConvertTo-LazySecurityResults {
    param(
        [Parameter(Mandatory)][string] $ComputerName,
        [Parameter(Mandatory)][hashtable] $Data,
        [object[]] $Findings = @(),
        [int] $LookbackDays = 7
    )

    $errors = @($Data.Errors | Where-Object { $null -ne $_ })
    $areas = @(Get-LazySecurityAreas)
    $missingSources = @($areas.Sections | Select-Object -Unique | Where-Object { -not $Data.ContainsKey($_) -or $null -eq $Data[$_] })
    foreach ($area in $areas) {
        $findingsForArea = @($Findings | Where-Object { $_.Area -in $area.Findings })
        $errorsForArea = @($errors | Where-Object { $_.Area -match $area.Errors -or $_.Area -like 'Registry:*' })
        $missing = @($area.Sections | Where-Object { -not $Data.ContainsKey($_) -or $null -eq $Data[$_] })
        # These are triage observations, not a compliance baseline. No finding is not proof of protection.
        $status = 'Partial'
        if (@($findingsForArea | Where-Object Severity -eq 'Critical').Count) { $status = 'Error' }
        elseif (@($findingsForArea | Where-Object Severity -eq 'Warning').Count) { $status = 'Warning' }
        $details = @(
            "Read-only security triage; event window $LookbackDays day(s), bounded per source. Review observed state; no compliance verdict. Empty event tables do not prove auditing is enabled."
            $findingsForArea | ForEach-Object { '{0}: {1}' -f $_.Severity, $_.Finding }
            $errorsForArea | ForEach-Object { 'Unavailable {0}: {1}' -f $_.Area, $_.Message }
            if ($missing.Count) { 'Missing sources: ' + ($missing -join ', ') }
        )
        $rows = @(
            foreach ($finding in $findingsForArea) {
                [pscustomobject]@{ Section = 'Findings'; Record = ''; Setting = $finding.Severity; Value = $finding.Finding }
            }
            foreach ($failure in $errorsForArea) {
                [pscustomobject]@{ Section = 'Collection errors'; Record = ''; Setting = $failure.Area; Value = $failure.Message }
            }
            ConvertTo-LazySecurityRows -Data $Data -Sections $area.Sections
        )
        [pscustomobject]@{
            Check = 'Security - ' + $area.Name; Target = $ComputerName; Status = $status
            Detail = $details -join "`n"; Data = $rows
        }
    }
    [pscustomobject]@{
        Check = 'Security - Collection coverage'; Target = $ComputerName
        Status = $(if ($errors.Count -or $missingSources.Count) { 'Partial' } else { 'OK' })
        Detail = "$($errors.Count) reported collection error(s); $($missingSources.Count) missing source(s). OK here means all expected sources returned without reported errors, not a healthy security posture. Missing, disabled or unsupported sources must be reviewed in the area tiles."
        Data = $errors
    }
}

function Get-LazyDeviceSecurityHealth {
    param(
        [Parameter(Mandatory)][string] $ComputerName,
        [ValidateRange(1, 30)][int] $LookbackDays = 7,
        [ValidateRange(1, 1200)][int] $MaxEvents = 200
    )

    if (-not (Test-LazyComputerName $ComputerName)) { throw "Invalid computer name: $ComputerName" }
    . (Join-Path $PSScriptRoot 'vendor/WindowsSecurityHealth.ps1')
    try {
        $output = @(Invoke-Command -ComputerName $ComputerName -ScriptBlock $LazySecurityCollector `
            -ArgumentList @($LookbackDays, $MaxEvents) -ErrorAction Stop)
        if ($output.Count -ne 1 -or $output[0] -isnot [hashtable] -or -not $output[0].ContainsKey('Errors')) {
            throw 'The security collector returned an invalid response.'
        }
        $data = $output[0]
        $findings = @(New-Findings $data)
        ConvertTo-LazySecurityResults -ComputerName $ComputerName -Data $data -Findings $findings -LookbackDays $LookbackDays
    } catch {
        [pscustomobject]@{
            Check = 'Security - Collection coverage'; Target = $ComputerName; Status = 'Error'
            Detail = "Security collection failed: $($_.Exception.Message)"; Data = @()
        }
    }
}
