$ErrorActionPreference = 'Stop'

& {
    . (Join-Path $PSScriptRoot '../checks/Get-LazySecurityDashboard.ps1')
    . (Join-Path $PSScriptRoot '../checks/vendor/WindowsSecurityHealth.ps1')

    $snapshot = @{ Errors = @() }
    foreach ($section in (Get-LazySecurityAreas).Sections) { $snapshot[$section] = @() }
    $snapshot.Meta = [pscustomobject]@{ PartOfDomain = $true; DomainRole = 1; UptimeDays = 1 }
    $snapshot.DefenderStatus = [pscustomobject]@{
        AMRunningMode = 'Normal'; AntivirusEnabled = $true; RealTimeProtectionEnabled = $false
        IsTamperProtected = $true; AntivirusSignatureAge = 1; QuickScanAge = 1
    }
    $snapshot.AsrRules = @([pscustomobject]@{ Name = 'Block Office child processes'; Mode = 'Block' })
    $snapshot.FirewallProfiles = @([pscustomobject]@{ Profile = 'Domain'; Enabled = 'True'; DefaultInboundAction = 'Block' })
    $snapshot.BitLocker = @([pscustomobject]@{ MountPoint = 'C:'; VolumeType = 'OperatingSystem'; ProtectionStatus = 'Off' })
    $snapshot.SmartScreen = [pscustomobject]@{ AppReputationLogEnabled = $false; AppReputationLog = 'SmartScreen/Debug' }
    $snapshot.SuspectTasks = @([pscustomobject]@{ Task = 'Example'; Concern = 'Runs from a user-writable location' })
    $snapshot.PsLogging = [pscustomobject]@{ ScriptBlockLogging = 'Enabled'; ModuleLogging = 'Enabled'; Transcription = 'Enabled' }
    $snapshot.Laps = [pscustomobject]@{ Configured = $false }
    $snapshot.SecureChannel = [pscustomobject]@{ Checked = $true; Healthy = $false }
    $snapshot.Services = @([pscustomobject]@{ Name = 'EventLog'; DisplayName = 'Windows Event Log'; State = 'Stopped' })
    $snapshot.UpdateStatus = [pscustomobject]@{ RebootPending = $true; RebootPendingFrom = 'Windows Update' }

    $findings = @(New-Findings $snapshot)
    $results = @(ConvertTo-LazySecurityResults -ComputerName 'pc01' -Data $snapshot -Findings $findings)
    $byCheck = @{}; foreach ($result in $results) { $byCheck[$result.Check] = $result }
    foreach ($expectation in @(
        @{ Name = 'Defender'; Status = 'Error'; Text = 'Real-time protection is OFF' },
        @{ Name = 'Platform and encryption'; Status = 'Warning'; Text = 'BitLocker protection is Off' },
        @{ Name = 'Persistence'; Status = 'Warning'; Text = 'scheduled task' },
        @{ Name = 'Identity and logons'; Status = 'Error'; Text = 'secure channel is BROKEN' },
        @{ Name = 'Security services'; Status = 'Error'; Text = 'Stopped' },
        @{ Name = 'Update policy'; Status = 'Warning'; Text = 'reboot is pending' },
        @{ Name = 'SmartScreen'; Status = 'Partial'; Text = 'NOT being recorded' },
        @{ Name = 'LAPS policy'; Status = 'Warning'; Text = 'No LAPS policy' }
    )) {
        $result = $byCheck['Security - ' + $expectation.Name]
        if ($result.Status -ne $expectation.Status -or $result.Detail -notmatch $expectation.Text) {
            throw "$($expectation.Name) did not retain the upstream finding and severity: $($result | ConvertTo-Json -Compress -Depth 4)"
        }
        if ($result.Target -ne 'pc01' -or -not @($result.Data | Where-Object Section -eq 'Findings').Count) {
            throw 'Every finding must retain its target and be available in the tile data table.'
        }
    }
    if ($byCheck['Security - Attack surface reduction'].Status -ne 'Partial' -or
        $byCheck['Security - Attack surface reduction'].Detail -notmatch 'no compliance verdict') {
        throw 'A source without findings must remain a reviewable observation, not a blanket healthy verdict.'
    }
    if ($byCheck['Security - Collection coverage'].Status -ne 'OK') { throw 'Empty but returned arrays are valid source responses.' }

    $snapshot.Meta.DomainRole = 5
    $dcFindings = @(New-Findings $snapshot)
    if (@($dcFindings | Where-Object Area -eq 'LAPS').Count) { throw 'Domain controllers must not get a local-account LAPS warning.' }
    $snapshot.Meta.DomainRole = 1

    $noAsr = $snapshot.Clone(); $noAsr.Remove('AsrRules')
    if (@(New-Findings $noAsr | Where-Object Area -eq 'ASR').Count) {
        throw 'Missing ASR data must not be diagnosed as unconfigured rules.'
    }
    $incomplete = $snapshot.Clone()
    $incomplete.Remove('DeviceGuard')
    $incomplete.Errors = @(
        [pscustomobject]@{ Area = 'Device Guard / WDAC state'; Message = 'Access denied' }
        [pscustomobject]@{ Area = 'EventLog: Microsoft-Windows-AppLocker/EXE and DLL'; Message = 'Channel disabled' }
    )
    $partial = @(ConvertTo-LazySecurityResults -ComputerName 'srv01' -Data $incomplete -Findings @())
    $appControl = $partial | Where-Object Check -eq 'Security - AppLocker and WDAC'
    if ($appControl.Status -ne 'Partial' -or $appControl.Detail -notmatch 'Access denied' -or
        $appControl.Detail -notmatch 'Missing sources: DeviceGuard' -or $appControl.Detail -notmatch 'Channel disabled') {
        throw 'Missing and denied sources must remain explicit rather than becoming healthy empty results.'
    }
    if (($partial | Where-Object Check -eq 'Security - Collection coverage').Status -ne 'Partial') { throw 'Incomplete collection must not be OK.' }

    $mixed = @(ConvertTo-LazySecurityResults -ComputerName 'srv01' -Data $incomplete -Findings @(
        [pscustomobject]@{ Area = 'WDAC'; Severity = 'Critical'; Finding = 'Critical marker' }
    ))
    if (($mixed | Where-Object Check -eq 'Security - AppLocker and WDAC').Status -ne 'Error') {
        throw 'An unavailable source must not hide a known critical finding.'
    }
    $unreported = $snapshot.Clone(); $unreported.Remove('MDE')
    $coverage = ConvertTo-LazySecurityResults -ComputerName 'srv01' -Data $unreported | Where-Object Check -eq 'Security - Collection coverage'
    if ($coverage.Status -ne 'Partial' -or $coverage.Detail -notmatch '1 missing source') { throw 'Missing data without a collector error must also mark coverage incomplete.' }

    $rows = @(ConvertTo-LazySecurityRows -Data @{
        Items = @([pscustomobject]@{ Name = 'First'; Tags = @('Block','Audit'); When = [datetime]'2026-03-01T10:00:00Z' })
        Count = 2
    } -Sections @('Items','Count'))
    if (($rows | Where-Object Setting -eq 'Tags').Value -ne 'Block, Audit' -or
        ($rows | Where-Object Setting -eq 'When').Value -ne '2026-03-01 10:00:00 UTC' -or
        ($rows | Where-Object Section -eq 'Count').Value -ne '2') { throw 'Security observations must convert to useful table rows.' }

    $script:response = $snapshot
    $script:invokeCount = 0
    function Invoke-Command {
        param($ComputerName, $ScriptBlock, $ArgumentList, $ErrorAction)
        $script:invokeCount++
        if ($ComputerName -ne 'srv01' -or $ArgumentList[0] -ne 3 -or $ArgumentList[1] -ne 25 -or
            $ScriptBlock.ToString() -notmatch 'function Add-CollectorError' -or $ErrorAction -ne 'Stop') {
            throw 'The pinned collector must run remotely with the selected event limits.'
        }
        if ($script:response -is [string]) { throw $script:response }
        $script:response
    }
    $remoteResults = @(Get-LazyDeviceSecurityHealth -ComputerName 'srv01' -LookbackDays 3 -MaxEvents 25)
    if ($script:invokeCount -ne 1 -or $remoteResults.Count -ne $results.Count -or
        ($remoteResults | Where-Object Check -eq 'Security - Defender').Status -ne 'Error') { throw 'Remote observations were not mapped into health results.' }
    $script:response = 'WinRM access denied'
    $failure = @(Get-LazyDeviceSecurityHealth -ComputerName 'srv01' -LookbackDays 3 -MaxEvents 25)
    if ($failure.Count -ne 1 -or $failure[0].Status -ne 'Error' -or $failure[0].Detail -notmatch 'WinRM access denied') {
        throw 'A failed remote call must be a visible error, not empty output.'
    }
    $script:response = [pscustomobject]@{ Unrelated = 'data' }
    $invalid = @(Get-LazyDeviceSecurityHealth -ComputerName 'srv01' -LookbackDays 3 -MaxEvents 25)
    if ($invalid[0].Status -ne 'Error' -or $invalid[0].Detail -notmatch 'invalid response') { throw 'Malformed remote responses must fail explicitly.' }
    $script:invokeCount = 0
    $rejected = $false
    try { Get-LazyDeviceSecurityHealth -ComputerName 'srv01;calc' | Out-Null } catch { $rejected = $true }
    if (-not $rejected -or $script:invokeCount) { throw 'Invalid names must be rejected before remote collection.' }

    $source = Join-Path $PSScriptRoot '../checks/vendor/WindowsSecurityHealth.ps1'
    $parseErrors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($source, [ref]$null, [ref]$parseErrors)
    if ($parseErrors.Count) { throw ($parseErrors | Out-String) }
    $mutations = @($ast.FindAll({
        param($node)
        $node -is [Management.Automation.Language.CommandAst] -and
        $node.GetCommandName() -match '^(Set|Remove|Enable|Disable|Start|Stop|Restart|Repair|Clear|Register|Unregister|Install|Uninstall|Invoke-WebRequest|Invoke-RestMethod)-'
    }, $true))
    if ($mutations.Count) { throw 'The bundled security checks must remain read-only and offline.' }

    # Exercise the actual event-reader helper, not a duplicate implementation.
    $eventHelper = $LazySecurityCollector.Ast.Find({
        param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Get-EventsSafe'
    }, $true)
    . ([scriptblock]::Create($eventHelper.Extent.Text))
    $script:eventCalls = 0
    $script:channelEnabled = $false
    $script:eventFailures = @()
    $since = (Get-Date).AddDays(-7)
    function Add-CollectorError { param($Area, $Message) $script:eventFailures += [pscustomobject]@{ Area = $Area; Message = $Message } }
    function Get-WinEvent {
        param($ListLog, $FilterHashtable, $MaxEvents, $ErrorAction)
        if ($ListLog) { return [pscustomobject]@{ IsEnabled = $script:channelEnabled } }
        $script:eventCalls++
        if ($script:eventMode -eq 'NoEvents') {
            Write-Error -Message 'Keine passenden Ereignisse gefunden' -ErrorId 'NoMatchingEventsFound'
        }
        if ($script:eventMode -eq 'Denied') {
            Write-Error -Message 'Access denied; No events were found is not the error code' -ErrorId 'AccessDenied'
        }
        [pscustomobject]@{ Id = 1 }
    }
    $events = @(Get-EventsSafe -LogName 'Security')
    if ($events.Count -or $script:eventCalls -or $script:eventFailures[0].Message -notmatch 'disabled') {
        throw 'Disabled event channels must report a coverage gap without querying or enabling them.'
    }
    $script:channelEnabled = $true
    $events = @(Get-EventsSafe -LogName 'Security')
    if ($events.Count -ne 1 -or $script:eventCalls -ne 1) { throw 'Enabled event channels must still be queried.' }
    $script:eventFailures = @()
    $script:eventMode = 'NoEvents'
    $events = @(Get-EventsSafe -LogName 'Security')
    if ($events.Count -or $script:eventFailures.Count) { throw 'NoMatchingEventsFound is an empty result regardless of message language.' }
    $script:eventMode = 'Denied'
    $events = @(Get-EventsSafe -LogName 'Security')
    if ($events.Count -or $script:eventFailures.Count -ne 1 -or $script:eventFailures[0].Message -notmatch 'Access denied') {
        throw 'A read error must not be hidden just because its message mentions no events.'
    }

    $asrProbe = $LazySecurityCollector.Ast.Find({
        param($node)
        $node -is [Management.Automation.Language.TryStatementAst] -and $node.Body.Extent.Text.Contains('$asrNames =')
    }, $true)
    $data = @{}
    $pref = $null
    $script:eventFailures = @()
    . ([scriptblock]::Create($asrProbe.Extent.Text))
    if ($data.ContainsKey('AsrRules') -or $script:eventFailures[0].Area -ne 'ASR rules') {
        throw 'A failed Defender preference query must not synthesize an empty ASR configuration.'
    }
    $pref = [pscustomobject]@{ AttackSurfaceReductionRules_Ids = @() }
    . ([scriptblock]::Create($asrProbe.Extent.Text))
    if (-not $data.ContainsKey('AsrRules') -or @($data.AsrRules).Count) { throw 'A genuinely empty ASR configuration must still be recorded.' }

    'LazySecurityAdminTool device security tests passed.'
}
