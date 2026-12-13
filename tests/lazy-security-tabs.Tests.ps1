$ErrorActionPreference = 'Stop'

& {
    $checks = Join-Path $PSScriptRoot '../checks'
    . (Join-Path $checks 'Format-HealthDate.ps1')
    . (Join-Path $checks 'Get-InstalledUpdateHealth.ps1')
    . (Join-Path $checks 'Get-LazySecurityDashboard.ps1')

    # Domain controller tiles: one per DC, worst status, host/share targets, domain-wide remainder.
    $dcs = @(
        [pscustomobject]@{ HostName = 'dc1.example.com'; Site = 'HQ'; IsGlobalCatalog = $true; IsReadOnly = $false; OperationMasterRoles = 'PDCEmulator' },
        [pscustomobject]@{ HostName = 'dc2.example.com'; Site = 'Branch'; IsGlobalCatalog = $false; IsReadOnly = $true; OperationMasterRoles = '' },
        [pscustomobject]@{ HostName = 'dc3.example.com'; Site = 'HQ'; IsGlobalCatalog = $true; IsReadOnly = $false; OperationMasterRoles = '' }
    )
    $dcResults = @(
        [pscustomobject]@{ Check = 'Domain controller availability'; Target = 'dc1.example.com'; Status = 'OK' },
        [pscustomobject]@{ Check = 'SYSVOL share'; Target = 'DC1.example.com/SYSVOL'; Status = 'Warning' },
        [pscustomobject]@{ Check = 'Domain controller availability'; Target = 'dc2.example.com'; Status = 'Error' },
        [pscustomobject]@{ Check = 'Replication'; Target = 'dc2.example.com'; Status = 'OK' },
        [pscustomobject]@{ Check = 'DNS SRV records'; Target = 'example.com'; Status = 'Partial' },
        [pscustomobject]@{ Check = 'Inventory'; Target = 'dc10.example.com'; Status = 'OK' }
    )
    $tiles = @(Get-LazyDomainControllerTiles -DomainControllers $dcs -Results $dcResults)
    if ($tiles.Count -ne 4) { throw "Expected one tile per DC plus domain-wide, got $($tiles.Count)." }
    if ($tiles[0].Status -ne 'Warning' -or $tiles[0].Summary -notmatch 'HQ \| GC \| PDCEmulator' -or $tiles[0].Summary -notmatch '2 result') { throw 'DC1 tile must include host/share results and role summary.' }
    if ($tiles[1].Status -ne 'Error' -or $tiles[1].Color -ne '#c92a2a' -or $tiles[1].Summary -notmatch 'RODC') { throw 'DC2 tile must show the worst status.' }
    if ($tiles[2].Status -ne 'NotConfigured' -or $tiles[2].Summary -notmatch '0 result') { throw 'A DC without results must still get a tile.' }
    if ($tiles[3].Key -ne '*domain' -or $tiles[3].Status -ne 'Partial' -or $tiles[3].Summary -notmatch '^2 result') { throw 'Unmatched results must go to the domain-wide tile (dc10 must not match dc1).' }
    if (@(Get-LazyDomainControllerTiles -DomainControllers $dcs[0] -Results $dcResults[0]).Count -ne 1) { throw 'No domain-wide tile without leftover results.' }

    # Domain controller report: per-DC tasks through the shared health task queue.
    $fakeChecks = Join-Path ([IO.Path]::GetTempPath()) ('lazy-dc-' + [guid]::NewGuid())
    New-Item -ItemType Directory -Path $fakeChecks | Out-Null
    try {
        foreach ($file in @('Write-HealthLog.ps1', 'Format-HealthDate.ps1', 'Invoke-HealthTask.ps1')) { Copy-Item (Join-Path $checks $file) $fakeChecks }
        Set-Content -Path (Join-Path $fakeChecks 'Get-DirectoryHealth.ps1') -Value @'
function Get-DirectoryHealth {
    param($domain, [string[]] $DomainControllers, [int] $ReplicationMaxAgeHours, [int] $TimeOffsetMinutes, [datetime] $now)
    Add-Result 'Domain controller availability' $DomainControllers[0] 'OK' "$($domain.DNSRoot) $ReplicationMaxAgeHours"
}
'@
        function Get-ADDomain { param($ErrorAction) [pscustomobject]@{ DNSRoot = 'example.com'; DistinguishedName = 'DC=example,DC=com' } }
        function Get-ADDomainController {
            param($Filter, $Server, $ErrorAction)
            if ($Filter -ne '*' -or $Server -ne 'example.com') { throw 'All DCs in the current domain must be requested.' }
            [pscustomobject]@{ HostName = 'dc2.example.com'; Name = 'DC2'; Site = 'B'; OperationMasterRoles = @('PDCEmulator', 'RIDMaster') }
            [pscustomobject]@{ HostName = 'dc1.example.com'; Name = 'DC1'; Site = 'A'; OperationMasterRoles = @() }
        }
        $report = Invoke-LazyDomainControllerReport -ChecksPath $fakeChecks -ReplicationMaxAgeHours 12 6>$null
        if ($report.Domain -ne 'example.com' -or @($report.DomainControllers)[0].HostName -ne 'dc1.example.com' -or @($report.DomainControllers)[1].OperationMasterRoles -ne 'PDCEmulator, RIDMaster') { throw 'DC inventory must be sorted with readable roles.' }
        if (@($report.Results).Count -ne 2 -or @($report.Results | Where-Object Detail -eq 'example.com 12').Count -ne 2) { throw 'Each DC must be checked once with the domain and options.' }
    } finally { Remove-Item -LiteralPath $fakeChecks -Recurse -Force }

    # Names and log folders.
    foreach ($bad in @('', 'a b', '..\x', 'srv\c$', '-srv', "srv`n")) { if (Test-LazyComputerName $bad) { throw "'$bad' must be rejected." } }
    foreach ($good in @('pc01', 'PC-01.corp.example.com')) { if (-not (Test-LazyComputerName $good)) { throw "'$good' must be accepted." } }
    if ((Get-LazyDeviceLogFolder -ComputerName 'pc01' -Kind CM) -ne '\\pc01\C$\Windows\CCM\Logs') { throw 'CM log folder is wrong.' }
    if ((Get-LazyDeviceLogFolder -ComputerName 'pc01' -Kind Software) -ne '\\pc01\C$\Windows\Logs\Software') { throw 'Software log folder is wrong.' }
    if ((Get-LazyDeviceLogFolder -ComputerName 'pc01' -Kind Windows) -ne '\\pc01\C$\Windows\Logs') { throw 'Windows log folder is wrong.' }
    $rejected = $false
    try { Get-LazyDeviceLogFolder -ComputerName 'pc01\c$\x' -Kind CM | Out-Null } catch { $rejected = $true }
    if (-not $rejected) { throw 'Log folder must reject path injection.' }

    # CMTrace and plain text log parsing.
    $cm = "<![LOG[Download started]LOG]!><time=`"08:15:30.123-60`" date=`"03-04-2026`" component=`"DataTransferService`" context=`"`" type=`"1`" thread=`"42`" file=`"dts.cpp:1`">`r`n" +
        "<![LOG[Multi`nline failure]LOG]!><time=`"08:16:00.000+000`" date=`"03-04-2026`" component=`"CAS`" context=`"`" type=`"3`" thread=`"7`" file=`"`">`r`n" +
        "<![LOG[Retrying]LOG]!><time=`"08:17:00.000+000`" date=`"03-04-2026`" component=`"CAS`" context=`"`" type=`"2`" thread=`"7`" file=`"`">"
    $entries = @(ConvertFrom-LazyLogText -Text $cm)
    if ($entries.Count -ne 3 -or $entries[0].Time -ne '2026-03-04 08:15:30' -or $entries[0].Component -ne 'DataTransferService' -or $entries[0].Thread -ne '42' -or $entries[0].Type -ne 'Info') { throw 'CMTrace entry was not parsed.' }
    if ($entries[1].Type -ne 'Error' -or $entries[1].Message -ne "Multi`nline failure" -or $entries[2].Type -ne 'Warning') { throw 'CMTrace types or multiline messages were not parsed.' }
    if (@(ConvertFrom-LazyLogText -Text $cm -MaxEntries 1)[0].Message -ne 'Retrying') { throw 'MaxEntries must keep the newest entries.' }
    $plain = @(ConvertFrom-LazyLogText -Text "[2026-03-04 10:00:00] Install started`r`n`r`n2026-03-04 10:01:00 Error: install failed`nWARNING: disk low")
    if ($plain.Count -ne 3 -or $plain[0].Time -ne '2026-03-04 10:00:00' -or $plain[0].Type -ne 'Info' -or $plain[1].Type -ne 'Error' -or $plain[2].Type -ne 'Warning' -or $plain[2].Message -ne '[4] WARNING: disk low') { throw 'Plain text log lines were not parsed.' }

    # Log files are read while another process keeps them open for writing; large files are tailed.
    $logFolder = Join-Path ([IO.Path]::GetTempPath()) ('lazy-log-' + [guid]::NewGuid())
    New-Item -ItemType Directory -Path $logFolder | Out-Null
    try {
        $logPath = Join-Path $logFolder 'app.log'
        $writer = New-Object IO.FileStream($logPath, [IO.FileMode]::Create, [IO.FileAccess]::Write, [IO.FileShare]::ReadWrite)
        try {
            $bytes = [Text.Encoding]::UTF8.GetBytes(((1..400 | ForEach-Object { "line $_ info" }) -join "`n") + "`nline final error")
            $writer.Write($bytes, 0, $bytes.Length)
            $writer.Flush()
            $log = Read-LazyLogFile -Path $logPath -MaxBytes 1KB
            if (-not $log.Truncated -or $log.Entries[-1].Type -ne 'Error' -or @($log.Entries).Count -ge 400) { throw 'Large open logs must be tailed without locking.' }
            if ((Read-LazyLogFile -Path $logPath).Truncated -or @((Read-LazyLogFile -Path $logPath).Entries).Count -ne 401) { throw 'Small logs must be read completely.' }
        } finally { $writer.Dispose() }
        Set-Content -Path (Join-Path $logFolder 'old.lo_') -Value 'x'
        Set-Content -Path (Join-Path $logFolder 'skip.exe') -Value 'x'
        (Get-Item (Join-Path $logFolder 'old.lo_')).LastWriteTime = (Get-Date).AddDays(-1)
        $files = @(Get-LazyLogFiles -Path $logFolder)
        if ($files.Count -ne 2 -or $files[0].Name -ne 'app.log' -or $files[1].Name -ne 'old.lo_' -or $files[0].SizeKB -lt 1) { throw 'Log files must be filtered and sorted newest first.' }
        $nested = Join-Path $logFolder 'nested'
        New-Item -ItemType Directory -Path $nested | Out-Null
        Set-Content -Path (Join-Path $nested 'nested.log') -Value 'x'
        if (@(Get-LazyLogFiles -Path $logFolder).Count -ne 2 -or @(Get-LazyLogFiles -Path $logFolder -Recurse).Count -ne 3) { throw 'Only recursive log listings should include nested files.' }
        $missing = $false
        try { Get-LazyLogFiles -Path (Join-Path $logFolder 'none') | Out-Null } catch { $missing = $_.Exception.Message -match 'not found' }
        if (-not $missing) { throw 'Missing log folders must report a clear error.' }
    } finally { Remove-Item -LiteralPath $logFolder -Recurse -Force }

    # Tables for auto-generated DataGrid columns.
    $table = ConvertTo-LazyDataTable -InputObject @([pscustomobject]@{ Name = 'A'; Tags = @('x', 'y') }, [pscustomobject]@{ Name = 'B'; Extra = $null }, 'text', $null)
    if ($table -isnot [Data.DataTable] -or $table.Columns.Count -ne 4 -or $table.Rows.Count -ne 3 -or $table.Rows[0]['Tags'] -ne 'x, y' -or $table.Rows[2]['Value'] -ne 'text') { throw 'Data table conversion is wrong.' }
    if ((ConvertTo-LazyDataTable).Rows.Count -ne 0) { throw 'Empty data must give an empty table.' }

    # Single device status.
    $now = [datetime]'2026-03-10T12:00:00Z'
    function Test-SingleOffline { param([string[]] $ComputerName, [int] $TimeoutMs) [pscustomobject]@{ ComputerName = $ComputerName[0]; Online = $false; Detail = 'timeout' } }
    function Test-SingleOnline { param([string[]] $ComputerName, [int] $TimeoutMs) [pscustomobject]@{ ComputerName = $ComputerName[0]; Online = $true; Detail = 'open' } }
    function Get-CimInstance {
        param($ComputerName, $ClassName, $ErrorAction)
        $script:cimCalls++
        if ($script:cimFails -contains $ClassName) { throw "$ClassName denied" }
        switch ($ClassName) {
            'Win32_OperatingSystem' { [pscustomobject]@{ Caption = 'Microsoft Windows 11 Enterprise'; Version = '10.0.26100'; BuildNumber = '26100'; OSArchitecture = '64-bit'; InstallDate = [datetime]'2025-01-01T00:00:00Z'; LastBootUpTime = $script:boot } }
            'Win32_ComputerSystem' { [pscustomobject]@{ Manufacturer = 'Contoso'; Model = 'Book 5'; TotalPhysicalMemory = 16GB; Domain = 'example.com' } }
            'Win32_BIOS' { [pscustomobject]@{ SerialNumber = 'SN1'; SMBIOSBIOSVersion = '1.2' } }
            'Win32_QuickFixEngineering' { $script:hotfixes }
        }
    }
    function Invoke-Command {
        param($ComputerName, $ErrorAction, $ScriptBlock)
        if ($ScriptBlock.ToString() -match 'function Add-CollectorError') {
            $script:securityCalls++
            return @{ Errors = @(); AsrRules = @() }
        }
        if ($script:remote -is [string]) { throw $script:remote }
        $script:remote
    }

    $script:cimCalls = 0
    $script:securityCalls = 0
    $offline = @(Get-LazySingleDeviceStatus -ComputerName 'pc01' -ReachabilityCommand 'Test-SingleOffline' -Now $now)
    if ($offline.Count -ne 1 -or $offline[0].Status -ne 'Error' -or $offline[0].Detail -notmatch 'skipped' -or $script:cimCalls -or $script:securityCalls) { throw 'Offline devices must skip all checks, including security collection.' }
    foreach ($limit in @(0, 65)) {
        $rejectedLimit = $false
        try { Get-LazySingleDeviceStatus -ComputerName 'pc01' -ReachabilityCommand 'Test-SingleOffline' -ThrottleLimit $limit | Out-Null } catch { $rejectedLimit = $true }
        if (-not $rejectedLimit) { throw "Throttle limit $limit must be rejected." }
    }
    $rejected = $false
    try { Get-LazySingleDeviceStatus -ComputerName 'pc01;calc' -ReachabilityCommand 'Test-SingleOnline' | Out-Null } catch { $rejected = $true }
    if (-not $rejected) { throw 'Invalid names must be rejected.' }

    $script:cimFails = @()
    $script:boot = [datetime]'2026-03-08T12:00:00Z'
    $script:hotfixes = @(
        [pscustomobject]@{ HotFixID = 'KB1'; Description = 'Update'; InstalledOn = [datetime]'2026-01-01' },
        [pscustomobject]@{ HotFixID = 'KB2'; Description = 'Security Update'; InstalledOn = [datetime]'2026-03-01' }
    )
    $script:remote = [pscustomobject]@{
        UBR = 3194; DisplayVersion = '24H2'; RebootReasons = @(); Pending = @()
        Apps = @([pscustomobject]@{ Name = 'Zeta'; Version = '1'; Publisher = 'Z'; InstallDate = '20260101'; Architecture = 'x64' }, [pscustomobject]@{ Name = 'Alpha'; Version = '2'; Publisher = 'A'; InstallDate = $null; Architecture = 'x86'; ProductCode = '{12345678-1234-1234-1234-123456789012}' })
    }
    $ok = @(Get-LazySingleDeviceStatus -ComputerName 'pc01' -ReachabilityCommand 'Test-SingleOnline' -Now $now)
    if ($script:securityCalls -ne 1 -or @($ok | Where-Object Check -eq 'Security - Attack surface reduction').Count -ne 1) {
        throw 'An online single-target scan must include exactly one upstream security collection.'
    }
    $firstChecks = @($ok | Select-Object -First 6 -ExpandProperty Check) -join ','
    if ($firstChecks -ne 'Device online check,OS version,Device model,Reboot time,Windows update,Installed applications' -or $ok[6].Check -notlike 'Security - *') { throw 'Single-device result order changed.' }
    $byCheck = @{}; foreach ($row in $ok) { $byCheck[$row.Check] = $row }
    foreach ($check in @('Device online check', 'OS version', 'Device model', 'Reboot time', 'Windows update', 'Installed applications')) {
        if (-not $byCheck.ContainsKey($check)) { throw "Missing check $check." }
        if ($byCheck[$check].Status -ne 'OK' -or $byCheck[$check].Target -ne 'pc01') { throw "$check must be OK: $($byCheck[$check].Detail)" }
    }
    if ($byCheck['OS version'].Detail -ne 'Microsoft Windows 11 Enterprise 24H2 (build 26100.3194)') { throw "OS version detail is wrong: $($byCheck['OS version'].Detail)" }
    if ($byCheck['Device model'].Detail -ne 'Contoso Book 5' -or $byCheck['Device model'].Data[0].SerialNumber -ne 'SN1' -or $byCheck['Device model'].Data[0].MemoryGB -ne 16) { throw 'Device model is wrong.' }
    if ($byCheck['Reboot time'].Detail -notmatch 'Last boot 2026-03-08 12:00 UTC; uptime 2 days' -or $byCheck['Reboot time'].Data[0].PendingReboot) { throw "Reboot time detail is wrong: $($byCheck['Reboot time'].Detail)" }
    if ($byCheck['Windows update'].Detail -notmatch '0 pending update' -or $byCheck['Windows update'].Detail -notmatch 'latest installed KB2' -or $byCheck['Windows update'].Data[0].KB -ne 'KB2') { throw "Windows update detail is wrong: $($byCheck['Windows update'].Detail)" }
    if ($byCheck['Installed applications'].Data[0].Name -ne 'Alpha' -or $byCheck['Installed applications'].Detail -notmatch '^2 ') { throw 'Applications must be sorted and counted.' }
    if ($byCheck['Installed applications'].Data[0].ProductCode -ne '{12345678-1234-1234-1234-123456789012}') { throw 'MSI identity must survive inventory sorting.' }

    $script:boot = [datetime]'2026-01-01T00:00:00Z'
    $script:hotfixes = @([pscustomobject]@{ HotFixID = 'KB1'; Description = 'Update'; InstalledOn = [datetime]'2026-01-01' })
    $script:remote.RebootReasons = @('Windows Update')
    $script:remote.Pending = @([pscustomobject]@{ Title = 'Cumulative update'; KB = '5000001'; Downloaded = $true })
    $warn = @(Get-LazySingleDeviceStatus -ComputerName 'pc01' -ReachabilityCommand 'Test-SingleOnline' -Now $now)
    $reboot = $warn | Where-Object Check -eq 'Reboot time'
    $update = $warn | Where-Object Check -eq 'Windows update'
    if ($reboot.Status -ne 'Warning' -or $reboot.Detail -notmatch 'pending reboot: Windows Update') { throw 'Pending reboot and old boot must warn.' }
    if ($update.Status -ne 'Warning' -or $update.Detail -notmatch '1 pending update' -or $update.Data[0].State -ne 'Pending (downloaded)') { throw 'Pending updates must warn and be listed first.' }

    $script:remote = [pscustomobject]@{ UBR = 1; DisplayVersion = '24H2'; RebootReasons = $null; PendingError = 'Access denied'; Apps = @() }
    $script:hotfixes = @([pscustomobject]@{ HotFixID = 'KB2'; Description = 'Update'; InstalledOn = [datetime]'2026-03-01' })
    $partial = @(Get-LazySingleDeviceStatus -ComputerName 'pc01' -ReachabilityCommand 'Test-SingleOnline' -Now $now) | Where-Object Check -eq 'Windows update'
    if ($partial.Status -ne 'Partial' -or $partial.Detail -notmatch 'pending updates unknown: Access denied' -or @($partial.Data).Count -ne 1) { throw "A failed pending-update search must be Partial: $($partial.Detail)" }

    $script:remote = 'WinRM denied'
    $script:cimFails = @('Win32_QuickFixEngineering')
    $script:boot = [datetime]'2026-03-08T12:00:00Z'
    $failed = @(Get-LazySingleDeviceStatus -ComputerName 'pc01' -ReachabilityCommand 'Test-SingleOnline' -Now $now)
    $statuses = @{}; foreach ($row in $failed) { $statuses[$row.Check] = $row.Status }
    if ($statuses['Windows update'] -ne 'Error' -or $statuses['Installed applications'] -ne 'Error' -or $statuses['Reboot time'] -ne 'Partial' -or $statuses['OS version'] -ne 'OK') { throw "Remote failures must be reported per check: $($statuses | ConvertTo-Json -Compress)" }
    $script:cimFails = @('Win32_OperatingSystem')
    $noCim = @(Get-LazySingleDeviceStatus -ComputerName 'pc01' -ReachabilityCommand 'Test-SingleOnline' -Now $now)
    if (($noCim | Where-Object Check -eq 'OS version').Status -ne 'Error' -or ($noCim | Where-Object Check -eq 'Reboot time').Detail -notmatch 'denied') { throw 'CIM failures must be reported.' }

    # Pool workers overlap, remain bounded, and isolate failures.
    $state = @{ Sync = New-Object object; Gate = New-Object System.Threading.ManualResetEvent($false); Active = 0; Peak = 0 }
    try {
        $work = {
            param($State, $Value)
            [System.Threading.Monitor]::Enter($State.Sync)
            try {
                $State.Active++
                if ($State.Active -gt $State.Peak) { $State.Peak = $State.Active }
                if ($State.Active -ge 2) { [void]$State.Gate.Set() }
            } finally { [System.Threading.Monitor]::Exit($State.Sync) }
            try {
                if (-not $State.Gate.WaitOne(15000)) { throw 'Checks did not overlap.' }
                Start-Sleep -Milliseconds 100
                if ($Value -eq 2) { throw 'Expected check failure.' }
                $Value
            } finally {
                [System.Threading.Monitor]::Enter($State.Sync)
                try { $State.Active-- } finally { [System.Threading.Monitor]::Exit($State.Sync) }
            }
        }
        $checks = @(1..4 | ForEach-Object { [pscustomobject]@{ Name = "check$_"; Script = $work; Arguments = @($state, $_) } })
        $parallel = Invoke-LazySingleDeviceChecks -Checks $checks -ThrottleLimit 2
        if ($state.Peak -ne 2 -or $state.Active -ne 0) { throw "Expected peak concurrency 2, got $($state.Peak)." }
        if ($parallel.check1.Data[0] -ne 1 -or $parallel.check4.Data[0] -ne 4 -or $parallel.check2.Error -ne 'Expected check failure.') { throw 'Parallel results or isolated failure are wrong.' }
        $state.Peak = 0
        $serialPool = Invoke-LazySingleDeviceChecks -Checks $checks -ThrottleLimit 1
        if ($state.Peak -ne 1 -or $state.Active -ne 0 -or $serialPool.check4.Data[0] -ne 4) { throw 'A throttle limit of 1 must run one check at a time.' }
    } finally { $state.Gate.Dispose() }

    'LazySecurityAdminTool tab tests passed.'
}
