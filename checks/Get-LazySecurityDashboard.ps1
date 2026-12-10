function Get-LazySecurityContainers {
    param([Parameter(Mandatory)][string] $SearchBase)

    Get-ADObject -SearchBase $SearchBase -SearchScope OneLevel `
        -LDAPFilter '(|(objectClass=organizationalUnit)(objectClass=container)(objectClass=builtinDomain))' `
        -ErrorAction Stop |
        Sort-Object Name |
        Select-Object Name, DistinguishedName
}

function Get-LazySecurityDevices {
    param([Parameter(Mandatory)][string] $SearchBase)

    Get-ADComputer -Filter * -SearchBase $SearchBase -SearchScope Subtree `
        -Properties DNSHostName, OperatingSystem, Enabled, LastLogonDate -ErrorAction Stop |
        Sort-Object Name |
        Select-Object Name, DNSHostName, OperatingSystem, Enabled,
            @{ Name = 'LastLogonDate'; Expression = {
                if ($_.LastLogonDate) { $_.LastLogonDate.ToUniversalTime().ToString('yyyy-MM-dd HH:mm') }
            } }, DistinguishedName
}

function Get-LazySecurityGroup {
    param([string] $Check)

    switch -Regex ($Check) {
        '(domain controller|ad replication|ad dns|sysvol|netlogon|time synchronization)' { return 'Active Directory' }
        '^(Domain Admins|Enterprise Admins|Backup Operators|Privileged|Local Administrators|Built-in Administrator|krbtgt)' { return 'Privileged access' }
        '(password|kerberos|delegation|stale|recycle)' { return 'Security posture' }
        'certificate' { return 'Certificates' }
        'gmsa' { return 'gMSA' }
        '(backup|restore)' { return 'Backups' }
        '(server operations|server security|windows update|installed update|critical windows services|event log|event forwarding|disk capacity trend)' { return 'Server operations' }
        '(sccm|configuration manager)' { return 'Configuration Manager' }
        '(disk space|last reboot|inventory|online)' { return 'Servers' }
        default { return 'Other' }
    }
}

function Get-LazySecurityTiles {
    param([object[]] $Results = @())

    $rank = @{ Error = 0; Warning = 1; Partial = 2; NotConfigured = 3; OK = 4 }
    $colors = @{ Error = '#c92a2a'; Warning = '#b7791f'; Partial = '#b7791f'; NotConfigured = '#6b7280'; OK = '#2f855a' }
    $tiles = foreach ($group in ($Results | Group-Object Check)) {
        $worst = $group.Group | Sort-Object { $rank[$_.Status] } | Select-Object -First 1
        $counts = @($group.Group | Group-Object Status | ForEach-Object { '{0} {1}' -f $_.Count, $_.Name })
        [pscustomobject]@{
            Check = $group.Name
            Status = $worst.Status
            Color = $colors[$worst.Status]
            Rank = $rank[$worst.Status]
            Summary = '{0} target result(s): {1}' -f $group.Count, ($counts -join ', ')
        }
    }
    $tiles | Sort-Object Rank, Check
}

function Test-LazySecurityDeviceOnline {
    param(
        [string[]] $ComputerName = @(),
        [ValidateRange(1, 65535)] [int] $Port = 5985,
        [ValidateRange(100, 60000)] [int] $TimeoutMs = 1500,
        [ValidateRange(1, 1024)] [int] $BatchSize = 128
    )

    $names = @($ComputerName | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    for ($offset = 0; $offset -lt $names.Count; $offset += $BatchSize) {
        $batch = @($names[$offset..([math]::Min($offset + $BatchSize, $names.Count) - 1)])
        $probes = foreach ($name in $batch) {
            $client = New-Object System.Net.Sockets.TcpClient
            [pscustomobject]@{ Name = $name; Client = $client; Task = $client.ConnectAsync($name, $Port) }
        }
        try {
            # Faulted connections surface per task below; WaitAll only bounds the batch time.
            try { [void][Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($probes.Task), $TimeoutMs) } catch { }
            foreach ($probe in $probes) {
                $online = $probe.Task.Status -eq [Threading.Tasks.TaskStatus]::RanToCompletion -and $probe.Client.Connected
                $detail = if ($online) { "TCP $Port answered." }
                    elseif ($probe.Task.IsFaulted) { $probe.Task.Exception.GetBaseException().Message }
                    else { "No answer on TCP $Port within $TimeoutMs ms." }
                [pscustomobject]@{ ComputerName = $probe.Name; Online = [bool]$online; Port = $Port; Detail = $detail }
            }
        } finally {
            foreach ($probe in $probes) { $probe.Client.Dispose() }
        }
    }
}

function Add-LazySecurityDeviceStatus {
    param([object[]] $Devices, [object[]] $Reachability, [object[]] $Results)

    foreach ($device in $Devices) {
        $name = $device.DNSHostName
        $probe = if ($name) { @($Reachability | Where-Object ComputerName -eq $name)[0] }
        $boot = if ($name) { @($Results | Where-Object { $_.Check -eq 'Last reboot' -and $_.Target -eq $name })[0] }
        $disk = if ($name) { @($Results | Where-Object { $_.Check -eq 'Disk space' -and $_.Target -eq $name })[0] }
        $updates = if ($name) { @($Results | Where-Object { $_.Check -eq 'Installed updates' -and $_.Target -eq $name })[0] }
        $latest = if ($updates) { @($updates.Data | Where-Object InstalledOn)[0] }
        [pscustomobject]@{
            Name = $device.Name
            DNSHostName = $name
            Online = $(if (-not $name) { 'No DNS name' } elseif ($probe.Online) { 'Online' } else { 'Offline - skipped' })
            Enabled = $device.Enabled
            OperatingSystem = $device.OperatingSystem
            LastBoot = $(if ($boot.Status -eq 'OK') { @($boot.Data)[0].LastBootUpTime } elseif ($boot) { $boot.Status })
            DiskSpace = $(if ($disk.Status -in @('OK', 'Warning')) {
                (@($disk.Data | ForEach-Object { '{0} {1:N0}% free ({2:N1} GB)' -f $_.DeviceID, $_.FreePercent, $_.FreeGB }) -join '; ')
            } elseif ($disk) { $disk.Status })
            LatestUpdate = $(if ($latest) { '{0} ({1})' -f $latest.HotFixID, $latest.InstalledOn } elseif ($updates) { $updates.Status })
            InstalledUpdates = $(if ($updates.Status -in @('OK', 'Warning', 'Partial')) { @($updates.Data).Count })
            LastLogonDate = $device.LastLogonDate
            DistinguishedName = $device.DistinguishedName
        }
    }
}

function Invoke-LazySecurityReport {
    param(
        [Parameter(Mandatory)][string] $SearchBase,
        [Parameter(Mandatory)][string] $ReportPath,
        [hashtable] $HealthOptions = @{},
        [string] $ReachabilityCommand = 'Test-LazySecurityDeviceOnline',
        [ValidateRange(100, 60000)] [int] $OnlineTimeoutMs = 1500
    )

    # Scope is chosen in the browser, never overridden by optional collector settings.
    foreach ($key in $HealthOptions.Keys) {
        if ($key -in @('ConfigPath', 'Servers', 'DomainControllers')) {
            throw "HealthOptions cannot override $key."
        }
    }
    $devices = @(Get-LazySecurityDevices -SearchBase $SearchBase)
    if ($devices.Count -eq 0) { throw 'No AD computer objects were found in this scope.' }
    $targets = @($devices | Where-Object { -not [string]::IsNullOrWhiteSpace($_.DNSHostName) } |
        Select-Object -ExpandProperty DNSHostName | Sort-Object -Unique)
    $missingNames = @($devices | Where-Object { [string]::IsNullOrWhiteSpace($_.DNSHostName) })
    $inventory = [pscustomobject]@{
        Check = 'AD device inventory'
        Target = $SearchBase
        Status = $(if ($missingNames.Count) { 'Partial' } else { 'OK' })
        Detail = '{0} AD devices (including disabled accounts); {1} unique DNS targets; {2} devices without DNSHostName cannot be remotely checked.' -f $devices.Count, $targets.Count, $missingNames.Count
        Data = $devices
    }
    $reachability = @(if ($targets.Count) { & $ReachabilityCommand -ComputerName $targets -TimeoutMs $OnlineTimeoutMs })
    $online = @($reachability | Where-Object Online | Select-Object -ExpandProperty ComputerName)
    $offline = @($reachability | Where-Object { -not $_.Online })
    $onlineResult = [pscustomobject]@{
        Check = 'Device online check'
        Target = $SearchBase
        Status = $(if ($targets.Count -eq 0) { 'NotConfigured' } elseif ($offline.Count) { 'Warning' } else { 'OK' })
        Detail = '{0} of {1} DNS devices answered on WinRM TCP 5985 within {2} ms; {3} offline or unreachable devices were skipped.' -f $online.Count, $targets.Count, $OnlineTimeoutMs, $offline.Count
        Data = $reachability
    }
    $parameters = @{}
    foreach ($key in $HealthOptions.Keys) { $parameters[$key] = $HealthOptions[$key] }
    $parameters.Servers = [string[]]$online
    $results = @($inventory, $onlineResult) + @(& $ReportPath @parameters)
    [pscustomobject]@{
        Devices = @(Add-LazySecurityDeviceStatus -Devices $devices -Reachability $reachability -Results $results)
        Results = $results
        SearchBase = $SearchBase
    }
}
