. (Join-Path $PSScriptRoot 'Get-DeviceSecurityHealth.ps1')

function New-LazySecuritySettings {
    @{
        Version = 1
        ServerOU = ''
        ClientOU = ''
        TileBackground = '#ede9fe'
        SelectedButtonColor = '#ffffff'
        UnselectedButtonColor = '#e5e9f0'
        CompanyName = ''
        OnlineTimeoutMs = 1500
        DeviceThrottleLimit = 8
        HealthOptions = @{}
    }
}

function Test-LazySecuritySettings {
    param([Parameter(Mandatory)][hashtable] $Settings)

    foreach ($key in @('Version','ServerOU','ClientOU','TileBackground','SelectedButtonColor','UnselectedButtonColor','CompanyName','OnlineTimeoutMs','DeviceThrottleLimit','HealthOptions')) {
        if (-not $Settings.ContainsKey($key)) { throw "Settings are missing '$key'." }
    }
    if ($Settings.Version -ne 1) { throw 'Unsupported settings version.' }
    foreach ($key in @('ServerOU','ClientOU')) {
        if ($Settings[$key] -isnot [string] -or ($Settings[$key] -and $Settings[$key] -notmatch '\AOU=.+,.+\z')) {
            throw "$key must be an OU distinguished name or empty."
        }
    }
    if ($Settings.TileBackground -isnot [string] -or $Settings.TileBackground -notmatch '\A#[0-9a-fA-F]{6}\z') { throw 'Tile background must be a #RRGGBB color.' }
    foreach ($key in @('SelectedButtonColor','UnselectedButtonColor')) {
        if ($Settings[$key] -isnot [string] -or $Settings[$key] -notmatch '\A#[0-9a-fA-F]{6}\z') { throw "$key must be a #RRGGBB color." }
    }
    if ($Settings.CompanyName -isnot [string] -or $Settings.CompanyName.Length -gt 100 -or $Settings.CompanyName -match '[\r\n]') {
        throw 'Company name must be a single line of at most 100 characters.'
    }
    $timeout = 0
    if (-not [int]::TryParse([string]$Settings.OnlineTimeoutMs, [ref]$timeout) -or $timeout -lt 100 -or $timeout -gt 60000) {
        throw 'Online timeout must be between 100 and 60000 ms.'
    }
    $limit = 0
    if (-not [int]::TryParse([string]$Settings.DeviceThrottleLimit, [ref]$limit) -or $limit -lt 1 -or $limit -gt 64) {
        throw 'Device check concurrency must be between 1 and 64.'
    }
    if ($Settings.HealthOptions -isnot [hashtable]) { throw 'HealthOptions must be a hashtable.' }
    foreach ($key in @('ConfigPath','Servers','DomainControllers')) {
        if ($Settings.HealthOptions.ContainsKey($key)) { throw "HealthOptions cannot override $key." }
    }
}

function Read-LazySecuritySettings {
    param([Parameter(Mandatory)][string] $Path)

    if (-not (Test-Path -LiteralPath $Path)) { return (New-LazySecuritySettings) }
    $settings = Import-Clixml -LiteralPath $Path -ErrorAction Stop
    if ($settings -isnot [hashtable]) { throw 'Invalid LazySecurityAdminTool settings file.' }
    $defaults = New-LazySecuritySettings
    foreach ($key in @('SelectedButtonColor','UnselectedButtonColor','CompanyName','DeviceThrottleLimit')) {
        if (-not $settings.ContainsKey($key)) { $settings[$key] = $defaults[$key] }
    }
    Test-LazySecuritySettings $settings
    $settings
}

function Save-LazySecuritySettings {
    param([Parameter(Mandatory)][string] $Path, [Parameter(Mandatory)][hashtable] $Settings)

    Test-LazySecuritySettings $Settings
    $fullPath = [IO.Path]::GetFullPath($Path)
    $temporary = $fullPath + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
    try {
        $Settings | Export-Clixml -LiteralPath $temporary -Depth 20 -Encoding UTF8 -ErrorAction Stop
        if ([IO.File]::Exists($fullPath)) { [IO.File]::Replace($temporary, $fullPath, [NullString]::Value) }
        else { [IO.File]::Move($temporary, $fullPath) }
    } finally {
        if ([IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) }
    }
}

function Get-LazyPreferredDeviceLists {
    param([string] $ServerOU, [string] $ClientOU)

    foreach ($role in @('Server','Client')) {
        $scope = if ($role -eq 'Server') { $ServerOU } else { $ClientOU }
        $devices = @()
        $failure = $null
        if ($scope) {
            try {
                $ou = Get-ADOrganizationalUnit -Identity $scope -ErrorAction Stop
                $devices = @(Get-LazySecurityDevices -SearchBase $ou.DistinguishedName)
            } catch { $failure = $_.Exception.Message }
        }
        [pscustomobject]@{ Role = $role; Scope = $scope; Devices = $devices; Error = $failure }
    }
}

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

function Get-LazyStatusColor {
    param([string] $Status)
    switch ($Status) {
        'Error' { '#c92a2a' }
        { $_ -in @('Warning', 'Partial') } { '#b7791f' }
        'OK' { '#2f855a' }
        default { '#6b7280' }
    }
}

function Get-LazyWorstStatus {
    param([string[]] $Status = @())
    $rank = @{ Error = 0; Warning = 1; Partial = 2; NotConfigured = 3; OK = 4 }
    $worst = 'NotConfigured'
    if ($Status.Count) { $worst = $Status | Sort-Object { if ($rank.ContainsKey($_)) { $rank[$_] } else { 3 } } | Select-Object -First 1 }
    $worst
}

function Invoke-LazyDomainControllerReport {
    param(
        [Parameter(Mandatory)][string] $ChecksPath,
        [ValidateRange(1, 64)] [int] $ThrottleLimit = 8,
        [ValidateRange(1, 8760)] [int] $ReplicationMaxAgeHours = 24,
        [ValidateRange(1, 1440)] [int] $TimeOffsetMinutes = 5
    )

    $domain = Get-ADDomain -ErrorAction Stop
    $controllers = @(Get-ADDomainController -Filter * -Server $domain.DNSRoot -ErrorAction Stop |
        Sort-Object HostName |
        Select-Object HostName, Name, Site, IPv4Address, OperatingSystem, IsGlobalCatalog, IsReadOnly,
            @{ Name = 'OperationMasterRoles'; Expression = { @($_.OperationMasterRoles | ForEach-Object { [string]$_ }) -join ', ' } })
    if ($controllers.Count -eq 0) { throw 'No domain controllers were returned for the current domain.' }
    $files = @('Write-HealthLog.ps1', 'Format-HealthDate.ps1', 'Get-DirectoryHealth.ps1') | ForEach-Object { Join-Path $ChecksPath $_ }
    foreach ($file in $files + (Join-Path $ChecksPath 'Invoke-HealthTask.ps1')) { . $file }
    $script:HealthLogFile = $null
    $now = Get-Date
    $tasks = foreach ($dc in $controllers) {
        New-HealthTask 'Directory health' $dc.HostName 'Get-DirectoryHealth' @{
            domain = $domain; DomainControllers = [string[]]@($dc.HostName)
            ReplicationMaxAgeHours = $ReplicationMaxAgeHours; TimeOffsetMinutes = $TimeOffsetMinutes; now = $now
        }
    }
    $results = @(Invoke-HealthTaskQueue -Tasks @($tasks) -ScriptFiles $files -ThrottleLimit $ThrottleLimit -Modules @('ActiveDirectory') 6>$null)
    [pscustomobject]@{ Domain = $domain.DNSRoot; DomainControllers = $controllers; Results = $results }
}

function Get-LazyDomainControllerTiles {
    param([object[]] $DomainControllers = @(), [object[]] $Results = @())

    $hosts = @($DomainControllers | ForEach-Object { [string]$_.HostName })
    $matchesHost = {
        param($Row, [string] $Name)
        $target = [string]$Row.Target
        $target -eq $Name -or $target.StartsWith("$Name/", [StringComparison]::OrdinalIgnoreCase)
    }
    foreach ($dc in $DomainControllers) {
        $dcHost = [string]$dc.HostName
        $rows = @($Results | Where-Object { & $matchesHost $_ $dcHost })
        $status = Get-LazyWorstStatus @($rows | ForEach-Object Status)
        $counts = @($rows | Group-Object Status | ForEach-Object { '{0} {1}' -f $_.Count, $_.Name }) -join ', '
        $role = @(
            $dc.Site
            if ($dc.IsGlobalCatalog) { 'GC' }
            if ($dc.IsReadOnly) { 'RODC' }
            if ($dc.OperationMasterRoles) { $dc.OperationMasterRoles }
        ) -join ' | '
        [pscustomobject]@{
            Key = $dcHost; Title = $dcHost; Status = $status; Color = Get-LazyStatusColor $status
            Summary = '{0}{1}{2} result(s): {3}' -f $role, $(if ($role) { "`n" }), $rows.Count, $(if ($counts) { $counts } else { 'none' })
        }
    }
    $other = @($Results | Where-Object { $row = $_; -not @($hosts | Where-Object { & $matchesHost $row $_ }).Count })
    if ($other.Count) {
        $status = Get-LazyWorstStatus @($other | ForEach-Object Status)
        [pscustomobject]@{
            Key = '*domain'; Title = 'Domain-wide'; Status = $status; Color = Get-LazyStatusColor $status
            Summary = '{0} result(s) not tied to one DC' -f $other.Count
        }
    }
}

function Test-LazyComputerName {
    param([string] $Name)
    $Name -match '\A(?=.{1,253}\z)[A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}))*\z'
}

function Get-LazyDeviceLogFolder {
    param([Parameter(Mandatory)][string] $ComputerName, [ValidateSet('CM', 'Software', 'Windows')] [string] $Kind)
    if (-not (Test-LazyComputerName $ComputerName)) { throw "Invalid computer name: $ComputerName" }
    switch ($Kind) {
        'CM' { "\\$ComputerName\C$\Windows\CCM\Logs" }
        'Software' { "\\$ComputerName\C$\Windows\Logs\Software" }
        'Windows' { "\\$ComputerName\C$\Windows\Logs" }
    }
}

function Get-LazyLogFiles {
    param([Parameter(Mandatory)][string] $Path, [switch] $Recurse)
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) { throw "Log folder not found or not accessible: $Path" }
    Get-ChildItem -LiteralPath $Path -File -Recurse:$Recurse -ErrorAction Stop |
        Where-Object { $_.Extension -in @('.log', '.lo_', '.txt') } |
        Sort-Object LastWriteTime -Descending |
        Select-Object Name, FullName,
            @{ Name = 'LastWriteTime'; Expression = { $_.LastWriteTime.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture) } },
            @{ Name = 'SizeKB'; Expression = { [math]::Ceiling($_.Length / 1KB) } }
}

function ConvertFrom-LazyLogText {
    param([string] $Text, [ValidateRange(1, 1000000)] [int] $MaxEntries = 20000)

    $typeNames = @{ '1' = 'Info'; '2' = 'Warning'; '3' = 'Error' }
    $pattern = '<!\[LOG\[(?<msg>.*?)\]LOG\]!><time="(?<time>[^"]*)" date="(?<date>[^"]*)" component="(?<comp>[^"]*)" context="[^"]*" type="(?<type>[^"]*)" thread="(?<thread>[^"]*)"'
    $logMatches = [regex]::Matches($Text, $pattern, [Text.RegularExpressions.RegexOptions]::Singleline)
    $entries = if ($logMatches.Count) {
        foreach ($match in $logMatches) {
            $time = ($match.Groups['time'].Value -replace '[+-]\d+$', '')
            $stamp = $match.Groups['date'].Value + ' ' + $time
            $parsed = [datetime]::MinValue
            if ([datetime]::TryParseExact($stamp, [string[]]@('MM-dd-yyyy HH:mm:ss.fff', 'M-d-yyyy H:mm:ss.fff', 'MM-dd-yyyy HH:mm:ss.ffffff', 'M-d-yyyy H:mm:ss.ffffff', 'MM-dd-yyyy HH:mm:ss'),
                    [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$parsed)) {
                $stamp = $parsed.ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
            }
            $type = $match.Groups['type'].Value
            [pscustomobject]@{
                Time = $stamp
                Type = $(if ($typeNames.ContainsKey($type)) { $typeNames[$type] } else { 'Info' })
                Component = $match.Groups['comp'].Value
                Thread = $match.Groups['thread'].Value
                Message = $match.Groups['msg'].Value.Trim()
            }
        }
    } else {
        $line = 0
        foreach ($row in ($Text -split '\r?\n')) {
            $line++
            if ([string]::IsNullOrWhiteSpace($row)) { continue }
            [pscustomobject]@{
                Time = $(if ($row -match '^\[?(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}|\d{2}[-/]\d{2}[-/]\d{4} \d{2}:\d{2}:\d{2})') { $Matches[1] })
                Type = $(if ($row -match '\b(error|failed|failure|exception)\b') { 'Error' } elseif ($row -match '\bwarn(ing)?\b') { 'Warning' } else { 'Info' })
                Component = ''
                Thread = ''
                Message = "[$line] $row"
            }
        }
    }
    @($entries) | Select-Object -Last $MaxEntries
}

function Read-LazyLogFile {
    param(
        [Parameter(Mandatory)][string] $Path,
        [ValidateRange(1KB, 200MB)] [long] $MaxBytes = 10MB,
        [ValidateRange(1, 1000000)] [int] $MaxEntries = 20000
    )
    # Logs are usually open by the writer; share read/write and read only the tail of large files.
    $stream = New-Object IO.FileStream($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]'ReadWrite, Delete')
    try {
        $truncated = $stream.Length -gt $MaxBytes
        if ($truncated) { [void]$stream.Seek(-$MaxBytes, [IO.SeekOrigin]::End) }
        $reader = New-Object IO.StreamReader($stream, [Text.Encoding]::UTF8, $true)
        try { $text = $reader.ReadToEnd() } finally { $reader.Dispose() }
    } finally { $stream.Dispose() }
    $entries = @(ConvertFrom-LazyLogText -Text $text -MaxEntries $MaxEntries)
    [pscustomobject]@{ Path = $Path; Truncated = $truncated; Entries = $entries }
}

function ConvertTo-LazyDataTable {
    param([object[]] $InputObject = @())

    $table = New-Object Data.DataTable
    $columns = New-Object 'System.Collections.Generic.List[string]'
    foreach ($item in $InputObject) {
        if ($null -eq $item) { continue }
        $names = if ($item -is [string] -or $item.GetType().IsPrimitive) { @('Value') } else { @($item.PSObject.Properties | ForEach-Object Name) }
        foreach ($name in $names) { if (-not $columns.Contains($name)) { $columns.Add($name); [void]$table.Columns.Add($name, [string]) } }
    }
    foreach ($item in $InputObject) {
        if ($null -eq $item) { continue }
        $row = $table.NewRow()
        if ($item -is [string] -or $item.GetType().IsPrimitive) { $row['Value'] = [string]$item }
        else {
            foreach ($property in $item.PSObject.Properties) {
                $value = $property.Value
                $row[$property.Name] = if ($null -eq $value) { '' } elseif ($value -is [Collections.IEnumerable] -and $value -isnot [string]) { (@($value) | ForEach-Object { [string]$_ }) -join ', ' } else { [string]$value }
            }
        }
        $table.Rows.Add($row)
    }
    , $table
}

function Invoke-LazySingleDeviceChecks {
    param(
        [object[]] $Checks,
        [ValidateRange(1, 64)] [int] $ThrottleLimit = 8,
        [switch] $Sequential
    )

    $collected = @{}
    if ($Sequential) {
        foreach ($check in $Checks) {
            try {
                $arguments = $check.Arguments
                $data = @(& $check.Script @arguments)
                $collected[$check.Name] = [pscustomobject]@{ Data = $data; Error = $null }
            } catch {
                $collected[$check.Name] = [pscustomobject]@{ Data = @(); Error = $_.Exception.Message }
            }
        }
        return $collected
    }

    $pool = [runspacefactory]::CreateRunspacePool(1, $ThrottleLimit)
    $workers = New-Object 'System.Collections.Generic.List[object]'
    try {
        $pool.Open()
        foreach ($check in $Checks) {
            $worker = [powershell]::Create()
            $worker.RunspacePool = $pool
            [void]$worker.AddScript(({
                param($Code, $Arguments)
                try {
                    $data = @(& ([scriptblock]::Create($Code)) @Arguments)
                    [pscustomobject]@{ Data = $data; Error = $null }
                } catch {
                    [pscustomobject]@{ Data = @(); Error = $_.Exception.Message }
                }
            }).ToString()).AddArgument($check.Script.ToString()).AddArgument($check.Arguments)
            $entry = [pscustomobject]@{ Name = $check.Name; Worker = $worker; Handle = $null }
            $workers.Add($entry)
            $entry.Handle = $worker.BeginInvoke()
        }
        foreach ($entry in $workers) {
            try {
                $out = @($entry.Worker.EndInvoke($entry.Handle))
                if ($out.Count -ne 1) { throw 'Check returned an invalid response.' }
                $collected[$entry.Name] = $out[0]
            } catch {
                $collected[$entry.Name] = [pscustomobject]@{ Data = @(); Error = $_.Exception.Message }
            }
        }
        return $collected
    } finally {
        foreach ($entry in $workers) { $entry.Worker.Dispose() }
        $pool.Dispose()
    }
}

function Get-LazySingleDeviceStatus {
    param(
        [Parameter(Mandatory)][string] $ComputerName,
        [datetime] $Now = (Get-Date),
        [ValidateRange(1, 3650)] [int] $RebootMaxAgeDays = 30,
        [ValidateRange(1, 3650)] [int] $InstalledUpdateMaxAgeDays = 45,
        [ValidateRange(100, 60000)] [int] $OnlineTimeoutMs = 1500,
        [string] $ReachabilityCommand = 'Test-LazySecurityDeviceOnline',
        [ValidateRange(1, 64)] [int] $ThrottleLimit = 8
    )

    if (-not (Test-LazyComputerName $ComputerName)) { throw "Invalid computer name: $ComputerName" }
    $results = New-Object 'System.Collections.Generic.List[object]'
    function Add-SingleResult { param($Check, $Status, $Detail, [object[]] $Data = @()) $results.Add([pscustomobject]@{ Check = $Check; Target = $ComputerName; Status = $Status; Detail = $Detail; Data = @($Data) }) }

    $probe = @(& $ReachabilityCommand -ComputerName $ComputerName -TimeoutMs $OnlineTimeoutMs)[0]
    if (-not $probe.Online) {
        Add-SingleResult 'Device online check' 'Error' "Device did not answer on WinRM TCP 5985; status checks were skipped. $($probe.Detail)" @($probe)
        return $results.ToArray()
    }
    Add-SingleResult 'Device online check' 'OK' $probe.Detail @($probe)

    # Caller-provided command replacements live in this runspace and cannot be used in a pool.
    $cimCommand = Get-Command Get-CimInstance -ErrorAction SilentlyContinue
    $invokeCommand = Get-Command Invoke-Command -ErrorAction SilentlyContinue
    $securityCommand = Get-Command Get-LazyDeviceSecurityHealth -ErrorAction SilentlyContinue
    $sequential = -not $cimCommand -or $cimCommand.CommandType -ne 'Cmdlet' -or
        -not $invokeCommand -or $invokeCommand.CommandType -ne 'Cmdlet' -or
        -not $securityCommand -or $securityCommand.ScriptBlock.File -ne (Join-Path $PSScriptRoot 'Get-DeviceSecurityHealth.ps1')
    $checks = @(
        [pscustomobject]@{ Name = 'OS'; Arguments = @($ComputerName); Script = {
            param($ComputerName)
            Get-CimInstance -ComputerName $ComputerName -ClassName Win32_OperatingSystem -ErrorAction Stop
        } }
        [pscustomobject]@{ Name = 'Model'; Arguments = @($ComputerName); Script = {
            param($ComputerName)
            $system = Get-CimInstance -ComputerName $ComputerName -ClassName Win32_ComputerSystem -ErrorAction Stop
            $bios = $null
            try { $bios = Get-CimInstance -ComputerName $ComputerName -ClassName Win32_BIOS -ErrorAction Stop } catch { }
            [pscustomobject]@{ System = $system; BIOS = $bios }
        } }
        [pscustomobject]@{ Name = 'Installed'; Arguments = @($ComputerName); Script = {
            param($ComputerName)
            Get-CimInstance -ComputerName $ComputerName -ClassName Win32_QuickFixEngineering -ErrorAction Stop
        } }
        [pscustomobject]@{ Name = 'Remote'; Arguments = @($ComputerName); Script = {
        param($ComputerName)
        $remote = Invoke-Command -ComputerName $ComputerName -ErrorAction Stop -ScriptBlock {
            $out = @{}
            try {
                $current = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
                $out.UBR = $current.UBR
                $out.DisplayVersion = $(if ($current.DisplayVersion) { $current.DisplayVersion } else { $current.ReleaseId })
            } catch { }
            try {
                $paths = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
                $out.Apps = @(Get-ItemProperty -Path $paths -ErrorAction SilentlyContinue |
                    Where-Object { $_.DisplayName -and $_.SystemComponent -ne 1 -and -not $_.ParentKeyName } |
                    ForEach-Object {
                        [pscustomobject]@{
                            Name = $_.DisplayName; Version = $_.DisplayVersion; Publisher = $_.Publisher; InstallDate = $_.InstallDate
                            Architecture = $(if ($_.PSPath -match 'WOW6432Node') { 'x86' } else { 'x64' })
                            ProductCode = $(if ($_.WindowsInstaller -eq 1 -and $_.PSChildName -match '^\{[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\}$') { $_.PSChildName } else { '' })
                        }
                    })
            } catch { $out.AppsError = $_.Exception.Message }
            $reasons = @()
            if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $reasons += 'Component Based Servicing' }
            if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $reasons += 'Windows Update' }
            try {
                if ((Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -ErrorAction Stop).PendingFileRenameOperations) { $reasons += 'Pending file rename' }
            } catch { }
            try {
                $ccm = Invoke-CimMethod -Namespace 'root\ccm\ClientSDK' -ClassName CCM_ClientUtilities -MethodName DetermineIfRebootPending -ErrorAction Stop
                if ($ccm.RebootPending -or $ccm.IsHardRebootPending) { $reasons += 'Configuration Manager client' }
            } catch { }
            $out.RebootReasons = $reasons
            try {
                $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
                $search = $searcher.Search('IsInstalled=0 and IsHidden=0')
                $out.Pending = @(for ($i = 0; $i -lt $search.Updates.Count; $i++) {
                    $update = $search.Updates.Item($i)
                    [pscustomobject]@{ Title = $update.Title; KB = (@($update.KBArticleIDs) -join ', '); Downloaded = $update.IsDownloaded }
                })
            } catch { $out.PendingError = $_.Exception.Message }
            [pscustomobject]$out
        }
        $remote
        } }
        [pscustomobject]@{ Name = 'Security'; Arguments = @($ComputerName, (Join-Path $PSScriptRoot 'Get-LazySecurityDashboard.ps1'), (-not $sequential)); Script = {
            param($ComputerName, $DashboardPath, $Initialize)
            if ($Initialize) { . $DashboardPath }
            Get-LazyDeviceSecurityHealth -ComputerName $ComputerName
        } }
    )
    $collected = Invoke-LazySingleDeviceChecks -Checks $checks -ThrottleLimit $ThrottleLimit -Sequential:$sequential
    $os = $collected.OS.Data | ForEach-Object { $_ }
    $osError = $collected.OS.Error
    $remote = $collected.Remote.Data | ForEach-Object { $_ }
    $remoteError = $collected.Remote.Error

    if ($os) {
        $build = if ($null -ne $remote.UBR) { '{0}.{1}' -f $os.BuildNumber, $remote.UBR } else { [string]$os.BuildNumber }
        Add-SingleResult 'OS version' 'OK' ('{0} {1} (build {2})' -f $os.Caption, $remote.DisplayVersion, $build).Replace('  ', ' ') @([pscustomobject]@{
            Caption = $os.Caption; Version = $os.Version; Build = $build; DisplayVersion = $remote.DisplayVersion
            Architecture = $os.OSArchitecture; InstallDate = Format-HealthDate $os.InstallDate
        })
    } else { Add-SingleResult 'OS version' 'Error' $osError }

    if (-not $collected.Model.Error) {
        try {
            $system = $collected.Model.Data[0].System
            $bios = $collected.Model.Data[0].BIOS
            Add-SingleResult 'Device model' 'OK' ('{0} {1}' -f $system.Manufacturer, $system.Model) @([pscustomobject]@{
                Manufacturer = $system.Manufacturer; Model = $system.Model; SerialNumber = $bios.SerialNumber; BIOSVersion = $bios.SMBIOSBIOSVersion
                MemoryGB = $(if ($system.TotalPhysicalMemory) { [math]::Round($system.TotalPhysicalMemory / 1GB, 1) }); Domain = $system.Domain
            })
        } catch { Add-SingleResult 'Device model' 'Error' $_.Exception.Message }
    } else { Add-SingleResult 'Device model' 'Error' $collected.Model.Error }

    if ($os -and $os.LastBootUpTime) {
        $uptime = [math]::Round(($Now - $os.LastBootUpTime).TotalDays, 1)
        $reasons = @($remote.RebootReasons | Where-Object { $_ })
        $status = if ($reasons.Count -or $uptime -gt $RebootMaxAgeDays) { 'Warning' } elseif (-not $remote) { 'Partial' } else { 'OK' }
        $pending = if (-not $remote) { "pending reboot unknown: $remoteError" } elseif ($reasons.Count) { 'pending reboot: ' + ($reasons -join ', ') } else { 'no pending reboot' }
        Add-SingleResult 'Reboot time' $status ('Last boot {0} UTC; uptime {1} days (warning above {2}); {3}.' -f (Format-HealthDate $os.LastBootUpTime), $uptime, $RebootMaxAgeDays, $pending) @([pscustomobject]@{
            LastBootUpTime = Format-HealthDate $os.LastBootUpTime; UptimeDays = $uptime; PendingReboot = [bool]$reasons.Count; Reasons = $reasons -join ', '
        })
    } else { Add-SingleResult 'Reboot time' 'Error' $(if ($osError) { $osError } else { 'LastBootUpTime was not returned.' }) }

    $installed = @()
    $installedError = $collected.Installed.Error
    if (-not $installedError) {
        try {
            $installed = @($collected.Installed.Data | ForEach-Object {
                $date = ConvertFrom-InstalledUpdateDate $_.InstalledOn
                [pscustomobject]@{ Title = $_.Description; KB = $_.HotFixID; State = 'Installed'; Date = Format-HealthDate $date; SortDate = $date }
            } | Sort-Object @{ Expression = { if ($_.SortDate) { $_.SortDate } else { [datetime]::MinValue } }; Descending = $true })
        } catch { $installedError = $_.Exception.Message }
    }
    $pendingUpdates = @($remote.Pending | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ Title = $_.Title; KB = $_.KB; State = $(if ($_.Downloaded) { 'Pending (downloaded)' } else { 'Pending' }); Date = $null } })
    $pendingError = if (-not $remote) { $remoteError } else { $remote.PendingError }
    $latest = @($installed | Where-Object SortDate)[0]
    $parts = @(
        if ($pendingError) { "pending updates unknown: $pendingError" } else { "$($pendingUpdates.Count) pending update(s)" }
        if ($installedError) { "installed updates unknown: $installedError" } elseif ($latest) { "latest installed $($latest.KB) on $($latest.Date) UTC" } else { "$($installed.Count) installed update(s) without readable date" }
    )
    $stale = $latest -and $latest.SortDate -lt $Now.ToUniversalTime().AddDays(-$InstalledUpdateMaxAgeDays)
    $status = if ($pendingError -and $installedError) { 'Error' } elseif ($pendingUpdates.Count -or $stale) { 'Warning' } elseif ($pendingError -or $installedError -or -not $latest) { 'Partial' } else { 'OK' }
    Add-SingleResult 'Windows update' $status (($parts -join '; ') + '.') @($pendingUpdates + @($installed | Select-Object Title, KB, State, Date))

    if (-not $remote) { Add-SingleResult 'Installed applications' 'Error' $remoteError }
    elseif ($remote.AppsError) { Add-SingleResult 'Installed applications' 'Error' $remote.AppsError }
    else {
        $apps = @($remote.Apps | Sort-Object Name, Version | Select-Object Name, Version, Publisher, InstallDate, Architecture, ProductCode)
        Add-SingleResult 'Installed applications' 'OK' "$($apps.Count) machine-wide application(s) from the registry uninstall keys (per-user and Store apps are not included)." $apps
    }
    $results.ToArray()
    if ($collected.Security.Error) {
        [pscustomobject]@{
            Check = 'Security - Collection coverage'; Target = $ComputerName; Status = 'Error'
            Detail = "Security collection failed: $($collected.Security.Error)"; Data = @()
        }
    } else { $collected.Security.Data }
}
