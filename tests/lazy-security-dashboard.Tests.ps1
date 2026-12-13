$ErrorActionPreference = 'Stop'

& {
    . (Join-Path $PSScriptRoot '../checks/Get-LazySecurityDashboard.ps1')
    $script:computers = @(
        [pscustomobject]@{ Name = 'server'; DNSHostName = 'server.example.com'; OperatingSystem = 'Windows Server'; Enabled = $true; LastLogonDate = [datetime]'2026-01-02T03:04:00Z'; DistinguishedName = 'CN=server,OU=Test,DC=example,DC=com' },
        [pscustomobject]@{ Name = 'client'; DNSHostName = 'client.example.com'; OperatingSystem = 'Windows 11'; Enabled = $false; LastLogonDate = $null; DistinguishedName = 'CN=client,OU=Child,OU=Test,DC=example,DC=com' },
        [pscustomobject]@{ Name = 'missing'; DNSHostName = $null; OperatingSystem = $null; Enabled = $true; LastLogonDate = $null; DistinguishedName = 'CN=missing,OU=Test,DC=example,DC=com' },
        [pscustomobject]@{ Name = 'duplicate'; DNSHostName = 'SERVER.example.com'; OperatingSystem = 'Windows Server'; Enabled = $true; LastLogonDate = $null; DistinguishedName = 'CN=duplicate,OU=Test,DC=example,DC=com' }
    )
    $base = 'OU=Test,DC=example,DC=com'
    function Get-ADComputer {
        param($Filter, $SearchBase, $SearchScope, $Properties, $ErrorAction)
        if ($Filter -ne '*' -or $SearchBase -ne $base -or $SearchScope -ne 'Subtree' -or $ErrorAction -ne 'Stop') {
            throw 'Device discovery must include all descendant computers with terminating errors.'
        }
        $script:computers
    }
    function Get-ADObject {
        param($SearchBase, $SearchScope, $LDAPFilter, $ErrorAction)
        if ($SearchBase -ne $base -or $SearchScope -ne 'OneLevel' -or $LDAPFilter -notmatch 'objectClass=container' -or $LDAPFilter -notmatch 'objectClass=organizationalUnit' -or $ErrorAction -ne 'Stop') {
            throw 'Browser must request immediate child OUs and containers.'
        }
        [pscustomobject]@{ Name = 'Child'; DistinguishedName = "OU=Child,$base" }
    }
    function Test-MockOnline {
        param([string[]] $ComputerName, [int] $TimeoutMs)
        $script:probed = $ComputerName
        foreach ($name in $ComputerName) {
            [pscustomobject]@{ ComputerName = $name; Online = $name -ne 'client.example.com'; Port = 5985; Detail = 'mock' }
        }
    }
    function Test-AllOnline {
        param([string[]] $ComputerName, [int] $TimeoutMs)
        foreach ($name in $ComputerName) { [pscustomobject]@{ ComputerName = $name; Online = $true; Port = 5985; Detail = 'mock' } }
    }
    function Invoke-TestCollector {
        param([string[]] $Servers, [string] $SccmProvider, [string] $SiteCode)
        if ($Servers.Count -ne 1 -or $Servers[0] -ne 'server.example.com') {
            throw 'Only online DNS devices must be targeted, once each.'
        }
        if ($SccmProvider -ne 'sccm01' -or $SiteCode -ne 'ABC') { throw 'Optional health settings were lost.' }
        [pscustomobject]@{ Check = 'Disk space'; Target = $Servers[0]; Status = 'Warning'; Detail = 'Test'; Data = @([pscustomobject]@{ DeviceID = 'C:'; FreeGB = 5.5; FreePercent = 12.4 }) }
        [pscustomobject]@{ Check = 'Last reboot'; Target = $Servers[0]; Status = 'OK'; Detail = 'Test'; Data = @([pscustomobject]@{ LastBootUpTime = '2026-12-01 05:00' }) }
        [pscustomobject]@{ Check = 'Installed updates'; Target = $Servers[0]; Status = 'OK'; Detail = 'Test'; Data = @([pscustomobject]@{ HotFixID = 'KB2'; InstalledOn = '2026-12-02 00:00' }, [pscustomobject]@{ HotFixID = 'KB1'; InstalledOn = $null }) }
    }
    $devices = @(Get-LazySecurityDevices $base)
    if ($devices.Count -ne 4 -or $devices[2].LastLogonDate) { throw 'Device inventory lost objects or null dates.' }
    if (($devices | Where-Object Name -eq 'server').LastLogonDate -ne '2026-01-02 03:04') { throw 'Device dates must use the UTC report format.' }
    $containers = @(Get-LazySecurityContainers $base)
    if ($containers.Count -ne 1 -or $containers[0].Name -ne 'Child') { throw 'Container browsing failed.' }

    $options = @{ SccmProvider = 'sccm01'; SiteCode = 'ABC' }
    $report = Invoke-LazySecurityReport -SearchBase $base -ReportPath 'Invoke-TestCollector' -HealthOptions $options -ReachabilityCommand 'Test-MockOnline'
    if ($options.ContainsKey('Servers')) { throw 'Caller settings must not be mutated.' }
    if ($script:probed.Count -ne 2) { throw 'Every unique DNS device must be probed before health checks.' }
    if ($report.Devices.Count -ne 4 -or $report.Results.Count -ne 5) { throw 'Inventory, online check and collector results must be combined.' }
    $onlineCheck = $report.Results[1]
    if ($onlineCheck.Check -ne 'Device online check' -or $onlineCheck.Status -ne 'Warning' -or $onlineCheck.Detail -notmatch '^1 of 2 .*1 offline') {
        throw 'Offline devices must be reported as skipped.'
    }
    $server = $report.Devices | Where-Object Name -eq 'server'
    $client = $report.Devices | Where-Object Name -eq 'client'
    $duplicate = $report.Devices | Where-Object Name -eq 'duplicate'
    if ($server.Online -ne 'Online' -or $server.LastBoot -ne '2026-12-01 05:00' -or $server.DiskSpace -ne 'C: 12% free (5.5 GB)' -or
        $server.LatestUpdate -ne 'KB2 (2026-12-02 00:00)' -or $server.InstalledUpdates -ne 2) { throw 'Device boot, disk and update summary is incorrect.' }
    if ($duplicate.LastBoot -ne '2026-12-01 05:00') { throw 'Device summaries must match DNS names case-insensitively.' }
    if ($client.Online -ne 'Offline - skipped' -or $client.LastBoot -or $client.DiskSpace) { throw 'Offline devices must not show health data.' }
    if (($report.Devices | Where-Object Name -eq 'missing').Online -ne 'No DNS name') { throw 'Devices without DNS names must be labelled.' }
    if ($report.Results[0].Status -ne 'Partial' -or $report.Results[0].Data.Count -ne 4 -or $report.Results[0].Detail -notmatch '1 devices without DNSHostName') {
        throw 'Missing DNS names must be visible as an incomplete inventory, not silently dropped.'
    }
    foreach ($key in @('ConfigPath','Servers','DomainControllers')) {
        $failed = $false
        try { Invoke-LazySecurityReport $base 'Invoke-TestCollector' @{ $key = 'override' } 'Test-MockOnline' | Out-Null } catch {
            if ($_.Exception.Message -notmatch 'cannot override') { throw }
            $failed = $true
        }
        if (-not $failed) { throw "Scope override $key was accepted." }
    }
    $script:computers = @($script:computers | Where-Object Name -eq 'missing')
    function Invoke-NoDnsCollector {
        param([string[]] $Servers)
        if ($Servers.Count) { throw 'Objects without DNS names must not become remote targets.' }
    }
    $noDns = Invoke-LazySecurityReport $base 'Invoke-NoDnsCollector' -ReachabilityCommand 'Test-MissingProbe'
    if ($noDns.Devices.Count -ne 1 -or $noDns.Results[0].Status -ne 'Partial' -or $noDns.Results[1].Status -ne 'NotConfigured') { throw 'Inventory must survive when no devices have DNS names.' }
    function Invoke-FailedCollector { throw 'Collector initialization failed' }
    $failed = $false
    $script:computers = @([pscustomobject]@{ Name = 'one'; DNSHostName = 'one.example.com'; Enabled = $true; DistinguishedName = "CN=one,$base" })
    try { Invoke-LazySecurityReport $base 'Invoke-FailedCollector' -ReachabilityCommand 'Test-AllOnline' | Out-Null } catch {
        if ($_.Exception.Message -ne 'Collector initialization failed') { throw }
        $failed = $true
    }
    if (-not $failed) { throw 'Collector initialization failures must propagate to the UI.' }
    $script:computers = @()
    $failed = $false
    try { Invoke-LazySecurityReport $base 'Invoke-TestCollector' | Out-Null } catch {
        if ($_.Exception.Message -notmatch 'No AD computer objects') { throw }
        $failed = $true
    }
    if (-not $failed) { throw 'Empty scopes must not initiate domain-wide health checks.' }
    function Get-ADComputer { throw 'AD access denied' }
    $failed = $false
    try { Get-LazySecurityDevices $base | Out-Null } catch {
        if ($_.Exception.Message -ne 'AD access denied') { throw }
        $failed = $true
    }
    if (-not $failed) { throw 'AD discovery failures must propagate.' }

    $rows = @(
        foreach ($status in @('OK','NotConfigured','Partial','Warning','Error')) {
            [pscustomobject]@{ Check = 'Disk space'; Target = $status; Status = $status }
        }
        [pscustomobject]@{ Check = 'Certificates'; Target = 'a'; Status = 'OK' }
        [pscustomobject]@{ Check = 'Certificates'; Target = 'b'; Status = 'Partial' }
    )
    $tiles = @(Get-LazySecurityTiles $rows)
    if ($tiles.Count -ne 2 -or $tiles[0].Check -ne 'Disk space' -or $tiles[0].Status -ne 'Error' -or $tiles[0].Summary -notmatch '^5 target result') {
        throw 'Tiles must aggregate by check, count all targets and use the worst status.'
    }
    if ($tiles[1].Status -ne 'Partial' -or $tiles[1].Color -ne '#b7791f') { throw 'Partial must be a warning tile.' }
    foreach ($pair in @(@('Warning','Partial'), @('Partial','NotConfigured'), @('NotConfigured','OK'))) {
        $tile = @(Get-LazySecurityTiles @(
            [pscustomobject]@{ Check = 'Test'; Status = $pair[1] }
            [pscustomobject]@{ Check = 'Test'; Status = $pair[0] }
        ))[0]
        if ($tile.Status -ne $pair[0]) { throw 'Tile status priority differs from HTML.' }
    }
    if (@(Get-LazySecurityTiles @()).Count) { throw 'Empty results must not create success tiles.' }
    if ((Get-LazySecurityGroup 'SCCM backup') -ne 'Backups' -or
        (Get-LazySecurityGroup 'Privileged stale accounts') -ne 'Privileged access' -or
        (Get-LazySecurityGroup 'AD device inventory') -ne 'Servers' -or
        (Get-LazySecurityGroup 'Device online check') -ne 'Servers' -or
        (Get-LazySecurityGroup 'Installed updates') -ne 'Server operations') { throw 'HTML category precedence was not preserved.' }

    $listener = New-Object System.Net.Sockets.TcpListener ([Net.IPAddress]::Loopback, 0)
    $listener.Start()
    try {
        $openPort = $listener.LocalEndpoint.Port
        $probe = @(Test-LazySecurityDeviceOnline -ComputerName '127.0.0.1' -Port $openPort -TimeoutMs 2000)
        if ($probe.Count -ne 1 -or -not $probe[0].Online) { throw 'A listening device must be reported online.' }
    } finally { $listener.Stop() }
    $closed = @(Test-LazySecurityDeviceOnline -ComputerName '127.0.0.1', 'invalid.invalid' -Port $openPort -TimeoutMs 2000 -BatchSize 1)
    if ($closed.Count -ne 2 -or @($closed | Where-Object Online).Count) { throw 'Closed ports and unresolved names must be offline.' }

    $scriptPath = Join-Path $PSScriptRoot '../LazySecurityAdminTool.ps1'
    $tokens = $null
    $parseErrors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$parseErrors)
    if ($parseErrors.Count) { throw ($parseErrors | Out-String) }
    $startWork = $ast.Find({ param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Start-LazyWork'
    }, $true)
    . ([scriptblock]::Create($startWork.Extent.Text))
    function Set-LazyBusy { param([bool] $Busy) $script:isBusy = $Busy }
    $state = @{ Work = $null }
    $ui = @{ Status = [pscustomobject]@{ Text = '' } }
    Start-LazyWork -Kind 'Test runspace' -Code {
        param($settings)
        [pscustomobject]@{ Count = $settings.Servers.Count; First = $settings.Servers[0] }
    } -Arguments @(@{ Servers = @('server','client') })
    try {
        if (-not $script:isBusy -or -not $state.Work) { throw 'Async work must mark the UI busy.' }
        if (-not $state.Work.Handle.AsyncWaitHandle.WaitOne(10000)) { throw 'Test runspace timed out.' }
        $asyncResult = @($state.Work.PowerShell.EndInvoke($state.Work.Handle))
        if ($state.Work.PowerShell.HadErrors -or $asyncResult[0].Count -ne 2 -or $asyncResult[0].First -ne 'server') {
            throw 'Async worker lost its arguments or returned an error.'
        }
    } finally { $state.Work.PowerShell.Dispose() }
    $xaml = $ast.Find({ param($node)
        $node -is [System.Management.Automation.Language.StringConstantExpressionAst] -and $node.Value.StartsWith('<Window ')
    }, $true)
    $document = [xml]$xaml.Value
    if ($document.DocumentElement.Title -ne 'LazySecurityAdminTool' -or $document.DocumentElement.Background -ne '#f3f5f9') { throw 'WPF window name or light theme is incorrect.' }
    if ($xaml.Value -notmatch 'CornerRadius="8"' -or $xaml.Value -notmatch 'Property="CornerRadius" Value="10"') { throw 'WPF controls must use rounded corners.' }
    foreach ($path in @('vendor/WinManUpdateTool1/WinManUpdateTool1.ps1','vendor/WinManUpdateTool1/WinManUpdateTool1.cmd','vendor/WinManUpdateTool1/LICENSE')) {
        $vendorRoot = Join-Path (Split-Path $scriptPath -Parent) '..'
        if (-not (Test-Path -LiteralPath (Join-Path $vendorRoot $path))) { throw "Bundled WinMan file is missing: $path" }
    }
    $tabs = @($document.SelectNodes("//*[local-name()='TabItem']") | ForEach-Object Header)
    if (($tabs -join ',') -ne 'Active Directory,Server,Client,WinMan Update,Configuration') { throw 'Unexpected main tabs.' }
    $adTab = $document.SelectSingleNode("//*[local-name()='TabItem' and @Header='Active Directory']")
    foreach ($name in @('LoadDcs','DcTiles','Connect','Directory','Scan','Tiles','DeviceGrid')) {
        if (-not $adTab.SelectSingleNode(".//*[@*[local-name()='Name' and .='$name']]")) { throw "$name must be on the Active Directory tab." }
    }
    $serverOU = $document.SelectSingleNode("//*[@*[local-name()='Name' and .='ConfigServerOU']]")
    $color = $document.SelectSingleNode("//*[@*[local-name()='Name' and .='ConfigColor']]")
    if ($serverOU.ParentNode.ParentNode -ne $color.ParentNode.ParentNode -or
        $color.ParentNode.GetAttribute('Grid.Column') -ne '2') { throw 'Configuration settings must use two columns.' }
    $named = @($document.SelectNodes('//*') | ForEach-Object { $_.GetAttribute('Name', 'http://schemas.microsoft.com/winfx/2006/xaml') } | Where-Object { $_ })
    $uiNames = $ast.Find({ param($node)
        $node -is [System.Management.Automation.Language.ForEachStatementAst] -and $node.Condition.Extent.Text -match "'MainTabs'"
    }, $true).Condition.FindAll({ param($node) $node -is [System.Management.Automation.Language.StringConstantExpressionAst] }, $true) | ForEach-Object Value
    foreach ($role in @('Server','Client')) {
        $uiNames += @('SingleName','Refresh','Scope','SingleRun','Restart','Shutdown','CmLogs','SoftwareLogs','WindowsLogs','EventViewer','TileScroll','SingleTiles') | ForEach-Object { $role + $_ }
    }
    $missing = @($uiNames | Where-Object { $named -notcontains $_ })
    if ($uiNames.Count -lt 30 -or $missing.Count) { throw "UI elements missing from XAML: $($missing -join ', ')" }
    $logXaml = $ast.Find({ param($node)
        $node -is [Management.Automation.Language.StringConstantExpressionAst] -and $node.Value.StartsWith('<Window ') -and $node.Value -match 'Title="Logs"'
    }, $true)
    $logDocument = [xml]$logXaml.Value
    $logNames = @('OpenFolder','LogFiles','ShowLog','LogFind','LogProblems','LogInfo','LogGrid')
    $logNamed = @($logDocument.SelectNodes('//*') | ForEach-Object { $_.GetAttribute('Name', 'http://schemas.microsoft.com/winfx/2006/xaml') })
    if (@($logNames | Where-Object { $logNamed -notcontains $_ }).Count) { throw 'Log window controls are missing.' }
    if ($env:OS -eq 'Windows_NT') {
        Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase
        $reader = New-Object System.Xml.XmlNodeReader $document
        try { $testWindow = [Windows.Markup.XamlReader]::Load($reader) } finally { $reader.Close() }
        foreach ($name in $uiNames) { if (-not $testWindow.FindName($name)) { throw "WPF element '$name' is missing." } }
        $testWindow.Close()
        $reader = New-Object System.Xml.XmlNodeReader $logDocument
        try { $testWindow = [Windows.Markup.XamlReader]::Load($reader) } finally { $reader.Close() }
        foreach ($name in $logNames) { if (-not $testWindow.FindName($name)) { throw "WPF log element '$name' is missing." } }
        $testWindow.Close()
    }
    'LazySecurityAdminTool dashboard tests passed.'
}
