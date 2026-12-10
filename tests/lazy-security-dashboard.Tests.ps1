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
    function Invoke-TestCollector {
        param([string[]] $Servers, [string] $SccmProvider, [string] $SiteCode)
        if ($Servers.Count -ne 2 -or $Servers -notcontains 'client.example.com' -or $Servers -notcontains 'server.example.com') {
            throw 'All DNS devices, including disabled workstations, must be targeted once.'
        }
        if ($SccmProvider -ne 'sccm01' -or $SiteCode -ne 'ABC') { throw 'Optional health settings were lost.' }
        [pscustomobject]@{ Check = 'Disk space'; Target = $Servers[0]; Status = 'OK'; Detail = 'Test'; Data = @() }
    }
    $devices = @(Get-LazySecurityDevices $base)
    if ($devices.Count -ne 4 -or $devices[2].LastLogonDate) { throw 'Device inventory lost objects or null dates.' }
    if (($devices | Where-Object Name -eq 'server').LastLogonDate -ne '2026-01-02 03:04') { throw 'Device dates must use the UTC report format.' }
    $containers = @(Get-LazySecurityContainers $base)
    if ($containers.Count -ne 1 -or $containers[0].Name -ne 'Child') { throw 'Container browsing failed.' }

    $options = @{ SccmProvider = 'sccm01'; SiteCode = 'ABC' }
    $report = Invoke-LazySecurityReport -SearchBase $base -ReportPath 'Invoke-TestCollector' -HealthOptions $options
    if ($options.ContainsKey('Servers')) { throw 'Caller settings must not be mutated.' }
    if ($report.Devices.Count -ne 4 -or $report.Results.Count -ne 2) { throw 'Inventory and collector results must be combined.' }
    if ($report.Results[0].Status -ne 'Partial' -or $report.Results[0].Data.Count -ne 4 -or $report.Results[0].Detail -notmatch '1 devices without DNSHostName') {
        throw 'Missing DNS names must be visible as an incomplete inventory, not silently dropped.'
    }
    foreach ($key in @('ConfigPath','Servers','DomainControllers')) {
        $failed = $false
        try { Invoke-LazySecurityReport $base 'Invoke-TestCollector' @{ $key = 'override' } | Out-Null } catch {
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
    $noDns = Invoke-LazySecurityReport $base 'Invoke-NoDnsCollector'
    if ($noDns.Devices.Count -ne 1 -or $noDns.Results[0].Status -ne 'Partial') { throw 'Inventory must survive when no devices have DNS names.' }
    function Invoke-FailedCollector { throw 'Collector initialization failed' }
    $failed = $false
    try { Invoke-LazySecurityReport $base 'Invoke-FailedCollector' | Out-Null } catch {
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
    if ($tiles[1].Status -ne 'Partial' -or $tiles[1].Color -ne '#e7b549') { throw 'Partial must be a warning tile.' }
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
        (Get-LazySecurityGroup 'AD device inventory') -ne 'Servers') { throw 'HTML category precedence was not preserved.' }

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
    if ($document.DocumentElement.Title -ne 'LazySecurityAdminTool') { throw 'WPF window name is incorrect.' }
    if ($env:OS -eq 'Windows_NT') {
        Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase
        $reader = New-Object System.Xml.XmlNodeReader $document
        try { $testWindow = [Windows.Markup.XamlReader]::Load($reader) } finally { $reader.Close() }
        if (-not $testWindow.FindName('Directory') -or -not $testWindow.FindName('Tiles')) { throw 'WPF browser or tiles are missing.' }
        $testWindow.Close()
    }
    'LazySecurityAdminTool dashboard tests passed.'
}
