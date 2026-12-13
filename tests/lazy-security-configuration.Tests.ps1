$ErrorActionPreference = 'Stop'

& {
    . (Join-Path $PSScriptRoot '../checks/Get-LazySecurityDashboard.ps1')
    $folder = Join-Path ([IO.Path]::GetTempPath()) ('lazy-settings-' + [guid]::NewGuid())
    New-Item -ItemType Directory -Path $folder | Out-Null
    try {
        $path = Join-Path $folder 'LazySecurityAdminTool.settings.xml'
        $settings = Read-LazySecuritySettings $path
        if ($settings.ServerOU -or $settings.ClientOU -or $settings.TileBackground -ne '#ede9fe') {
            throw 'A first launch must have empty OU preferences and a purple background.'
        }
        $settings.ServerOU = 'OU=Servers & Infrastructure,DC=example,DC=com'
        $settings.ClientOU = 'OU=Clients,DC=example,DC=com'
        $settings.OnlineTimeoutMs = 2200
        $settings.HealthOptions = @{ ServerSecurityChecks = $true; LogServers = @('dc1','dc2'); ThrottleLimit = 3 }
        Save-LazySecuritySettings -Path $path -Settings $settings
        $restored = Read-LazySecuritySettings $path
        if ($restored.ServerOU -ne $settings.ServerOU -or $restored.ClientOU -ne $settings.ClientOU -or
            $restored.OnlineTimeoutMs -ne 2200 -or -not $restored.HealthOptions.ServerSecurityChecks -or
            $restored.HealthOptions.LogServers.Count -ne 2 -or $restored.HealthOptions.LogServers[1] -ne 'dc2') {
            throw 'OU preferences and launch settings must round-trip through XML, including special characters and arrays.'
        }
        $restored.TileBackground = '#8B5CF6'
        Save-LazySecuritySettings $path $restored
        if ((Read-LazySecuritySettings $path).TileBackground -ne '#8B5CF6') { throw 'Saving over an existing file must persist the change.' }
        $before = Get-Content -LiteralPath $path -Raw
        foreach ($invalid in @(
            @{ Key = 'TileBackground'; Value = 'purple' },
            @{ Key = 'OnlineTimeoutMs'; Value = 99 },
            @{ Key = 'OnlineTimeoutMs'; Value = 60001 },
            @{ Key = 'OnlineTimeoutMs'; Value = 'not a number' },
            @{ Key = 'ServerOU'; Value = 'DC=example,DC=com' },
            @{ Key = 'ClientOU'; Value = 'CN=Computers,DC=example,DC=com' },
            @{ Key = 'HealthOptions'; Value = @{ Servers = @('outside') } },
            @{ Key = 'Version'; Value = 99 }
        )) {
            $bad = $restored.Clone()
            $bad[$invalid.Key] = $invalid.Value
            $rejected = $false
            try { Save-LazySecuritySettings $path $bad } catch { $rejected = $true }
            if (-not $rejected -or (Get-Content -LiteralPath $path -Raw) -ne $before) {
                throw "Invalid $($invalid.Key) must fail without overwriting existing settings."
            }
        }
        if (@(Get-ChildItem -LiteralPath $folder -Filter '*.tmp').Count) { throw 'Temporary settings files were not cleaned up.' }
        Set-Content -LiteralPath $path -Value '<broken>'
        $rejected = $false
        try { Read-LazySecuritySettings $path | Out-Null } catch { $rejected = $true }
        if (-not $rejected) { throw 'Malformed settings must fail explicitly, not silently use defaults.' }
        @{ Version = 1 } | Export-Clixml -LiteralPath $path
        $rejected = $false
        try { Read-LazySecuritySettings $path | Out-Null } catch { $rejected = $_.Exception.Message -match 'missing' }
        if (-not $rejected) { throw 'Incomplete settings must be rejected.' }

        $script:searches = @()
        function Get-ADOrganizationalUnit {
            param($Identity, $ErrorAction)
            if ($Identity -like 'OU=Deleted,*') { throw 'OU not found' }
            [pscustomobject]@{ DistinguishedName = $Identity }
        }
        function Get-ADComputer {
            param($SearchBase, $SearchScope, $Filter, $Properties, $ErrorAction)
            if ($SearchScope -ne 'Subtree' -or $Filter -ne '*' -or $ErrorAction -ne 'Stop') {
                throw 'Preferred lists must use the same explicit subtree scope as multi-device inventory.'
            }
            $script:searches += $SearchBase
            if ($SearchBase -like 'OU=Servers,*') {
                [pscustomobject]@{ Name = 'srv1'; DNSHostName = 'srv1.example.com' }
            } else {
                [pscustomobject]@{ Name = 'pc1'; DNSHostName = 'pc1.example.com' }
                [pscustomobject]@{ Name = 'disabled-pc'; DNSHostName = ''; Enabled = $false }
            }
        }
        $serverOU = 'OU=Servers,DC=example,DC=com'
        $clientOU = 'OU=Clients,DC=example,DC=com'
        $lists = @(Get-LazyPreferredDeviceLists -ServerOU $serverOU -ClientOU $clientOU)
        if ($lists.Count -ne 2 -or $lists[0].Role -ne 'Server' -or $lists[0].Devices[0].Name -ne 'srv1' -or
            $lists[1].Role -ne 'Client' -or $lists[1].Devices.Count -ne 2 -or
            ($script:searches -join '|') -ne "$serverOU|$clientOU") {
            throw 'Server and Client dropdown inventories must come only from their respective OU subtrees.'
        }
        $lists = @(Get-LazyPreferredDeviceLists -ServerOU $serverOU -ClientOU 'OU=Deleted,DC=example,DC=com')
        if ($lists[0].Error -or $lists[0].Devices.Count -ne 1 -or $lists[1].Error -ne 'OU not found' -or $lists[1].Devices.Count) {
            throw 'A failed Client OU must not hide a successful Server OU or silently fall back to the whole domain.'
        }
        $script:searches = @()
        $lists = @(Get-LazyPreferredDeviceLists)
        if ($script:searches.Count -or @($lists | Where-Object { $_.Devices.Count -or $_.Error }).Count) {
            throw 'Unconfigured OUs must yield empty dropdowns without querying the domain.'
        }

        $scriptPath = Join-Path $PSScriptRoot '../LazySecurityAdminTool.ps1'
        $errors = $null
        $ast = [Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$null, [ref]$errors)
        if ($errors.Count) { throw ($errors | Out-String) }
        foreach ($name in @('Set-LazyPreferredDeviceLists','Update-LazyLogView','Reset-LazyDeviceView')) {
            $definition = $ast.Find({
                param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name
            }, $true)
            . ([scriptblock]::Create($definition.Extent.Text))
        }
        function New-TestView {
            @{
                Ui = @{
                    SingleName = [pscustomobject]@{ Text = 'manual.example.com'; ItemsSource = $null; Items = @() }
                    Scope = [pscustomobject]@{ Text = '' }
                    LogFind = [pscustomobject]@{ Text = '' }
                    LogProblems = [pscustomobject]@{ IsChecked = $false }
                    LogGrid = [pscustomobject]@{ ItemsSource = $null }
                    LogInfo = [pscustomobject]@{ Text = '' }
                    LogFiles = [pscustomobject]@{ ItemsSource = $null }
                    SingleDataTitle = [pscustomobject]@{ Text = '' }
                }
                Single = @('old result'); Target = ''; LogFolder = '\\old\C$'
                LogEntries = @(); UpdatingNames = $false
            }
        }
        $views = @{ Server = (New-TestView); Client = (New-TestView) }
        Set-LazyPreferredDeviceLists @(Get-LazyPreferredDeviceLists -ServerOU $serverOU -ClientOU $clientOU)
        if ($views.Server.Ui.SingleName.ItemsSource[0] -ne 'srv1.example.com' -or
            $views.Client.Ui.SingleName.ItemsSource -notcontains 'disabled-pc' -or
            $views.Server.Ui.SingleName.Text -ne 'manual.example.com') { throw 'OU refresh must keep typed names and not mix the lists.' }
        $views.Server.LogEntries = @([pscustomobject]@{ Type = 'Error'; Component = 'WU'; Message = 'failed'; Time = '' })
        $views.Client.LogEntries = @([pscustomobject]@{ Type = 'Info'; Component = 'App'; Message = 'ok'; Time = '' })
        Update-LazyLogView $views.Server
        Update-LazyLogView $views.Client
        if ($views.Server.Ui.LogGrid.ItemsSource[0].Message -ne 'failed' -or $views.Client.Ui.LogGrid.ItemsSource[0].Message -ne 'ok') {
            throw 'Log entries must stay independent between Server and Client.'
        }
        function Update-LazySingleDashboard { param($View) }
        function Set-LazyBusy { param($Busy) }
        $state = @{ Work = $null }
        Reset-LazyDeviceView $views.Server
        if ($views.Server.Single.Count -or $views.Server.LogFolder -or $views.Server.LogEntries.Count -or $views.Client.Single.Count -ne 1) {
            throw 'Changing a server name must clear only its stale results and logs.'
        }

        if ($env:OS -eq 'Windows_NT') {
            # Run the real UI initialization without ShowDialog or a live AD dependency.
            Copy-Item (Join-Path $PSScriptRoot '../checks') (Join-Path $folder 'checks') -Recurse
            $saved = New-LazySecuritySettings
            $saved.ServerOU = $serverOU
            $saved.ClientOU = $clientOU
            $saved.OnlineTimeoutMs = 2300
            Save-LazySecuritySettings $path $saved
            $source = Get-Content -LiteralPath $scriptPath -Raw
            $source = $source.Substring(0, $source.IndexOf('$timer.Start()'))
            $harness = Join-Path $folder 'UiSmoke.ps1'
            $source += @'

try {
    if ($ui.MainTabs.Items.Count -ne 5) { throw 'Expected five main tabs.' }
    if ($ui.ConfigServerOU.Text -ne $settings.ServerOU -or $OnlineTimeoutMs -ne 2300) { throw 'Saved settings were not restored to the UI.' }
    foreach ($role in @('Server','Client')) {
        $ui.MainTabs.SelectedItem = $ui[$role + 'Tab']
        $views[$role].Ui.SingleName.Text = $role + '01'
        if ((Get-LazySelectedDevice $views[$role]) -ne ($role + '01')) { throw 'The wrong device name was selected.' }
    }
    $views.Client.Single = @([pscustomobject]@{ Target = 'Client01'; Check = 'OS version'; Status = 'OK'; Detail = 'Client marker'; Data = @() })
    Update-LazySingleDashboard $views.Client
    Start-LazyWork -Kind 'Device status' -View $views.Server -Code {
        [pscustomobject]@{ Target = 'Server01'; Check = 'Windows update'; Status = 'OK'; Detail = 'Server marker'; Data = @() }
        [pscustomobject]@{ Target = 'Server01'; Check = 'Security - Defender'; Status = 'Warning'; Detail = 'Security marker'; Data = @([pscustomobject]@{ Section = 'Findings'; Setting = 'Warning'; Value = 'Review Defender' }) }
    }
    $ui.MainTabs.SelectedItem = $ui.ClientTab
    $timer.Start()
    Add-Type -AssemblyName System.Windows.Forms
    $deadline = (Get-Date).AddSeconds(15)
    while ($state.Work -and (Get-Date) -lt $deadline) {
        [Windows.Forms.Application]::DoEvents()
        Start-Sleep -Milliseconds 50
    }
    if ($state.Work) { throw 'Async server status did not finish.' }
    if ($views.Server.Single[0].Detail -ne 'Server marker' -or $views.Client.Single[0].Detail -ne 'Client marker') {
        throw 'Switching tabs redirected an async completion to the wrong tab.'
    }
    if ($views.Server.Ui.SingleTiles.Children.Count -ne 2 -or $views.Server.Single[1].Check -ne 'Security - Defender') {
        throw 'Security checks must render alongside existing inventory tiles in their originating tab.'
    }
    $views.Server.Ui.SingleName.Text = 'different-server'
    if ($views.Server.Single.Count -or $views.Client.Single.Count -ne 1) { throw 'Name edits must clear only their own stale results.' }
    if ($views.Server.Ui.TileScroll.Background.Color.ToString() -ne '#FFEDE9FE') { throw 'Purple tile background was not applied.' }
    function Start-LazyPreferredDeviceLists { $script:refreshed = $true }
    $ui.ConfigColor.Text = '#DDD6FE'
    $ui.ConfigTimeout.Text = '2400'
    $ui.ConfigSave.RaiseEvent((New-Object Windows.RoutedEventArgs ([Windows.Controls.Primitives.ButtonBase]::ClickEvent)))
    $saved = Read-LazySecuritySettings $settingsPath
    if (-not $script:refreshed -or $saved.TileBackground -ne '#DDD6FE' -or $saved.OnlineTimeoutMs -ne 2400) {
        throw 'The Configuration save button must persist values and refresh the OU lists.'
    }
} finally {
    $timer.Stop()
    $window.Close()
}
'@
            Set-Content -LiteralPath $harness -Value $source -Encoding UTF8
            & $harness
        }
        'LazySecurityAdminTool configuration tests passed.'
    } finally { Remove-Item -LiteralPath $folder -Recurse -Force }
}
