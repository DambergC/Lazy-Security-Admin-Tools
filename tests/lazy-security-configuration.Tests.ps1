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
        $settings.DeviceThrottleLimit = 3
        $settings.SelectedButtonColor = '#123456'
        $settings.UnselectedButtonColor = '#abcdef'
        $settings.CompanyName = 'Hogwart & Co'
        $settings.HealthOptions = @{ ServerSecurityChecks = $true; LogServers = @('dc1','dc2'); ThrottleLimit = 3 }
        Save-LazySecuritySettings -Path $path -Settings $settings
        $restored = Read-LazySecuritySettings $path
        if ($restored.ServerOU -ne $settings.ServerOU -or $restored.ClientOU -ne $settings.ClientOU -or
            $restored.OnlineTimeoutMs -ne 2200 -or $restored.DeviceThrottleLimit -ne 3 -or -not $restored.HealthOptions.ServerSecurityChecks -or
            $restored.HealthOptions.LogServers.Count -ne 2 -or $restored.HealthOptions.LogServers[1] -ne 'dc2' -or
            $restored.SelectedButtonColor -ne '#123456' -or $restored.UnselectedButtonColor -ne '#abcdef' -or $restored.CompanyName -ne 'Hogwart & Co') {
            throw 'OU preferences and launch settings must round-trip through XML, including special characters and arrays.'
        }
        $legacy = $settings.Clone()
        foreach ($key in @('SelectedButtonColor','UnselectedButtonColor','CompanyName','DeviceThrottleLimit')) { $legacy.Remove($key) }
        $legacy | Export-Clixml -LiteralPath $path
        $migrated = Read-LazySecuritySettings $path
        if ($migrated.SelectedButtonColor -ne '#ffffff' -or $migrated.UnselectedButtonColor -ne '#e5e9f0' -or $migrated.CompanyName -or $migrated.DeviceThrottleLimit -ne 8) {
            throw 'Legacy settings must load with default appearance values.'
        }
        $restored.TileBackground = '#8B5CF6'
        Save-LazySecuritySettings $path $restored
        if ((Read-LazySecuritySettings $path).TileBackground -ne '#8B5CF6') { throw 'Saving over an existing file must persist the change.' }
        $before = Get-Content -LiteralPath $path -Raw
        foreach ($invalid in @(
            @{ Key = 'TileBackground'; Value = 'purple' },
            @{ Key = 'SelectedButtonColor'; Value = 'red' },
            @{ Key = 'UnselectedButtonColor'; Value = '#abcd' },
            @{ Key = 'CompanyName'; Value = "two`nlines" },
            @{ Key = 'OnlineTimeoutMs'; Value = 99 },
            @{ Key = 'OnlineTimeoutMs'; Value = 60001 },
            @{ Key = 'OnlineTimeoutMs'; Value = 'not a number' },
            @{ Key = 'DeviceThrottleLimit'; Value = 0 },
            @{ Key = 'DeviceThrottleLimit'; Value = 65 },
            @{ Key = 'DeviceThrottleLimit'; Value = 'invalid' },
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
            Copy-Item (Join-Path $PSScriptRoot '../vendor') (Join-Path $folder 'vendor') -Recurse
            $saved = New-LazySecuritySettings
            $saved.ServerOU = $serverOU
            $saved.ClientOU = $clientOU
            $saved.OnlineTimeoutMs = 2300
            Save-LazySecuritySettings $path $saved
            $source = Get-Content -LiteralPath $scriptPath -Raw
            $source = $source.Substring(0, $source.IndexOf('$timer.Start()'))
            $source = $source.Replace("[void][Windows.MessageBox]::Show(`$window, `$ui.Status.Text, 'LazySecurityAdminTool', 'OK', 'Error')", 'throw $ui.Status.Text')
            $harness = Join-Path $folder 'UiSmoke.ps1'
            $source += @'

try {
    if ($ui.MainTabs.Items.Count -ne 5 -or
        (($ui.MainTabs.Items | ForEach-Object Header) -join ',') -ne 'Active Directory,Server,Client,Manual updates,Configuration') {
        throw 'Expected the device browser on the Active Directory tab, without a separate Devices tab.'
    }
    if ($ui.ConfigServerOU.Text -ne $settings.ServerOU -or $OnlineTimeoutMs -ne 2300) { throw 'Saved settings were not restored to the UI.' }
    function Start-LazyPreferredDeviceLists { $script:refreshed = $true }
    $window.Show()
    $ui.MainTabs.SelectedIndex = 3
    $ui.OpenUpdateManager.RaiseEvent((New-Object Windows.RoutedEventArgs ([Windows.Controls.Primitives.ButtonBase]::ClickEvent)))
    if (-not $state.UpdateManager -or $ui.OpenUpdateManager.IsEnabled -or
        $ui.UpdateManagerContainer.Content.Child -ne (& $state.UpdateManager { Get-WinManEmbeddedForm }) -or
        (& $state.UpdateManager { Test-WinManEmbeddedBusy })) {
        throw 'Manual updates must load an idle embedded form in the real WPF tab.'
    }
    & $state.UpdateManager { $sync.Busy = $true }
    try {
        $window.Close()
        if (-not $window.IsVisible -or $ui.UpdateManagerStatus.Text -notmatch 'operation is running') {
            throw 'The main window must remain open and explain why during a local update operation.'
        }
    } finally { & $state.UpdateManager { $sync.Busy = $false } }
    foreach ($role in @('Server','Client')) {
        $ui.MainTabs.SelectedItem = $ui[$role + 'Tab']
        $views[$role].Ui.SingleName.Text = $role + '01'
        if ((Get-LazySelectedDevice $views[$role]) -ne ($role + '01')) { throw 'The wrong device name was selected.' }
    }
    $views.Client.Single = @([pscustomobject]@{ Target = 'Client01'; Check = 'OS version'; Status = 'OK'; Detail = 'Client marker'; Data = @() })
    Update-LazySingleDashboard $views.Client
    Start-LazyWork -Kind 'Device status' -View $views.Server -Code {
        [pscustomobject]@{
            Results = @(
                [pscustomobject]@{ Target = 'Server01'; Check = 'Device online check'; Status = 'OK'; Detail = 'Server marker'; Data = @() }
                [pscustomobject]@{ Target = 'Server01'; Check = 'Security - Defender'; Status = 'Warning'; Detail = 'Security marker'; Data = @([pscustomobject]@{ Section = 'Findings'; Setting = 'Warning'; Value = 'Review Defender' }) }
            )
            LogAvailable = @{ CM = $true; Software = $false; Windows = $true }; LogErrors = @()
        }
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
    if (-not $views.Server.Ui.CmLogs.IsEnabled -or $views.Server.Ui.SoftwareLogs.IsEnabled -or
        -not $views.Server.Ui.WindowsLogs.IsEnabled -or -not $views.Server.Ui.Restart.IsEnabled -or
        $views.Client.Ui.CmLogs.IsEnabled) { throw 'Actions must reflect the originating device status and available log folders.' }
    if ($views.Server.Ui.SingleTiles.Children[0].Content.Children.Count -ne 2) { throw 'Tiles must show only their title and status.' }
    function Show-LazyResultWindow { param($Title, $Detail, $Rows) $script:popup = @{ Title = $Title; Detail = $Detail; Rows = $Rows } }
    $state.DcReport = [pscustomobject]@{
        DomainControllers = @([pscustomobject]@{ HostName = 'dc1.example.com' })
        Results = @(
            [pscustomobject]@{ Target = 'dc1.example.com'; Check = 'Replication'; Status = 'Warning'; Detail = 'DC marker' }
            [pscustomobject]@{ Target = 'example.com'; Check = 'DNS'; Status = 'OK'; Detail = 'Domain marker' }
        )
    }
    Update-LazyDcDashboard
    $ui.DcTiles.Children[0].RaiseEvent((New-Object Windows.RoutedEventArgs ([Windows.Controls.Primitives.ButtonBase]::ClickEvent)))
    if (@($script:popup.Rows).Count -ne 1 -or $script:popup.Rows[0].Detail -ne 'DC marker') {
        throw 'A DC tile must open only its own results in a popup.'
    }
    $ui.DcShowAll.RaiseEvent((New-Object Windows.RoutedEventArgs ([Windows.Controls.Primitives.ButtonBase]::ClickEvent)))
    if (@($script:popup.Rows).Count -ne 2) { throw 'Show all DC results must open all results in a popup.' }
    $state.Results = @([pscustomobject]@{ Target = 'pc1'; Check = 'Disk space'; Status = 'Warning'; Detail = 'Disk marker' })
    $ui.Tabs.SelectedIndex = 0
    Update-LazyDashboard
    $ui.Tiles.Children[0].RaiseEvent((New-Object Windows.RoutedEventArgs ([Windows.Controls.Primitives.ButtonBase]::ClickEvent)))
    if ($script:popup.Rows[0].Detail -ne 'Disk marker' -or $ui.Tabs.SelectedIndex -ne 0) {
        throw 'A device tile must open its results without changing the main view.'
    }
    $views.Server.Ui.SingleTiles.Children[1].RaiseEvent((New-Object Windows.RoutedEventArgs ([Windows.Controls.Primitives.ButtonBase]::ClickEvent)))
    if ($script:popup.Title -ne 'Server01 - Security - Defender' -or $script:popup.Detail -notmatch 'Security marker' -or $script:popup.Rows[0].Value -ne 'Review Defender') {
        throw 'Clicking a tile must open its result and data.'
    }
    $logPath = Join-Path $PSScriptRoot 'smoke.log'
    Set-Content -LiteralPath $logPath -Value 'Error: smoke test'
    Start-LazyWork -Kind 'List logs' -View $views.Server -Code {
        param($folder)
        [pscustomobject]@{ Folder = $folder; Files = @([pscustomobject]@{ Name = 'smoke.log'; FullName = (Join-Path $folder 'smoke.log'); LastWriteTime = '2026-01-01'; SizeKB = 1 }) }
    } -Arguments @($PSScriptRoot)
    $deadline = (Get-Date).AddSeconds(15)
    while ($state.Work -and (Get-Date) -lt $deadline) { [Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 50 }
    if ($state.Work -or -not $views.Server.LogWindow.IsVisible -or $views.Server.Ui.LogFiles.Items.Count -ne 1) { throw 'Log listing must open the popup for the originating device.' }
    $views.Server.Ui.ShowLog.RaiseEvent((New-Object Windows.RoutedEventArgs ([Windows.Controls.Primitives.ButtonBase]::ClickEvent)))
    $deadline = (Get-Date).AddSeconds(15)
    while ($state.Work -and (Get-Date) -lt $deadline) { [Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 50 }
    if ($state.Work -or $views.Server.LogEntries[0].Type -ne 'Error') { throw 'The selected log must open in the popup.' }
    $views.Server.Ui.SingleName.Text = 'different-server'
    if ($views.Server.Single.Count -or $views.Client.Single.Count -ne 1 -or $views.Server.Ui.CmLogs.IsEnabled -or $views.Server.Ui.Restart.IsEnabled -or $views.Server.LogWindow.IsVisible) { throw 'Name edits must clear only their own stale results and actions.' }
    if ($views.Server.Ui.TileScroll.Background.Color.ToString() -ne '#FFEDE9FE') { throw 'Purple tile background was not applied.' }
    $script:refreshed = $false
    $ui.ConfigColor.Text = '#DDD6FE'
    $ui.ConfigSelectedColor.Text = '#123456'
    $ui.ConfigUnselectedColor.Text = '#abcdef'
    $ui.ConfigCompany.Text = 'Example Ltd'
    $ui.ConfigTimeout.Text = '2400'
    $ui.ConfigDeviceThrottle.Text = '4'
    $ui.ConfigSave.RaiseEvent((New-Object Windows.RoutedEventArgs ([Windows.Controls.Primitives.ButtonBase]::ClickEvent)))
    $saved = Read-LazySecuritySettings $settingsPath
    if (-not $script:refreshed -or $saved.TileBackground -ne '#DDD6FE' -or $saved.OnlineTimeoutMs -ne 2400 -or $saved.DeviceThrottleLimit -ne 4 -or
        $saved.SelectedButtonColor -ne '#123456' -or $saved.UnselectedButtonColor -ne '#abcdef' -or
        $window.Title -ne 'LazySecurityAdminTool - Example Ltd' -or
        $window.Resources['SelectedTabBrush'].Color.ToString() -ne '#FF123456') {
        throw 'The Configuration save button must persist values and refresh the OU lists.'
    }
} finally {
    $timer.Stop()
    $window.Close()
}
'@
            Set-Content -LiteralPath $harness -Value $source -Encoding UTF8
            $previousLocalAppData = $env:LOCALAPPDATA
            try { $env:LOCALAPPDATA = $folder; & $harness }
            finally { $env:LOCALAPPDATA = $previousLocalAppData }
        }
        'LazySecurityAdminTool configuration tests passed.'
    } finally { Remove-Item -LiteralPath $folder -Recurse -Force }
}
