<#
.SYNOPSIS
    Native WPF health dashboard with an Active Directory scope browser.
.DESCRIPTION
    Select a domain, OU or container to inventory all descendant computer objects,
    including workstations and disabled accounts. Reuses Get-EnvironmentHealth.ps1
    without an XML configuration. Domain-wide checks retain their original scope.
    Requires Windows, Windows PowerShell 5.1, STA and the ActiveDirectory RSAT module.
.EXAMPLE
    powershell.exe -NoProfile -STA -File .\LazySecurityAdminTool.ps1
.EXAMPLE
    .\LazySecurityAdminTool.ps1 -HealthOptions @{ SccmProvider = 'sccm01'; SiteCode = 'ABC' }
#>
#requires -Version 5.1
[CmdletBinding()]
param([hashtable] $HealthOptions = @{})

$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'LazySecurityAdminTool requires Windows and WPF.' }
if ([System.Threading.Thread]::CurrentThread.ApartmentState -ne 'STA') {
    throw 'Start with powershell.exe -NoProfile -STA -File .\LazySecurityAdminTool.ps1'
}
foreach ($key in $HealthOptions.Keys) {
    if ($key -in @('ConfigPath', 'Servers', 'DomainControllers')) { throw "HealthOptions cannot override $key." }
}
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase
. (Join-Path $PSScriptRoot 'checks/Get-LazySecurityDashboard.ps1')

[xml]$xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="LazySecurityAdminTool" Width="1400" Height="900" MinWidth="1000" MinHeight="650"
        Background="#14141a" Foreground="#e8e8ee" FontFamily="Segoe UI" FontSize="13">
  <Window.Resources>
    <Style TargetType="Button">
      <Setter Property="Background" Value="#3a3a46"/>
      <Setter Property="Foreground" Value="White"/>
      <Setter Property="Padding" Value="12,7"/>
      <Setter Property="Margin" Value="4"/>
    </Style>
    <Style TargetType="TextBox">
      <Setter Property="Background" Value="#2a2a35"/>
      <Setter Property="Foreground" Value="#e8e8ee"/>
      <Setter Property="BorderBrush" Value="#444452"/>
      <Setter Property="Padding" Value="6"/>
    </Style>
    <Style TargetType="DataGridColumnHeader">
      <Setter Property="Background" Value="#2a2a35"/>
      <Setter Property="Foreground" Value="#b9b9c6"/>
      <Setter Property="Padding" Value="8,6"/>
    </Style>
    <Style TargetType="DataGridCell">
      <Setter Property="Foreground" Value="{Binding Foreground, RelativeSource={RelativeSource AncestorType=DataGridRow}}"/>
      <Setter Property="BorderThickness" Value="0"/>
    </Style>
    <Style TargetType="DataGridRow">
      <Setter Property="Foreground" Value="#e8e8ee"/>
      <Style.Triggers>
        <DataTrigger Binding="{Binding Status}" Value="Error"><Setter Property="Foreground" Value="#e36262"/></DataTrigger>
        <DataTrigger Binding="{Binding Status}" Value="Warning"><Setter Property="Foreground" Value="#e7b549"/></DataTrigger>
        <DataTrigger Binding="{Binding Status}" Value="Partial"><Setter Property="Foreground" Value="#e7b549"/></DataTrigger>
      </Style.Triggers>
    </Style>
    <Style TargetType="TreeViewItem">
      <Setter Property="Foreground" Value="#e8e8ee"/>
      <Setter Property="Padding" Value="3"/>
    </Style>
    <Style TargetType="TabItem">
      <Setter Property="Foreground" Value="#14141a"/>
      <Setter Property="Padding" Value="8,5"/>
    </Style>
  </Window.Resources>
  <DockPanel Margin="16">
    <StackPanel DockPanel.Dock="Top">
      <TextBlock Text="LazySecurityAdminTool" FontSize="24" FontWeight="SemiBold"/>
      <TextBlock Text="Read-only AD and device health | Current user credentials | Dates in UTC" Foreground="#9b9baa" Margin="0,4,0,10"/>
      <WrapPanel>
        <Button x:Name="Connect" Content="Browse AD"/>
        <Button x:Name="Discover" Content="Load devices in selected scope" IsEnabled="False"/>
        <Button x:Name="Scan" Content="Run health checks for loaded devices" IsEnabled="False"/>
        <CheckBox x:Name="Security" Content="Extended device security checks" Foreground="#e8e8ee" VerticalAlignment="Center" Margin="12,0"/>
      </WrapPanel>
      <TextBlock x:Name="Scope" Text="Browse AD, then select the domain, an OU or a container." TextWrapping="Wrap" Margin="4,8"/>
      <TextBlock x:Name="DataScope" Text="No device inventory loaded." TextWrapping="Wrap" Margin="4,0,4,8"/>
      <TextBlock Text="Device checks: selected subtree. Directory/account checks: entire current domain. Remote checks can take several minutes." Foreground="#9b9baa" TextWrapping="Wrap" Margin="4,0,4,8"/>
      <ProgressBar x:Name="Progress" Height="4" IsIndeterminate="False" Minimum="0" Maximum="1"/>
    </StackPanel>
    <TextBox x:Name="Status" DockPanel.Dock="Bottom" Text="Ready." IsReadOnly="True" TextWrapping="Wrap" MaxHeight="90" VerticalScrollBarVisibility="Auto" Margin="0,8,0,0"/>
    <Grid>
      <Grid.ColumnDefinitions><ColumnDefinition Width="280"/><ColumnDefinition Width="6"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
      <TreeView x:Name="Directory" Background="#1b1b22" BorderBrush="#33333f" Margin="0,8,0,0"/>
      <GridSplitter Grid.Column="1" Width="6" HorizontalAlignment="Stretch" Background="#33333f"/>
      <Grid Grid.Column="2" Margin="10,8,0,0">
        <Grid.RowDefinitions>
          <RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/>
          <RowDefinition Height="*"/><RowDefinition Height="6"/><RowDefinition Height="180"/>
        </Grid.RowDefinitions>
        <DockPanel>
          <TextBlock Text="Find" DockPanel.Dock="Left" VerticalAlignment="Center" Margin="8,0"/>
          <Button x:Name="Clear" DockPanel.Dock="Right" Content="Clear filters"/>
          <TextBox x:Name="Find" ToolTip="Find in all result fields" VerticalContentAlignment="Center"/>
        </DockPanel>
        <TabControl x:Name="Tabs" Grid.Row="1" Background="#1b1b22" BorderBrush="#33333f" Margin="0,8"/>
        <ScrollViewer x:Name="TileScroll" Grid.Row="2" MaxHeight="260" VerticalScrollBarVisibility="Auto">
          <WrapPanel x:Name="Tiles"/>
        </ScrollViewer>
        <DataGrid x:Name="Results" Grid.Row="3" IsReadOnly="True" AutoGenerateColumns="False"
                  CanUserAddRows="False" CanUserDeleteRows="False" SelectionMode="Single"
                  Background="#1b1b22" Foreground="#e8e8ee" RowBackground="#1d1d25"
                  AlternatingRowBackground="#22222b" BorderBrush="#33333f" GridLinesVisibility="None"
                  EnableRowVirtualization="True" EnableColumnVirtualization="True">
          <DataGrid.Columns>
            <DataGridTextColumn Header="Status" Binding="{Binding Status}" Width="110"/>
            <DataGridTextColumn Header="Check" Binding="{Binding Check}" Width="220"/>
            <DataGridTextColumn Header="Target" Binding="{Binding Target}" Width="210"/>
            <DataGridTextColumn Header="Detail" Binding="{Binding Detail}" Width="*"/>
          </DataGrid.Columns>
        </DataGrid>
        <GridSplitter Grid.Row="4" Height="6" HorizontalAlignment="Stretch" Background="#33333f"/>
        <TextBox x:Name="Detail" Grid.Row="5" IsReadOnly="True" TextWrapping="Wrap"
                 VerticalScrollBarVisibility="Auto" Text="Select a result to see its complete data."/>
      </Grid>
    </Grid>
  </DockPanel>
</Window>
'@
$reader = New-Object System.Xml.XmlNodeReader $xaml
try { $window = [Windows.Markup.XamlReader]::Load($reader) } finally { $reader.Close() }
$ui = @{}
foreach ($name in @('Connect','Discover','Scan','Security','Scope','DataScope','Progress','Status','Directory','Find','Clear','Tabs','TileScroll','Tiles','Results','Detail')) {
    $ui[$name] = $window.FindName($name)
}
$state = @{
    Work = $null; Domain = $null; LoadedScope = $null
    Devices = @(); Results = @(); Check = $null
}

function Set-LazyBusy {
    param([bool] $Busy)
    $ui.Progress.IsIndeterminate = $Busy
    $ui.Connect.IsEnabled = -not $Busy
    $ui.Directory.IsEnabled = -not $Busy
    $ui.Security.IsEnabled = -not $Busy
    $ui.Discover.IsEnabled = -not $Busy -and $null -ne $ui.Directory.SelectedItem
    $ui.Scan.IsEnabled = -not $Busy -and $state.Devices.Count -gt 0 -and
        $null -ne $ui.Directory.SelectedItem -and $state.LoadedScope -eq $ui.Directory.SelectedItem.Tag.DN
}

function Start-LazyWork {
    param([string] $Kind, [scriptblock] $Code, [object[]] $Arguments = @(), $Node)
    if ($state.Work) { throw 'An operation is already running.' }
    $ps = [PowerShell]::Create()
    try {
        [void]$ps.AddScript($Code.ToString())
        foreach ($argument in $Arguments) { [void]$ps.AddArgument($argument) }
        $handle = $ps.BeginInvoke()
        $state.Work = @{ PowerShell = $ps; Handle = $handle; Kind = $Kind; Node = $Node }
        Set-LazyBusy $true
        $ui.Status.Text = "$Kind running..."
    } catch {
        $ps.Dispose()
        throw
    }
}

function New-LazyNode {
    param([string] $Name, [string] $DN)
    $node = New-Object Windows.Controls.TreeViewItem
    $node.Header = $Name
    $node.Tag = @{ DN = $DN; Loaded = $false }
    [void]$node.Items.Add('Expand to browse...')
    $node.Add_Expanded({
        param($sender, $eventArgs)
        if ($eventArgs.OriginalSource -ne $sender -or $sender.Tag.Loaded -or $state.Work) { return }
        try {
            Start-LazyWork -Kind 'Browse containers' -Node $sender -Code {
                param($helper, $dn)
                $ErrorActionPreference = 'Stop'
                Import-Module ActiveDirectory -ErrorAction Stop
                . $helper
                Get-LazySecurityContainers -SearchBase $dn
            } -Arguments @((Join-Path $PSScriptRoot 'checks/Get-LazySecurityDashboard.ps1'), $sender.Tag.DN)
        } catch { $ui.Status.Text = "Browse failed: $($_.Exception.Message)" }
    })
    $node
}

function Update-LazyResults {
    $tab = if ($ui.Tabs.SelectedItem) { [string]$ui.Tabs.SelectedItem.Tag } else { 'Overview' }
    $ui.TileScroll.Visibility = if ($tab -eq 'Overview') { 'Visible' } else { 'Collapsed' }
    $query = $ui.Find.Text
    $rows = if ($tab -eq 'Devices') {
        foreach ($device in $state.Devices) {
            [pscustomobject]@{
                Status = $(if ($device.Enabled) { 'Enabled' } else { 'Disabled' })
                Check = $device.Name; Target = $device.DNSHostName
                Detail = $device.OperatingSystem; Data = @($device)
            }
        }
    } else {
        foreach ($result in $state.Results) {
            if ($state.Check -and $result.Check -ne $state.Check) { continue }
            if ($tab -eq 'Overview' -and $result.Status -notin @('Error','Warning','Partial')) { continue }
            if ($tab -notin @('Overview','All results') -and (Get-LazySecurityGroup $result.Check) -ne $tab) { continue }
            $result
        }
    }
    $filtered = @($rows | Where-Object {
        -not $query -or ($_ | ConvertTo-Json -Depth 20 -Compress).IndexOf($query, [StringComparison]::OrdinalIgnoreCase) -ge 0
    })
    $ui.Results.ItemsSource = $filtered
}

function Update-LazyDashboard {
    $ui.Tiles.Children.Clear()
    foreach ($tile in (Get-LazySecurityTiles -Results $state.Results)) {
        $button = New-Object Windows.Controls.Button
        $button.Width = 216
        $button.MinHeight = 90
        $button.Background = '#23232c'
        $button.BorderBrush = $tile.Color
        $button.BorderThickness = '4,0,0,0'
        $button.HorizontalContentAlignment = 'Left'
        $button.Tag = $tile.Check
        $stack = New-Object Windows.Controls.StackPanel
        foreach ($line in @($tile.Check, $tile.Status, $tile.Summary)) {
            $text = New-Object Windows.Controls.TextBlock
            $text.Text = $line
            $text.TextWrapping = 'Wrap'
            [void]$stack.Children.Add($text)
        }
        $stack.Children[1].FontSize = 17
        $stack.Children[1].FontWeight = 'SemiBold'
        $stack.Children[1].Foreground = $tile.Color
        $stack.Children[2].FontSize = 11
        $button.Content = $stack
        $button.Add_Click({
            param($sender, $eventArgs)
            $state.Check = $sender.Tag
            foreach ($item in $ui.Tabs.Items) {
                if ($item.Tag -eq 'All results') { $ui.Tabs.SelectedItem = $item; break }
            }
            $ui.Find.Clear()
            Update-LazyResults
        })
        [void]$ui.Tiles.Children.Add($button)
    }
    Update-LazyResults
}

foreach ($name in @('Overview','Active Directory','Privileged access','Security posture','Certificates','gMSA','Backups','Server operations','Configuration Manager','Servers','Other','All results','Devices')) {
    $tab = New-Object Windows.Controls.TabItem
    $tab.Header = $name
    $tab.Tag = $name
    [void]$ui.Tabs.Items.Add($tab)
}
$ui.Tabs.SelectedIndex = 0
$ui.Tabs.Add_SelectionChanged({ Update-LazyResults })
$ui.Find.Add_TextChanged({ Update-LazyResults })
$ui.Clear.Add_Click({ $state.Check = $null; $ui.Find.Clear(); Update-LazyResults })
$ui.Results.Add_SelectionChanged({
    if ($ui.Results.SelectedItem) {
        $ui.Detail.Text = $ui.Results.SelectedItem | ConvertTo-Json -Depth 20
    }
})
$ui.Directory.Add_SelectedItemChanged({
    if ($ui.Directory.SelectedItem) {
        $ui.Scope.Text = 'Selected subtree: ' + $ui.Directory.SelectedItem.Tag.DN
    }
    Set-LazyBusy ($null -ne $state.Work)
})
$helper = Join-Path $PSScriptRoot 'checks/Get-LazySecurityDashboard.ps1'
$ui.Connect.Add_Click({
    try {
        Start-LazyWork -Kind 'Connect AD' -Code {
            $ErrorActionPreference = 'Stop'
            Import-Module ActiveDirectory -ErrorAction Stop
            Get-ADDomain -ErrorAction Stop | Select-Object DNSRoot, DistinguishedName
        }
    } catch { $ui.Status.Text = "Connection failed: $($_.Exception.Message)" }
})
$ui.Discover.Add_Click({
    try {
        Start-LazyWork -Kind 'Load devices' -Code {
            param($helper, $dn)
            $ErrorActionPreference = 'Stop'
            Import-Module ActiveDirectory -ErrorAction Stop
            . $helper
            Get-LazySecurityDevices -SearchBase $dn
        } -Arguments @($helper, $ui.Directory.SelectedItem.Tag.DN)
    } catch { $ui.Status.Text = "Discovery failed: $($_.Exception.Message)" }
})
$ui.Scan.Add_Click({
    try {
        $state.Results = @()
        $state.Check = $null
        $ui.DataScope.Text = 'No device inventory loaded.'
        $ui.Detail.Clear()
        $ui.Detail.Clear()
        Update-LazyDashboard
        $options = @{}
        foreach ($key in $HealthOptions.Keys) { $options[$key] = $HealthOptions[$key] }
        $options.ServerSecurityChecks = [bool]$ui.Security.IsChecked
        Start-LazyWork -Kind 'Health checks' -Code {
            param($helper, $dn, $report, $options)
            $ErrorActionPreference = 'Stop'
            Import-Module ActiveDirectory -ErrorAction Stop
            . $helper
            Invoke-LazySecurityReport -SearchBase $dn -ReportPath $report -HealthOptions $options
        } -Arguments @($helper, $state.LoadedScope, (Join-Path $PSScriptRoot 'Get-EnvironmentHealth.ps1'), $options)
    } catch { $ui.Status.Text = "Health checks failed: $($_.Exception.Message)" }
})
$ui.Security.IsChecked = [bool]$HealthOptions.ServerSecurityChecks

$timer = New-Object Windows.Threading.DispatcherTimer
$timer.Interval = [TimeSpan]::FromMilliseconds(250)
$timer.Add_Tick({
    $work = $state.Work
    if (-not $work -or -not $work.Handle.IsCompleted) { return }
    try {
        $output = @($work.PowerShell.EndInvoke($work.Handle))
        if ($work.PowerShell.HadErrors) { throw ($work.PowerShell.Streams.Error | Out-String) }
        switch ($work.Kind) {
            'Connect AD' {
                $state.Domain = $output[0]
                $state.LoadedScope = $null
                $state.Devices = @()
                $state.Results = @()
                $state.Check = $null
                $ui.Directory.Items.Clear()
                [void]$ui.Directory.Items.Add((New-LazyNode $state.Domain.DNSRoot $state.Domain.DistinguishedName))
                $ui.Directory.Items[0].IsSelected = $true
                Update-LazyDashboard
                $ui.Status.Text = 'Connected. Expand the domain to browse OUs and containers, or load all domain devices.'
            }
            'Browse containers' {
                $work.Node.Items.Clear()
                foreach ($container in $output) {
                    [void]$work.Node.Items.Add((New-LazyNode $container.Name $container.DistinguishedName))
                }
                $work.Node.Tag.Loaded = $true
                $ui.Status.Text = "$($output.Count) child containers loaded."
            }
            'Load devices' {
                $state.Devices = $output
                $state.LoadedScope = $ui.Directory.SelectedItem.Tag.DN
                $ui.DataScope.Text = 'Displayed device scope: ' + $state.LoadedScope
                $state.Results = @()
                $state.Check = $null
                $ui.Detail.Clear()
                Update-LazyDashboard
                $ui.Tabs.SelectedIndex = $ui.Tabs.Items.Count - 1
                $ui.Status.Text = "$($output.Count) devices loaded (all descendant computer objects, including disabled accounts)."
            }
            'Health checks' {
                $state.Devices = @($output[0].Devices)
                $state.Results = @($output[0].Results)
                $state.Check = $null
                $ui.Tabs.SelectedIndex = 0
                Update-LazyDashboard
                $ui.Status.Text = 'Completed {0:u} | Scope: {1} | {2} devices | {3} results. Click a tile for all targets; select a row for full data.' -f [datetime]::UtcNow, $state.LoadedScope, $state.Devices.Count, $state.Results.Count
            }
        }
    } catch {
        if ($work.Kind -eq 'Browse containers') { $work.Node.IsExpanded = $false }
        $ui.Status.Text = "$($work.Kind) failed: $($_.Exception.Message)"
        [void][Windows.MessageBox]::Show($window, $ui.Status.Text, 'LazySecurityAdminTool', 'OK', 'Error')
    } finally {
        $work.PowerShell.Dispose()
        $state.Work = $null
        Set-LazyBusy $false
    }
})
$window.Add_Closing({
    param($sender, $eventArgs)
    if ($state.Work) {
        $eventArgs.Cancel = $true
        $ui.Status.Text = 'An operation is running. Wait for it to finish before closing the tool.'
    }
})
$timer.Start()
try { [void]$window.ShowDialog() } finally { $timer.Stop() }
