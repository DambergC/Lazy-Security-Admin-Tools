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
.EXAMPLE
    .\LazySecurityAdminTool.ps1 -OnlineTimeoutMs 3000
#>
#requires -Version 5.1
[CmdletBinding()]
param(
    [hashtable] $HealthOptions = @{},
    [ValidateRange(100, 60000)] [int] $OnlineTimeoutMs = 1500
)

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
        Background="#f3f5f9" Foreground="#1f2933" FontFamily="Segoe UI" FontSize="13">
  <Window.Resources>
    <Style TargetType="Button">
      <Setter Property="Background" Value="#2f6fed"/>
      <Setter Property="Foreground" Value="White"/>
      <Setter Property="BorderBrush" Value="#2f6fed"/>
      <Setter Property="BorderThickness" Value="1"/>
      <Setter Property="Padding" Value="12,7"/>
      <Setter Property="Margin" Value="4"/>
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Button">
            <Border x:Name="Chrome" CornerRadius="8" Background="{TemplateBinding Background}"
                    BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="{TemplateBinding BorderThickness}"
                    Padding="{TemplateBinding Padding}" SnapsToDevicePixels="True">
              <ContentPresenter HorizontalAlignment="{TemplateBinding HorizontalContentAlignment}"
                                VerticalAlignment="{TemplateBinding VerticalContentAlignment}"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Chrome" Property="Opacity" Value="0.88"/></Trigger>
              <Trigger Property="IsPressed" Value="True"><Setter TargetName="Chrome" Property="Opacity" Value="0.75"/></Trigger>
              <Trigger Property="IsEnabled" Value="False"><Setter TargetName="Chrome" Property="Opacity" Value="0.45"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style x:Key="Tile" TargetType="Button" BasedOn="{StaticResource {x:Type Button}}">
      <Setter Property="Background" Value="White"/>
      <Setter Property="Foreground" Value="#1f2933"/>
      <Setter Property="BorderThickness" Value="5,1,1,1"/>
      <Setter Property="Padding" Value="12,10"/>
      <Setter Property="Width" Value="216"/>
      <Setter Property="MinHeight" Value="90"/>
      <Setter Property="HorizontalContentAlignment" Value="Left"/>
      <Setter Property="VerticalContentAlignment" Value="Top"/>
    </Style>
    <Style TargetType="TextBox">
      <Setter Property="Background" Value="White"/>
      <Setter Property="Foreground" Value="#1f2933"/>
      <Setter Property="BorderBrush" Value="#d5dae3"/>
      <Setter Property="BorderThickness" Value="1"/>
      <Setter Property="Padding" Value="6"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="TextBox">
            <Border CornerRadius="8" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}"
                    BorderThickness="{TemplateBinding BorderThickness}" Padding="{TemplateBinding Padding}">
              <ScrollViewer x:Name="PART_ContentHost"/>
            </Border>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style TargetType="Border" x:Key="Card">
      <Setter Property="Background" Value="White"/>
      <Setter Property="BorderBrush" Value="#d5dae3"/>
      <Setter Property="BorderThickness" Value="1"/>
      <Setter Property="CornerRadius" Value="10"/>
      <Setter Property="Padding" Value="4"/>
    </Style>
    <Style TargetType="DataGrid">
      <Setter Property="Background" Value="White"/>
      <Setter Property="Foreground" Value="#1f2933"/>
      <Setter Property="RowBackground" Value="White"/>
      <Setter Property="AlternatingRowBackground" Value="#f7f9fc"/>
      <Setter Property="BorderThickness" Value="0"/>
      <Setter Property="GridLinesVisibility" Value="None"/>
      <Setter Property="HeadersVisibility" Value="Column"/>
      <Setter Property="IsReadOnly" Value="True"/>
      <Setter Property="AutoGenerateColumns" Value="False"/>
      <Setter Property="CanUserAddRows" Value="False"/>
      <Setter Property="CanUserDeleteRows" Value="False"/>
      <Setter Property="SelectionMode" Value="Single"/>
      <Setter Property="EnableRowVirtualization" Value="True"/>
      <Setter Property="EnableColumnVirtualization" Value="True"/>
    </Style>
    <Style TargetType="DataGridColumnHeader">
      <Setter Property="Background" Value="#eef2f7"/>
      <Setter Property="Foreground" Value="#4b5563"/>
      <Setter Property="FontWeight" Value="SemiBold"/>
      <Setter Property="Padding" Value="8,6"/>
      <Setter Property="BorderBrush" Value="#d5dae3"/>
      <Setter Property="BorderThickness" Value="0,0,1,1"/>
    </Style>
    <Style TargetType="DataGridCell">
      <Setter Property="Foreground" Value="{Binding Foreground, RelativeSource={RelativeSource AncestorType=DataGridRow}}"/>
      <Setter Property="BorderThickness" Value="0"/>
      <Setter Property="Padding" Value="4"/>
      <Style.Triggers>
        <Trigger Property="IsSelected" Value="True">
          <Setter Property="Background" Value="#dbe7ff"/>
          <Setter Property="Foreground" Value="#1f2933"/>
        </Trigger>
      </Style.Triggers>
    </Style>
    <Style TargetType="DataGridRow">
      <Setter Property="Foreground" Value="#1f2933"/>
      <Style.Triggers>
        <DataTrigger Binding="{Binding Status}" Value="Error"><Setter Property="Foreground" Value="#c92a2a"/></DataTrigger>
        <DataTrigger Binding="{Binding Status}" Value="Warning"><Setter Property="Foreground" Value="#b7791f"/></DataTrigger>
        <DataTrigger Binding="{Binding Status}" Value="Partial"><Setter Property="Foreground" Value="#b7791f"/></DataTrigger>
        <DataTrigger Binding="{Binding Online}" Value="Offline - skipped"><Setter Property="Foreground" Value="#c92a2a"/></DataTrigger>
        <DataTrigger Binding="{Binding Online}" Value="No DNS name"><Setter Property="Foreground" Value="#b7791f"/></DataTrigger>
      </Style.Triggers>
    </Style>
    <Style TargetType="TreeViewItem">
      <Setter Property="Foreground" Value="#1f2933"/>
      <Setter Property="Padding" Value="3"/>
    </Style>
    <Style TargetType="TabItem">
      <Setter Property="Foreground" Value="#4b5563"/>
      <Setter Property="Margin" Value="0,0,4,0"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="TabItem">
            <Border x:Name="Tab" CornerRadius="8,8,0,0" Background="#e5e9f0" BorderBrush="#d5dae3" BorderThickness="1,1,1,0" Padding="12,6">
              <ContentPresenter ContentSource="Header"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsSelected" Value="True">
                <Setter TargetName="Tab" Property="Background" Value="White"/>
                <Setter Property="Foreground" Value="#2f6fed"/>
              </Trigger>
              <Trigger Property="IsMouseOver" Value="True"><Setter Property="Foreground" Value="#2f6fed"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style TargetType="ProgressBar">
      <Setter Property="Foreground" Value="#2f6fed"/>
      <Setter Property="Background" Value="#e5e9f0"/>
      <Setter Property="BorderThickness" Value="0"/>
    </Style>
  </Window.Resources>
  <DockPanel Margin="16">
    <Border DockPanel.Dock="Top" Style="{StaticResource Card}" Padding="14" Margin="0,0,0,8">
      <StackPanel>
        <TextBlock Text="LazySecurityAdminTool" FontSize="24" FontWeight="SemiBold"/>
        <TextBlock Text="Read-only AD and device health | Current user credentials | Dates in UTC" Foreground="#5f6b7a" Margin="0,4,0,10"/>
        <WrapPanel>
          <Button x:Name="Connect" Content="Browse AD"/>
          <Button x:Name="Discover" Content="Load devices in selected scope" IsEnabled="False"/>
          <Button x:Name="Scan" Content="Run health checks for loaded devices" IsEnabled="False"/>
          <CheckBox x:Name="Security" Content="Extended device security checks" VerticalAlignment="Center" Margin="12,0"/>
        </WrapPanel>
        <TextBlock x:Name="Scope" Text="Browse AD, then select the domain, an OU or a container." TextWrapping="Wrap" Margin="4,8"/>
        <TextBlock x:Name="DataScope" Text="No device inventory loaded." TextWrapping="Wrap" Margin="4,0,4,8"/>
        <TextBlock Text="Devices are first probed on WinRM TCP 5985; offline devices are skipped. Device checks: selected subtree. Directory/account checks: entire current domain." Foreground="#5f6b7a" TextWrapping="Wrap" Margin="4,0,4,8"/>
        <ProgressBar x:Name="Progress" Height="5" IsIndeterminate="False" Minimum="0" Maximum="1"/>
      </StackPanel>
    </Border>
    <TextBox x:Name="Status" DockPanel.Dock="Bottom" Text="Ready." IsReadOnly="True" TextWrapping="Wrap" MaxHeight="90" VerticalScrollBarVisibility="Auto" Margin="0,8,0,0"/>
    <Grid>
      <Grid.ColumnDefinitions><ColumnDefinition Width="280"/><ColumnDefinition Width="8"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
      <Border Style="{StaticResource Card}">
        <TreeView x:Name="Directory" Background="Transparent" BorderThickness="0"/>
      </Border>
      <GridSplitter Grid.Column="1" Width="8" HorizontalAlignment="Stretch" Background="Transparent"/>
      <Grid Grid.Column="2">
        <Grid.RowDefinitions>
          <RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/>
          <RowDefinition Height="*"/><RowDefinition Height="8"/><RowDefinition Height="180"/>
        </Grid.RowDefinitions>
        <DockPanel>
          <TextBlock Text="Find" DockPanel.Dock="Left" VerticalAlignment="Center" Margin="4,0,8,0"/>
          <Button x:Name="Clear" DockPanel.Dock="Right" Content="Clear filters"/>
          <TextBox x:Name="Find" ToolTip="Find in all result fields" VerticalContentAlignment="Center"/>
        </DockPanel>
        <TabControl x:Name="Tabs" Grid.Row="1" Background="Transparent" BorderThickness="0" Margin="0,8,0,0"/>
        <ScrollViewer x:Name="TileScroll" Grid.Row="2" MaxHeight="260" VerticalScrollBarVisibility="Auto" Margin="0,4">
          <WrapPanel x:Name="Tiles"/>
        </ScrollViewer>
        <Border Grid.Row="3" Style="{StaticResource Card}">
          <Grid>
            <DataGrid x:Name="Results">
              <DataGrid.Columns>
                <DataGridTextColumn Header="Status" Binding="{Binding Status}" Width="110"/>
                <DataGridTextColumn Header="Check" Binding="{Binding Check}" Width="220"/>
                <DataGridTextColumn Header="Target" Binding="{Binding Target}" Width="210"/>
                <DataGridTextColumn Header="Detail" Binding="{Binding Detail}" Width="*"/>
              </DataGrid.Columns>
            </DataGrid>
            <DataGrid x:Name="DeviceGrid" Visibility="Collapsed">
              <DataGrid.Columns>
                <DataGridTextColumn Header="Name" Binding="{Binding Name}" Width="140"/>
                <DataGridTextColumn Header="Online" Binding="{Binding Online}" Width="120"/>
                <DataGridTextColumn Header="Enabled" Binding="{Binding Enabled}" Width="70"/>
                <DataGridTextColumn Header="Operating system" Binding="{Binding OperatingSystem}" Width="190"/>
                <DataGridTextColumn Header="Last boot (UTC)" Binding="{Binding LastBoot}" Width="130"/>
                <DataGridTextColumn Header="Disk space" Binding="{Binding DiskSpace}" Width="230"/>
                <DataGridTextColumn Header="Latest installed update" Binding="{Binding LatestUpdate}" Width="210"/>
                <DataGridTextColumn Header="Updates" Binding="{Binding InstalledUpdates}" Width="70"/>
                <DataGridTextColumn Header="DNS name" Binding="{Binding DNSHostName}" Width="*"/>
              </DataGrid.Columns>
            </DataGrid>
          </Grid>
        </Border>
        <GridSplitter Grid.Row="4" Height="8" HorizontalAlignment="Stretch" Background="Transparent"/>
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
foreach ($name in @('Connect','Discover','Scan','Security','Scope','DataScope','Progress','Status','Directory','Find','Clear','Tabs','TileScroll','Tiles','Results','DeviceGrid','Detail')) {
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
    $isDevices = $tab -eq 'Devices'
    $ui.Results.Visibility = if ($isDevices) { 'Collapsed' } else { 'Visible' }
    $ui.DeviceGrid.Visibility = if ($isDevices) { 'Visible' } else { 'Collapsed' }
    $rows = if ($isDevices) {
        $state.Devices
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
    if ($isDevices) { $ui.DeviceGrid.ItemsSource = $filtered } else { $ui.Results.ItemsSource = $filtered }
}

function Update-LazyDashboard {
    $ui.Tiles.Children.Clear()
    foreach ($tile in (Get-LazySecurityTiles -Results $state.Results)) {
        $button = New-Object Windows.Controls.Button
        $button.Style = $window.FindResource('Tile')
        $button.BorderBrush = $tile.Color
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
        $stack.Children[0].Foreground = '#5f6b7a'
        $stack.Children[2].FontSize = 11
        $stack.Children[2].Foreground = '#6b7280'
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
foreach ($grid in @($ui.Results, $ui.DeviceGrid)) {
    $grid.Add_SelectionChanged({
        param($sender, $eventArgs)
        if ($sender.SelectedItem) { $ui.Detail.Text = $sender.SelectedItem | ConvertTo-Json -Depth 20 }
    })
}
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
            param($helper, $dn, $report, $options, $timeout)
            $ErrorActionPreference = 'Stop'
            Import-Module ActiveDirectory -ErrorAction Stop
            . $helper
            Invoke-LazySecurityReport -SearchBase $dn -ReportPath $report -HealthOptions $options -OnlineTimeoutMs $timeout
        } -Arguments @($helper, $state.LoadedScope, (Join-Path $PSScriptRoot 'Get-EnvironmentHealth.ps1'), $options, $OnlineTimeoutMs)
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
