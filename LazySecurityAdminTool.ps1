<#
.SYNOPSIS
    Native WPF health dashboard: domain controllers, AD-scoped devices and single-device status.
.DESCRIPTION
    Tabs: Active Directory (one tile per domain controller), Devices (AD browser and
    health tiles) and Single device (Windows Update, reboot, applications, OS, model
    and a table view of CM/software logs).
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
        <DataTrigger Binding="{Binding Type}" Value="Error"><Setter Property="Foreground" Value="#c92a2a"/></DataTrigger>
        <DataTrigger Binding="{Binding Type}" Value="Warning"><Setter Property="Foreground" Value="#b7791f"/></DataTrigger>
      </Style.Triggers>
    </Style>
    <Style TargetType="TreeViewItem">
      <Setter Property="Foreground" Value="#1f2933"/>
      <Setter Property="Padding" Value="3"/>
    </Style>
    <Style TargetType="TabItem">
      <Setter Property="Margin" Value="0,0,4,0"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="TabItem">
            <Border x:Name="Tab" CornerRadius="8,8,0,0" Background="#e5e9f0" BorderBrush="#d5dae3" BorderThickness="1,1,1,0" Padding="12,6" TextElement.Foreground="#4b5563">
              <ContentPresenter ContentSource="Header"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsSelected" Value="True">
                <Setter TargetName="Tab" Property="Background" Value="White"/>
                <Setter TargetName="Tab" Property="TextElement.Foreground" Value="#2f6fed"/>
              </Trigger>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Tab" Property="TextElement.Foreground" Value="#2f6fed"/></Trigger>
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
    <Style x:Key="Secondary" TargetType="Button" BasedOn="{StaticResource {x:Type Button}}">
      <Setter Property="Background" Value="White"/>
      <Setter Property="Foreground" Value="#2f6fed"/>
    </Style>
  </Window.Resources>
  <DockPanel Margin="16">
    <Border DockPanel.Dock="Top" Style="{StaticResource Card}" Padding="14" Margin="0,0,0,8">
      <StackPanel>
        <TextBlock Text="LazySecurityAdminTool" FontSize="24" FontWeight="SemiBold"/>
        <TextBlock Text="Read-only AD and device health | Current user credentials | Report dates in UTC; log times as written by the device" Foreground="#5f6b7a" Margin="0,4,0,8"/>
        <ProgressBar x:Name="Progress" Height="5" IsIndeterminate="False" Minimum="0" Maximum="1"/>
      </StackPanel>
    </Border>
    <TextBox x:Name="Status" DockPanel.Dock="Bottom" Text="Ready." IsReadOnly="True" TextWrapping="Wrap" MaxHeight="90" VerticalScrollBarVisibility="Auto" Margin="0,8,0,0"/>
    <TabControl x:Name="MainTabs" Background="Transparent" BorderThickness="0">
      <TabItem Header="Active Directory">
        <Grid Margin="0,8,0,0">
          <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/>
            <RowDefinition Height="8"/><RowDefinition Height="150"/>
          </Grid.RowDefinitions>
          <WrapPanel>
            <Button x:Name="LoadDcs" Content="Check domain controllers"/>
            <Button x:Name="DcShowAll" Style="{StaticResource Secondary}" Content="Show all results"/>
            <TextBlock x:Name="DcInfo" VerticalAlignment="Center" Margin="8,0" TextWrapping="Wrap"
                       Text="One tile per domain controller in the current domain: availability, replication, DNS, SYSVOL/NETLOGON, DFSR and time."/>
          </WrapPanel>
          <ScrollViewer Grid.Row="1" MaxHeight="320" VerticalScrollBarVisibility="Auto" Margin="0,4">
            <WrapPanel x:Name="DcTiles"/>
          </ScrollViewer>
          <Border Grid.Row="2" Style="{StaticResource Card}">
            <DataGrid x:Name="DcResults">
              <DataGrid.Columns>
                <DataGridTextColumn Header="Status" Binding="{Binding Status}" Width="110"/>
                <DataGridTextColumn Header="Check" Binding="{Binding Check}" Width="220"/>
                <DataGridTextColumn Header="Target" Binding="{Binding Target}" Width="240"/>
                <DataGridTextColumn Header="Detail" Binding="{Binding Detail}" Width="*"/>
              </DataGrid.Columns>
            </DataGrid>
          </Border>
          <GridSplitter Grid.Row="3" Height="8" HorizontalAlignment="Stretch" Background="Transparent"/>
          <TextBox x:Name="DcDetail" Grid.Row="4" IsReadOnly="True" TextWrapping="Wrap" VerticalScrollBarVisibility="Auto" Text="Select a result to see its complete data."/>
        </Grid>
      </TabItem>
      <TabItem Header="Devices">
        <DockPanel Margin="0,8,0,0">
          <StackPanel DockPanel.Dock="Top">
            <WrapPanel>
              <Button x:Name="Connect" Content="Browse AD"/>
              <Button x:Name="Discover" Content="Load devices in selected scope" IsEnabled="False"/>
              <Button x:Name="Scan" Content="Run health checks for loaded devices" IsEnabled="False"/>
              <Button x:Name="OpenSingle" Style="{StaticResource Secondary}" Content="Open selected device" IsEnabled="False"/>
              <CheckBox x:Name="Security" Content="Extended device security checks" VerticalAlignment="Center" Margin="12,0"/>
            </WrapPanel>
            <TextBlock x:Name="Scope" Text="Browse AD, then select the domain, an OU or a container." TextWrapping="Wrap" Margin="4,6"/>
            <TextBlock x:Name="DataScope" Text="No device inventory loaded." TextWrapping="Wrap" Margin="4,0,4,4"/>
            <TextBlock Text="Devices are first probed on WinRM TCP 5985; offline devices are skipped. Device checks: selected subtree. Directory/account checks: entire current domain." Foreground="#5f6b7a" TextWrapping="Wrap" Margin="4,0,4,8"/>
          </StackPanel>
          <Grid>
            <Grid.ColumnDefinitions><ColumnDefinition Width="280"/><ColumnDefinition Width="8"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
            <Border Style="{StaticResource Card}">
              <TreeView x:Name="Directory" Background="Transparent" BorderThickness="0"/>
            </Border>
            <GridSplitter Grid.Column="1" Width="8" HorizontalAlignment="Stretch" Background="Transparent"/>
            <Grid Grid.Column="2">
              <Grid.RowDefinitions>
                <RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/>
                <RowDefinition Height="*"/><RowDefinition Height="8"/><RowDefinition Height="150"/>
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
      </TabItem>
      <TabItem Header="Single device">
        <Grid Margin="0,8,0,0">
          <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/>
            <RowDefinition Height="8"/><RowDefinition Height="Auto"/><RowDefinition Height="1.3*"/>
          </Grid.RowDefinitions>
          <WrapPanel>
            <TextBlock Text="Device" VerticalAlignment="Center" Margin="4,0,8,0"/>
            <ComboBox x:Name="SingleName" IsEditable="True" Width="280" VerticalContentAlignment="Center" Margin="4" Padding="6"
                      ToolTip="Type a computer name or pick one loaded on the Devices tab"/>
            <Button x:Name="SingleRun" Content="Get status"/>
            <Button x:Name="CmLogs" Style="{StaticResource Secondary}" Content="CM logs"/>
            <Button x:Name="SoftwareLogs" Style="{StaticResource Secondary}" Content="Software logs"/>
            <Button x:Name="OpenFolder" Style="{StaticResource Secondary}" Content="Open log folder in Explorer" IsEnabled="False"/>
          </WrapPanel>
          <ScrollViewer Grid.Row="1" MaxHeight="230" VerticalScrollBarVisibility="Auto" Margin="0,4">
            <WrapPanel x:Name="SingleTiles"/>
          </ScrollViewer>
          <Border Grid.Row="2" Style="{StaticResource Card}">
            <DockPanel>
              <TextBlock x:Name="SingleDataTitle" DockPanel.Dock="Top" FontWeight="SemiBold" Margin="6,4" TextWrapping="Wrap"
                         Text="Get status, then click a tile: Windows update, Reboot time, Installed applications, OS version or Device model."/>
              <DataGrid x:Name="SingleData" AutoGenerateColumns="True"/>
            </DockPanel>
          </Border>
          <GridSplitter Grid.Row="3" Height="8" HorizontalAlignment="Stretch" Background="Transparent"/>
          <WrapPanel Grid.Row="4">
            <TextBlock Text="Log" FontWeight="SemiBold" VerticalAlignment="Center" Margin="4,0,8,0"/>
            <ComboBox x:Name="LogFiles" Width="340" DisplayMemberPath="Display" Margin="4" Padding="6"/>
            <Button x:Name="ShowLog" Content="Show log" IsEnabled="False"/>
            <TextBox x:Name="LogFind" Width="220" Margin="4" ToolTip="Filter log rows"/>
            <CheckBox x:Name="LogProblems" Content="Warnings and errors only" VerticalAlignment="Center" Margin="8,0"/>
            <TextBlock x:Name="LogInfo" VerticalAlignment="Center" Margin="8,0" Foreground="#5f6b7a" Text="Choose CM logs or Software logs to list log files."/>
          </WrapPanel>
          <Border Grid.Row="5" Style="{StaticResource Card}">
            <DataGrid x:Name="LogGrid">
              <DataGrid.Columns>
                <DataGridTextColumn Header="Time" Binding="{Binding Time}" Width="150"/>
                <DataGridTextColumn Header="Type" Binding="{Binding Type}" Width="80"/>
                <DataGridTextColumn Header="Component" Binding="{Binding Component}" Width="170"/>
                <DataGridTextColumn Header="Thread" Binding="{Binding Thread}" Width="70"/>
                <DataGridTextColumn Header="Message" Binding="{Binding Message}" Width="*">
                  <DataGridTextColumn.ElementStyle>
                    <Style TargetType="TextBlock"><Setter Property="TextWrapping" Value="Wrap"/></Style>
                  </DataGridTextColumn.ElementStyle>
                </DataGridTextColumn>
              </DataGrid.Columns>
            </DataGrid>
          </Border>
        </Grid>
      </TabItem>
    </TabControl>
  </DockPanel>
</Window>
'@
$reader = New-Object System.Xml.XmlNodeReader $xaml
try { $window = [Windows.Markup.XamlReader]::Load($reader) } finally { $reader.Close() }
$ui = @{}
foreach ($name in @('MainTabs','Connect','Discover','Scan','OpenSingle','Security','Scope','DataScope','Progress','Status','Directory','Find','Clear','Tabs','TileScroll','Tiles','Results','DeviceGrid','Detail',
        'LoadDcs','DcShowAll','DcInfo','DcTiles','DcResults','DcDetail',
        'SingleName','SingleRun','CmLogs','SoftwareLogs','OpenFolder','SingleTiles','SingleDataTitle','SingleData',
        'LogFiles','ShowLog','LogFind','LogProblems','LogInfo','LogGrid')) {
    $ui[$name] = $window.FindName($name)
}
$state = @{
    Work = $null; Domain = $null; LoadedScope = $null
    Devices = @(); Results = @(); Check = $null
    DcReport = $null; DcKey = $null
    Single = @(); LogFolder = $null; LogEntries = @()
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
    $ui.OpenSingle.IsEnabled = -not $Busy -and $null -ne $ui.DeviceGrid.SelectedItem
    foreach ($control in @($ui.LoadDcs, $ui.SingleName, $ui.SingleRun, $ui.CmLogs, $ui.SoftwareLogs, $ui.LogFiles)) { $control.IsEnabled = -not $Busy }
    $ui.ShowLog.IsEnabled = -not $Busy -and $null -ne $ui.LogFiles.SelectedItem
    $ui.OpenFolder.IsEnabled = -not $Busy -and [bool]$state.LogFolder
}

function New-LazyTile {
    param([string] $Title, [string] $Status, [string] $Summary, [string] $Color, $Tag, [scriptblock] $OnClick)
    $button = New-Object Windows.Controls.Button
    $button.Style = $window.FindResource('Tile')
    $button.BorderBrush = $Color
    $button.Tag = $Tag
    $stack = New-Object Windows.Controls.StackPanel
    foreach ($line in @($Title, $Status, $Summary)) {
        $text = New-Object Windows.Controls.TextBlock
        $text.Text = $line
        $text.TextWrapping = 'Wrap'
        [void]$stack.Children.Add($text)
    }
    $stack.Children[0].Foreground = '#5f6b7a'
    $stack.Children[1].FontSize = 17
    $stack.Children[1].FontWeight = 'SemiBold'
    $stack.Children[1].Foreground = $Color
    $stack.Children[2].FontSize = 11
    $stack.Children[2].Foreground = '#6b7280'
    $button.Content = $stack
    $button.Add_Click($OnClick)
    $button
}

function Get-LazySelectedDevice {
    $name = ([string]$ui.SingleName.Text).Trim()
    if (-not (Test-LazyComputerName $name)) { throw "Enter a valid computer name (letters, digits, hyphens and dots): '$name'" }
    $name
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
        [void]$ui.Tiles.Children.Add((New-LazyTile $tile.Check $tile.Status $tile.Summary $tile.Color $tile.Check {
            param($sender, $eventArgs)
            $state.Check = $sender.Tag
            foreach ($item in $ui.Tabs.Items) {
                if ($item.Tag -eq 'All results') { $ui.Tabs.SelectedItem = $item; break }
            }
            $ui.Find.Clear()
            Update-LazyResults
        }))
    }
    Update-LazyResults
}

function Update-LazyDcResults {
    $results = if ($state.DcReport) { @($state.DcReport.Results) } else { @() }
    $hosts = if ($state.DcReport) { @($state.DcReport.DomainControllers | ForEach-Object { [string]$_.HostName }) } else { @() }
    $key = $state.DcKey
    $ui.DcResults.ItemsSource = @($results | Where-Object {
        $target = [string]$_.Target
        $isHost = { param($name) $target -eq $name -or $target.StartsWith("$name/", [StringComparison]::OrdinalIgnoreCase) }
        if (-not $key) { $true }
        elseif ($key -eq '*domain') { -not @($hosts | Where-Object { & $isHost $_ }).Count }
        else { & $isHost $key }
    } | Sort-Object { $rank = @{ Error = 0; Warning = 1; Partial = 2; NotConfigured = 3; OK = 4 }; if ($rank.ContainsKey([string]$_.Status)) { $rank[[string]$_.Status] } else { 3 } }, Target, Check)
}

function Update-LazyDcDashboard {
    $ui.DcTiles.Children.Clear()
    if (-not $state.DcReport) { Update-LazyDcResults; return }
    foreach ($tile in (Get-LazyDomainControllerTiles -DomainControllers $state.DcReport.DomainControllers -Results $state.DcReport.Results)) {
        [void]$ui.DcTiles.Children.Add((New-LazyTile $tile.Title $tile.Status $tile.Summary $tile.Color $tile.Key {
            param($sender, $eventArgs)
            $state.DcKey = $sender.Tag
            $ui.DcDetail.Text = 'Showing results for ' + $(if ($sender.Tag -eq '*domain') { 'domain-wide checks' } else { $sender.Tag })
            Update-LazyDcResults
        }))
    }
    Update-LazyDcResults
}

function Show-LazySingleResult {
    param($Result)
    $ui.SingleDataTitle.Text = '{0}: {1} - {2}' -f $Result.Check, $Result.Status, $Result.Detail
    $ui.SingleData.ItemsSource = (ConvertTo-LazyDataTable -InputObject @($Result.Data)).DefaultView
}

function Update-LazySingleDashboard {
    $ui.SingleTiles.Children.Clear()
    foreach ($result in $state.Single) {
        $summary = if ([string]$result.Detail -and ([string]$result.Detail).Length -gt 160) { ([string]$result.Detail).Substring(0, 157) + '...' } else { [string]$result.Detail }
        [void]$ui.SingleTiles.Children.Add((New-LazyTile $result.Check $result.Status $summary (Get-LazyStatusColor $result.Status) $result {
            param($sender, $eventArgs)
            Show-LazySingleResult $sender.Tag
        }))
    }
    $first = @($state.Single | Where-Object Check -eq 'Windows update') + @($state.Single) | Select-Object -First 1
    if ($first) { Show-LazySingleResult $first }
    else { $ui.SingleData.ItemsSource = $null }
}

function Update-LazyLogView {
    $query = $ui.LogFind.Text
    $problemsOnly = [bool]$ui.LogProblems.IsChecked
    $rows = @($state.LogEntries | Where-Object {
        (-not $problemsOnly -or $_.Type -in @('Error', 'Warning')) -and
        (-not $query -or ('{0} {1} {2}' -f $_.Component, $_.Message, $_.Time).IndexOf($query, [StringComparison]::OrdinalIgnoreCase) -ge 0)
    })
    $ui.LogGrid.ItemsSource = $rows
    if ($state.LogEntries.Count) { $ui.LogInfo.Text = '{0} of {1} rows' -f $rows.Count, $state.LogEntries.Count }
}

function Update-LazyDeviceNames {
    $text = $ui.SingleName.Text
    $ui.SingleName.ItemsSource = @($state.Devices | ForEach-Object { if ($_.DNSHostName) { $_.DNSHostName } else { $_.Name } } | Sort-Object -Unique)
    $ui.SingleName.Text = $text
}

function Start-LazyLogList {
    param([ValidateSet('CM', 'Software')] [string] $Kind)
    try {
        $name = Get-LazySelectedDevice
        $folder = Get-LazyDeviceLogFolder -ComputerName $name -Kind $Kind
        Start-LazyWork -Kind 'List logs' -Code {
            param($helper, $folder)
            $ErrorActionPreference = 'Stop'
            . $helper
            [pscustomobject]@{ Folder = $folder; Files = @(Get-LazyLogFiles -Path $folder) }
        } -Arguments @($helper, $folder)
    } catch { $ui.Status.Text = "$Kind logs failed: $($_.Exception.Message)" }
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
        Set-LazyBusy ($null -ne $state.Work)
    })
}
$ui.DcResults.Add_SelectionChanged({
    if ($ui.DcResults.SelectedItem) { $ui.DcDetail.Text = $ui.DcResults.SelectedItem | ConvertTo-Json -Depth 20 }
})
$ui.DcShowAll.Add_Click({ $state.DcKey = $null; $ui.DcDetail.Text = 'Showing all results.'; Update-LazyDcResults })
$ui.OpenSingle.Add_Click({
    $device = $ui.DeviceGrid.SelectedItem
    if (-not $device) { return }
    $ui.SingleName.Text = $(if ($device.DNSHostName) { $device.DNSHostName } else { $device.Name })
    $ui.MainTabs.SelectedIndex = 2
})
$ui.LogFind.Add_TextChanged({ Update-LazyLogView })
$ui.LogProblems.Add_Click({ Update-LazyLogView })
$ui.LogFiles.Add_SelectionChanged({ Set-LazyBusy ($null -ne $state.Work) })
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
$ui.LoadDcs.Add_Click({
    try {
        Start-LazyWork -Kind 'Domain controllers' -Code {
            param($helper, $checks)
            $ErrorActionPreference = 'Stop'
            Import-Module ActiveDirectory -ErrorAction Stop
            . $helper
            Invoke-LazyDomainControllerReport -ChecksPath $checks 6>$null
        } -Arguments @($helper, (Join-Path $PSScriptRoot 'checks'))
    } catch { $ui.Status.Text = "Domain controller checks failed: $($_.Exception.Message)" }
})
$ui.SingleRun.Add_Click({
    try {
        $name = Get-LazySelectedDevice
        $state.Single = @()
        Update-LazySingleDashboard
        $ui.SingleDataTitle.Text = "Collecting status for $name..."
        Start-LazyWork -Kind 'Device status' -Code {
            param($helper, $checks, $name, $timeout)
            $ErrorActionPreference = 'Stop'
            . (Join-Path $checks 'Format-HealthDate.ps1')
            . (Join-Path $checks 'Get-InstalledUpdateHealth.ps1')
            . $helper
            Get-LazySingleDeviceStatus -ComputerName $name -OnlineTimeoutMs $timeout
        } -Arguments @($helper, (Join-Path $PSScriptRoot 'checks'), $name, $OnlineTimeoutMs)
    } catch { $ui.Status.Text = "Device status failed: $($_.Exception.Message)" }
})
$ui.SingleName.Add_KeyDown({
    param($sender, $eventArgs)
    if ($eventArgs.Key -eq 'Return' -and $ui.SingleRun.IsEnabled) { $ui.SingleRun.RaiseEvent((New-Object Windows.RoutedEventArgs ([Windows.Controls.Primitives.ButtonBase]::ClickEvent))) }
})
$ui.CmLogs.Add_Click({ Start-LazyLogList -Kind CM })
$ui.SoftwareLogs.Add_Click({ Start-LazyLogList -Kind Software })
$ui.OpenFolder.Add_Click({
    try { Start-Process -FilePath explorer.exe -ArgumentList ('"{0}"' -f $state.LogFolder) }
    catch { $ui.Status.Text = "Could not open Explorer: $($_.Exception.Message)" }
})
$ui.ShowLog.Add_Click({
    $file = $ui.LogFiles.SelectedItem
    if (-not $file) { return }
    try {
        Start-LazyWork -Kind 'Read log' -Code {
            param($helper, $path)
            $ErrorActionPreference = 'Stop'
            . $helper
            Read-LazyLogFile -Path $path
        } -Arguments @($helper, $file.FullName)
    } catch { $ui.Status.Text = "Read log failed: $($_.Exception.Message)" }
})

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
                $ui.DataScope.Text = 'No device inventory loaded.'
                $ui.Detail.Clear()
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
                Update-LazyDeviceNames
                $ui.Status.Text = "$($output.Count) devices loaded (all descendant computer objects, including disabled accounts)."
            }
            'Health checks' {
                $state.Devices = @($output[0].Devices)
                $state.Results = @($output[0].Results)
                $state.Check = $null
                $ui.Tabs.SelectedIndex = 0
                Update-LazyDeviceNames
                Update-LazyDashboard
                $ui.Status.Text = 'Completed {0:u} | Scope: {1} | {2} devices | {3} results. Click a tile for all targets; select a row for full data.' -f [datetime]::UtcNow, $state.LoadedScope, $state.Devices.Count, $state.Results.Count
            }
            'Domain controllers' {
                $state.DcReport = $output[-1]
                $state.DcKey = $null
                Update-LazyDcDashboard
                $ui.DcInfo.Text = 'Domain {0}: {1} domain controller(s), checked {2:u}. Click a tile to filter.' -f $state.DcReport.Domain, @($state.DcReport.DomainControllers).Count, [datetime]::UtcNow
                $ui.Status.Text = "$(@($state.DcReport.Results).Count) domain controller results."
            }
            'Device status' {
                $state.Single = @($output)
                Update-LazySingleDashboard
                $ui.Status.Text = 'Status for {0} collected {1:u}. Click a tile to see its data.' -f $state.Single[0].Target, [datetime]::UtcNow
            }
            'List logs' {
                $state.LogFolder = $output[0].Folder
                $state.LogEntries = @()
                $ui.LogFiles.ItemsSource = @($output[0].Files | ForEach-Object {
                    $_ | Add-Member -NotePropertyName Display -NotePropertyValue ('{0}  ({1}, {2} KB)' -f $_.Name, $_.LastWriteTime, $_.SizeKB) -PassThru
                })
                if ($ui.LogFiles.Items.Count) { $ui.LogFiles.SelectedIndex = 0 }
                Update-LazyLogView
                $ui.LogInfo.Text = '{0} log file(s) in {1}' -f $ui.LogFiles.Items.Count, $state.LogFolder
                $ui.Status.Text = $ui.LogInfo.Text
            }
            'Read log' {
                $log = $output[0]
                $state.LogEntries = @($log.Entries)
                Update-LazyLogView
                $ui.Status.Text = '{0}: {1} rows{2}' -f $log.Path, $state.LogEntries.Count, $(if ($log.Truncated) { ' (large file: only the last 10 MB was read)' })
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
