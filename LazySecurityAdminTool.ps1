<#
.SYNOPSIS
    Native WPF health dashboard: domain controllers, AD-scoped devices and single-device status.
.DESCRIPTION
    Tabs: Active Directory (including multi-device health), Server, Client and
    Configuration. OU preferences and settings are saved beside this script.
    Select a domain, OU or container to inventory all descendant computer objects,
    including workstations and disabled accounts. Reuses Get-EnvironmentHealth.ps1
    without the collector's report XML. Domain-wide checks retain their original scope.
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
Add-Type -AssemblyName System.Windows.Forms
. (Join-Path $PSScriptRoot 'checks/Get-LazySecurityDashboard.ps1')
$settingsPath = Join-Path $PSScriptRoot 'LazySecurityAdminTool.settings.xml'
try { $settings = Read-LazySecuritySettings -Path $settingsPath }
catch {
    [void][Windows.MessageBox]::Show("Cannot load settings: $($_.Exception.Message)`n$settingsPath", 'LazySecurityAdminTool', 'OK', 'Error')
    throw
}
if ($PSBoundParameters.ContainsKey('HealthOptions')) { $settings.HealthOptions = $HealthOptions }
else { $HealthOptions = $settings.HealthOptions }
if ($PSBoundParameters.ContainsKey('OnlineTimeoutMs')) { $settings.OnlineTimeoutMs = $OnlineTimeoutMs }
else { $OnlineTimeoutMs = [int]$settings.OnlineTimeoutMs }

[xml]$xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="LazySecurityAdminTool" Width="1400" Height="900" MinWidth="1000" MinHeight="650"
        Background="#f3f5f9" Foreground="#1f2933" FontFamily="Segoe UI" FontSize="13">
  <Window.Resources>
    <SolidColorBrush x:Key="SelectedTabBrush" Color="#ffffff"/>
    <SolidColorBrush x:Key="UnselectedTabBrush" Color="#e5e9f0"/>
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
      <Setter Property="Padding" Value="8,6"/>
      <Setter Property="Width" Value="170"/>
      <Setter Property="MinHeight" Value="58"/>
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
            <Border x:Name="Tab" CornerRadius="8,8,0,0" Background="{DynamicResource UnselectedTabBrush}" BorderBrush="#d5dae3" BorderThickness="1,1,1,0" Padding="12,6" TextElement.Foreground="#4b5563">
              <ContentPresenter ContentSource="Header"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsSelected" Value="True">
                <Setter TargetName="Tab" Property="Background" Value="{DynamicResource SelectedTabBrush}"/>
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
        <TextBlock x:Name="ToolTitle" Text="LazySecurityAdminTool" FontSize="24" FontWeight="SemiBold"/>
        <TextBlock Text="Read-only AD and device health | Current user credentials | Report dates in UTC; log times as written by the device" Foreground="#5f6b7a" Margin="0,4,0,8"/>
        <ProgressBar x:Name="Progress" Height="5" IsIndeterminate="False" Minimum="0" Maximum="1"/>
      </StackPanel>
    </Border>
    <TextBox x:Name="Status" DockPanel.Dock="Bottom" Text="Ready." IsReadOnly="True" TextWrapping="Wrap" MaxHeight="90" VerticalScrollBarVisibility="Auto" Margin="0,8,0,0"/>
    <TabControl x:Name="MainTabs" Background="Transparent" BorderThickness="0">
      <TabItem Header="Active Directory">
        <DockPanel Margin="0,8,0,0">
          <StackPanel DockPanel.Dock="Top">
            <WrapPanel>
              <Button x:Name="LoadDcs" Content="Check domain controllers"/>
              <Button x:Name="DcShowAll" Style="{StaticResource Secondary}" Content="Show all DC results"/>
              <TextBlock x:Name="DcInfo" VerticalAlignment="Center" Margin="8,0" TextWrapping="Wrap"
                         Text="Domain controller availability, replication, DNS, SYSVOL/NETLOGON, DFSR and time."/>
            </WrapPanel>
            <ScrollViewer x:Name="DcTileScroll" MaxHeight="160" VerticalScrollBarVisibility="Auto" Margin="0,4">
              <WrapPanel x:Name="DcTiles"/>
            </ScrollViewer>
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
      <TabItem x:Name="ServerTab" Header="Server">
        <Grid Margin="0,8,0,0">
          <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/>
          </Grid.RowDefinitions>
          <WrapPanel>
            <ComboBox x:Name="ServerSingleName" IsEditable="True" Width="280" VerticalContentAlignment="Center" Margin="4" Padding="6"
                      ToolTip="Type a server name or select one from the preferred Server OU"/>
            <Button x:Name="ServerRefresh" Content="Refresh OU list" Style="{StaticResource Secondary}"/>
            <Button x:Name="ServerSingleRun" Content="Get status"/>
            <TextBlock x:Name="ServerScope" Text="Set the preferred Server OU in Configuration, or enter a name." TextWrapping="Wrap" Margin="4"/>
          </WrapPanel>
          <ScrollViewer x:Name="ServerTileScroll" Grid.Row="1" VerticalScrollBarVisibility="Auto" Margin="0,4">
            <WrapPanel x:Name="ServerSingleTiles"/>
          </ScrollViewer>
          <WrapPanel Grid.Row="2">
            <Button x:Name="ServerRestart" Style="{StaticResource Secondary}" Content="Restart" IsEnabled="False"/>
            <Button x:Name="ServerShutdown" Style="{StaticResource Secondary}" Content="Shutdown" IsEnabled="False"/>
            <Button x:Name="ServerCmLogs" Style="{StaticResource Secondary}" Content="CM logs" IsEnabled="False"/>
            <Button x:Name="ServerSoftwareLogs" Style="{StaticResource Secondary}" Content="Software logs" IsEnabled="False"/>
            <Button x:Name="ServerWindowsLogs" Style="{StaticResource Secondary}" Content="Windows logs" IsEnabled="False"/>
            <Button x:Name="ServerEventViewer" Style="{StaticResource Secondary}" Content="Event viewer" IsEnabled="False"/>
          </WrapPanel>
        </Grid>
      </TabItem>
      <TabItem x:Name="ClientTab" Header="Client">
        <Grid Margin="0,8,0,0">
          <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/>
          </Grid.RowDefinitions>
          <WrapPanel>
            <ComboBox x:Name="ClientSingleName" IsEditable="True" Width="280" VerticalContentAlignment="Center" Margin="4" Padding="6"
                      ToolTip="Type a client name or select one from the preferred Device OU"/>
            <Button x:Name="ClientRefresh" Content="Refresh OU list" Style="{StaticResource Secondary}"/>
            <Button x:Name="ClientSingleRun" Content="Get status"/>
            <TextBlock x:Name="ClientScope" Text="Set the preferred Device OU in Configuration, or enter a name." TextWrapping="Wrap" Margin="4"/>
          </WrapPanel>
          <ScrollViewer x:Name="ClientTileScroll" Grid.Row="1" VerticalScrollBarVisibility="Auto" Margin="0,4">
            <WrapPanel x:Name="ClientSingleTiles"/>
          </ScrollViewer>
          <WrapPanel Grid.Row="2">
            <Button x:Name="ClientRestart" Style="{StaticResource Secondary}" Content="Restart" IsEnabled="False"/>
            <Button x:Name="ClientShutdown" Style="{StaticResource Secondary}" Content="Shutdown" IsEnabled="False"/>
            <Button x:Name="ClientCmLogs" Style="{StaticResource Secondary}" Content="CM logs" IsEnabled="False"/>
            <Button x:Name="ClientSoftwareLogs" Style="{StaticResource Secondary}" Content="Software logs" IsEnabled="False"/>
            <Button x:Name="ClientWindowsLogs" Style="{StaticResource Secondary}" Content="Windows logs" IsEnabled="False"/>
            <Button x:Name="ClientEventViewer" Style="{StaticResource Secondary}" Content="Event viewer" IsEnabled="False"/>
          </WrapPanel>
        </Grid>
      </TabItem>
      <TabItem x:Name="WinManTab" Header="WinMan Update">
        <ScrollViewer Margin="0,8,0,0" VerticalScrollBarVisibility="Auto">
          <StackPanel MaxWidth="1100" HorizontalAlignment="Left">
            <Border Style="{StaticResource Card}" Padding="14" Margin="4">
              <StackPanel>
                <TextBlock Text="WinManUpdateTool1" FontSize="20" FontWeight="SemiBold"/>
                <TextBlock Text="Portable manual Windows update manager - offline scan, download queue, install, uninstall, cleanup and 22H2 service upgrade."
                           TextWrapping="Wrap" Foreground="#5f6b7a" Margin="0,6,0,10"/>
                <WrapPanel>
                  <Button x:Name="WinManOpen" Content="Open WinManUpdateTool1"/>
                  <CheckBox x:Name="WinManNoElevate" Content="Start without elevation" VerticalAlignment="Center" Margin="12,8"/>
                </WrapPanel>
              </StackPanel>
            </Border>
            <Grid Margin="4,8">
              <Grid.ColumnDefinitions><ColumnDefinition Width="180"/><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
              <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
              <TextBlock Text="Catalog (.cab)" VerticalAlignment="Center" Margin="4"/>
              <TextBox x:Name="WinManCatalog" Grid.Column="1" Margin="4"/>
              <Button x:Name="WinManCatalogBrowse" Grid.Column="2" Content="Browse..." Style="{StaticResource Secondary}"/>
              <TextBlock Text="WSUS server" Grid.Row="1" VerticalAlignment="Center" Margin="4"/>
              <TextBox x:Name="WinManWsus" Grid.Row="1" Grid.Column="1" Margin="4"
                       ToolTip="Optional http://server:8530[/Content] or UNC WSUS content path"/>
              <TextBlock Text="Working folder" Grid.Row="2" VerticalAlignment="Center" Margin="4"/>
              <TextBox x:Name="WinManWorkDir" Grid.Row="2" Grid.Column="1" Margin="4"
                       ToolTip="Optional. Defaults to the portable WinMan vendor folder."/>
              <Button x:Name="WinManWorkDirBrowse" Grid.Row="2" Grid.Column="2" Content="Browse..." Style="{StaticResource Secondary}"/>
            </Grid>
            <Border Style="{StaticResource Card}" Padding="14" Margin="4">
              <StackPanel>
                <TextBlock Text="Included features" FontWeight="SemiBold" Margin="0,0,0,6"/>
                <TextBlock TextWrapping="Wrap" Text="&#8226; Scan &amp; Install and offline catalog scanning&#10;&#8226; Download selected updates and a persistent download queue&#10;&#8226; SHA-1 verification, Microsoft CDN/WSUS fallback and forced re-download&#10;&#8226; Install .msu, .cab, .msi and .exe packages&#10;&#8226; Reboot-required handling and MSRT (KB890830) handling&#10;&#8226; Uninstall updates and servicing packages&#10;&#8226; WinSxS, Windows Update cache and downloaded-file cleanup&#10;&#8226; Windows 10 22H2 enablement package service workflow&#10;&#8226; Portable settings, audit log and install-state recording"/>
              </StackPanel>
            </Border>
            <TextBlock Text="WinManUpdateTool1 is bundled locally from AfanasievAA/WinManUpdateTool1 (MIT). Its full feature set runs in a separate native WinForms window."
                       TextWrapping="Wrap" Foreground="#5f6b7a" Margin="8,8,8,4"/>
          </StackPanel>
        </ScrollViewer>
      </TabItem>
      <TabItem Header="Configuration">
        <Grid Margin="0,8,0,0">
          <Grid.ColumnDefinitions><ColumnDefinition Width="320"/><ColumnDefinition Width="16"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
          <DockPanel>
            <Button x:Name="ConfigBrowse" DockPanel.Dock="Top" Content="Browse OUs in current domain"/>
            <TreeView x:Name="ConfigDirectory"/>
          </DockPanel>
          <ScrollViewer Grid.Column="2" VerticalScrollBarVisibility="Auto">
            <Grid>
              <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="16"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
              <StackPanel>
              <TextBlock Text="Select an OU in the tree, then assign it to Server or Client. Descendant computer objects populate the matching dropdown." TextWrapping="Wrap" Margin="4,8"/>
              <Button x:Name="ConfigUseServer" Content="Use selected OU for Server"/>
              <TextBox x:Name="ConfigServerOU" IsReadOnly="True" Margin="4"/>
              <Button x:Name="ConfigClearServer" Content="Clear Server OU" Style="{StaticResource Secondary}"/>
              <Button x:Name="ConfigUseClient" Content="Use selected OU for Client"/>
              <TextBox x:Name="ConfigClientOU" IsReadOnly="True" Margin="4"/>
              <Button x:Name="ConfigClearClient" Content="Clear Client OU" Style="{StaticResource Secondary}"/>
              </StackPanel>
              <StackPanel Grid.Column="2">
              <TextBlock Text="Background behind tiles (#RRGGBB). Default: purple #ede9fe." Margin="4,12,4,4"/>
              <TextBox x:Name="ConfigColor" Margin="4"/>
              <TextBlock Text="Selected tab button color (#RRGGBB)" Margin="4,12,4,4"/>
              <TextBox x:Name="ConfigSelectedColor" Margin="4"/>
              <TextBlock Text="Unselected tab button color (#RRGGBB)" Margin="4,12,4,4"/>
              <TextBox x:Name="ConfigUnselectedColor" Margin="4"/>
              <TextBlock Text="Company name (optional)" Margin="4,12,4,4"/>
              <TextBox x:Name="ConfigCompany" MaxLength="100" Margin="4"/>
              <TextBlock Text="Device online timeout (100-60000 ms)" Margin="4,12,4,4"/>
              <TextBox x:Name="ConfigTimeout" Margin="4"/>
              <TextBlock Text="Maximum simultaneous device checks (1-64)" Margin="4,12,4,4"/>
              <TextBox x:Name="ConfigDeviceThrottle" Margin="4"/>
              <TextBlock Text="The extended-security checkbox and current HealthOptions launch parameters are also saved. Do not store credentials or secrets here." TextWrapping="Wrap" Margin="4,12"/>
              <Button x:Name="ConfigSave" Content="Save settings and refresh dropdowns"/>
              <TextBlock x:Name="ConfigPath" TextWrapping="Wrap" Margin="4,12"/>
              </StackPanel>
            </Grid>
          </ScrollViewer>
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
        'LoadDcs','DcShowAll','DcInfo','DcTiles','DcTileScroll','ServerTab','ClientTab','WinManTab',
        'WinManOpen','WinManNoElevate','WinManCatalog','WinManCatalogBrowse','WinManWsus','WinManWorkDir','WinManWorkDirBrowse',
        'ConfigBrowse','ConfigDirectory','ConfigUseServer','ConfigUseClient','ConfigClearServer','ConfigClearClient',
        'ConfigServerOU','ConfigClientOU','ConfigColor','ConfigSelectedColor','ConfigUnselectedColor','ConfigCompany','ToolTitle','ConfigTimeout','ConfigDeviceThrottle','ConfigSave','ConfigPath')) {
    $ui[$name] = $window.FindName($name)
}
$state = @{
    Work = $null; Domain = $null; LoadedScope = $null
    Devices = @(); Results = @(); Check = $null
    DcReport = $null
}
$views = @{}
[xml]$logXaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Logs" Width="1100" Height="650" WindowStartupLocation="CenterOwner">
  <DockPanel Margin="10">
    <WrapPanel DockPanel.Dock="Top">
      <ComboBox x:Name="LogFiles" Width="340" DisplayMemberPath="Display" Margin="4"/>
      <Button x:Name="ShowLog" Content="Show log" Margin="4" Padding="8,4"/>
      <Button x:Name="OpenFolder" Content="Open log folder in Explorer" Margin="4" Padding="8,4"/>
      <TextBox x:Name="LogFind" Width="180" Margin="4" ToolTip="Filter log rows"/>
      <CheckBox x:Name="LogProblems" Content="Warnings and errors only" VerticalAlignment="Center" Margin="8,0"/>
      <TextBlock x:Name="LogInfo" VerticalAlignment="Center" Margin="8,0" TextWrapping="Wrap"/>
    </WrapPanel>
    <DataGrid x:Name="LogGrid" IsReadOnly="True" CanUserAddRows="False" AutoGenerateColumns="False">
      <DataGrid.RowStyle>
        <Style TargetType="DataGridRow">
          <Style.Triggers>
            <DataTrigger Binding="{Binding Type}" Value="Error"><Setter Property="Foreground" Value="#c92a2a"/></DataTrigger>
            <DataTrigger Binding="{Binding Type}" Value="Warning"><Setter Property="Foreground" Value="#b7791f"/></DataTrigger>
          </Style.Triggers>
        </Style>
      </DataGrid.RowStyle>
      <DataGrid.Columns>
        <DataGridTextColumn Header="Time" Binding="{Binding Time}" Width="150"/>
        <DataGridTextColumn Header="Type" Binding="{Binding Type}" Width="80"/>
        <DataGridTextColumn Header="Component" Binding="{Binding Component}" Width="170"/>
        <DataGridTextColumn Header="Thread" Binding="{Binding Thread}" Width="70"/>
        <DataGridTextColumn Header="Message" Binding="{Binding Message}" Width="*"/>
      </DataGrid.Columns>
    </DataGrid>
  </DockPanel>
</Window>
'@
foreach ($role in @('Server','Client')) {
    $controls = @{}
    foreach ($name in @('SingleName','Refresh','Scope','SingleRun','Restart','Shutdown','CmLogs','SoftwareLogs','WindowsLogs','EventViewer','TileScroll','SingleTiles')) {
        $controls[$name] = $window.FindName($role + $name)
    }
    $logReader = New-Object System.Xml.XmlNodeReader $logXaml
    try { $logWindow = [Windows.Markup.XamlReader]::Load($logReader) } finally { $logReader.Close() }
    $logWindow.Add_Closing({ param($sender, $eventArgs) $eventArgs.Cancel = $true; $sender.Hide() })
    foreach ($name in @('OpenFolder','LogFiles','ShowLog','LogFind','LogProblems','LogInfo','LogGrid')) {
        $controls[$name] = $logWindow.FindName($name)
    }
    $views[$role] = @{ Role = $role; Ui = $controls; Single = @(); LogWindow = $logWindow; LogFolder = $null; LogEntries = @(); LogAvailable = @{}; Online = $false; Target = ''; UpdatingNames = $false }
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
    foreach ($control in @($ui.LoadDcs, $ui.ConfigBrowse, $ui.ConfigDirectory, $ui.ConfigUseServer, $ui.ConfigUseClient,
            $ui.ConfigClearServer, $ui.ConfigClearClient, $ui.ConfigColor, $ui.ConfigSelectedColor, $ui.ConfigUnselectedColor, $ui.ConfigCompany, $ui.ConfigTimeout, $ui.ConfigDeviceThrottle, $ui.ConfigSave,
            $ui.WinManOpen, $ui.WinManNoElevate, $ui.WinManCatalog, $ui.WinManCatalogBrowse, $ui.WinManWsus, $ui.WinManWorkDir, $ui.WinManWorkDirBrowse)) {
        $control.IsEnabled = -not $Busy
    }
    foreach ($view in $views.Values) {
        foreach ($name in @('SingleName','Refresh','SingleRun','LogFiles')) { $view.Ui[$name].IsEnabled = -not $Busy }
        foreach ($name in @('Restart','Shutdown','EventViewer')) { $view.Ui[$name].IsEnabled = -not $Busy -and $view.Online }
        foreach ($kind in @('CM','Software','Windows')) {
            $name = if ($kind -eq 'CM') { 'CmLogs' } else { $kind + 'Logs' }
            $view.Ui[$name].IsEnabled = -not $Busy -and [bool]$view.LogAvailable[$kind]
        }
        $view.Ui.ShowLog.IsEnabled = -not $Busy -and $null -ne $view.Ui.LogFiles.SelectedItem
        $view.Ui.OpenFolder.IsEnabled = -not $Busy -and [bool]$view.LogFolder
    }
}

function New-LazyTile {
    param([string] $Title, [string] $Status, [string] $Summary, [string] $Color, $Tag, [scriptblock] $OnClick)
    $button = New-Object Windows.Controls.Button
    $button.Style = $window.FindResource('Tile')
    $button.BorderBrush = $Color
    $button.Tag = $Tag
    $stack = New-Object Windows.Controls.StackPanel
    foreach ($line in @($Title, $Status)) {
        $text = New-Object Windows.Controls.TextBlock
        $text.Text = $line
        $text.TextWrapping = 'Wrap'
        [void]$stack.Children.Add($text)
    }
    $stack.Children[0].Foreground = '#5f6b7a'
    $stack.Children[1].FontSize = 14
    $stack.Children[1].FontWeight = 'SemiBold'
    $stack.Children[1].Foreground = $Color
    $button.Content = $stack
    $button.Add_Click($OnClick)
    $button
}

function Show-LazyResultWindow {
    param([string] $Title, [string] $Detail, [object[]] $Rows)
    $detailWindow = New-Object Windows.Window
    $detailWindow.Title = $Title
    $detailWindow.Owner = $window
    $detailWindow.Width = 900
    $detailWindow.Height = 600
    $detailWindow.WindowStartupLocation = 'CenterOwner'
    $panel = New-Object Windows.Controls.DockPanel
    $text = New-Object Windows.Controls.TextBlock
    $text.Text = $Detail
    $text.TextWrapping = 'Wrap'
    $text.Margin = '10'
    [Windows.Controls.DockPanel]::SetDock($text, 'Top')
    [void]$panel.Children.Add($text)
    $grid = New-Object Windows.Controls.DataGrid
    $grid.IsReadOnly = $true
    $grid.AutoGenerateColumns = $true
    $grid.CanUserAddRows = $false
    $grid.ItemsSource = (ConvertTo-LazyDataTable -InputObject $Rows).DefaultView
    [void]$panel.Children.Add($grid)
    $detailWindow.Content = $panel
    $detailWindow.Show()
}

function Get-LazySelectedDevice {
    param([hashtable] $View)
    $name = ([string]$View.Ui.SingleName.Text).Trim()
    if (-not (Test-LazyComputerName $name)) { throw "Enter a valid computer name (letters, digits, hyphens and dots): '$name'" }
    $name
}

function Start-LazyWork {
    param([string] $Kind, [scriptblock] $Code, [object[]] $Arguments = @(), $Node, $View)
    if ($state.Work) { throw 'An operation is already running.' }
    $ps = [PowerShell]::Create()
    try {
        [void]$ps.AddScript($Code.ToString())
        foreach ($argument in $Arguments) { [void]$ps.AddArgument($argument) }
        $handle = $ps.BeginInvoke()
        $state.Work = @{ PowerShell = $ps; Handle = $handle; Kind = $Kind; Node = $Node; View = $View }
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
        [void]$ui.Tiles.Children.Add((New-LazyTile $tile.Check $tile.Status $tile.Summary $tile.Color @{ Check = $tile.Check; Summary = $tile.Summary } {
            param($sender, $eventArgs)
            Show-LazyResultWindow $sender.Tag.Check $sender.Tag.Summary @($state.Results | Where-Object Check -eq $sender.Tag.Check)
        }))
    }
    Update-LazyResults
}

function Get-LazyDcResults {
    param([string] $Key)
    $results = if ($state.DcReport) { @($state.DcReport.Results) } else { @() }
    $hosts = if ($state.DcReport) { @($state.DcReport.DomainControllers | ForEach-Object { [string]$_.HostName }) } else { @() }
    @($results | Where-Object {
        $target = [string]$_.Target
        $isHost = { param($name) $target -eq $name -or $target.StartsWith("$name/", [StringComparison]::OrdinalIgnoreCase) }
        if (-not $key) { $true }
        elseif ($key -eq '*domain') { -not @($hosts | Where-Object { & $isHost $_ }).Count }
        else { & $isHost $key }
    } | Sort-Object { $rank = @{ Error = 0; Warning = 1; Partial = 2; NotConfigured = 3; OK = 4 }; if ($rank.ContainsKey([string]$_.Status)) { $rank[[string]$_.Status] } else { 3 } }, Target, Check)
}

function Update-LazyDcDashboard {
    $ui.DcTiles.Children.Clear()
    if (-not $state.DcReport) { return }
    foreach ($tile in (Get-LazyDomainControllerTiles -DomainControllers $state.DcReport.DomainControllers -Results $state.DcReport.Results)) {
        [void]$ui.DcTiles.Children.Add((New-LazyTile $tile.Title $tile.Status $tile.Summary $tile.Color @{ Key = $tile.Key; Title = $tile.Title; Summary = $tile.Summary } {
            param($sender, $eventArgs)
            Show-LazyResultWindow $sender.Tag.Title $sender.Tag.Summary @(Get-LazyDcResults $sender.Tag.Key)
        }))
    }
}

function Update-LazySingleDashboard {
    param([hashtable] $View)
    $View.Ui.SingleTiles.Children.Clear()
    foreach ($result in $View.Single) {
        $summary = if ([string]$result.Detail -and ([string]$result.Detail).Length -gt 160) { ([string]$result.Detail).Substring(0, 157) + '...' } else { [string]$result.Detail }
        [void]$View.Ui.SingleTiles.Children.Add((New-LazyTile $result.Check $result.Status $summary (Get-LazyStatusColor $result.Status) @{ View = $View; Result = $result } {
            param($sender, $eventArgs)
            $result = $sender.Tag.Result
            Show-LazyResultWindow "$($result.Target) - $($result.Check)" "$($result.Status): $($result.Detail)" @($result.Data)
        }))
    }
}

function Update-LazyLogView {
    param([hashtable] $View)
    $query = $View.Ui.LogFind.Text
    $problemsOnly = [bool]$View.Ui.LogProblems.IsChecked
    $rows = @($View.LogEntries | Where-Object {
        (-not $problemsOnly -or $_.Type -in @('Error', 'Warning')) -and
        (-not $query -or ('{0} {1} {2}' -f $_.Component, $_.Message, $_.Time).IndexOf($query, [StringComparison]::OrdinalIgnoreCase) -ge 0)
    })
    $View.Ui.LogGrid.ItemsSource = $rows
    $View.Ui.LogInfo.Text = '{0} of {1} rows' -f $rows.Count, $View.LogEntries.Count
}

function Reset-LazyDeviceView {
    param([hashtable] $View)
    $View.Target = $View.Ui.SingleName.Text
    $View.Single = @()
    Update-LazySingleDashboard $View
    $View.Online = $false
    $View.LogAvailable = @{}
    $View.LogFolder = $null
    $View.LogEntries = @()
    $View.Ui.LogFiles.ItemsSource = @()
    Update-LazyLogView $View
    if ($View.LogWindow) { $View.LogWindow.Hide() }
    Set-LazyBusy ($null -ne $state.Work)
}

function Set-LazyPreferredDeviceLists {
    param([object[]] $Lists)
    foreach ($list in $Lists) {
        $view = $views[$list.Role]
        $text = $view.Ui.SingleName.Text
        $view.UpdatingNames = $true
        try {
            $view.Ui.SingleName.ItemsSource = @($list.Devices | ForEach-Object { if ($_.DNSHostName) { $_.DNSHostName } else { $_.Name } } | Sort-Object -Unique)
            $view.Ui.SingleName.Text = $text
        } finally { $view.UpdatingNames = $false }
        $view.Ui.Scope.Text = if ($list.Error) { "$($list.Scope): $($list.Error)" }
            elseif (-not $list.Scope) { "No preferred $($list.Role) OU configured. Enter a name or set an OU in Configuration." }
            else { '{0}: {1} computer(s)' -f $list.Scope, $view.Ui.SingleName.Items.Count }
    }
}

function Start-LazyPreferredDeviceLists {
    Start-LazyWork -Kind 'Preferred OU lists' -Code {
        param($helper, $serverOU, $clientOU)
        $ErrorActionPreference = 'Stop'
        . $helper
        if ($serverOU -or $clientOU) { Import-Module ActiveDirectory -ErrorAction Stop }
        Get-LazyPreferredDeviceLists -ServerOU $serverOU -ClientOU $clientOU
    } -Arguments @($helper, $settings.ServerOU, $settings.ClientOU)
}

function Set-LazyTileBackground {
    foreach ($control in @($ui.TileScroll, $ui.DcTileScroll, $views.Server.Ui.TileScroll, $views.Client.Ui.TileScroll)) {
        $control.Background = $settings.TileBackground
        $control.Padding = '6'
    }
}

function Set-LazyAppearance {
    Set-LazyTileBackground
    $window.Resources['SelectedTabBrush'] = [Windows.Media.BrushConverter]::new().ConvertFromString($settings.SelectedButtonColor)
    $window.Resources['UnselectedTabBrush'] = [Windows.Media.BrushConverter]::new().ConvertFromString($settings.UnselectedButtonColor)
    $title = 'LazySecurityAdminTool'
    if ($settings.CompanyName.Trim()) { $title += ' - ' + $settings.CompanyName.Trim() }
    $window.Title = $title
    $ui.ToolTitle.Text = $title
}

function Start-LazyLogList {
    param([hashtable] $View, [ValidateSet('CM', 'Software', 'Windows')] [string] $Kind)
    try {
        $name = Get-LazySelectedDevice $View
        $folder = Get-LazyDeviceLogFolder -ComputerName $name -Kind $Kind
        Start-LazyWork -Kind 'List logs' -View $View -Code {
            param($helper, $folder, $recursive)
            $ErrorActionPreference = 'Stop'
            . $helper
            [pscustomobject]@{ Folder = $folder; Files = @(Get-LazyLogFiles -Path $folder -Recurse:$recursive) }
        } -Arguments @($helper, $folder, ($Kind -eq 'Windows'))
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
$ui.DcShowAll.Add_Click({ Show-LazyResultWindow 'Domain controller results' 'All domain controller results.' @(Get-LazyDcResults) })
$ui.OpenSingle.Add_Click({
    $device = $ui.DeviceGrid.SelectedItem
    if (-not $device) { return }
    $role = if ($device.OperatingSystem -match 'Server') { 'Server' } else { 'Client' }
    $views[$role].Ui.SingleName.Text = $(if ($device.DNSHostName) { $device.DNSHostName } else { $device.Name })
    $ui.MainTabs.SelectedItem = $ui[$role + 'Tab']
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
$ui.WinManCatalogBrowse.Add_Click({
    $dialog = New-Object Microsoft.Win32.OpenFileDialog
    $dialog.Title = 'Select wsusscn2.cab'
    $dialog.Filter = 'Windows Update catalog (*.cab)|*.cab|All files (*.*)|*.*'
    if ($dialog.ShowDialog() -eq $true) { $ui.WinManCatalog.Text = $dialog.FileName }
})
$ui.WinManWorkDirBrowse.Add_Click({
    $dialog = New-Object System.Windows.Forms.FolderBrowserDialog
    $dialog.Description = 'Select the WinManUpdateTool1 working folder'
    $dialog.ShowNewFolderButton = $true
    if ($dialog.ShowDialog() -eq 'OK') { $ui.WinManWorkDir.Text = $dialog.SelectedPath }
})
$ui.WinManOpen.Add_Click({
    try {
        Add-Type -AssemblyName System.Windows.Forms
        $winManScript = Join-Path $PSScriptRoot 'vendor\WinManUpdateTool1\WinManUpdateTool1.ps1'
        if (-not (Test-Path -LiteralPath $winManScript -PathType Leaf)) { throw "WinManUpdateTool1 is missing: $winManScript" }
        $arguments = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-STA', '-File', ('"{0}"' -f $winManScript))
        if ($ui.WinManCatalog.Text.Trim()) { $arguments += '-CatalogPath', ('"{0}"' -f $ui.WinManCatalog.Text.Trim()) }
        if ($ui.WinManWsus.Text.Trim()) { $arguments += '-WsusServer', ('"{0}"' -f $ui.WinManWsus.Text.Trim()) }
        if ($ui.WinManWorkDir.Text.Trim()) { $arguments += '-WorkDir', ('"{0}"' -f $ui.WinManWorkDir.Text.Trim()) }
        if ($ui.WinManNoElevate.IsChecked) { $arguments += '-NoElevate' }
        Start-Process -FilePath 'powershell.exe' -ArgumentList $arguments -WorkingDirectory (Split-Path $winManScript -Parent) -ErrorAction Stop
        $ui.Status.Text = 'WinManUpdateTool1 opened in a separate native window.'
    } catch { $ui.Status.Text = "Could not open WinManUpdateTool1: $($_.Exception.Message)" }
})
$nameDescriptor = [ComponentModel.DependencyPropertyDescriptor]::FromProperty([Windows.Controls.ComboBox]::TextProperty, [Windows.Controls.ComboBox])
foreach ($view in $views.Values) {
    foreach ($control in $view.Ui.Values) { $control.Tag = $view }
    $view.Ui.SingleRun.Add_Click({
        param($sender, $eventArgs)
        $view = $sender.Tag
        try {
            $name = Get-LazySelectedDevice $view
            $view.Single = @()
            $view.Online = $false
            $view.LogAvailable = @{}
            $view.LogFolder = $null
            $view.LogEntries = @()
            $view.Ui.LogFiles.ItemsSource = @()
            $view.LogWindow.Hide()
            Update-LazySingleDashboard $view
            Start-LazyWork -Kind 'Device status' -View $view -Code {
                param($helper, $checks, $name, $timeout, $throttle)
                $ErrorActionPreference = 'Stop'
                . (Join-Path $checks 'Format-HealthDate.ps1')
                . (Join-Path $checks 'Get-InstalledUpdateHealth.ps1')
                . $helper
                $results = @(Get-LazySingleDeviceStatus -ComputerName $name -OnlineTimeoutMs $timeout -ThrottleLimit $throttle)
                $available = @{}
                $logErrors = @()
                foreach ($kind in @('CM', 'Software', 'Windows')) {
                    $folder = Get-LazyDeviceLogFolder -ComputerName $name -Kind $kind
                    try { $available[$kind] = Test-Path -LiteralPath $folder -PathType Container -ErrorAction Stop }
                    catch {
                        $available[$kind] = $false
                        $logErrors += "${kind}: $($_.Exception.Message)"
                    }
                }
                [pscustomobject]@{ Results = $results; LogAvailable = $available; LogErrors = $logErrors }
            } -Arguments @($helper, (Join-Path $PSScriptRoot 'checks'), $name, $OnlineTimeoutMs, ([int]$settings.DeviceThrottleLimit))
        } catch { $ui.Status.Text = "Device status failed: $($_.Exception.Message)" }
    })
    $view.Ui.SingleName.Add_KeyDown({
        param($sender, $eventArgs)
        $button = $sender.Tag.Ui.SingleRun
        if ($eventArgs.Key -eq 'Return' -and $button.IsEnabled) {
            $button.RaiseEvent((New-Object Windows.RoutedEventArgs ([Windows.Controls.Primitives.ButtonBase]::ClickEvent)))
        }
    })
    $view.NameChanged = [EventHandler]{
        param($sender, $eventArgs)
        $view = $sender.Tag
        if (-not $view.UpdatingNames -and $view.Target -ne $view.Ui.SingleName.Text) { Reset-LazyDeviceView $view }
    }
    $nameDescriptor.AddValueChanged($view.Ui.SingleName, $view.NameChanged)
    $view.Ui.Refresh.Add_Click({
        try { Start-LazyPreferredDeviceLists }
        catch { $ui.Status.Text = "OU refresh failed: $($_.Exception.Message)" }
    })
    $view.Ui.CmLogs.Add_Click({ param($sender, $eventArgs) Start-LazyLogList -View $sender.Tag -Kind CM })
    $view.Ui.SoftwareLogs.Add_Click({ param($sender, $eventArgs) Start-LazyLogList -View $sender.Tag -Kind Software })
    $view.Ui.WindowsLogs.Add_Click({ param($sender, $eventArgs) Start-LazyLogList -View $sender.Tag -Kind Windows })
    foreach ($action in @('Restart','Shutdown')) {
        $view.Ui[$action].Add_Click({
            param($sender, $eventArgs)
            $view = $sender.Tag
            $action = [string]$sender.Content
            try {
                $name = Get-LazySelectedDevice $view
                if ([Windows.MessageBox]::Show($window, "$action $name? Unsaved work may be lost.", 'Confirm remote action', 'YesNo', 'Warning') -ne 'Yes') { return }
                Start-LazyWork -Kind $action -View $view -Code {
                    param($name, $action)
                    $ErrorActionPreference = 'Stop'
                    if ($action -eq 'Restart') { Restart-Computer -ComputerName $name -ErrorAction Stop }
                    else { Stop-Computer -ComputerName $name -ErrorAction Stop }
                } -Arguments @($name, $action)
            } catch { $ui.Status.Text = "$action failed: $($_.Exception.Message)" }
        })
    }
    $view.Ui.EventViewer.Add_Click({
        param($sender, $eventArgs)
        try {
            $name = Get-LazySelectedDevice $sender.Tag
            Start-Process -FilePath 'mmc.exe' -ArgumentList @('eventvwr.msc', "/computer:$name") -ErrorAction Stop
        } catch { $ui.Status.Text = "Event viewer failed: $($_.Exception.Message)" }
    })
    $view.Ui.LogFind.Add_TextChanged({ param($sender, $eventArgs) Update-LazyLogView $sender.Tag })
    $view.Ui.LogProblems.Add_Click({ param($sender, $eventArgs) Update-LazyLogView $sender.Tag })
    $view.Ui.LogFiles.Add_SelectionChanged({ Set-LazyBusy ($null -ne $state.Work) })
    $view.Ui.OpenFolder.Add_Click({
        param($sender, $eventArgs)
        try { Start-Process -FilePath explorer.exe -ArgumentList ('"{0}"' -f $sender.Tag.LogFolder) }
        catch { $ui.Status.Text = "Could not open Explorer: $($_.Exception.Message)" }
    })
    $view.Ui.ShowLog.Add_Click({
        param($sender, $eventArgs)
        $view = $sender.Tag
        $file = $view.Ui.LogFiles.SelectedItem
        if (-not $file) { return }
        try {
            Start-LazyWork -Kind 'Read log' -View $view -Code {
                param($helper, $path)
                $ErrorActionPreference = 'Stop'
                . $helper
                Read-LazyLogFile -Path $path
            } -Arguments @($helper, $file.FullName)
        } catch { $ui.Status.Text = "Read log failed: $($_.Exception.Message)" }
    })
}
$ui.ConfigServerOU.Text = $settings.ServerOU
$ui.ConfigClientOU.Text = $settings.ClientOU
$ui.ConfigColor.Text = $settings.TileBackground
$ui.ConfigSelectedColor.Text = $settings.SelectedButtonColor
$ui.ConfigUnselectedColor.Text = $settings.UnselectedButtonColor
$ui.ConfigCompany.Text = $settings.CompanyName
$ui.ConfigTimeout.Text = [string]$settings.OnlineTimeoutMs
$ui.ConfigDeviceThrottle.Text = [string]$settings.DeviceThrottleLimit
$ui.ConfigPath.Text = "Settings file: $settingsPath"
$ui.ConfigBrowse.Add_Click({
    try {
        Start-LazyWork -Kind 'Browse configuration' -Code {
            $ErrorActionPreference = 'Stop'
            Import-Module ActiveDirectory -ErrorAction Stop
            Get-ADDomain -ErrorAction Stop | Select-Object DNSRoot, DistinguishedName
        }
    } catch { $ui.Status.Text = "OU browsing failed: $($_.Exception.Message)" }
})
foreach ($role in @('Server','Client')) {
    $ui['ConfigUse' + $role].Tag = $role
    $ui['ConfigUse' + $role].Add_Click({
        param($sender, $eventArgs)
        $selected = $ui.ConfigDirectory.SelectedItem
        if (-not $selected -or $selected.Tag.DN -notmatch '\AOU=') {
            $ui.Status.Text = 'Select an organizational unit, not the domain or a container.'
            return
        }
        $ui['Config' + $sender.Tag + 'OU'].Text = $selected.Tag.DN
        $ui.Status.Text = 'OU selected. Click Save settings and refresh dropdowns to apply.'
    })
    $ui['ConfigClear' + $role].Tag = $role
    $ui['ConfigClear' + $role].Add_Click({
        param($sender, $eventArgs)
        $ui['Config' + $sender.Tag + 'OU'].Clear()
        $ui.Status.Text = 'OU cleared. Click Save settings and refresh dropdowns to apply.'
    })
}
$ui.ConfigSave.Add_Click({
    try {
        $next = New-LazySecuritySettings
        $next.ServerOU = $ui.ConfigServerOU.Text
        $next.ClientOU = $ui.ConfigClientOU.Text
        $next.TileBackground = $ui.ConfigColor.Text.Trim()
        $next.SelectedButtonColor = $ui.ConfigSelectedColor.Text.Trim()
        $next.UnselectedButtonColor = $ui.ConfigUnselectedColor.Text.Trim()
        $next.CompanyName = $ui.ConfigCompany.Text.Trim()
        $next.OnlineTimeoutMs = $ui.ConfigTimeout.Text.Trim()
        $next.DeviceThrottleLimit = $ui.ConfigDeviceThrottle.Text.Trim()
        $next.HealthOptions = $HealthOptions.Clone()
        $next.HealthOptions.ServerSecurityChecks = [bool]$ui.Security.IsChecked
        Save-LazySecuritySettings -Path $settingsPath -Settings $next
        $script:settings = $next
        $script:HealthOptions = $next.HealthOptions
        $script:OnlineTimeoutMs = [int]$next.OnlineTimeoutMs
        Set-LazyAppearance
        $ui.ConfigPath.Text = "Saved settings: $settingsPath"
        Start-LazyPreferredDeviceLists
    } catch {
        $ui.Status.Text = "Save/apply settings failed: $($_.Exception.Message)"
        [void][Windows.MessageBox]::Show($window, $ui.Status.Text, 'LazySecurityAdminTool', 'OK', 'Error')
    }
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
            'Browse configuration' {
                $domain = $output[0]
                $ui.ConfigDirectory.Items.Clear()
                [void]$ui.ConfigDirectory.Items.Add((New-LazyNode $domain.DNSRoot $domain.DistinguishedName))
                $ui.ConfigDirectory.Items[0].IsSelected = $true
                $ui.Status.Text = 'Expand the domain and select an OU to assign to Server or Client.'
            }
            'Preferred OU lists' {
                Set-LazyPreferredDeviceLists $output
                $failures = @($output | Where-Object Error | ForEach-Object { "$($_.Role): $($_.Error)" })
                $ui.Status.Text = if ($failures.Count) { 'OU refresh failed: ' + ($failures -join '; ') }
                    else { 'Preferred OU lists refreshed. Server and Client selections remain independent.' }
            }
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
            'Domain controllers' {
                $state.DcReport = $output[-1]
                Update-LazyDcDashboard
                $ui.DcInfo.Text = 'Domain {0}: {1} domain controller(s), checked {2:u}. Click a tile for details.' -f $state.DcReport.Domain, @($state.DcReport.DomainControllers).Count, [datetime]::UtcNow
                $ui.Status.Text = "$(@($state.DcReport.Results).Count) domain controller results."
            }
            'Device status' {
                $work.View.Single = @($output[0].Results)
                $work.View.LogAvailable = $output[0].LogAvailable
                $work.View.Online = @($work.View.Single | Where-Object { $_.Check -eq 'Device online check' -and $_.Status -eq 'OK' }).Count -gt 0
                Update-LazySingleDashboard $work.View
                $ui.Status.Text = 'Status for {0} collected {1:u}. Click a tile to see its data.' -f $work.View.Single[0].Target, [datetime]::UtcNow
                if ($output[0].LogErrors.Count) { $ui.Status.Text += ' Log folder checks failed: ' + ($output[0].LogErrors -join '; ') }
            }
            { $_ -in @('Restart', 'Shutdown') } {
                $ui.Status.Text = "$($work.Kind) request sent to $($work.View.Target)."
                Reset-LazyDeviceView $work.View
            }
            'List logs' {
                $view = $work.View
                $view.LogFolder = $output[0].Folder
                $view.LogEntries = @()
                $view.Ui.LogFiles.ItemsSource = @($output[0].Files | ForEach-Object {
                    $_ | Add-Member -NotePropertyName Display -NotePropertyValue ('{0}  ({1}, {2} KB)' -f $_.FullName.Substring($view.LogFolder.Length).TrimStart('\'), $_.LastWriteTime, $_.SizeKB) -PassThru
                })
                if ($view.Ui.LogFiles.Items.Count) { $view.Ui.LogFiles.SelectedIndex = 0 }
                Update-LazyLogView $view
                $view.Ui.LogInfo.Text = '{0} log file(s) in {1}' -f $view.Ui.LogFiles.Items.Count, $view.LogFolder
                $ui.Status.Text = $view.Ui.LogInfo.Text
                $view.LogWindow.Title = "Logs - $($view.Target)"
                if (-not $view.LogWindow.Owner) { $view.LogWindow.Owner = $window }
                $view.LogWindow.Show()
                $view.LogWindow.Activate() | Out-Null
            }
            'Read log' {
                $log = $output[0]
                $work.View.LogEntries = @($log.Entries)
                Update-LazyLogView $work.View
                $ui.Status.Text = '{0}: {1} rows{2}' -f $log.Path, $work.View.LogEntries.Count, $(if ($log.Truncated) { ' (large file: only the last 10 MB was read)' })
            }
        }
    } catch {
        if ($work.Kind -eq 'Browse containers') { $work.Node.IsExpanded = $false }
        if ($work.Kind -eq 'Preferred OU lists') {
            Set-LazyPreferredDeviceLists @(
                [pscustomobject]@{ Role = 'Server'; Scope = $settings.ServerOU; Devices = @(); Error = $_.Exception.Message }
                [pscustomobject]@{ Role = 'Client'; Scope = $settings.ClientOU; Devices = @(); Error = $_.Exception.Message }
            )
        }
        $ui.Status.Text = "$($work.Kind) failed: $($_.Exception.Message)"
        [void][Windows.MessageBox]::Show($window, $ui.Status.Text, 'LazySecurityAdminTool', 'OK', 'Error')
    } finally {
        $work.PowerShell.Dispose()
        $state.Work = $null
        Set-LazyBusy $false
    }
})
Set-LazyAppearance
$window.Add_Loaded({
    try { Start-LazyPreferredDeviceLists }
    catch { $ui.Status.Text = "OU refresh failed: $($_.Exception.Message)" }
})
$window.Add_Closing({
    param($sender, $eventArgs)
    if ($state.Work) {
        $eventArgs.Cancel = $true
        $ui.Status.Text = 'An operation is running. Wait for it to finish before closing the tool.'
    }
})
$window.Add_Closed({
    foreach ($view in $views.Values) { $nameDescriptor.RemoveValueChanged($view.Ui.SingleName, $view.NameChanged) }
})
$timer.Start()
try { [void]$window.ShowDialog() } finally { $timer.Stop() }
