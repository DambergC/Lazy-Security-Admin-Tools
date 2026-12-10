$ErrorActionPreference = 'Stop'

& {
    . (Join-Path $PSScriptRoot '../checks/Format-HealthDate.ps1')
    . (Join-Path $PSScriptRoot '../checks/Get-InstalledUpdateHealth.ps1')
    $results = New-Object 'System.Collections.Generic.List[object]'
    function Add-Result { param($Check, $Target, $Status, $Detail, [object[]] $Data = @()) $results.Add([pscustomobject]@{ Check = $Check; Target = $Target; Status = $Status; Detail = $Detail; Data = @($Data) }) }
    function Get-CimInstance {
        param($ComputerName, $ClassName, $ErrorAction)
        if ($ClassName -ne 'Win32_QuickFixEngineering' -or $ErrorAction -ne 'Stop') { throw 'Unexpected CIM query.' }
        switch ($ComputerName) {
            'recent' {
                [pscustomobject]@{ HotFixID = 'KB1'; Description = 'Update'; InstalledOn = '11/2/2026'; InstalledBy = 'SYSTEM' }
                [pscustomobject]@{ HotFixID = 'KB3'; Description = 'Security Update'; InstalledOn = '20261201'; InstalledBy = 'SYSTEM' }
                [pscustomobject]@{ HotFixID = 'KB2'; Description = 'Update'; InstalledOn = $null; InstalledBy = $null }
            }
            'old' { [pscustomobject]@{ HotFixID = 'KB0'; InstalledOn = ([datetime]'2026-01-01T00:00:00Z').ToFileTimeUtc().ToString('x16') } }
            'undated' { [pscustomobject]@{ HotFixID = 'KB9'; InstalledOn = 'unknown' } }
            'none' { }
            default { throw 'Access denied' }
        }
    }
    $now = [datetime]'2026-12-10T00:00:00Z'
    Get-InstalledUpdateHealth -Servers recent, old, undated, none, failed -InstalledUpdateMaxAgeDays 45 -now $now
    $byTarget = @{}
    foreach ($result in $results) { $byTarget[$result.Target] = $result }
    $recent = $byTarget.recent
    if ($recent.Status -ne 'OK' -or $recent.Data.Count -ne 3 -or $recent.Data[0].HotFixID -ne 'KB3' -or $recent.Data[0].InstalledOn -ne '2026-12-01 00:00' -or $recent.Data[2].HotFixID -ne 'KB2' -or $recent.Detail -notmatch 'latest KB3') {
        throw 'Installed updates must be sorted newest first with undated updates retained.'
    }
    if ($recent.Data[0].PSObject.Properties.Name -contains 'SortDate') { throw 'Internal sort data must not be reported.' }
    if ($byTarget.old.Status -ne 'Warning' -or $byTarget.old.Data[0].InstalledOn -ne '2026-01-01 00:00') { throw 'Old FILETIME updates must warn.' }
    if ($byTarget.undated.Status -ne 'Partial') { throw 'Unreadable dates must be Partial.' }
    if ($byTarget.none.Status -ne 'Warning') { throw 'An empty update list must warn.' }
    if ($byTarget.failed.Status -ne 'Error' -or $byTarget.failed.Detail -ne 'Access denied') { throw 'Query failures must be errors.' }
    $results.Clear()
    Get-InstalledUpdateHealth -Servers @()
    if ($results[0].Status -ne 'NotConfigured') { throw 'No servers must be NotConfigured.' }
    'Installed update tests passed.'
}
