function ConvertFrom-InstalledUpdateDate {
    param([object] $Value)

    if ($null -eq $Value) { return $null }
    if ($Value -is [datetime]) { return $Value.ToUniversalTime() }
    $text = ([string]$Value).Trim()
    if (-not $text) { return $null }
    # Some Windows versions return InstalledOn as a hexadecimal FILETIME.
    if ($text -match '^[0-9A-Fa-f]{16}$') {
        try { return [datetime]::FromFileTimeUtc([Convert]::ToInt64($text, 16)) } catch { return $null }
    }
    $parsed = [datetime]::MinValue
    $formats = [string[]]@('M/d/yyyy', 'MM/dd/yyyy', 'M/d/yyyy h:mm:ss tt', 'yyyyMMdd', 'yyyy-MM-dd')
    if ([datetime]::TryParseExact($text, $formats, [Globalization.CultureInfo]::InvariantCulture,
            [Globalization.DateTimeStyles]::AssumeUniversal -bor [Globalization.DateTimeStyles]::AdjustToUniversal, [ref]$parsed)) {
        return $parsed
    }
    return $null
}

function Get-InstalledUpdateHealth {
    param([string[]] $Servers, [int] $InstalledUpdateMaxAgeDays = 45, [datetime] $now = (Get-Date))

    if ($Servers.Count -eq 0) {
        Add-Result 'Installed updates' '-' 'NotConfigured' 'Provide -Servers.'
    }
    foreach ($server in $Servers) {
        try {
            $updates = @(Get-CimInstance -ComputerName $server -ClassName Win32_QuickFixEngineering -ErrorAction Stop |
                ForEach-Object {
                    $installed = ConvertFrom-InstalledUpdateDate $_.InstalledOn
                    [pscustomobject]@{
                        HotFixID = $_.HotFixID
                        Description = $_.Description
                        InstalledOn = Format-HealthDate $installed
                        InstalledBy = $_.InstalledBy
                        SortDate = $installed
                    }
                } | Sort-Object @{ Expression = { if ($_.SortDate) { $_.SortDate } else { [datetime]::MinValue } }; Descending = $true }, HotFixID)
            $latest = @($updates | Where-Object SortDate | Select-Object -First 1)
            $data = @($updates | Select-Object HotFixID, Description, InstalledOn, InstalledBy)
            $cutoff = $now.ToUniversalTime().AddDays(-$InstalledUpdateMaxAgeDays)
            if ($updates.Count -eq 0) {
                Add-Result 'Installed updates' $server 'Warning' 'No installed updates were returned by Win32_QuickFixEngineering.'
            } elseif ($latest.Count -eq 0) {
                Add-Result 'Installed updates' $server 'Partial' "$($updates.Count) installed update(s); no installation date could be read." $data
            } else {
                $status = if ($latest[0].SortDate -lt $cutoff) { 'Warning' } else { 'OK' }
                Add-Result 'Installed updates' $server $status ("{0} installed update(s); latest {1} on {2} UTC. Warning when the latest dated update is older than {3} days. Win32_QuickFixEngineering does not list every component update." -f $updates.Count, $latest[0].HotFixID, $latest[0].InstalledOn, $InstalledUpdateMaxAgeDays) $data
            }
        } catch {
            Add-Result 'Installed updates' $server 'Error' $_.Exception.Message
        }
    }
}
