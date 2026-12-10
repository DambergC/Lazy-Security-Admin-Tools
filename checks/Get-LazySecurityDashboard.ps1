function Get-LazySecurityContainers {
    param([Parameter(Mandatory)][string] $SearchBase)

    Get-ADObject -SearchBase $SearchBase -SearchScope OneLevel `
        -LDAPFilter '(|(objectClass=organizationalUnit)(objectClass=container)(objectClass=builtinDomain))' `
        -ErrorAction Stop |
        Sort-Object Name |
        Select-Object Name, DistinguishedName
}

function Get-LazySecurityDevices {
    param([Parameter(Mandatory)][string] $SearchBase)

    Get-ADComputer -Filter * -SearchBase $SearchBase -SearchScope Subtree `
        -Properties DNSHostName, OperatingSystem, Enabled, LastLogonDate -ErrorAction Stop |
        Sort-Object Name |
        Select-Object Name, DNSHostName, OperatingSystem, Enabled,
            @{ Name = 'LastLogonDate'; Expression = {
                if ($_.LastLogonDate) { $_.LastLogonDate.ToUniversalTime().ToString('yyyy-MM-dd HH:mm') }
            } }, DistinguishedName
}

function Get-LazySecurityGroup {
    param([string] $Check)

    switch -Regex ($Check) {
        '(domain controller|ad replication|ad dns|sysvol|netlogon|time synchronization)' { return 'Active Directory' }
        '^(Domain Admins|Enterprise Admins|Backup Operators|Privileged|Local Administrators|Built-in Administrator|krbtgt)' { return 'Privileged access' }
        '(password|kerberos|delegation|stale|recycle)' { return 'Security posture' }
        'certificate' { return 'Certificates' }
        'gmsa' { return 'gMSA' }
        '(backup|restore)' { return 'Backups' }
        '(server operations|server security|windows update|critical windows services|event log|event forwarding|disk capacity trend)' { return 'Server operations' }
        '(sccm|configuration manager)' { return 'Configuration Manager' }
        '(disk space|last reboot|inventory)' { return 'Servers' }
        default { return 'Other' }
    }
}

function Get-LazySecurityTiles {
    param([object[]] $Results = @())

    $rank = @{ Error = 0; Warning = 1; Partial = 2; NotConfigured = 3; OK = 4 }
    $colors = @{ Error = '#e36262'; Warning = '#e7b549'; Partial = '#e7b549'; NotConfigured = '#70707e'; OK = '#3fb68b' }
    $tiles = foreach ($group in ($Results | Group-Object Check)) {
        $worst = $group.Group | Sort-Object { $rank[$_.Status] } | Select-Object -First 1
        $counts = @($group.Group | Group-Object Status | ForEach-Object { '{0} {1}' -f $_.Count, $_.Name })
        [pscustomobject]@{
            Check = $group.Name
            Status = $worst.Status
            Color = $colors[$worst.Status]
            Rank = $rank[$worst.Status]
            Summary = '{0} target result(s): {1}' -f $group.Count, ($counts -join ', ')
        }
    }
    $tiles | Sort-Object Rank, Check
}

function Invoke-LazySecurityReport {
    param(
        [Parameter(Mandatory)][string] $SearchBase,
        [Parameter(Mandatory)][string] $ReportPath,
        [hashtable] $HealthOptions = @{}
    )

    # Scope is chosen in the browser, never overridden by optional collector settings.
    foreach ($key in $HealthOptions.Keys) {
        if ($key -in @('ConfigPath', 'Servers', 'DomainControllers')) {
            throw "HealthOptions cannot override $key."
        }
    }
    $devices = @(Get-LazySecurityDevices -SearchBase $SearchBase)
    if ($devices.Count -eq 0) { throw 'No AD computer objects were found in this scope.' }
    $targets = @($devices | Where-Object { -not [string]::IsNullOrWhiteSpace($_.DNSHostName) } |
        Select-Object -ExpandProperty DNSHostName | Sort-Object -Unique)
    $missingNames = @($devices | Where-Object { [string]::IsNullOrWhiteSpace($_.DNSHostName) })
    $inventory = [pscustomobject]@{
        Check = 'AD device inventory'
        Target = $SearchBase
        Status = $(if ($missingNames.Count) { 'Partial' } else { 'OK' })
        Detail = '{0} AD devices (including disabled accounts); {1} unique DNS targets; {2} devices without DNSHostName cannot be remotely checked.' -f $devices.Count, $targets.Count, $missingNames.Count
        Data = $devices
    }
    $parameters = @{}
    foreach ($key in $HealthOptions.Keys) { $parameters[$key] = $HealthOptions[$key] }
    $parameters.Servers = [string[]]$targets
    $results = @($inventory) + @(& $ReportPath @parameters)
    [pscustomobject]@{ Devices = $devices; Results = $results; SearchBase = $SearchBase }
}
