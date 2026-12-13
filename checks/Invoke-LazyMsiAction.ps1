function Invoke-LazyMsiAction {
    param(
        [Parameter(Mandatory)][string] $ComputerName,
        [Parameter(Mandatory)][ValidateSet('Uninstall', 'Repair')][string] $Action,
        [Parameter(Mandatory)][ValidatePattern('^\{[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\}$')][string] $ProductCode,
        [Parameter(Mandatory)][ValidateSet('x86', 'x64')][string] $Architecture,
        [Parameter(Mandatory)][string] $Name
    )
    if (-not (Test-LazyComputerName $ComputerName)) { throw "Invalid computer name: '$ComputerName'." }
    Invoke-Command -ComputerName $ComputerName -ErrorAction Stop -ArgumentList $Action, $ProductCode, $Architecture, $Name -ScriptBlock {
        param($Action, $ProductCode, $Architecture, $Name)
        $root = if ($Architecture -eq 'x86') {
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
        } else {
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
        }
        $entry = Get-ItemProperty -LiteralPath (Join-Path $root $ProductCode) -ErrorAction Stop
        if ($entry.WindowsInstaller -ne 1 -or $entry.DisplayName -ne $Name) {
            throw 'The selected MSI registration has changed. Refresh device status and try again.'
        }
        $verb = if ($Action -eq 'Uninstall') { '/x' } else { '/fa' }
        $process = Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\msiexec.exe') `
            -ArgumentList @($verb, $ProductCode, '/qn', '/norestart') -Wait -PassThru -ErrorAction Stop
        if ($process.ExitCode -notin @(0, 3010)) {
            throw "Windows Installer $Action failed with exit code $($process.ExitCode)."
        }
        [pscustomobject]@{ ExitCode = $process.ExitCode; RebootRequired = ($process.ExitCode -eq 3010) }
    }
}
