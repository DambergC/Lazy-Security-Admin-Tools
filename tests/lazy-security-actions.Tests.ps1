$ErrorActionPreference = 'Stop'
& {
    . (Join-Path $PSScriptRoot '../checks/Get-LazySecurityDashboard.ps1')
    . (Join-Path $PSScriptRoot '../checks/Invoke-LazyMsiAction.ps1')
    $script:code = '{12345678-1234-1234-1234-123456789012}'
    $script:exitCode = 0
    $script:entry = [pscustomobject]@{ WindowsInstaller = 1; DisplayName = 'Example' }
    $script:processCalls = 0
    $env:SystemRoot = 'C:\Windows'
    function Invoke-Command {
        param($ComputerName, $ErrorAction, $ArgumentList, $ScriptBlock)
        if ($ComputerName -ne 'pc01' -or $ErrorAction -ne 'Stop') { throw 'Incorrect remoting target or error handling.' }
        & $ScriptBlock @ArgumentList
    }
    function Join-Path {
        param($Path, $ChildPath)
        "$Path\$ChildPath"
    }
    function Get-ItemProperty {
        param($LiteralPath, $ErrorAction)
        $script:path = $LiteralPath
        $script:entry
    }
    function Start-Process {
        param($FilePath, $ArgumentList, [switch] $Wait, [switch] $PassThru, $ErrorAction)
        $script:processCalls++
        $script:arguments = $ArgumentList
        if ($FilePath -ne 'C:\Windows\System32\msiexec.exe' -or -not $Wait -or -not $PassThru -or $ErrorAction -ne 'Stop') { throw 'Unexpected installer invocation.' }
        [pscustomobject]@{ ExitCode = $script:exitCode }
    }
    $result = Invoke-LazyMsiAction -ComputerName pc01 -Action Uninstall -ProductCode $script:code -Architecture x86 -Name Example
    if ($script:path -notmatch 'WOW6432Node' -or ($script:arguments -join ' ') -ne "/x $script:code /qn /norestart" -or $result.RebootRequired) { throw 'Uninstall arguments or result are incorrect.' }
    $script:exitCode = 3010
    $result = Invoke-LazyMsiAction -ComputerName pc01 -Action Repair -ProductCode $script:code -Architecture x64 -Name Example
    if ($script:path -match 'WOW6432Node' -or ($script:arguments -join ' ') -ne "/fa $script:code /qn /norestart" -or -not $result.RebootRequired) { throw 'Repair arguments or reboot result are incorrect.' }
    $script:exitCode = 1603
    $failed = $false
    try { Invoke-LazyMsiAction pc01 Repair $script:code x64 Example } catch { $failed = $_.Exception.Message -match '1603' }
    if (-not $failed) { throw 'Installer errors must be reported.' }
    $script:entry.DisplayName = 'Changed'
    $before = $script:processCalls
    $failed = $false
    try { Invoke-LazyMsiAction pc01 Uninstall $script:code x64 Example } catch { $failed = $true }
    if (-not $failed -or $script:processCalls -ne $before) { throw 'Changed registrations must not be executed.' }
    $script:entry.DisplayName = 'Example'
    $script:entry.WindowsInstaller = 0
    $failed = $false
    try { Invoke-LazyMsiAction pc01 Uninstall $script:code x64 Example } catch { $failed = $true }
    if (-not $failed -or $script:processCalls -ne $before) { throw 'Non-MSI registrations must not be executed.' }
    foreach ($bad in @('not-a-guid', "$script:code /x")) {
        $failed = $false
        try { Invoke-LazyMsiAction pc01 Uninstall $bad x64 Example } catch { $failed = $true }
        if (-not $failed -or $script:processCalls -ne $before) { throw 'Invalid product codes must be rejected.' }
    }
    $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile((Microsoft.PowerShell.Management\Join-Path $PSScriptRoot '../LazySecurityAdminTool.ps1'), [ref]$null, [ref]$errors)
    if ($errors.Count) { throw ($errors | Out-String) }
    foreach ($command in @('Restart-Computer', 'Stop-Computer')) {
        $calls = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.CommandAst] -and $node.GetCommandName() -eq $command }, $true))
        if ($calls.Count -ne 1 -or $calls[0].Extent.Text -notmatch '(^|\s)-Force(\s|$)') { throw "$command must force the confirmed remote action." }
    }
    'LazySecurityAdminTool action tests passed.'
}
