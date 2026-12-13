$ErrorActionPreference = 'Stop'

& {
    $modulePath = Join-Path $PSScriptRoot '../vendor/WinManUpdateTool1/WinManUpdateTool1.psm1'
    $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($modulePath, [ref]$null, [ref]$errors)
    if ($errors.Count) { throw ($errors | Out-String) }
    $queueReader = $ast.Find({
        param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Get-SavedQueue'
    }, $true)
    . ([scriptblock]::Create($queueReader.Extent.Text))
    $folder = Join-Path ([IO.Path]::GetTempPath()) ('lazy-update-test-' + [guid]::NewGuid())
    New-Item -ItemType Directory -Path $folder | Out-Null
    $script:QueueFile = Join-Path $folder 'download-queue.json'
    try {
        $uuid = '451495a3-a071-47cd-884e-102cf5e60130'
        $entry = [pscustomobject]@{
            uuid = $uuid; kb = 'KB123456'; dirName = 'KB123456_451495a3'
            title = 'Example'; urls = @('https://download.windowsupdate.com/test.cab')
        }
        ConvertTo-Json -InputObject @($entry) | Set-Content -LiteralPath $script:QueueFile -Encoding UTF8
        $queue = Get-SavedQueue
        if ($queue.Count -ne 1 -or $queue[0].DirName -ne $entry.dirName -or $queue[0].Urls[0] -ne $entry.urls[0]) {
            throw 'A normal portable queue must load with its URL and update directory intact.'
        }
        foreach ($invalid in @(
            @{ name = 'directory traversal'; field = 'dirName'; value = '..\outside' }
            @{ name = 'invalid identity'; field = 'uuid'; value = 'not-a-guid' }
            @{ name = 'unsafe KB'; field = 'kb'; value = '..\outside' }
            @{ name = 'non-HTTP URL'; field = 'urls'; value = @('file:///etc/passwd') }
            @{ name = 'URL credentials'; field = 'urls'; value = @('https://user:password@example.com/test.cab') }
        )) {
            $bad = $entry.PSObject.Copy()
            $bad.($invalid.field) = $invalid.value
            ConvertTo-Json -InputObject @($bad) | Set-Content -LiteralPath $script:QueueFile -Encoding UTF8
            $original = Get-Content -LiteralPath $script:QueueFile -Raw
            $rejected = $false
            try { Get-SavedQueue | Out-Null } catch { $rejected = $_.Exception.Message -match 'not modified' }
            if (-not $rejected -or (Get-Content -LiteralPath $script:QueueFile -Raw) -ne $original) {
                throw "Unsafe queue entry ($($invalid.name)) must be rejected without overwriting the queue."
            }
        }
        Set-Content -LiteralPath $script:QueueFile -Value 'not-json'
        $rejected = $false
        try { Get-SavedQueue | Out-Null } catch { $rejected = $true }
        if (-not $rejected) { throw 'Malformed queue files must be reported.' }
        Remove-Item -LiteralPath $script:QueueFile

        if ($env:OS -eq 'Windows_NT') {
            Add-Type -AssemblyName WindowsFormsIntegration, PresentationFramework, System.Windows.Forms
            $module = Import-Module $modulePath -ArgumentList @($folder) -PassThru -ErrorAction Stop
            try {
                $form = & $module { Get-WinManEmbeddedForm }
                if (-not $form -or $form.TopLevel -or (& $module { Test-WinManEmbeddedBusy })) {
                    throw 'The update manager must initialize as an idle child form.'
                }
                $window = New-Object Windows.Window
                $window.Width = 1100; $window.Height = 800
                $hostControl = New-Object Windows.Forms.Integration.WindowsFormsHost
                $hostControl.Child = $form
                $window.Content = $hostControl
                $window.Show()
                $form.Show()
                [Windows.Forms.Application]::DoEvents()
                $controls = & $module { @($btnScan, $btnDownload, $btnInstall, $btnUninstall, $btnCleanup, $btnQueueDl, $btnScanInstall) }
                if ($controls.Count -ne 7 -or @($controls | Where-Object { -not $_.Text }).Count) {
                    throw 'The embedded control must expose the scan, download, install, uninstall, cleanup, queue and combined actions.'
                }
                if (& $module { $sync.Busy -or $sync.ScanDone -or $sync.InstalledDone }) {
                    throw 'Opening the tab must not run a scan or update action.'
                }
                & $module {
                    $script:WorkerScript = {
                        Start-Sleep -Milliseconds 400
                        $sync.Result = @(@{ UUID = '451495a3-a071-47cd-884e-102cf5e60130'; KB = 'KB123456'; Title = 'Fixture'; Urls = @(); Dir = 'test'; SizeMB = 1; Date = ''; Reboot = ''; Note = ''; DownloadedAll = $false })
                        $sync.ScanDone = $true
                    }
                    if (-not (Start-Worker -Mode $script:ModeScan)) { throw 'Mock worker did not start.' }
                }
                if (-not (& $module { Test-WinManEmbeddedBusy })) { throw 'A running worker must report busy so the parent cannot close.' }
                $deadline = (Get-Date).AddSeconds(15)
                while ((& $module { Test-WinManEmbeddedBusy }) -and (Get-Date) -lt $deadline) {
                    [Windows.Forms.Application]::DoEvents()
                    Start-Sleep -Milliseconds 100
                }
                if ((& $module { Test-WinManEmbeddedBusy }) -or
                    (& $module { $lvUpdates.Items.Count }) -ne 1) {
                    throw 'The worker must complete and update the embedded scan list.'
                }
            } finally {
                if ($module) { & $module { Close-WinManEmbeddedForm }; Remove-Module -ModuleInfo $module }
                if ($window) { $window.Close() }
            }
        }
        'LazySecurityAdminTool manual update tests passed.'
    } finally { Remove-Item -LiteralPath $folder -Recurse -Force }
}
