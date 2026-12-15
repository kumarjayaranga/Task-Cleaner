# Windows PowerShell 5.1. Read-only by default. -LiveFixture acts only on two temporary test apps.
param([switch]$LiveFixture, [string]$Scratch = [IO.Path]::GetTempPath())

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
function Assert-True($Condition, [string]$Message) {
    if (-not $Condition) { throw $Message }
    Write-Host "PASS  $Message"
}

foreach ($file in Get-ChildItem -LiteralPath $root -Filter '*.ps1') {
    $parseErrors = $null
    [void][Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$null, [ref]$parseErrors)
    Assert-True (-not $parseErrors) "Parse $($file.Name)"
}
Add-Type -Path (Join-Path $root 'PurgeEngine.cs')
. (Join-Path $root 'PurgeEngine.ps1')
$cfg = Read-KeepConfig (Join-Path $root 'targets.json')
Assert-True (-not $cfg.Broken) 'Read the shared keep and release rules'
$params = @{ UserKeep = $cfg.Processes; UserKeepServices = $cfg.Services; Released = $cfg.Released; ReleasedServices = $cfg.ReleasedServices }

$testDir = Join-Path $Scratch ("PurgeTest-" + [guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($testDir)
$bad = Join-Path $testDir 'bad.json'
$exe = Join-Path $testDir ("Fixture" + [guid]::NewGuid().ToString('N').Substring(0,8) + '.exe')
$children = @()
try {
    Assert-True (Read-KeepConfig $bad).Broken 'Missing config fails closed'
    foreach ($invalid in @('', '[]', '{', '{"releasedServices":42}', '{"whitelistProcesses":[true]}')) {
        [IO.File]::WriteAllText($bad, $invalid)
        if (-not (Read-KeepConfig $bad).Broken) { throw "Accepted invalid config $invalid" }
    }
    Write-Host 'PASS  Invalid lists fail closed'
    if ($LiveFixture) {
        Add-Type -TypeDefinition 'class TestTask { static void Main() { System.Threading.Thread.Sleep(90000); } }' -OutputType WindowsApplication -OutputAssembly $exe
        $children += Start-Process -FilePath $exe -WindowStyle Hidden -PassThru
    }
    $scan = Invoke-DeepScan @params
    $all = @(Get-RunningItems $scan)
    $procs = @($all | Where-Object Kind -eq 'process')
    $services = @($all | Where-Object Kind -eq 'service')
    Assert-True ($procs.Count -eq $scan.ProcessCount -and $services.Count -eq $scan.ServiceCount) 'All Running accounts for processes and active services'
    Assert-True (($all | Measure-Object Bytes -Sum).Sum -eq ($scan.Facts | Measure-Object WorkingSet -Sum).Sum) 'Service hosts do not duplicate RAM in All Running'
    Assert-True (@($procs.OnlyPid | Sort-Object -Unique).Count -eq $scan.ProcessCount) 'One process row per PID'
    Assert-True (-not @($all | Where-Object { $_.Category -in 'security','other-user','service-host' -and ($_.CanEnd -or $_.Closable) }).Count) 'Protected roles have no manual or automatic action'
    Assert-True (-not @($procs | Where-Object { ($_.OnlyPid -eq $PID -or $_.OnlyPid -le 4 -or $_.OnlyPid -in $services.Pids) -and $_.CanEnd }).Count) 'No manual kill for the dashboard, system or service hosts'
    Assert-True (-not @($scan.Targets | Where-Object { $_.NeedsAdmin -or $_.Level -ne 'user' }).Count) 'Standard mode never targets system items'
    $plan = Invoke-DeepPurge -Listed $scan.Targets @params -WhatIf $true -ListedIsFresh
    Assert-True ($plan.Closed -eq [int](($scan.Targets | Measure-Object Count -Sum).Sum)) 'Dry run counts exact targets'
    $desktop = @{ Name = 'claude'; Company = 'Anthropic'; Path = 'C:\Program Files\WindowsApps\Claude_1.0\app\claude.exe' }
    Assert-True (Get-ProcessRuleVerdict $desktop $true).Closable 'Claude desktop can enter the background list'
    $desktop.Path = 'C:\Tools\claude.exe'
    Assert-True (-not (Get-ProcessRuleVerdict $desktop $true).Closable) 'Standalone Claude CLI retains its work protection'
    $chat = @{ Name = 'ChatGPT'; Company = 'OpenAI'; Path = 'C:\Program Files\WindowsApps\OpenAI.ChatGPT_1\ChatGPT.exe' }
    $codex = @{ Name = 'ChatGPT'; Company = 'OpenAI'; Path = 'C:\Program Files\WindowsApps\OpenAI.Codex_1\app\ChatGPT.exe' }
    Assert-True (Get-ProcessRuleVerdict $chat $true).Closable 'ChatGPT desktop can enter the background list'
    $titles = Get-WindowAppTitles @(@{ Pid = 42; Title = 'Open Codex' }) @{ 42 = $codex }
    Assert-True ((Get-OpenAppTitle $titles $codex) -eq 'Open Codex') 'An open app protects workers with the same path'
    Assert-True (-not (Get-OpenAppTitle $titles $chat)) 'An open app does not protect a different installation sharing its name'
    $titles = Get-WindowAppTitles @(@{ Pid = 42; Title = 'Hidden path' }) @{ 42 = @{ Name = 'ChatGPT' } }
    Assert-True ((Get-OpenAppTitle $titles $chat) -eq 'Hidden path') 'Name fallback protects apps when Windows hides a path'
    $cutoff = [DateTime]::UtcNow.AddSeconds(-20).ToFileTimeUtc()
    $fact = @{ StartTime = $cutoff + 1; CpuPercent = 0.0; IoPerSecond = 0 }
    Assert-True ([bool](Get-ActivityReason $fact $cutoff)) 'New app is spared'
    $fact.StartTime = $cutoff - 1
    Assert-True (-not (Get-ActivityReason $fact $cutoff)) 'Idle app passes activity check'
    $fact.CpuPercent = 50
    Assert-True ([bool](Get-ActivityReason $fact $cutoff)) 'CPU activity is detected'
    $fact.CpuPercent = 0; $fact.IoPerSecond = 1MB
    Assert-True ([bool](Get-ActivityReason $fact $cutoff)) 'I/O activity is detected'
    $v = @{Category = 'windows-shell'; Reason = 'Shell'; Closable = $false}
    $ov = Get-OverrideVerdict $v 'process' 'explorer' $true @('explorer') $true
    Assert-True (-not $ov.Closable -and -not $ov.Releasable) 'Windows minimum survives release and Hot Dang'
    $v = @{Category = 'security'; Reason = 'Security'; Closable = $false}
    $ov = Get-OverrideVerdict $v 'process' 'fixture' $true @('fixture') $true
    Assert-True (-not $ov.Closable -and -not $ov.Releasable) 'Security rules survive release and Hot Dang'
    $script:NeededNow = @{ 'service|fixture' = @{Reason = 'work is active'} }
    $v = @{Category = 'updater'; Closable = $true}
    $ov = Get-OverrideVerdict $v 'service' 'fixture_1abc' $true @('fixture') $true
    Assert-True (-not $ov.Closable) 'Active work overrides a saved release'
    $a = @{Name = 'fixture'; HostStart = 10; Pids = @(1234)}
    $b = @{Name = 'fixture'; HostStart = 11; Pids = @(1234)}
    Assert-True (-not (Test-SameService $a $b)) 'Reject a restarted service host'

    & {
        function Get-RunningServices { @() }
        $blocked = $false
        try { [void](Invoke-DeepScan) } catch { $blocked = $_.Exception.Message -like '*Service inventory missing*' }
        Assert-True $blocked 'Missing service inventory stops the scan'
    }
    & {
        $listed = [pscustomobject]@{ Kind = 'process'; Level = 'user'; Title = 'Background fixture'; Name = 'fixture'; Path = 'fixture'; Closable = $true; Pids = @(77); Starts = @(10); PidBytes = @(200) }
        $changed = $listed.PSObject.Copy(); $changed.Starts = @(11)
        function Invoke-DeepScan { @{ Targets = @($changed) } }
        $dry = Invoke-DeepPurge -Listed @($listed) -WhatIf $true
        Assert-True ($dry.Closed -eq 0) 'Purge rescan excludes a PID with a different start time'
        $dry = Invoke-DeepPurge -Listed @() -RefreshApps -WhatIf $true
        Assert-True ($dry.Closed -eq 1) 'Dashboard finds a newly eligible tray app even with an empty old list'
        $dry = Invoke-DeepPurge -Listed @() -HotDang -RefreshApps -WhatIf $true
        Assert-True ($dry.Closed -eq 0) 'Hot Dang remains limited to the reviewed selection'
        $changed.Level = 'system'
        $dry = Invoke-DeepPurge -Listed @() -RefreshApps -WhatIf $true
        Assert-True ($dry.Closed -eq 0) 'Refreshing app targets never adds unseen system items'
    }

    if ($LiveFixture) {
        $one = @($procs | Where-Object { $_.OnlyPid -eq $children[0].Id -and $_.Path -eq $exe })
        Assert-True ($one.Count -eq 1 -and $one[0].CanEnd -and -not $one[0].Closable) 'Child task can be ended manually but is protected from Purge'
        $one = $one[0]
        Assert-True ($one.Pids.Count -eq 1 -and $one.Starts[0] -eq $children[0].StartTime.ToFileTimeUtc()) 'Selection is exactly the disposable task'
        $children += Start-Process -FilePath $exe -WindowStyle Hidden -PassThru
        $stale = $one.PSObject.Copy()
        $stale.Starts = [long[]]@($one.Starts[0] - 1)
        $check = Invoke-EndItem -Item $stale -WhatIf $true -Force
        Assert-True ($check.Closed -eq 0 -and $check.Failed -gt 0) 'Reject a reused PID on the manual path'
        $refused = [TaskbarDetector]::Terminate($one.Pids, $stale.Starts, 0)
        Assert-True ($refused.Count -eq 1 -and -not $children[0].HasExited) 'Native check rejects stale creation times'
        $one.PSObject.Properties.Remove('OnlyPid')
        $check = Invoke-EndItem -Item $one -WhatIf $true -Force
        Assert-True ($check.Closed -eq 1 -and -not $children[0].HasExited -and -not $children[1].HasExited) 'Simulation preserves both copies and excludes later arrivals'
        $result = Invoke-EndItem -Item $one -Force
        Assert-True ($result.Closed -eq 1 -and $children[0].WaitForExit(1500) -and -not $children[1].HasExited) 'Kill closes only the selected fixture while its same-name twin survives'
    }
} finally {
    foreach ($child in $children) {
        if (-not $child.HasExited) { $child.Kill(); [void]$child.WaitForExit(2000) }
        $child.Dispose()
    }
    foreach ($file in @($bad, $exe)) { if ([IO.File]::Exists($file)) { [IO.File]::Delete($file) } }
    [IO.Directory]::Delete($testDir)
}

