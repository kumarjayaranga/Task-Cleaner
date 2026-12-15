# Safe Background Task Killer - scan and purge engine, shared by the dashboard and Quick Purge.
#
# Dot-source it (it also runs inside the dashboard's background runspaces). It needs the TaskbarDetector type from
# PurgeEngine.cs to be loaded first. Rules live in ProcessRules.ps1, next to this file.
#
#   Invoke-DeepScan   every process and every running service on the PC, each with a verdict: closable, or
#                     protected with a category and a plain-language reason
#   Invoke-DeepPurge  closes what a scan listed, after checking everything again at that moment

. (Join-Path $PSScriptRoot 'ProcessRules.ps1')
# Fail closed: without its rules the engine would treat protected processes as closable
if (-not $script:ProcessRules -or -not $script:ServiceRules -or $script:ReasonsByName -isnot [hashtable] -or $script:ServiceReasons -isnot [hashtable] -or
    $script:HotDangKeepProcesses -isnot [hashtable] -or $script:HotDangKeepServices -isnot [hashtable] -or
    $script:HotDangKeepProcesses.Count -eq 0 -or $script:HotDangKeepServices.Count -eq 0 -or @($script:ServiceNeverStop).Count -lt 10 -or
    @($script:HotDangWhileRunning).Count -lt 2 -or @($script:NeverReleaseProcesses).Count -lt 2) {
    throw 'ProcessRules.ps1 could not be loaded (syntax error?), so nothing will be scanned or closed.'
}
Add-Type -AssemblyName System.ServiceProcess

# Sections shown in the dashboard, in order. Background = Purge closes it; the rest are kept.
$script:EngineSections = [ordered]@{
    'background-released' = @{ Title = 'Released by you'; Closable = $true }
    'background-hotdang'  = @{ Title = 'Closed by Hot Dang'; Closable = $true }
    'background-apps'     = @{ Title = 'Apps in the background'; Closable = $true }
    'background-system'   = @{ Title = 'System processes safe to close'; Closable = $true }
    'background-services' = @{ Title = 'Services safe to stop'; Closable = $true }
    'window'              = @{ Title = 'Open on screen'; Closable = $false }
    'kept'                = @{ Title = 'Kept by you'; Closable = $false }
    'terminal'            = @{ Title = 'Running in a terminal'; Closable = $false }
    'windows-core'        = @{ Title = 'Windows core'; Closable = $false }
    'windows-shell'       = @{ Title = 'Windows desktop and shell'; Closable = $false }
    'security'            = @{ Title = 'Security'; Closable = $false }
    'driver-hardware'     = @{ Title = 'Drivers and hardware'; Closable = $false }
    'audio'               = @{ Title = 'Audio'; Closable = $false }
    'input'               = @{ Title = 'Input: keyboard, mouse, touch, pen'; Closable = $false }
    'network'             = @{ Title = 'Network'; Closable = $false }
    'remote-access'       = @{ Title = 'Remote access'; Closable = $false }
    'active'              = @{ Title = 'Recently started or busy'; Closable = $false }
    'live-work'           = @{ Title = 'Work in progress: VMs, dev tools, sync'; Closable = $false }
    'app-support'         = @{ Title = 'Needed by your apps'; Closable = $false }
    'windows-feature'     = @{ Title = 'Windows features'; Closable = $false }
    'service-host'        = @{ Title = 'Service hosts'; Closable = $false }
    'windows-service'     = @{ Title = 'Windows services'; Closable = $false }
    'other-user'          = @{ Title = 'Other signed-in users'; Closable = $false }
    'unknown'             = @{ Title = 'Other system-level items (not on the safe list)'; Closable = $false }
}

# Categories from ProcessRules.ps1 that Purge may close; every other category is protected.
$script:ClosableCategories = @('user-app', 'updater', 'vendor-utility', 'windows-extra')

# Hot Dang never closes these on its own: antivirus, anything unidentified,
# network and VPN tools, remote access, and live work (VMs, databases, sync and backup), where closing loses data
$script:HotDangFloorCategories = @('active', 'security', 'unknown', 'network', 'remote-access', 'live-work')

# Protected categories that hold vital parts: releasing one of these by hand asks first
$script:VitalCategories = @('windows-core', 'windows-shell', 'security', 'driver-hardware', 'audio', 'input', 'network', 'remote-access', 'live-work', 'app-support')

# Per-user services carry a suffix that changes at every sign-in (cbdhsvc_845b2): lists store and match the base name
function Get-ServiceKey([string]$Name) { $Name -replace '_[0-9a-f]{4,8}$', '' }

# A release is a preference. Core protections and work in progress take priority.
# Returns the verdict to use: unchanged, 'released' (the user released it by hand) or 'hotdang' (Hot Dang closes it
# because it is not part of the Windows minimum). Warning: what breaks if it is released (shown before releasing).
function Get-OverrideVerdict($v, [string]$Kind, [string]$Name, [bool]$Releasable, $Released, [bool]$HotDang) {
    $base = $Name -replace '_[0-9a-f]{4,8}$', ''
    $minimum = if ($Kind -eq 'service') { $script:HotDangKeepServices[$Name] } else { $script:HotDangKeepProcesses[$Name] }
    if (-not $minimum -and $Kind -eq 'service') { $minimum = $script:HotDangKeepServices[$base] }
    $needed = Get-WorkRequirement $Kind $Name
    if ($needed) {
        return @{ Category = 'live-work'; Closable = $false; Reason = "In use because $($needed.Reason)"
                  Releasable = $false; Minimum = $true; Warning = $needed.Warning }
    }
    if ($minimum -or $v.Category -in @('security', 'windows-core', 'active', 'other-user')) {
        $out = $v.Clone()
        $out.Closable = $false; $out.Releasable = $false; $out.Minimum = [bool]$minimum
        if ($minimum -and $HotDang) { $out.Reason = "Windows minimum: $($minimum.Reason)" }
        return $out
    }
    $warning = if ($script:VitalCategories -contains $v.Category) { "It is kept as: $($v.Reason)." } else { $null }
    $out = $v.Clone()
    $out.Releasable = $Releasable -and -not $v.Closable
    $out.Warning = $warning
    $out.Minimum = $false
    if ($v.Closable -or -not $Releasable) { return $out }
    if ($Released -and ($Released.Contains($Name) -or ($Kind -eq 'service' -and $Released.Contains($base)))) {
        $out.Category = 'released'; $out.Reason = 'Released by you'; $out.Closable = $true; $out.Was = $v.Category
    } elseif ($HotDang -and $script:HotDangFloorCategories -notcontains $v.Category) {
        $out.Category = 'hotdang'; $out.Closable = $true; $out.Was = $v.Category
    }
    $out
}

function Test-EngineMatch($rule, [string]$name, [string]$path, [string]$company) {
    if ($rule.ExactNames -and ($rule.ExactNames -contains $name)) { return $true }
    foreach ($prefix in @($rule.Prefixes)) { if ($prefix -and $name.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase)) { return $true } }
    if ($path) { foreach ($pattern in @($rule.PathPatterns)) { if ($pattern -and $path -match $pattern) { return $true } } }
    if ($company) { foreach ($pattern in @($rule.Companies)) { if ($pattern -and $company -match $pattern) { return $true } } }
    return $false
}

# ---------------------------------------------------------------------------------------------------------------
# Generic safety nets, for software no name list knows about. They only ever ADD protection.
# ---------------------------------------------------------------------------------------------------------------

# Folders of the antivirus and firewall products Windows Security Center knows about (any vendor)
function Get-SecurityProductFolders {
    $folders = [System.Collections.Generic.List[string]]::new()
    foreach ($class in 'AntiVirusProduct', 'AntiSpywareProduct', 'FirewallProduct') {
        try {
            foreach ($p in @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName $class -ErrorAction Stop)) {
                foreach ($exe in @($p.pathToSignedProductExe, $p.pathToSignedReportingExe)) {
                    if (-not $exe) { continue }
                    $full = [Environment]::ExpandEnvironmentVariables(([string]$exe).Trim('"'))
                    if ($full -match '^(?i)[a-z]:\\') {
                        $dir = Split-Path -Parent $full
                        # Never treat a whole system folder as "the antivirus"
                        if ($dir -and $dir.TrimEnd('\') -notin @($env:SystemRoot, "$env:SystemRoot\System32", $env:ProgramFiles, ${env:ProgramFiles(x86)})) { $folders.Add($dir.TrimEnd('\') + '\') }
                    }
                }
            }
        } catch {}
    }
    @($folders | Sort-Object -Unique)
}

# Companies that ship hardware drivers installed on this PC (Realtek, Synaptics, Logitech...). Their background
# helpers are treated as hardware. Read from Windows once a week and cached, because the query takes a second or two.
function Get-DriverProviders {
    $cache = Join-Path (Join-Path $env:LOCALAPPDATA 'ProcessPurge') 'driver-providers.txt'
    try {
        if ((Test-Path $cache) -and ((Get-Item $cache).LastWriteTime -gt (Get-Date).AddDays(-7))) {
            return @(Get-Content $cache | Where-Object { $_ })
        }
    } catch {}
    # Software vendors whose drivers are generic: matching on them would protect ordinary apps
    $skip = '^(microsoft|google|generic|standard|android|oracle|vmware|apple|adobe|wsl|windows|\(standard)'
    $names = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    try {
        foreach ($d in @(Get-CimInstance Win32_PnPSignedDriver -Property DriverProviderName, Manufacturer -ErrorAction Stop)) {
            foreach ($raw in @($d.DriverProviderName, $d.Manufacturer)) {
                $n = ConvertTo-VendorKey $raw
                if ($n -and $n.Length -ge 3 -and $n -notmatch $skip) { [void]$names.Add($n) }
            }
        }
        New-Item -ItemType Directory -Path (Split-Path $cache) -Force | Out-Null
        @($names | Sort-Object) | Set-Content -Path $cache -Encoding UTF8
    } catch {}
    @($names)
}

# "Realtek Semiconductor Corp." -> "realtek semiconductor"; "Advanced Micro Devices, Inc." -> "advanced micro devices"
function ConvertTo-VendorKey([string]$name) {
    if (-not $name) { return $null }
    $n = $name.ToLowerInvariant() -replace '[\(\)\[\],\.®™]', ' '
    $n = $n -replace '\b(inc|corp|corporation|co|ltd|llc|limited|gmbh|ag|sa|bv|technologies|technology|semiconductor|international|incorporated|electronics)\b', ' '
    ($n -replace '\s+', ' ').Trim()
}

function Test-DriverVendor([string]$company) {
    if (-not $company -or -not $script:DriverProviders) { return $false }
    $key = ConvertTo-VendorKey $company
    if (-not $key) { return $false }
    foreach ($p in $script:DriverProviders) { if ($key -eq $p -or $key.StartsWith("$p ") -or $p.StartsWith("$key ")) { return $true } }
    return $false
}

# A program that keeps a kernel driver (.sys) next to its exe is part of that driver
$script:SysFolderCache = @{}
function Test-DriverFolder([string]$path) {
    if (-not $path) { return $false }
    $dir = Split-Path -Parent $path
    if (-not $dir) { return $false }
    if (-not $script:SysFolderCache.ContainsKey($dir)) {
        $script:SysFolderCache[$dir] = [bool](Get-ChildItem -LiteralPath $dir -Filter '*.sys' -File -ErrorAction SilentlyContinue | Select-Object -First 1)
    }
    $script:SysFolderCache[$dir]
}

function Test-SecurityFolder([string]$path) {
    if (-not $path) { return $false }
    foreach ($f in @($script:SecurityFolders)) { if ($path.StartsWith($f, [System.StringComparison]::OrdinalIgnoreCase)) { return $true } }
    return $false
}

# PIDs your internet traffic goes through: a local proxy set in Windows' proxy settings, or a local DNS server
function Get-NetworkGatewayPids {
    $pids = [System.Collections.Generic.HashSet[int]]::new()
    try {
        $inet = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction Stop
        $ports = [System.Collections.Generic.List[int]]::new()
        foreach ($value in @($(if ($inet.ProxyEnable -eq 1) { $inet.ProxyServer }), $inet.AutoConfigURL)) {
            if (-not $value) { continue }
            foreach ($m in [regex]::Matches([string]$value, '(?i)(?:127\.0\.0\.1|localhost|\[::1\]):(\d{2,5})')) { $ports.Add([int]$m.Groups[1].Value) }
        }
        foreach ($port in ($ports | Sort-Object -Unique)) {
            foreach ($c in @(Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue)) { [void]$pids.Add([int]$c.OwningProcess) }
        }
    } catch {}
    try {
        $localDns = @(Get-DnsClientServerAddress -ErrorAction Stop | ForEach-Object { $_.ServerAddresses } | Where-Object { $_ -in '127.0.0.1', '::1' })
        if ($localDns.Count -gt 0) {
            foreach ($u in @(Get-NetUDPEndpoint -LocalPort 53 -ErrorAction SilentlyContinue)) { [void]$pids.Add([int]$u.OwningProcess) }
        }
    } catch {}
    # The comma keeps the set whole (PowerShell would otherwise unroll it, and an empty set into $null)
    , $pids
}

# Verdict for one process that is not already protected by a window, terminal, the keep-list or a service.
# Order matters: the first matching rule wins, and protected rules come before closable ones.
function Get-ProcessRuleVerdict($fact, [bool]$mySession) {
    $name = [string]$fact.Name
    if (-not $script:ProcessRules) { return @{ Category = 'unknown'; Reason = 'Safety rules not loaded'; Closable = $false } }
    $level = if ($mySession) { 'user' } else { 'system' }
    if (Test-SecurityFolder $fact.Path) { return @{ Category = 'security'; Reason = 'Security: part of your antivirus or firewall'; Closable = $false } }
    foreach ($rule in $script:ProcessRules) {
        if ($rule.Level -and $rule.Level -ne $level) { continue }
        if (Test-EngineMatch $rule $name $fact.Path $fact.Company) {
            $closable = $script:ClosableCategories -contains $rule.Category
            $reason = if ($closable -and $script:ReasonsByName[$name]) { $script:ReasonsByName[$name] } else { $rule.Reason }
            return @{ Category = $rule.Category; Reason = $reason; Closable = $closable }
        }
    }
    if ($mySession) {
        # Unknown app in your session: closable, unless it looks like part of a hardware driver
        if (Test-DriverVendor $fact.Company) { return @{ Category = 'driver-hardware'; Reason = "Helper from $($fact.Company), whose drivers run your hardware"; Closable = $false } }
        if (Test-DriverFolder $fact.Path) { return @{ Category = 'driver-hardware'; Reason = 'Installed together with a hardware driver'; Closable = $false } }
        $reason = $script:ReasonsByName[$name]
        if (-not $reason) { $reason = 'Background app with no window' }
        return @{ Category = 'user-app'; Reason = $reason; Closable = $true }
    }
    $reason = if ($fact.DetailsHidden) { 'System process; Windows hides its details' } else { 'System process not on the safe list' }
    return @{ Category = 'unknown'; Reason = $reason; Closable = $false }
}

function Get-ServiceRuleVerdict($svc) {
    $name = [string]$svc.Name
    $path = [string]$svc.PathName
    $exe = if ($path -match '^\s*"([^"]+)"') { $Matches[1] } elseif ($path -match '^\s*(\S+\.exe)') { $Matches[1] } else { $path }
    if (Test-SecurityFolder $exe) { return @{ Category = 'security'; Reason = 'Security: part of your antivirus or firewall'; Closable = $false } }
    # Per-user service instances carry a suffix (cbdhsvc_845b2): judge them by their base name when the full name has no rule
    $base = $name -replace '_[0-9a-f]{4,8}$', ''
    foreach ($candidate in @($name, $base | Select-Object -Unique)) {
        foreach ($rule in $script:ServiceRules) {
            if (Test-EngineMatch $rule $candidate $path $null) {
                $closable = $script:ClosableCategories -contains $rule.Category
                $reason = if ($closable -and $script:ServiceReasons[$candidate]) { $script:ServiceReasons[$candidate] } else { $rule.Reason }
                return @{ Category = $rule.Category; Reason = $reason; Closable = $closable }
            }
        }
    }
    $root = [regex]::Escape(([string]$env:SystemRoot).TrimEnd('\'))
    if ($path -match "(?i)^\s*`"?$root\\") { return @{ Category = 'windows-service'; Reason = 'Windows service'; Closable = $false } }
    return @{ Category = 'unknown'; Reason = 'Service not on the safe list'; Closable = $false }
}

function Get-RunningServices {
    # Paused and transitioning services also have hosts that must not be treated as ordinary apps.
    $result = @(Get-CimInstance Win32_Service -Filter "State <> 'Stopped'" -ErrorAction Stop |
        Select-Object Name, DisplayName, ProcessId, PathName, StartMode, AcceptStop, State)
    if (-not $result.Count) { throw 'Windows did not provide the service list. Rescan before closing anything.' }
    $result
}

function Get-WorkRequirement([string]$Kind, [string]$Name) {
    if (-not $script:NeededNow) { return }
    if ($Kind -eq 'service') {
        $Name = Get-ServiceKey $Name
        if ($Name -like 'CodexSandboxService.*') { $Name = 'CodexSandboxService' }
    }
    $script:NeededNow["$Kind|$Name"]
}

function Get-ActivityReason($Fact, [long]$Cutoff) {
    if ($Fact.StartTime -le 0 -or $Fact.CpuPercent -lt 0 -or $Fact.IoPerSecond -lt 0) { return 'Activity could not be verified' }
    if ($Fact.StartTime -gt $Cutoff) { return 'Started less than 20 seconds ago' }
    if ($Fact.CpuPercent * [Environment]::ProcessorCount -ge 20) { return 'Using at least 20% of one CPU core' }
    if ($Fact.IoPerSecond -ge 1MB) { return 'Reading or writing at least 1 MB/s' }
}

# Two desktop packages can use the same executable name (e.g. ChatGPT and Codex).
# Share window protection across the same executable, falling back to name if Windows withholds a path.
function Get-WindowAppTitles($Windows, $ById) {
    $titles = @{}
    foreach ($w in $Windows) {
        $f = $ById[[int]$w.Pid]
        if (-not $f -or $f.Name -in @('powershell','pwsh','conhost','cmd','OpenConsole','WindowsTerminal')) { continue }
        if (-not $titles.ContainsKey($f.Name)) { $titles[$f.Name] = @{} }
        $titles[$f.Name][[string]$f.Path] = $w.Title
    }
    $titles
}

function Get-OpenAppTitle($Titles, $Fact) {
    $paths = $Titles[$Fact.Name]
    if (-not $paths) { return }
    if (-not $Fact.Path) { return @($paths.Values)[0] }
    if ($paths.ContainsKey($Fact.Path)) { return $paths[$Fact.Path] }
    $paths['']
}

# Everything running, each with a verdict. $UserKeep / $UserKeepServices come from targets.json.
function Invoke-DeepScan {
    param([string[]]$UserKeep = @(), [string[]]$UserKeepServices = @(), [bool]$IsAdmin = $false,
          [string[]]$Released = @(), [string[]]$ReleasedServices = @(), [switch]$HotDang)

    $ErrorActionPreference = 'Stop'
    $facts = [TaskbarDetector]::Snapshot()
    if (-not $facts.Count) { throw 'Windows did not return the process list.' }
    $script:NeededNow = @{}
    $runningNames = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($f in $facts) { [void]$runningNames.Add($f.Name) }
    foreach ($rule in $script:HotDangWhileRunning) {
        if (@($rule.When | Where-Object { $runningNames.Contains($_) }).Count -eq 0) { continue }
        $entry = @{ Reason = $rule.Reason; Warning = $rule.Warning }
        foreach ($sn in $rule.Services) { $script:NeededNow["service|$sn"] = $entry }
        foreach ($pn in $rule.Processes) { $script:NeededNow["process|$pn"] = $entry }
    }
    $self = [System.Diagnostics.Process]::GetCurrentProcess()
    $mySessionId = $self.SessionId
    $selfId = $self.Id
    $self.Dispose()
    $keep = [System.Collections.Generic.HashSet[string]]::new([string[]]@($UserKeep | Where-Object { $_ }), [System.StringComparer]::OrdinalIgnoreCase)
    $keepSvc = [System.Collections.Generic.HashSet[string]]::new([string[]]@($UserKeepServices | Where-Object { $_ }), [System.StringComparer]::OrdinalIgnoreCase)
    $releasedSet = [System.Collections.Generic.HashSet[string]]::new([string[]]@($Released | Where-Object { $_ }), [System.StringComparer]::OrdinalIgnoreCase)
    $releasedSvcSet = [System.Collections.Generic.HashSet[string]]::new([string[]]@($ReleasedServices | Where-Object { $_ }), [System.StringComparer]::OrdinalIgnoreCase)

    # 1. Visible windows and everything they (and terminals) protect
    $windows = [TaskbarDetector]::GetTaskbarWindows()
    $byId = @{}
    foreach ($f in $facts) { $byId[$f.Id] = $f }
    $protectedPids = [TaskbarDetector]::GetProtectedPids($windows)
    # What started this tool is never closed by it
    $selfParents = [System.Collections.Generic.HashSet[int]]::new()
    $cur = $byId[$selfId]
    while ($cur -and $cur.ParentId -gt 4 -and $selfParents.Add([int]$cur.ParentId)) { $cur = $byId[[int]$cur.ParentId] }
    $windowTitles = Get-WindowAppTitles $windows $byId

    $windowPids = [System.Collections.Generic.HashSet[int]]::new()
    foreach ($w in $windows) { [void]$windowPids.Add([int]$w.Pid) }
    $terminalNames = @('powershell', 'pwsh', 'cmd', 'WindowsTerminal', 'OpenConsole', 'bash', 'wsl', 'wslhost', 'conhost', 'mintty', 'wt')

    # A parent link is trusted only if the parent really started first (PIDs get reused)
    $isParentOf = {
        param($parent, $child)
        $parent -and ($parent.StartTime -le 0 -or $child.StartTime -le 0 -or $parent.StartTime -le $child.StartTime)
    }
    # Windowless launchers of an open app (Steam with a game running, a VM manager with VM windows): kept too.
    # Windows' own launchers (Explorer, services...) are skipped: they start everything.
    $neverLauncher = @('explorer', 'sihost', 'userinit', 'winlogon', 'wininit', 'services', 'svchost', 'taskhostw',
                       'RuntimeBroker', 'dllhost', 'ApplicationFrameHost', 'System', 'smss', 'csrss', 'powershell', 'pwsh',
                       'cmd', 'conhost', 'WindowsTerminal', 'OpenConsole')
    $launcherOf = @{}
    foreach ($w in $windows) {
        $child = $byId[[int]$w.Pid]; $seen = 0
        while ($child -and $child.ParentId -gt 4 -and $seen -lt 8) {
            $parent = $byId[[int]$child.ParentId]; $seen++
            if (-not (& $isParentOf $parent $child) -or $neverLauncher -contains $parent.Name -or $parent.SessionId -ne $child.SessionId) { break }
            if (-not $launcherOf.ContainsKey($parent.Id)) { $launcherOf[$parent.Id] = $byId[[int]$w.Pid].Name }
            $child = $parent
        }
    }

    # Safety nets for software no list knows: antivirus folders, hardware-driver vendors, local proxy / DNS
    $script:SecurityFolders = @(Get-SecurityProductFolders)
    $script:DriverProviders = @(Get-DriverProviders)
    $gatewayPids = Get-NetworkGatewayPids

    # 2. Services and the processes that host them
    $services = @(Get-RunningServices)
    if (-not $services.Count) { throw 'Service inventory missing. No action taken.' }
    [TaskbarDetector]::MeasureActivity($facts)
    $cutoff = [DateTime]::UtcNow.AddSeconds(-20).ToFileTimeUtc()
    # Keep the entire executable when a worker is busy or this app was launched from it.
    # A multi-process desktop client may have a different PID for its UI and its running jobs.
    $activePaths = @{}
    foreach ($f in $facts) {
        if ($f.SessionId -ne $mySessionId -or -not $f.IsCurrentUser -or -not $f.Path) { continue }
        $activity = if ($selfParents.Contains($f.Id)) { 'Started Safe Background Task Killer' }
                    else { Get-ActivityReason $f $cutoff }
        if ($activity) { $activePaths[$f.Path] = $activity }
    }
    $svcByPid = @{}
    foreach ($s in $services) { if ($s.ProcessId) { $svcByPid[[int]$s.ProcessId] += @($s) } }
    $serviceItems = [System.Collections.Generic.List[object]]::new()
    $svcVerdict = @{}
    $svcBlock = @{}
    $manualServices = @{}
    # Folders of apps open on screen (outside Windows): a service installed inside one is part of that app
    $appDirs = @{}
    foreach ($w in $windows) {
        $wf = $byId[[int]$w.Pid]
        if (-not $wf -or -not $wf.Path -or $wf.SessionId -ne $mySessionId -or $terminalNames -contains $wf.Name) { continue }
        $dir = [System.IO.Path]::GetDirectoryName($wf.Path)
        if (-not $dir -or $dir.StartsWith($env:SystemRoot, [System.StringComparison]::OrdinalIgnoreCase) -or $dir.Split('\').Count -lt 3 -or
            $dir -match '(?i)^[a-z]:\\(Program Files( \(x86\))?|ProgramData|Users\\[^\\]+)$') { continue }
        $appDirs[$dir.TrimEnd('\') + '\'] = $wf.Name
    }
    foreach ($s in $services) {
        $hostFact = if ($s.ProcessId) { $byId[[int]$s.ProcessId] } else { $null }
        $v = Get-ServiceRuleVerdict $s
        $svcExe = if ([string]$s.PathName -match '^\s*"([^"]+)"') { $Matches[1] } elseif ([string]$s.PathName -match '^\s*(\S+\.exe)') { $Matches[1] } else { [string]$s.PathName }
        $ownerApp = $null
        foreach ($dir in $appDirs.Keys) { if ($svcExe.StartsWith($dir, [System.StringComparison]::OrdinalIgnoreCase)) { $ownerApp = $appDirs[$dir]; break } }
        if ($ownerApp) {
            $svcVerdict[$s.Name] = @{ Category = 'window'; Reason = "Part of $ownerApp, which is open"; Closable = $false }
            $svcBlock[$s.Name] = "It is part of $ownerApp, which is open. Close $ownerApp to stop it."
            continue
        }
        # Released by hand / Hot Dang: only services Windows lets anyone stop, outside a Windows core process
        $protection = [TaskbarDetector]::ServiceLaunchProtection($s.Name)
        # (a service inside a Windows-protected host such as lsass never is; one inside spoolsv or SearchIndexer may be)
        $coreHost = $hostFact -and $hostFact.Name -ne 'svchost' -and ($hostFact.Critical -or [TaskbarDetector]::CrashSet.Contains($hostFact.Name))
        $svcKept = $keepSvc.Contains($s.Name) -or $keepSvc.Contains((Get-ServiceKey $s.Name))
        $neverStop = $script:ServiceNeverStop -contains $s.Name -or $script:ServiceNeverStop -contains ($s.Name -replace '_[0-9a-f]{4,8}$', '')
        $needed = Get-WorkRequirement 'service' $s.Name
        $svcBlock[$s.Name] = if ($s.State -ne 'Running') { "Service state is $($s.State)" }
            elseif ($v.Category -eq 'security') { $v.Reason }
            elseif ($needed) { "In use because $($needed.Reason)" }
            elseif ($hostFact -and $hostFact.SessionId -notin @(0, $mySessionId)) { 'Service belongs to another session' }
            elseif ($neverStop -and $s.Name -eq 'Winmgmt') { 'This app needs it to see what is running. Without it nothing can be listed or closed safely.' }
            elseif ($neverStop) { 'Windows itself runs on it: stopping it restarts, freezes or signs out the PC.' }
            elseif ($protection -eq 3) { 'Windows protects antivirus services: not even an administrator can stop it.' }
            elseif ($protection -lt 0) { 'Windows did not reveal service protection' }
            elseif ($protection -ne 0) { 'Windows protects this service' }
            elseif ($coreHost) { "It runs inside $($hostFact.Name), which Windows can't lose (ending it blue-screens the PC)." }
            elseif (-not $s.AcceptStop) { 'The service does not accept stop requests' }
            elseif (-not $hostFact -or ($IsAdmin -and $hostFact.StartTime -le 0)) { 'Service host identity unavailable' }
            else { $null }
        $releasable = -not $svcBlock[$s.Name]
        if (-not $releasable) {
            $svcVerdict[$s.Name] = @{ Category = $(if ($needed) { 'live-work' } else { $v.Category }); Reason = $svcBlock[$s.Name]; Closable = $false }
            continue
        }
        # A one-time stop never changes the saved release list.
        $manualServices[$s.Name] = $v.Category -notin @('windows-core','network','input','audio','driver-hardware','remote-access') -and
            -not $script:HotDangKeepServices[(Get-ServiceKey $s.Name)]
        $v = Get-OverrideVerdict $v 'service' $s.Name $releasable $releasedSvcSet ([bool]$HotDang)
        # "Kept by you" only ever saves something Purge would otherwise stop; it never unlocks a protected service
        # (a kept process name also keeps the one service it runs, but never every service inside a shared svchost)
        $keptHost = $hostFact -and $hostFact.Name -ne 'svchost' -and $keep.Contains($hostFact.Name) -and @($svcByPid[[int]$s.ProcessId]).Count -eq 1
        # A service you released yourself wins over keeping the program that hosts it
        if ($v.Closable -and ($svcKept -or ($keptHost -and $v.Category -ne 'released'))) {
            $v = @{ Category = 'kept'; Reason = 'Kept by you'; Closable = $false }
        }
        # A service living inside a Windows core process is never stopped by Purge (unless released or Hot Dang,
        # which already refuse the hosts Windows can't do without)
        if ($v.Closable -and @('released', 'hotdang') -notcontains $v.Category -and $hostFact -and ($hostFact.Critical -or ([TaskbarDetector]::NeverTerminate.Contains($hostFact.Name) -and $hostFact.Name -ne 'svchost'))) {
            $v = @{ Category = 'windows-core'; Reason = "Runs inside $($hostFact.Name), a Windows core process"; Closable = $false }
        }
        $svcVerdict[$s.Name] = $v
    }
    # A closable service is kept if anything still running depends on it and is not itself being stopped
    foreach ($s in $services) {
        $v = $svcVerdict[$s.Name]
        if (-not $v.Closable -and -not $manualServices[$s.Name]) { continue }
        $sc = [System.ServiceProcess.ServiceController]::new($s.Name)
        $deps = @()
        try { $deps = @($sc.DependentServices | Where-Object { $_.Status -ne 'Stopped' }) }
        catch { $deps = @('?') }
        finally { $sc.Dispose() }
        if ($deps.Count) { $manualServices[$s.Name] = $false; $svcBlock[$s.Name] = 'Other services depend on it or dependencies could not be checked' }
        if (-not $v.Closable) { continue }
        $blocking = @($deps | Where-Object { -not ($svcVerdict[[string]$_.ServiceName] -and $svcVerdict[[string]$_.ServiceName].Closable) })
        if ($blocking.Count -gt 0) { $svcVerdict[$s.Name] = @{ Category = $v.Category; Reason = 'Other running services depend on it'; Closable = $false } }
    }

    # 3. Every process gets a verdict
    $rows = @{}
    $blueScreen = @('System', 'Idle', 'Registry', 'Memory Compression', 'MemCompression', 'Secure System', 'Interrupts', 'smss', 'csrss', 'wininit',
                    'services', 'lsass', 'LsaIso', 'BioIso', 'FsIso', 'NgcIso', 'winlogon', 'LogonUI', 'fontdrvhost')
    $defender = @('MsMpEng', 'NisSrv', 'MpDefenderCoreService', 'SecurityHealthService', 'SgrmBroker')
    function Add-Row([string]$key, [hashtable]$init) {
        if (-not $rows.ContainsKey($key)) { $rows[$key] = $init + @{ Count = 0; Bytes = [long]0; Pids = [System.Collections.Generic.List[int]]::new(); Starts = [System.Collections.Generic.List[long]]::new(); Parents = [System.Collections.Generic.List[string]]::new(); ParentIds = [System.Collections.Generic.List[int]]::new(); PidBytes = [System.Collections.Generic.List[long]]::new() } }
        $rows[$key]
    }
    foreach ($f in $facts) {

        $mine = ($f.SessionId -eq $mySessionId)
        $openTitle = if ($mine) { Get-OpenAppTitle $windowTitles $f }
        # Rules treat a process as the user's own only if it runs in this session AND under the user's account:
        # SYSTEM processes in this session (driver helpers, remote-access agents) are judged as system processes
        $userOwned = $mine -and $f.IsCurrentUser -and -not $f.ServiceAccount
        $otherUser = ($f.SessionId -ne 0 -and -not $mine) -or ($mine -and -not $f.ServiceAccount -and -not $f.IsCurrentUser)
        $ruleVerdict = Get-ProcessRuleVerdict $f $userOwned
        # @() around the whole if: a one-element result would otherwise unroll to a single object with no .Count
        $hosted = @(if ($svcByPid.ContainsKey($f.Id)) { $svcByPid[$f.Id] })
        $isCore = [TaskbarDetector]::NeverTerminate.Contains($f.Name) -or $f.Critical
        $category = $null; $reason = $null; $closable = $false

        if ($f.Id -eq $selfId) { $category = 'terminal'; $reason = 'Safe Background Task Killer itself' }
        elseif ($hosted.Count -eq 1 -and -not ($isCore -and $f.Name -ne 'svchost')) {
            # A process that runs exactly one service is shown as that service's row (Purge stops the service
            # through Windows, it never ends the process)
            $category = 'service'
        }
        elseif ($hosted.Count -gt 1 -and $f.Name -eq 'svchost') {
            $category = 'service-host'
            $names = @($hosted | Select-Object -First 3 | ForEach-Object { $_.Name }) -join ', '
            $reason = "Runs $($hosted.Count) services: $names$(if ($hosted.Count -gt 3) { ', ...' })"
        }
        elseif ($ruleVerdict.Category -eq 'security') { $category = 'security'; $reason = $ruleVerdict.Reason }
        elseif ($otherUser) { $category = 'other-user'; $reason = "Another user's app (session $($f.SessionId))" }
        elseif ($isCore) {
            $v = $ruleVerdict
            $category = if (@('windows-core', 'windows-shell', 'security', 'driver-hardware', 'audio', 'input', 'service-host') -contains $v.Category) { $v.Category } else { 'windows-core' }
            $reason = if ($v.Category -eq $category) { $v.Reason } else { 'Windows core: closing it can crash Windows' }
        }
        elseif ($gatewayPids.Contains($f.Id)) { $category = 'network'; $reason = 'Your internet goes through it (local proxy or DNS)' }
        elseif ($protectedPids.Contains($f.Id) -or $openTitle -or $launcherOf.ContainsKey($f.Id)) {
            # Something started from a terminal is terminal work, even when an app with the same name is open
            $viaTerminal = $false
            if (-not $windowPids.Contains($f.Id)) {
                $cur = $f; $seen = 0
                while ($cur -and $cur.ParentId -gt 4 -and $seen -lt 12) {
                    $parent = $byId[[int]$cur.ParentId]; $seen++
                    if (-not (& $isParentOf $parent $cur) -or $windowPids.Contains($parent.Id)) { break }
                    if ($terminalNames -contains $parent.Name) { $viaTerminal = $true; break }
                    $cur = $parent
                }
            }
            if ($viaTerminal) { $category = 'terminal'; $reason = 'Running inside a terminal' }
            elseif ($openTitle) { $category = 'window'; $reason = "Open: $openTitle" }
            elseif ($launcherOf.ContainsKey($f.Id)) { $category = 'window'; $reason = "Started $($launcherOf[$f.Id]), which is open" }
            else {
                # Name what protects it: walk up the parents to the first open app, terminal or Windows part
                $owner = $null; $inTerminal = $false; $shellOwner = $null; $cur = $f; $seen = 0
                while ($cur -and $cur.ParentId -gt 4 -and $seen -lt 12) {
                    $parent = $byId[[int]$cur.ParentId]; $seen++
                    if (-not (& $isParentOf $parent $cur)) { break }
                    $cur = $parent
                    if (Get-OpenAppTitle $windowTitles $cur) { $owner = $cur.Name; break }
                    if ($terminalNames -contains $cur.Name) { $inTerminal = $true; break }
                    if (-not $shellOwner -and @('SearchHost', 'ShellHost', 'StartMenuExperienceHost', 'TextInputHost') -contains $cur.Name) { $shellOwner = $cur.Name }
                }
                if ($owner) { $category = 'window'; $reason = "Part of $owner, which is open" }
                elseif ($inTerminal -or -not $shellOwner) { $category = 'terminal'; $reason = 'Running inside a terminal' }
                else { $category = 'windows-shell'; $reason = "Part of $shellOwner (Windows search, Start or typing)" }
            }
        }
        elseif ($hosted.Count -gt 1) {
            # A non-Windows process running several services: kept unless every one of them may be stopped,
            # and even then Purge stops the services rather than ending the process
            $category = 'service-host'
            $reason = "Runs services: $(@($hosted | ForEach-Object { $_.Name }) -join ', ')"
        }
        else {
            $category = $ruleVerdict.Category; $reason = $ruleVerdict.Reason; $closable = $ruleVerdict.Closable
        }
        if ($closable -and $selfParents.Contains($f.Id)) { $category = 'terminal'; $reason = 'It started Safe Background Task Killer'; $closable = $false }
        # Anything started by a dev tool, sync app, remote-access app or hardware/input helper may be part
        # of its work: keep it too. Windows' own launchers (Explorer, services...) pass nothing on: they start everything.
        if ($closable) {
            $cur = $f; $seen = 0
            while ($cur -and $cur.ParentId -gt 4 -and $seen -lt 12) {
                $parent = $byId[[int]$cur.ParentId]; $seen++
                if (-not (& $isParentOf $parent $cur) -or $neverLauncher -contains $parent.Name) { break }
                $cur = $parent
                if ($keep.Contains($cur.Name)) {
                    $category = 'app-support'; $reason = "Started by $($cur.Name), which you keep"; $closable = $false; break
                }
                $pv = Get-ProcessRuleVerdict $cur ($cur.SessionId -eq $mySessionId -and -not $cur.ServiceAccount)
                if (@('live-work', 'remote-access', 'network', 'driver-hardware', 'audio', 'input', 'security') -contains $pv.Category) {
                    $category = $pv.Category; $reason = "Started by $($cur.Name): may be part of its work"; $closable = $false; break
                }
            }
        }
        # Released by hand / Hot Dang. Never: this tool, apps open on screen and what runs inside them or a terminal,
        # other users' apps, service hosts (their services are judged one by one), Windows' crash set and anything
        # Windows marks critical.
        # A process that runs services is never ended itself: its services are stopped through Windows instead
        $releasable = $category -and @('terminal', 'window', 'other-user', 'service-host', 'service', 'security', 'windows-core') -notcontains $category -and $hosted.Count -eq 0 -and
                      $f.Id -ne $selfId -and -not $f.Critical -and -not [TaskbarDetector]::CrashSet.Contains($f.Name) -and
                      -not $openTitle -and -not $protectedPids.Contains($f.Id) -and
                      $script:NeverReleaseProcesses -notcontains $f.Name
        $unverified = $f.StartTime -le 0 -or -not $f.CriticalKnown -or $f.DetailsHidden -or -not $f.Owner
        if ($unverified -and ($userOwned -or $IsAdmin)) {
            $releasable = $false
            if ($closable) { $category = 'unknown'; $reason = 'Process identity or critical status unavailable'; $closable = $false }
        }
        $warning = $null; $minimum = $false
        if ($category -ne 'service') {
            $ov = Get-OverrideVerdict @{ Category = $category; Reason = $reason; Closable = $closable } 'process' $f.Name $releasable $releasedSet ([bool]$HotDang)
            $category = $ov.Category; $reason = $ov.Reason; $closable = $ov.Closable; $warning = $ov.Warning; $minimum = $ov.Minimum
            $releasable = $ov.Releasable
        }
        # "Kept by you" only ever saves something Purge would otherwise close; it never changes a protected verdict
        if ($closable -and $keep.Contains($f.Name)) { $category = 'kept'; $reason = 'Kept by you'; $closable = $false; $releasable = $false }
        if ($closable -and $userOwned -and $f.Path -and $activePaths[$f.Path]) {
            $category = 'active'; $reason = "$($activePaths[$f.Path]) in this app"; $closable = $false; $releasable = $false
        }
        # Evaluate manual actions independently from bulk protection. Always check the underlying rule,
        # even when a window or terminal changed the displayed category.
        $manual = -not $isCore -and -not $unverified -and -not $otherUser -and $hosted.Count -eq 0 -and
                  $f.Id -gt 4 -and $f.Id -ne $selfId -and -not $selfParents.Contains($f.Id) -and
                  -not $gatewayPids.Contains($f.Id) -and -not [TaskbarDetector]::CrashSet.Contains($f.Name) -and
                  $script:NeverReleaseProcesses -notcontains $f.Name -and -not $script:HotDangKeepProcesses[$f.Name] -and
                  $ruleVerdict.Category -notin @('security','windows-core','driver-hardware','input','audio','network','remote-access') -and
                  $category -notin @('security','network','driver-hardware','audio','input','remote-access') -and ($userOwned -or ($IsAdmin -and $ruleVerdict.Closable))
        # Why it cannot be released, shown on double-click.
        $block = if ($releasable -or $closable -or $category -eq 'kept') { $null }
            elseif ($f.Id -eq $selfId) { 'It is this app.' }
            elseif ($minimum) { "Required by Windows or a running app. $reason" }
            elseif ($category -in @('security', 'active') -or (Get-WorkRequirement 'process' $f.Name)) { $reason }
            elseif ($unverified -and -not $isCore) { 'Windows did not reveal enough information to verify the process.' }
            elseif ($category -eq 'window' -and ([string]$reason).StartsWith('Open:')) { 'It is open on screen: use Kill to end it once.' }
            elseif ($category -eq 'window') { "It is part of an app that is open ($reason): close that app to close it." }
            elseif ($category -eq 'terminal') { 'It runs in a terminal: close it in that terminal.' }
            elseif ($category -eq 'other-user') { "It belongs to another signed-in user." }
            elseif ($f.Critical -or $blueScreen -contains $f.Name) { 'Windows blue-screens or signs you out the moment it is closed. Windows itself does not allow it.' }
            elseif ($defender -contains $f.Name) { 'Windows protects antivirus processes: not even an administrator can close it.' }
            elseif ($hosted.Count -gt 0) { "It runs Windows services ($(@($hosted | Select-Object -First 3 | ForEach-Object { $_.Name }) -join ', ')$(if ($hosted.Count -gt 3) { ', ...' })): release those service rows one by one instead." }
            elseif (@('TrustedInstaller', 'TiWorker') -contains $f.Name) { 'Windows Update is changing system files right now: closing it can corrupt Windows. It closes itself when the update is done.' }
            elseif ($f.Name -eq 'svchost') { 'It is a Windows service host: release its services one by one instead.' }
            elseif ($script:NeverReleaseProcesses -contains $f.Name) { 'It is the window behind a terminal or console app (maybe this one): close that app instead.' }
            elseif ($protectedPids.Contains($f.Id)) { 'It is part of an app that is open on screen: close that app instead.' }
            else { 'Windows marks it as one it cannot run without.' }

        if ($category -eq 'service') {
            # Its service row carries the memory and the verdict
            $s = $hosted[0]
            if (-not $s.PSObject.Properties['HostBytes']) { $s | Add-Member -NotePropertyName HostBytes -NotePropertyValue ([long]0) }
            $s.HostBytes += $f.WorkingSet
            continue
        }

        $level = if ($userOwned) { 'user' } else { 'system' }
        $section = if ($closable) {
                       if ($category -eq 'released') { 'background-released' } elseif ($category -eq 'hotdang') { 'background-hotdang' }
                       elseif ($userOwned) { 'background-apps' } else { 'background-system' } }
                   elseif ($script:EngineSections.Contains($category)) { $category } else { 'unknown' }
        # Ending it needs administrator rights when it is not the user's own process (kept rows included)
        $needsAdmin = ($closable -or $category -eq 'kept') -and -not $IsAdmin -and (-not $userOwned -or $f.DetailsHidden)
        $key = "p|$section|$level|$($f.SessionId)|$($f.Name)|$($f.Path)|$manual|$reason"
        $row = Add-Row $key @{
            Kind = 'process'; Name = $f.Name; CanEnd = $manual; Section = $section; Category = $category; Reason = $reason; Closable = $closable
            Level = $level; NeedsAdmin = $needsAdmin; Path = $f.Path; Company = $f.Company
            Friendly = $f.Description; Protection = $(if ($closable) { $null } else { $category }); DetailsHidden = $f.DetailsHidden
            Releasable = [bool]$releasable; Warning = $warning; Minimum = [bool]$minimum; Block = $block
        }
        $row.NeedsAdmin = $row.NeedsAdmin -or $needsAdmin
        $row.Count++; $row.Bytes += $f.WorkingSet; $row.Pids.Add($f.Id); $row.Starts.Add([long]$f.StartTime); $row.Parents.Add([string]$f.ParentName); $row.ParentIds.Add([int]$f.ParentId); $row.PidBytes.Add([long]$f.WorkingSet)
        if (-not $row.Path -and $f.Path) { $row.Path = $f.Path; $row.Friendly = $f.Description; $row.Company = $f.Company }
    }

    foreach ($s in $services) {
        $v = $svcVerdict[$s.Name]
        $section = if ($v.Closable) {
                       if ($v.Category -eq 'released') { 'background-released' } elseif ($v.Category -eq 'hotdang') { 'background-hotdang' } else { 'background-services' } }
                   elseif ($script:EngineSections.Contains($v.Category)) { $v.Category } else { 'unknown' }
        $bytes = if ($s.PSObject.Properties['HostBytes']) { [long]$s.HostBytes } else { [long]0 }
        $hostFact = $byId[[int]$s.ProcessId]
        $serviceItems.Add([PSCustomObject]@{
            CanEnd = [bool]($IsAdmin -and $manualServices[$s.Name] -and $hostFact.StartTime -gt 0)
            HostStart = [long]$hostFact.StartTime; State = $s.State; SessionId = $hostFact.SessionId; Owner = $hostFact.Owner
            Kind = 'service'; Name = $s.Name; Title = $s.DisplayName; Section = $section; Category = $v.Category; Reason = $v.Reason
            Closable = $v.Closable; Level = 'system'; NeedsAdmin = (($v.Closable -or $manualServices[$s.Name] -or $v.Category -eq 'kept') -and -not $IsAdmin); Count = 1; Bytes = $bytes
            Pids = @($(if ($s.ProcessId) { [int]$s.ProcessId })); Path = $hostFact.Path; HostName = $hostFact.Name
            StartMode = $s.StartMode; Protection = $(if ($v.Closable) { $null } else { $v.Category })
            Releasable = [bool]$v.Releasable; Warning = $v.Warning; Minimum = [bool]$v.Minimum; Block = $(if ($v.Releasable -or $v.Closable) { $null } else { $svcBlock[$s.Name] })
        })
    }

    $items = [System.Collections.Generic.List[object]]::new()
    foreach ($r in $rows.Values) {
        $items.Add([PSCustomObject]@{
            Kind = 'process'; Name = $r.Name; CanEnd = $r.CanEnd; Title = $(if ($r.Friendly) { $r.Friendly } else { $r.Name }); Section = $r.Section
            Category = $r.Category; Reason = $r.Reason; Closable = $r.Closable; Level = $r.Level; NeedsAdmin = $r.NeedsAdmin
            Count = $r.Count; Bytes = $r.Bytes; Pids = $r.Pids.ToArray(); Starts = $r.Starts.ToArray(); Parents = $r.Parents.ToArray(); ParentIds = $r.ParentIds.ToArray(); PidBytes = $r.PidBytes.ToArray(); Path = $r.Path; HostName = $null; StartMode = $null
            Protection = $r.Protection; Releasable = $r.Releasable; Warning = $r.Warning; Minimum = $r.Minimum; Block = $r.Block
        })
    }
    $items.AddRange($serviceItems)

    $order = @{}; $i = 0
    foreach ($k in $script:EngineSections.Keys) { $order[$k] = $i++ }
    $sorted = @($items | Sort-Object @{ Expression = { $order[$_.Section] } }, @{ Expression = { $_.Bytes }; Descending = $true }, Title)
    $targets = @($sorted | Where-Object { $_.Closable -and -not $_.NeedsAdmin })
    @{
        Items         = $sorted
        Targets       = $targets
        TargetBytes   = [long](($targets | Measure-Object -Property Bytes -Sum).Sum)
        Facts         = $facts
        ProtectedPids = @($protectedPids)
        WindowNames   = @($windowTitles.Keys)
        ProcessCount  = $facts.Count
        ServiceCount  = @($services).Count
        HiddenCount   = @($facts | Where-Object { $_.DetailsHidden }).Count
        PhysicalBytes = [TaskbarDetector]::PhysicalMemory()[0]
    }
}

# Recheck windows and service hosts immediately before closing processes.
function Remove-NowProtectedPids([System.Collections.Generic.List[int]]$Pids) {
    if ($Pids.Count -eq 0) { return , $Pids }
    $servicePids = Get-ServiceHostIds
    $byId = @{}
    foreach ($fact in [TaskbarDetector]::Snapshot()) { $byId[$fact.Id] = $fact }
    $winNow = [TaskbarDetector]::GetTaskbarWindows()
    $protNow = [TaskbarDetector]::GetProtectedPids($winNow)
    $titles = Get-WindowAppTitles $winNow $byId
    $keepList = [System.Collections.Generic.List[int]]::new()
    foreach ($id in $Pids) {
        if (-not $byId.ContainsKey($id) -or $protNow.Contains($id) -or $servicePids.Contains($id)) { continue }
        if (Get-OpenAppTitle $titles $byId[$id]) { continue }
        $keepList.Add($id)
    }
    , $keepList
}

function Get-ServiceHostIds {
    $set = [System.Collections.Generic.HashSet[int]]::new()
    foreach ($s in Get-RunningServices) { if ($s.ProcessId) { [void]$set.Add([int]$s.ProcessId) } }
    if (-not $set.Count) { throw 'Could not verify which processes run services.' }
    , $set
}

function Test-SameService($Listed, $Current) {
    $Current -and $Listed.Name -eq $Current.Name -and $Listed.HostStart -gt 0 -and
        $Listed.HostStart -eq $Current.HostStart -and $Listed.Pids[0] -eq $Current.Pids[0]
}

function Stop-ListedService($Item) {
    $sc = [System.ServiceProcess.ServiceController]::new($Item.Name)
    try {
        if ($sc.Status -ne 'Running' -or -not $sc.CanStop) { throw 'The service is no longer stoppable.' }
        if (@($sc.DependentServices | Where-Object { $_.Status -ne 'Stopped' }).Count) { return $false }
        [TaskbarDetector]::StopSelectedService($Item.Name, [int]$Item.Pids[0], [long]$Item.HostStart)
        $sc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(10))
        return $true
    } finally { $sc.Dispose() }
}

# A normal dashboard purge takes its user-app selection at click time. System items and
# explicit selections (Hot Dang, Bodyguard) remain bounded by the reviewed list.
function Invoke-DeepPurge {
    param([object[]]$Listed, [string[]]$UserKeep = @(), [string[]]$UserKeepServices = @(), [bool]$IsAdmin = $false,
          [bool]$WhatIf = $false, [int]$GraceMs = 2000, [switch]$ListedIsFresh, [switch]$RefreshApps,
          [string[]]$Released = @(), [string[]]$ReleasedServices = @(), [switch]$HotDang)
    $ErrorActionPreference = 'Stop'
    $scanArgs = @{ UserKeep = $UserKeep; UserKeepServices = $UserKeepServices; IsAdmin = $IsAdmin; Released = $Released
                   ReleasedServices = $ReleasedServices; HotDang = [bool]$HotDang }

    # Quick Purge scans and purges in one go, so its list is already current; the dashboard's list may be minutes old
    $now = if ($ListedIsFresh) { @{ Targets = @($Listed | Where-Object { $_.Closable -and -not $_.NeedsAdmin }) } }
           else { Invoke-DeepScan @scanArgs }
    if ($RefreshApps -and -not $ListedIsFresh -and -not $HotDang) {
        # A window may have closed to the tray or an app may have become idle since the last display.
        $systemItems = @($Listed | Where-Object { $_.Kind -eq 'service' -or $_.Level -ne 'user' })
        $apps = @($now.Targets | Where-Object { $_.Kind -eq 'process' -and $_.Level -eq 'user' })
        $Listed = $systemItems + $apps
    }
    $closableNow = @{}
    $currentStarts = @{}
    $previewBytes = @{}
    $closableSvcNow = @{}
    foreach ($it in $now.Targets) {
        if ($it.Kind -eq 'service') { $closableSvcNow[$it.Name] = $it; continue }
        for ($i = 0; $i -lt $it.Pids.Count; $i++) {
            $id = [int]$it.Pids[$i]
            $closableNow[$id] = $it
            $currentStarts[$id] = [long]$it.Starts[$i]
            $previewBytes[$id] = [long]$it.PidBytes[$i]
        }
    }

    $pids = [System.Collections.Generic.List[int]]::new()
    $releasedPids = [System.Collections.Generic.HashSet[int]]::new()
    $pidStart = @{}
    $pidName = @{}
    $svcNames = [System.Collections.Generic.List[string]]::new()
    $stoppedServices = [System.Collections.Generic.List[string]]::new()
    $stoppedAuto = [System.Collections.Generic.List[string]]::new()
    foreach ($it in $Listed) {
        if (-not $it.Closable -or $it.NeedsAdmin) { continue }
        if ($it.Kind -eq 'service') {
            if ($IsAdmin -and (Test-SameService $it $closableSvcNow[$it.Name])) { $svcNames.Add($it.Name) }
            continue
        }
        $starts = @($it.Starts)
        $ids = @($it.Pids)
        for ($k = 0; $k -lt $ids.Count; $k++) {
            $id = [int]$ids[$k]
            $cur = $closableNow[$id]
            if ($cur -and $cur.Name -eq $it.Name -and $cur.Path -eq $it.Path -and $k -lt $starts.Count -and
                $starts[$k] -gt 0 -and $currentStarts[$id] -eq $starts[$k] -and -not $pidStart.ContainsKey($id)) {
                $pids.Add($id); $pidName[$id] = $it.Title
                if (@('released', 'hotdang') -contains $cur.Category) { [void]$releasedPids.Add($id) }
                $pidStart[$id] = [long]$starts[$k]
            }
        }
    }

    if ($WhatIf) {
        $bytes = [long]0
        foreach ($id in $pids) { $bytes += $previewBytes[$id] }
        $names = @($pidName.Values)
        foreach ($name in $svcNames) { $bytes += $closableSvcNow[$name].Bytes; $names += $closableSvcNow[$name].Title }
        return @{ Closed = $pids.Count + $svcNames.Count; Failed = 0; Bytes = $bytes; ClosedNames = @($names | Sort-Object -Unique) }
    }
    if (-not $pids.Count -and -not $svcNames.Count) {
        return @{ Closed = 0; Failed = 0; Bytes = 0; ClosedNames = @(); StoppedServices = @(); StoppedAuto = @() }
    }
    $availableBefore = [TaskbarDetector]::AvailablePhysicalMemory()
    $closed = 0; $failed = 0
    $closedNames = [System.Collections.Generic.List[string]]::new()

    # 1. Services first, through the Service Control Manager (never by ending their process), one at a time and
    #    without stopping anything that depends on them. A service whose dependents are on the list too waits for
    #    them: each round stops whatever nothing running depends on any more, until a round makes no progress.
    $pendingSvc = [System.Collections.Generic.List[string]]::new()
    foreach ($name in $svcNames) { $pendingSvc.Add([string]$name) }
    $progress = $true
    while ($pendingSvc.Count -gt 0 -and $progress) {
        $progress = $false
        foreach ($name in @($pendingSvc)) {
            try {
                if (-not (Stop-ListedService $closableSvcNow[$name])) { continue }
                $closed++; $closedNames.Add($closableSvcNow[$name].Title); $stoppedServices.Add($name)
                # Hot Dang's Windows services set to start automatically are started again when Bodyguard is turned off
                # (never one you released yourself)
                if ($closableSvcNow[$name].StartMode -eq 'Auto' -and $closableSvcNow[$name].Category -eq 'hotdang') { $stoppedAuto.Add($name) }
            } catch { $failed++ }
            [void]$pendingSvc.Remove($name); $progress = $true
        }
    }
    $failed += $pendingSvc.Count

    # 2. Processes. First look at the screen again: anything that opened a window, or became part of an open app or
    #    a terminal, since the scan is left alone, and so is any process that now hosts a service.
    # Ask each to close, force-end after the grace period (not while it shows a save prompt). Terminate itself
    # refuses anything critical and skips a PID that now belongs to a different process.
    # Released / Hot Dang items may include Windows parts the normal list refuses (never the crash set): they are
    # ended in their own call that allows exactly that
    $survivors = [System.Collections.Generic.HashSet[int]]::new()
    $attempted = [System.Collections.Generic.List[int]]::new()
    foreach ($group in @($false, $true)) {
        $groupIds = [System.Collections.Generic.List[int]]::new([int[]]@($pids | Where-Object { $releasedPids.Contains($_) -eq $group }))
        if (-not $groupIds.Count) { continue }
        try { $ids = (Remove-NowProtectedPids $groupIds).ToArray() }
        catch { $failed += $groupIds.Count; continue }
        foreach ($id in $ids) { $attempted.Add($id) }
        if ($ids.Count -eq 0) { continue }
        $startArr = [long[]]@($ids | ForEach-Object { [long]$pidStart[$_] })
        foreach ($id in [TaskbarDetector]::Terminate($ids, $startArr, $GraceMs, $group)) { [void]$survivors.Add([int]$id) }
    }
    foreach ($id in $attempted) {
        if ($survivors.Contains($id)) { $failed++ } else { $closed++; if (-not $closedNames.Contains($pidName[$id])) { $closedNames.Add($pidName[$id]) } }
    }

    # The one-shot purge never follows newly started processes by name.
    Start-Sleep -Milliseconds 800
    $bytes = [math]::Max([long]0, [TaskbarDetector]::AvailablePhysicalMemory() - $availableBefore)
    @{ Closed = $closed; Failed = $failed; Bytes = $bytes; ClosedNames = $closedNames.ToArray(); StoppedServices = $stoppedServices.ToArray(); StoppedAuto = $stoppedAuto.ToArray() }
}

# Expand the grouped dashboard rows without losing the identity captured in the scan.
# Dedicated service hosts have no process row on the other tabs. Show them here as read-only.
function Get-RunningItems($Scan) {
    $groups = @{}
    $hosts = @{}
    foreach ($it in $Scan.Items) {
        if ($it.Kind -eq 'service') {
            if ($it.Pids.Count) { $hosts[[int]$it.Pids[0]] += @($it.Name) }
            # In this view memory is already counted on the process row.
            $service = $it.PSObject.Copy()
            $service.Bytes = [long]0
            $service
        } else {
            foreach ($id in $it.Pids) { $groups[[int]$id] = $it }
        }
    }
    foreach ($f in $Scan.Facts) {
        $group = $groups[$f.Id]
        if ($group) { $one = $group.PSObject.Copy() }
        else {
            $one = [pscustomobject]@{
                Kind = 'process'; Name = $f.Name; Title = $f.Name; Path = $f.Path; Level = 'system'
                Category = 'service-host'; Protection = 'service-host'; Section = 'service-host'
                Reason = "Hosts $($hosts[$f.Id] -join ', ')"; Block = 'Use the service row to request a stop.'
                Closable = $false; CanEnd = $false; NeedsAdmin = $false; Releasable = $false
                Count = 1; Bytes = 0; Pids = @(); Starts = @(); Parents = @(); ParentIds = @(); PidBytes = @()
            }
        }
        $one.Count = 1; $one.Bytes = $f.WorkingSet
        $one.Pids = [int[]]@($f.Id); $one.Starts = [long[]]@($f.StartTime)
        $one.Parents = [string[]]@($f.ParentName); $one.ParentIds = [int[]]@($f.ParentId); $one.PidBytes = [long[]]@($f.WorkingSet)
        $one | Add-Member -NotePropertyMembers @{
            OnlyPid = $f.Id; Owner = $f.Owner; SessionId = $f.SessionId; CpuPercent = $f.CpuPercent
            IoPerSecond = $f.IoPerSecond; Company = $f.Company; Services = @($hosts[$f.Id])
        }
        $one
    }
}

function Test-UserEndable($Item) {
    [bool]($Item.CanEnd -and -not $Item.NeedsAdmin)
}

function Invoke-EndItem {
    param($Item, [string[]]$UserKeep = @(), [string[]]$UserKeepServices = @(), [bool]$IsAdmin = $false, [bool]$WhatIf = $false,
          [string[]]$Released = @(), [string[]]$ReleasedServices = @(), [switch]$HotDang, [switch]$Force)
    $ErrorActionPreference = 'Stop'
    $result = @{ Name = $Item.Title; Closed = 0; Failed = 1; Waiting = 0; Message = 'This item is protected.' }
    if (-not (Test-UserEndable $Item)) { return $result }
    $now = Invoke-DeepScan -UserKeep $UserKeep -UserKeepServices $UserKeepServices -IsAdmin $IsAdmin -Released $Released -ReleasedServices $ReleasedServices -HotDang:$HotDang
    $result.Message = 'The selection changed, exited or became protected. Rescan and try again.'
    $matching = @($now.Items | Where-Object {
        $_.Kind -eq $Item.Kind -and $_.Name -eq $Item.Name -and (Test-UserEndable $_)
    })
    if ($Item.Kind -eq 'service') {
        if (-not $IsAdmin -or $matching.Count -ne 1 -or -not (Test-SameService $Item $matching[0])) { return $result }
        try {
            if (-not $WhatIf -and -not (Stop-ListedService $matching[0])) {
                $result.Message = 'Other running services depend on it.'
                return $result
            }
        } catch { $result.Message = $_.Exception.GetBaseException().Message; return $result }
        $result.Closed = 1; $result.Failed = 0; $result.Message = $null
        return $result
    }

    $current = @{}
    foreach ($m in $matching) {
        if ($m.Path -ne $Item.Path) { continue }
        for ($i = 0; $i -lt $m.Pids.Count; $i++) { $current[[int]$m.Pids[$i]] = [long]$m.Starts[$i] }
    }
    # Match only the original selection, even if an app opened another instance before confirmation.
    $ids = [System.Collections.Generic.List[int]]::new()
    $starts = [System.Collections.Generic.List[long]]::new()
    $hosts = Get-ServiceHostIds
    for ($i = 0; $i -lt $Item.Pids.Count; $i++) {
        $id = [int]$Item.Pids[$i]
        if ($Item.PSObject.Properties['OnlyPid'] -and $Item.OnlyPid -ne $id) { continue }
        if ($hosts.Contains($id) -or $i -ge $Item.Starts.Count -or $Item.Starts[$i] -le 0 -or $current[$id] -ne $Item.Starts[$i]) { continue }
        $ids.Add($id); $starts.Add([long]$Item.Starts[$i])
    }
    if ($ids.Count -eq 0) { return $result }
    $result.Message = $null
    $result.Failed = [Math]::Max(0, [int]$Item.Count - $ids.Count)
    $result.Closed = $ids.Count
    if ($WhatIf) { return $result }
    $grace = if ($Force) { 0 } else { 2000 }
    $survivors = [TaskbarDetector]::Terminate($ids.ToArray(), $starts.ToArray(), $grace)
    $result.Closed -= $survivors.Count
    $result.Failed += $survivors.Count
    if ($survivors.Count) {
        $result.Message = 'Windows refused access or the process changed. Check permissions and rescan.'
        if (-not $Force) {
            foreach ($w in [TaskbarDetector]::GetTaskbarWindows()) {
                if ($survivors -contains [int]$w.Pid) { $result.Waiting++ }
            }
        }
    }
    $result
}

# ---------------------------------------------------------------------------------------------------------------
# Bodyguard: after Hot Dang, keeps watching and closes anything Hot Dang would close that starts again or starts new,
# until $State.Run is set to $false. Reads targets.json on every pass, so keeping or releasing an app takes effect
# straight away. What it leaves alone, on top of everything Hot Dang keeps:
#  - any process that was open on screen, kept or in a terminal at any moment while it runs (an app you hid to the
#    tray, an app that closed its window to the tray)
#  - an app you start yourself (from Start, the taskbar or the desktop) while it runs, and any new user app for its
#    first 20 seconds (system processes 5 s), so it can open its window
#  - a service Windows starts on demand while it runs (set to start manually: something needed it), and any service
#    in its first 30 seconds; only services set to start automatically are stopped again
#  - anything that comes back 3 times within 2 minutes, or that Windows refuses to close twice (no fighting Windows)
# $State (a synchronized hashtable shared with the dashboard): Run, Closed, Bytes, Passes, Log, LogTotal, GiveUp,
# LastError, ErrorSeq, StoppedAuto (services set to start automatically that it stopped, to start again later).
# ---------------------------------------------------------------------------------------------------------------
function Read-KeepConfig([string]$ConfigFile) {
    $c = @{ Processes = @(); Services = @(); Released = @(); ReleasedServices = @(); Broken = $false; Missing = $false }
    if (-not $ConfigFile -or -not (Test-Path -LiteralPath $ConfigFile -PathType Leaf)) { $c.Missing = $true; $c.Broken = $true; return $c }
    try {
        $text = [System.IO.File]::ReadAllText($ConfigFile)
        # An empty or half-written file is not "nothing kept": it is unreadable
        if (-not $text.TrimStart().StartsWith('{')) { $c.Broken = $true; return $c }
        $j = $text | ConvertFrom-Json -ErrorAction Stop
        if ($j -isnot [System.Management.Automation.PSCustomObject]) { $c.Broken = $true; return $c }
        foreach ($key in 'whitelistProcesses','keepServices','releasedProcesses','releasedServices') {
            if (-not $j.PSObject.Properties[$key]) { continue }
            if ($j.$key -isnot [array]) { throw "Invalid list $key" }
            foreach ($item in $j.$key) {
                if ($item -isnot [string] -or [string]::IsNullOrWhiteSpace($item)) { throw "Invalid entry in $key" }
            }
        }
        $c.Processes = @($j.whitelistProcesses | Where-Object { $_ })
        $c.Services = @($j.keepServices | Where-Object { $_ })
        $c.Released = @($j.releasedProcesses | Where-Object { $_ })
        $c.ReleasedServices = @($j.releasedServices | Where-Object { $_ })
    } catch { $c.Broken = $true }
    $c
}

function Invoke-Bodyguard {
    param([hashtable]$State, [string]$ConfigFile, [bool]$IsAdmin = $false, [bool]$WhatIf = $false,
          [int]$IntervalMs = 3000, [int]$MinAgeSeconds = 20, [int]$SystemMinAgeSeconds = 5, [int]$ServiceMinAgeSeconds = 30,
          [int]$FullPassSeconds = 30, [int]$MinScanGapSeconds = 6,
          [string[]]$StoppedByHotDang = @(),   # services Hot Dang just stopped: if Windows starts one again it counts as new
          [string[]]$OnlyNames = @())   # tests only: act on these names and nothing else

    foreach ($k in 'Log', 'GiveUp', 'StoppedAuto') { if ($null -eq $State[$k]) { $State[$k] = [System.Collections.ArrayList]::Synchronized([System.Collections.ArrayList]::new()) } }
    if ($null -eq $State.LogTotal) { $State.LogTotal = 0 }
    if ($null -eq $State.ErrorSeq) { $State.ErrorSeq = 0 }
    $say = { param([string]$line)
        $State.Log.Add("$(Get-Date -Format 'HH:mm:ss')  $line"); $State.LogTotal = [int]$State.LogTotal + 1
        while ($State.Log.Count -gt 200) { $State.Log.RemoveAt(0) } }
    $fail = { param([string]$msg) if ($State.LastError -ne $msg) { $State.LastError = $msg; $State.ErrorSeq = [int]$State.ErrorSeq + 1 } }

    $startedAt = [DateTime]::UtcNow.ToFileTimeUtc()
    $knownPids = [System.Collections.Generic.HashSet[int]]::new()
    $knownSvcs = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $svcFirstSeen = @{}   # service -> when it was first seen running
    $initialSvcs = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($sc in [System.ServiceProcess.ServiceController]::GetServices()) { if ($sc.Status -eq 'Running') { [void]$initialSvcs.Add($sc.ServiceName) }; $sc.Dispose() }
    foreach ($sn in $StoppedByHotDang) { [void]$initialSvcs.Remove($sn) }
    $spare = [System.Collections.Generic.HashSet[string]]::new()   # "pid|start" of processes never to touch
    $sparePid = @{}       # pid -> start of the same processes, so their child processes are spared too
    $addSpare = { param([int]$id, [long]$st) [void]$spare.Add("$id|$st"); $sparePid[$id] = $st }
    $attempts = @{}       # name -> times it was found running and closed
    $refusals = @{}       # name -> times Windows refused
    $giveUp = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $wouldClose = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $lastFull = [DateTime]::MinValue
    $lastScan = [DateTime]::MinValue
    $pending = $false
    & $say 'Bodyguard on'

    while ($State.Run) {
        for ($i = 0; $i -lt [math]::Max(1, $IntervalMs / 250) -and $State.Run; $i++) { Start-Sleep -Milliseconds 250 }
        if (-not $State.Run) { break }
        try {
            # Cheap check first: did any process or service start since the last pass?
            $pidsNow = [System.Collections.Generic.HashSet[int]]::new()
            foreach ($pr in [System.Diagnostics.Process]::GetProcesses()) { [void]$pidsNow.Add($pr.Id); $pr.Dispose() }
            $svcsNow = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            foreach ($sc in [System.ServiceProcess.ServiceController]::GetServices()) { if ($sc.Status -eq 'Running') { [void]$svcsNow.Add($sc.ServiceName) }; $sc.Dispose() }
            $nowUtc = [DateTime]::UtcNow
            foreach ($sn in $svcsNow) { if (-not $svcFirstSeen.ContainsKey($sn)) { $svcFirstSeen[$sn] = $nowUtc } }
            foreach ($sn in @($svcFirstSeen.Keys)) { if (-not $svcsNow.Contains($sn)) { $svcFirstSeen.Remove($sn); [void]$initialSvcs.Remove($sn) } }
            $newPid = $false; foreach ($id in $pidsNow) { if (-not $knownPids.Contains($id)) { $newPid = $true; break } }
            $newSvc = $false; foreach ($sn in $svcsNow) { if (-not $knownSvcs.Contains($sn)) { $newSvc = $true; break } }
            $full = ($nowUtc - $lastFull).TotalSeconds -ge $FullPassSeconds
            $knownPids = $pidsNow; $knownSvcs = $svcsNow
            if (-not $newPid -and -not $newSvc -and -not $pending -and -not $full) { continue }
            # A deep scan costs about a second of CPU: never more often than every few seconds
            if (($nowUtc - $lastScan).TotalSeconds -lt $MinScanGapSeconds) { $pending = $true; continue }
            $lastScan = $nowUtc
            if ($full) { $lastFull = $nowUtc }

            $cfg = Read-KeepConfig $ConfigFile
            if ($cfg.Broken) { & $fail 'targets.json cannot be read: Bodyguard is paused until it is fixed'; continue }
            $scan = Invoke-DeepScan -HotDang -UserKeep $cfg.Processes -UserKeepServices $cfg.Services -Released $cfg.Released `
                                    -ReleasedServices $cfg.ReleasedServices -IsAdmin $IsAdmin
            $State.Passes++

            # Remember everything that is open on screen, kept or in a terminal now: it is never touched later,
            # even after it hides to the tray
            foreach ($it in @($scan.Items)) {
                if ($it.Kind -ne 'process' -or @('window', 'kept', 'terminal') -notcontains $it.Category) { continue }
                $ps = @($it.Pids); $st = @($it.Starts)
                for ($k = 0; $k -lt $ps.Count; $k++) { & $addSpare ([int]$ps[$k]) ([long]$(if ($k -lt $st.Count) { $st[$k] } else { 0 })) }
            }

            # Children (and their children) of anything spared are spared too, whatever order they are listed in
            $grew = $true
            while ($grew) {
                $grew = $false
                foreach ($it in @($scan.Items)) {
                    if ($it.Kind -ne 'process') { continue }
                    $ps = @($it.Pids); $st = @($it.Starts); $pi = @($it.ParentIds)
                    for ($k = 0; $k -lt $ps.Count; $k++) {
                        $start = if ($k -lt $st.Count) { [long]$st[$k] } else { [long]0 }
                        $parentId = if ($k -lt $pi.Count) { [int]$pi[$k] } else { 0 }
                        if ($parentId -gt 4 -and $sparePid.ContainsKey($parentId) -and $start -ge [long]$sparePid[$parentId] -and -not $spare.Contains("$($ps[$k])|$start")) {
                            & $addSpare ([int]$ps[$k]) $start; $grew = $true
                        }
                    }
                }
            }
            $cutoffUser = $nowUtc.AddSeconds(-$MinAgeSeconds).ToFileTimeUtc()
            $cutoffSystem = $nowUtc.AddSeconds(-$SystemMinAgeSeconds).ToFileTimeUtc()
            $pending = $false
            $listed = [System.Collections.Generic.List[object]]::new()
            foreach ($it in @($scan.Targets)) {
                if ($giveUp.Contains($it.Name)) { continue }
                if ($OnlyNames.Count -gt 0 -and $OnlyNames -notcontains $it.Name) { continue }
                if ($it.Kind -eq 'service') {
                    # Started by Windows on demand after Hot Dang (set to start manually): something needs it
                    if (-not $initialSvcs.Contains($it.Name) -and $it.StartMode -ne 'Auto') { continue }
                    if ($svcFirstSeen.ContainsKey($it.Name) -and ($nowUtc - $svcFirstSeen[$it.Name]).TotalSeconds -lt $ServiceMinAgeSeconds) { $pending = $true; continue }
                    $listed.Add($it); continue
                }
                $ps = @($it.Pids); $st = @($it.Starts); $pa = @($it.Parents); $pi = @($it.ParentIds); $keepP = @(); $keepS = @()
                $cutoff = if ($it.Level -eq 'user') { $cutoffUser } else { $cutoffSystem }
                for ($k = 0; $k -lt $ps.Count; $k++) {
                    $start = if ($k -lt $st.Count) { [long]$st[$k] } else { [long]0 }
                    if ($spare.Contains("$($ps[$k])|$start")) { continue }
                    # A child of something spared (a helper of an open, kept or tray app), started after it
                    $parentId = if ($k -lt $pi.Count) { [int]$pi[$k] } else { 0 }
                    if ($parentId -gt 4 -and $sparePid.ContainsKey($parentId) -and $start -ge [long]$sparePid[$parentId]) { & $addSpare ([int]$ps[$k]) $start; continue }
                    # Started by you (from Start, the taskbar, the desktop or a notification) while Bodyguard is on
                    if ($it.Level -eq 'user' -and $start -gt $startedAt -and $k -lt $pa.Count -and @('explorer', 'sihost', 'StartMenuExperienceHost') -contains $pa[$k]) { & $addSpare ([int]$ps[$k]) $start; continue }
                    if ($start -gt $cutoff) { $pending = $true; continue }
                    $keepP += [int]$ps[$k]; $keepS += $start
                }
                if ($keepP.Count -eq 0) { continue }
                $copy = $it.PSObject.Copy(); $copy.Pids = [int[]]$keepP; $copy.Starts = [long[]]$keepS; $copy.Count = $keepP.Count
                $listed.Add($copy)
            }
            if ($State.LastError) { $State.LastError = $null }
            if ($listed.Count -eq 0) { continue }

            if ($WhatIf) {
                foreach ($it in $listed) { if ($wouldClose.Add($it.Name)) { & $say "Would close $($it.Title) (simulation)" } }
                $State.Closed = $wouldClose.Count
                continue
            }

            # Turned off while this pass was scanning: close nothing more
            if (-not $State.Run) { break }
            $r = Invoke-DeepPurge -Listed $listed.ToArray() -ListedIsFresh -HotDang -UserKeep $cfg.Processes -UserKeepServices $cfg.Services `
                                  -Released $cfg.Released -ReleasedServices $cfg.ReleasedServices -IsAdmin $IsAdmin -GraceMs 1500
            $State.Closed += [int]$r.Closed
            $State.Bytes += [long]$r.Bytes
            foreach ($sn in @($r.StoppedAuto)) { if (-not $State.StoppedAuto.Contains($sn)) { [void]$State.StoppedAuto.Add($sn) } }
            # If Windows starts one of these again, it is treated as new: on demand it is left alone, otherwise it gets the grace
            foreach ($sn in @($r.StoppedServices)) { [void]$initialSvcs.Remove($sn); $svcFirstSeen.Remove($sn) }
            if ($r.Closed -gt 0) { & $say "Closed $(@($r.ClosedNames) -join ', ')" }

            # Never fight Windows in a loop
            $now = [DateTime]::UtcNow
            foreach ($it in $listed) {
                $before = if ($attempts.ContainsKey($it.Name)) { @($attempts[$it.Name]) } else { @() }
                $times = @($before | Where-Object { $_ -is [DateTime] -and ($now - $_).TotalSeconds -lt 120 }) + $now
                $attempts[$it.Name] = $times
                if ($times.Count -ge 3 -and $giveUp.Add($it.Name)) {
                    [void]$State.GiveUp.Add($it.Name)
                    & $say "$($it.Title) keeps coming back: left alone (closing it frees nothing)"
                }
            }
            if ($r.Failed -gt 0) {
                $runningNow = [System.Collections.Generic.HashSet[int]]::new()
                foreach ($pr in [System.Diagnostics.Process]::GetProcesses()) { [void]$runningNow.Add($pr.Id); $pr.Dispose() }
                foreach ($it in $listed) {
                    $still = if ($it.Kind -eq 'service') {
                        try { $sc = [System.ServiceProcess.ServiceController]::new($it.Name); $sc.Status -eq 'Running' } catch { $false }
                    } else { @(@($it.Pids) | Where-Object { $runningNow.Contains([int]$_) }).Count -gt 0 }
                    if ($still) {
                        $refusals[$it.Name] = [int]$refusals[$it.Name] + 1
                        if ($refusals[$it.Name] -ge 2 -and $giveUp.Add($it.Name)) {
                            [void]$State.GiveUp.Add($it.Name)
                            & $say "$($it.Title): Windows refused to close it, left alone"
                        }
                    }
                }
            }
        } catch {
            & $fail $_.Exception.Message
        }
    }
    & $say 'Bodyguard off'
}
