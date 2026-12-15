param(
    [switch]$WhatIf,
    [switch]$NoPopup,
    [switch]$Quiet,
    [switch]$Elevate
)

[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$iconPngPath = (Join-Path $scriptDir "icon.png").Replace('\', '/')
$iconIcoPath = (Join-Path $scriptDir "icon.ico").Replace('\', '/')

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]$identity
$isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

# Quick Purge stays non-interactive by default. An explicit elevation request must succeed.
if ($Elevate -and -not $isAdmin) {
    $options = "-NoProfile -STA -ExecutionPolicy Bypass -WindowStyle Hidden -File ""$PSCommandPath"""
    foreach ($flag in 'WhatIf','NoPopup','Quiet') { if ($PSBoundParameters[$flag]) { $options += " -$flag" } }
    try {
        $child = Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -ArgumentList $options -Verb RunAs -WindowStyle Hidden -Wait -PassThru -ErrorAction Stop
        exit $child.ExitCode
    } catch { Write-Error 'Administrator access was not granted. Nothing was closed.'; exit 1 }
}

$abort = $null
try {
    if (-not ('TaskbarDetector' -as [type])) { Add-Type -Path (Join-Path $scriptDir 'PurgeEngine.cs') -ErrorAction Stop }
    . (Join-Path $scriptDir 'PurgeEngine.ps1')
    $cfg = Read-KeepConfig (Join-Path $scriptDir 'targets.json')
    if ($cfg.Broken) { throw 'Check that targets.json exists and contains valid lists.' }
    $userKeep = $cfg.Processes; $userKeepServices = $cfg.Services
    $released = $cfg.Released; $releasedServices = $cfg.ReleasedServices
} catch { $abort = "Nothing was closed. $($_.Exception.Message)" }

# 1. Scan everything: every process in every session and every running service, each with a verdict. Apps open on
#    screen, terminals and everything inside them, Windows itself, drivers, security, audio, input, network, remote
#    access and work in progress are kept. Without administrator rights only your own apps can be closed.
if ($abort) {
    $scan = @{ Items = @(); Targets = @(); ProcessCount = 0; ServiceCount = 0 }
} else {
    try { $scan = Invoke-DeepScan -UserKeep $userKeep -UserKeepServices $userKeepServices -IsAdmin $isAdmin -Released $released -ReleasedServices $releasedServices }
    catch {
        $abort = "Nothing was closed. $($_.Exception.Message)"
        $scan = @{ Items = @(); Targets = @(); ProcessCount = 0; ServiceCount = 0 }
    }
}
$uniqueVisibleApps = @($scan.Items | Where-Object { $_.Protection -eq 'window' -and $_.Reason -like 'Open:*' } | ForEach-Object { $_.Name } | Sort-Object -Unique) -join ', '
if ([string]::IsNullOrWhiteSpace($uniqueVisibleApps)) { $uniqueVisibleApps = "None detected" }
$needsAdmin = @($scan.Items | Where-Object { $_.Closable -and $_.NeedsAdmin })

# 2. Close them: services through Windows' Service Control Manager, processes the way Task Manager's End task does
#    (ask to close so they can save, force-end after 2 seconds, never while a save prompt is showing). The scan above
#    is a second or two old, so it is not repeated, but right before anything is ended the windows are checked again
#    (an app that just opened one is left alone), each PID is checked to still be the same process, and Terminate
#    refuses anything Windows marks as critical.
$result = if ($abort) { @{ Closed = 0; Failed = 0; Bytes = 0; ClosedNames = @() } }
          else { Invoke-DeepPurge -Listed $scan.Targets -UserKeep $userKeep -UserKeepServices $userKeepServices -IsAdmin $isAdmin -WhatIf ([bool]$WhatIf) -ListedIsFresh -Released $released -ReleasedServices $releasedServices }
$killedCount = [int]$result.Closed
$failedCount = [int]$result.Failed
$totalBytesFreed = [long]$result.Bytes
$closedNames = @($result.ClosedNames | Where-Object { $_ } | Sort-Object -Unique)

$mbFreed = [math]::Round($totalBytesFreed / 1MB, 1)
$gbFreed = [math]::Round($totalBytesFreed / 1GB, 2)
$freedText = if ($gbFreed -ge 1.0) { "$gbFreed GB" } else { "$mbFreed MB" }
if ($WhatIf) { $freedText = "about $freedText" }
$failedText = if ($failedCount -eq 1) { "1 refused to close." } elseif ($failedCount -gt 1) { "$failedCount refused to close." } else { '' }
$adminText = if ($needsAdmin.Count -gt 0) { "$($needsAdmin.Count) system item$(if ($needsAdmin.Count -ne 1) { 's' }) need administrator: open the dashboard to close them." } else { '' }

# Formulate summary messages
$killedAppsStr = if ($closedNames.Count -gt 0) { $closedNames -join ", " } else { "None" }
$keptCount = @($scan.Items | Where-Object { -not $_.Closable }).Count

# Console output
if (-not $Quiet) {
    Write-Host "`n==========================================" -ForegroundColor Cyan
    Write-Host "   SAFE BACKGROUND PROCESS CLEANUP" -ForegroundColor White
    Write-Host "==========================================" -ForegroundColor Cyan
    Write-Host "[PROTECTED] Taskbar Windows:   " -NoNewline -ForegroundColor Green
    Write-Host $uniqueVisibleApps -ForegroundColor White
    Write-Host $(if ($WhatIf) { '[SIMULATION] Would close:     ' } else { '[TERMINATED] Background targets: ' }) -NoNewline -ForegroundColor Yellow
    Write-Host $killedAppsStr -ForegroundColor White
    if ($WhatIf) { Write-Host "[ESTIMATE] $freedText in $killedCount targets. Nothing was closed." -ForegroundColor Green }
    else { Write-Host "[RECLAIMED] $freedText ($killedCount closed)" -ForegroundColor Green }
    Write-Host "[KEPT] Protected:              " -NoNewline -ForegroundColor Green
    Write-Host "$keptCount items (Windows, drivers, security, audio, input, open apps...) of $($scan.ProcessCount) processes and $($scan.ServiceCount) services" -ForegroundColor White
    if ($abort) {
        Write-Host "[STOPPED] " -NoNewline -ForegroundColor Red
        Write-Host $abort -ForegroundColor White
    }
    if ($failedText -or $adminText) {
        Write-Host "[SKIPPED] " -NoNewline -ForegroundColor Yellow
        Write-Host "$failedText $adminText".Trim() -ForegroundColor White
    }
    Write-Host "==========================================`n" -ForegroundColor Cyan
}

# 5. Display a Liquid Glass notification (macOS Tahoe style) unless -NoPopup is specified
if (-not $NoPopup) {
    try {
        Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Xaml -ErrorAction SilentlyContinue

        if (-not ('LiquidGlass.GlassSurface' -as [type])) {
            Add-Type -Path (Join-Path $scriptDir 'LiquidGlass.cs') -ReferencedAssemblies 'PresentationFramework','PresentationCore','WindowsBase','System.Xaml' -ErrorAction Stop
        }
        $light = $false
        try { $light = (Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize' -Name AppsUseLightTheme -ErrorAction Stop).AppsUseLightTheme -eq 1 } catch {}
        $t = if ($light) {
            @{ Label = '#D9000000'; Secondary = '#80000000'; Tint = '#B3F5F6FA'; Sheen = '#59FFFFFF'; RimHi = '#F2FFFFFF'; RimMid = '#40FFFFFF'; RimLo = '#99FFFFFF'; CloseBg = '#F2FFFFFF'; Green = '#34C759'; Red = '#FF383C' }
        } else {
            @{ Label = '#F2FFFFFF'; Secondary = '#A6FFFFFF'; Tint = '#A615161B'; Sheen = '#1AFFFFFF'; RimHi = '#8CFFFFFF'; RimMid = '#14FFFFFF'; RimLo = '#40FFFFFF'; CloseBg = '#F23A3B40'; Green = '#30D158'; Red = '#FF4245' }
        }

        $dot = [string][char]0x00B7
        $noun = if ($killedCount -eq 1) { 'item' } else { 'items' }
        if ($abort) {
            $cardTitle = "Nothing Closed"
            $mainMessage = $abort
        } elseif ($WhatIf) {
            $cardTitle = "Ready to Free $freedText"
            $mainMessage = "Simulation $dot $killedCount background $noun would be closed. $adminText".Trim()
        } elseif ($killedCount -gt 0) {
            $cardTitle = "Freed $freedText"
            $mainMessage = "Closed $killedCount background $noun. $failedText $adminText".Trim()
        } elseif ($failedCount -gt 0) {
            $cardTitle = "Nothing Closed"
            $mainMessage = "$failedText $adminText".Trim()
        } elseif ($needsAdmin.Count -gt 0) {
            $cardTitle = "Nothing Closed Without Administrator"
            $mainMessage = $adminText
        } else {
            $cardTitle = "All Clear"
            $mainMessage = "No unnecessary background apps are running."
        }

        $xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        xmlns:lg="clr-namespace:LiquidGlass;assembly=__ASM__"
        Title="Safe Background Task Killer - Notification" Width="380" SizeToContent="Height"
        WindowStyle="None" AllowsTransparency="True" Background="Transparent" ResizeMode="NoResize"
        Topmost="True" ShowInTaskbar="False" ShowActivated="False" WindowStartupLocation="Manual" UseLayoutRounding="True"
        FontFamily="SF Pro Text, Segoe UI Variable Text, Segoe UI" TextOptions.TextFormattingMode="Ideal">
    <Grid x:Name="Root" RenderTransformOrigin="1,0">
        <Grid.RenderTransform>
            <TransformGroup>
                <ScaleTransform x:Name="Scale"/>
                <TranslateTransform x:Name="Shift"/>
            </TransformGroup>
        </Grid.RenderTransform>

        <!-- Clear Liquid Glass card: whatever is behind it shows through -->
        <Grid x:Name="Card">
            <Border CornerRadius="8" Background="__Tint__"/>
            <Border CornerRadius="8" IsHitTestVisible="False">
                <Border.Background>
                    <LinearGradientBrush StartPoint="0,0" EndPoint="0,1">
                        <GradientStop Color="__Sheen__" Offset="0"/>
                        <GradientStop Color="#00FFFFFF" Offset="0.5"/>
                    </LinearGradientBrush>
                </Border.Background>
            </Border>
            <Border CornerRadius="8" IsHitTestVisible="False" BorderThickness="1.2">
                <Border.BorderBrush>
                    <LinearGradientBrush StartPoint="0,0" EndPoint="0.7,1">
                        <GradientStop Color="__RimHi__" Offset="0"/>
                        <GradientStop Color="__RimMid__" Offset="0.45"/>
                        <GradientStop Color="__RimLo__" Offset="1"/>
                    </LinearGradientBrush>
                </Border.BorderBrush>
            </Border>
            <Grid Margin="14,13,16,14">
                <Grid.ColumnDefinitions>
                    <ColumnDefinition Width="Auto"/>
                    <ColumnDefinition Width="*"/>
                </Grid.ColumnDefinitions>
                <Border x:Name="AppIcon" Width="38" Height="38" CornerRadius="9" VerticalAlignment="Top" Margin="0,1,12,0">
                    <Border.Effect><DropShadowEffect BlurRadius="6" ShadowDepth="1" Direction="270" Opacity="0.3"/></Border.Effect>
                </Border>
                <StackPanel Grid.Column="1">
                    <Grid>
                        <TextBlock x:Name="TxtTitle" FontSize="13" FontWeight="SemiBold" Foreground="__Label__" Margin="0,0,40,0" TextTrimming="CharacterEllipsis"/>
                        <TextBlock Text="now" FontSize="11" Foreground="__Secondary__" HorizontalAlignment="Right" VerticalAlignment="Top" Margin="0,1,0,0"/>
                    </Grid>
                    <TextBlock x:Name="TxtBody" FontSize="13" Foreground="__Label__" Margin="0,1,0,0" TextWrapping="Wrap"/>
                    <TextBlock FontSize="11.5" Foreground="__Secondary__" Margin="0,6,0,0" TextTrimming="CharacterEllipsis">
                        <Run Text="Closed " Foreground="__Red__" FontWeight="SemiBold"/><Run x:Name="RunClosed"/>
                    </TextBlock>
                    <TextBlock FontSize="11.5" Foreground="__Secondary__" Margin="0,2,0,0" TextTrimming="CharacterEllipsis">
                        <Run Text="Protected " Foreground="__Green__" FontWeight="SemiBold"/><Run x:Name="RunProtected"/>
                    </TextBlock>
                </StackPanel>
            </Grid>
        </Grid>

        <!-- macOS reveals the close button on hover, at the card's top-left corner -->
        <Border x:Name="CloseBtn" Width="20" Height="20" CornerRadius="10" HorizontalAlignment="Left" VerticalAlignment="Top" Margin="5,5,0,0"
                Background="__CloseBg__" Opacity="0">
            <Border.Effect><DropShadowEffect BlurRadius="6" ShadowDepth="1" Direction="270" Opacity="0.3"/></Border.Effect>
            <Path Data="M0,0 L6,6 M6,0 L0,6" Stroke="__Secondary__" StrokeThickness="1.4" StrokeStartLineCap="Round" StrokeEndLineCap="Round"
                  HorizontalAlignment="Center" VerticalAlignment="Center"/>
        </Border>
    </Grid>
</Window>
'@
        $xaml = $xaml.Replace('__ASM__', [LiquidGlass.GlassSurface].Assembly.GetName().Name)
        foreach ($key in $t.Keys) { $xaml = $xaml.Replace("__$($key)__", $t[$key]) }

        $reader = [System.Xml.XmlReader]::Create([System.IO.StringReader]::new($xaml))
        $window = [System.Windows.Markup.XamlReader]::Load($reader)
        $root = $window.FindName("Root")
        $scale = $window.FindName("Scale")
        $shift = $window.FindName("Shift")
        $closeButton = $window.FindName("CloseBtn")
        $window.FindName("TxtTitle").Text = $cardTitle
        $window.FindName("TxtBody").Text = $mainMessage
        $window.FindName("RunClosed").Text = $killedAppsStr
        $window.FindName("RunProtected").Text = $uniqueVisibleApps

        try {
            $iconBitmap = [System.Windows.Media.Imaging.BitmapImage]::new()
            $iconBitmap.BeginInit()
            $iconBitmap.CacheOption = 'OnLoad'
            $iconBitmap.DecodePixelWidth = 256
            $iconBitmap.UriSource = [Uri]$iconPngPath
            $iconBitmap.EndInit()
            $iconBitmap.Freeze()
            $iconBrush = [System.Windows.Media.ImageBrush]::new($iconBitmap)
            [System.Windows.Media.RenderOptions]::SetBitmapScalingMode($iconBrush, 'HighQuality')
            $window.FindName("AppIcon").Background = $iconBrush
        } catch {}

        # Top-right of the work area, like a macOS notification
        $screen = [System.Windows.SystemParameters]::WorkArea
        $window.Left = $screen.Right - $window.Width - 12
        $window.Top = $screen.Top + 12

        $window.Add_SourceInitialized({
            $hwnd = [System.Windows.Interop.WindowInteropHelper]::new($window).Handle
            [LiquidGlass.Native]::RoundDwmCorners($hwnd)
            [void][LiquidGlass.Native]::EnableBlurBehind($hwnd)
        })

        $script:Dismissing = $false
        function Hide-Notification {
            if ($script:Dismissing) { return }
            $script:Dismissing = $true
            [LiquidGlass.Motion]::Ease($root, [System.Windows.UIElement]::OpacityProperty, 0, 200)
            $done = [System.Windows.Threading.DispatcherTimer]::new()
            $done.Interval = [TimeSpan]::FromMilliseconds(250)
            $done.Add_Tick({ $window.Close() })
            $done.Start()
        }

        # Fade in over the blurred glass pane
        $root.Opacity = 0
        $window.Add_ContentRendered({
            [LiquidGlass.Motion]::Ease($root, [System.Windows.UIElement]::OpacityProperty, 1, 200)
        })

        $timer = [System.Windows.Threading.DispatcherTimer]::new()
        $timer.Interval = [TimeSpan]::FromSeconds(4.5)
        $timer.Add_Tick({
            $timer.Stop()
            Hide-Notification
        })
        $timer.Start()

        # Hovering keeps the notification on screen and reveals the close button; any click dismisses it
        $window.Add_MouseEnter({ $timer.Stop(); [LiquidGlass.Motion]::Ease($closeButton, [System.Windows.UIElement]::OpacityProperty, 1, 120) })
        $window.Add_MouseLeave({ [LiquidGlass.Motion]::Ease($closeButton, [System.Windows.UIElement]::OpacityProperty, 0, 200); $timer.Start() })
        $window.Add_MouseDown({ Hide-Notification })

        $window.ShowDialog() | Out-Null
    } catch {
        # Fallback if GUI subsystem cannot render
    }
}
