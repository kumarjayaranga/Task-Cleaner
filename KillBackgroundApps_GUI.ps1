param(
    [ValidateSet('Auto','Light','Dark')][string]$Theme = 'Auto',
    [switch]$WhatIf, [switch]$Elevate, [switch]$NoAutoElevate
)

[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ThemeOption = $Theme
$SimulateOnly = [bool]$WhatIf
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$isAdmin = ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$script:DashboardPath = $PSCommandPath
function Start-AdminDashboard {
    # Forward only validated options. Never replay a pending Kill or Purge in the elevated instance.
    $options = "-NoProfile -STA -ExecutionPolicy Bypass -WindowStyle Hidden -File ""$script:DashboardPath"" -NoAutoElevate -Theme $ThemeOption"
    if ($SimulateOnly) { $options += ' -WhatIf' }
    try {
        Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -ArgumentList $options -Verb RunAs -WindowStyle Hidden -ErrorAction Stop
        return $true
    } catch { return $false }
}
if (-not $isAdmin -and ($Elevate -or (-not $NoAutoElevate -and -not $SimulateOnly))) {
    if (Start-AdminDashboard) { exit }
}

Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Xaml, System.Windows.Forms -ErrorAction SilentlyContinue

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$configFile = Join-Path $scriptDir "targets.json"
$iconPngPath = Join-Path $scriptDir "icon.png"
$iconIcoPath = (Join-Path $scriptDir "icon.ico").Replace('\', '/')

$Ellipsis = [string][char]0x2026
$Dot = [string][char]0x00B7

# Load from the application source, never from an existing user-writable DLL cache.
if (-not ('LiquidGlass.GlassSurface' -as [type])) {
    Add-Type -Path (Join-Path $scriptDir 'LiquidGlass.cs') -ReferencedAssemblies 'PresentationFramework','PresentationCore','WindowsBase','System.Xaml' -ErrorAction Stop
}
if (-not ('TaskbarDetector' -as [type])) { Add-Type -Path (Join-Path $scriptDir 'PurgeEngine.cs') -ErrorAction Stop }
$EnginePath = Join-Path $scriptDir 'PurgeEngine.ps1'
try { . $EnginePath }                           # section titles for the list headers (the work itself runs in the pool)
catch {
    # The dashboard starts hidden, so say why it can't open instead of quietly disappearing
    [void][System.Windows.MessageBox]::Show("The safety rules could not be loaded, so nothing will be scanned or closed.`n`n$($_.Exception.Message)",
        'Safe Background Task Killer', 'OK', 'Warning')
    exit 1
}
$script:Sections = $script:EngineSections

[void][LiquidGlass.Lens]::Initialize()

$script:CurrentItems = @()
$script:CurrentTargets = @()

# ---------------------------------------------------------------------------------------------------------------
# Background work (runs in a runspace pool so the glass UI never freezes). Each block loads the shared engine.
# ---------------------------------------------------------------------------------------------------------------
# Released / ReleasedServices: protected items the user released by double-click. HotDang: Hot Dang mode is on.
$ScanWork = {
    param($EnginePath, $UserKeep, $UserKeepServices, $IsAdmin, $Released, $ReleasedServices, $HotDang)
    . $EnginePath
    $ErrorActionPreference = 'Stop'
    $data = Invoke-DeepScan -UserKeep $UserKeep -UserKeepServices $UserKeepServices -IsAdmin $IsAdmin -Released $Released -ReleasedServices $ReleasedServices -HotDang:([bool]$HotDang)
    $data.Running = @(Get-RunningItems $data)
    $data
}

$PurgeWork = {
    param($EnginePath, $Listed, $UserKeep, $UserKeepServices, $IsAdmin, $WhatIf, $Released, $ReleasedServices, $HotDang)
    . $EnginePath
    # Purge checks everything again at this moment: the list on screen may be minutes old
    Invoke-DeepPurge -Listed $Listed -RefreshApps:(-not $HotDang) -UserKeep $UserKeep -UserKeepServices $UserKeepServices -IsAdmin $IsAdmin -WhatIf $WhatIf -Released $Released -ReleasedServices $ReleasedServices -HotDang:([bool]$HotDang)
}

$KillWork = {
    param($EnginePath, $Item, $Force, $UserKeep, $UserKeepServices, $IsAdmin, $WhatIf, $Released, $ReleasedServices, $HotDang)
    . $EnginePath
    Invoke-EndItem -Item $Item -Force:([bool]$Force) -UserKeep $UserKeep -UserKeepServices $UserKeepServices -IsAdmin $IsAdmin -WhatIf $WhatIf -Released $Released -ReleasedServices $ReleasedServices -HotDang:([bool]$HotDang)
}

# Starts again the services set to start automatically that Hot Dang and Bodyguard stopped (when Bodyguard is turned
# off), so Windows is back to normal without a restart
$RestartWork = {
    param($Names)
    $started = 0
    foreach ($n in @($Names)) {
        try {
            $sc = [System.ServiceProcess.ServiceController]::new($n)
            if ($sc.Status -eq 'Stopped' -and $sc.StartType -eq 'Automatic') { $sc.Start(); $started++ }
        } catch {}
    }
    $started
}

# Bodyguard runs in its own runspace for as long as it is on
$BodyguardWork = {
    param($EnginePath, $State, $ConfigFile, $IsAdmin, $WhatIf, $StoppedByHotDang)
    . $EnginePath
    Invoke-Bodyguard -State $State -ConfigFile $ConfigFile -IsAdmin $IsAdmin -WhatIf $WhatIf -StoppedByHotDang @($StoppedByHotDang | Where-Object { $_ })
}

$script:Pool = [runspacefactory]::CreateRunspacePool(1, 3)
$script:Pool.ApartmentState = 'STA'
$script:Pool.Open()

function Invoke-Async([scriptblock]$Work, [hashtable]$Arguments, [scriptblock]$Done) {
    $ps = [powershell]::Create()
    $ps.RunspacePool = $script:Pool
    [void]$ps.AddScript($Work.ToString())
    if ($Arguments) { [void]$ps.AddParameters($Arguments) }
    $job = @{ PS = $ps; Handle = $ps.BeginInvoke(); Done = $Done }
    $timer = [System.Windows.Threading.DispatcherTimer]::new()
    $timer.Interval = [TimeSpan]::FromMilliseconds(40)
    $timer.Tag = $job
    $timer.Add_Tick({
        param($s, $e)
        $j = $s.Tag
        if (-not $j.Handle.IsCompleted) { return }
        $s.Stop()
        $result = $null
        try { $result = @($j.PS.EndInvoke($j.Handle))[0] }
        catch {
            $err = $_.Exception
            while ($err.InnerException) { $err = $err.InnerException }
            $script:LastAsyncError = $err.Message
        }
        try { $j.PS.Dispose() } catch {}
        & $j.Done $result
    })
    $timer.Start()
}

# ---------------------------------------------------------------------------------------------------------------
# Theme (Apple system colours, HIG 2025) - follows Windows light/dark unless -Theme is given
# ---------------------------------------------------------------------------------------------------------------
$Palettes = @{
    Dark = @{
        Label = '#F2FFFFFF'; Secondary = '#8CFFFFFF'; Tertiary = '#40FFFFFF'; Separator = '#1AFFFFFF'
        Fill = '#1AFFFFFF'; Hover = '#1FFFFFFF'; Pressed = '#33FFFFFF'; RowHover = '#0FFFFFFF'
        Section = '#2E0B0C0F'; SectionRim = '#14FFFFFF'; Track = '#26FFFFFF'; Scroll = '#66FFFFFF'
        TrafficOff = '#38FFFFFF'; TrafficOffRim = '#14FFFFFF'; OnTint = '#FFFFFFFF'
        Tooltip = '#F21C1D22'; RedSoft = '#33FF4245'
        Red = '#FF4245'; Orange = '#FF9230'; Yellow = '#FFD600'; Green = '#30D158'; Mint = '#00DAC3'; Teal = '#00D2E0'
        Cyan = '#3CD3FE'; Blue = '#0091FF'; Indigo = '#6D7CFF'; Purple = '#DB34F2'; Pink = '#FF375F'; Gray = '#98989D'
        PurgeTint = '#D9FF375F'; ThumbTint = '#42FFFFFF'; HotDangTint = '#D9FF9230'; GuardTint = '#D930D158'
        BodyTint = '#7A15161B'; Sheen = '#14FFFFFF'; InnerRim = '#0FFFFFFF'; RimHi = '#8CFFFFFF'; RimMid = '#14FFFFFF'; RimLo = '#40FFFFFF'; HudTint = '#B31E1F24'
        ChromeFace = 0.05; ChromeStroke = 0.16; ChromeShadow = 0.18; ThumbShadow = 0.25; HudFace = 0.06
    }
    Light = @{
        Label = '#D9000000'; Secondary = '#80000000'; Tertiary = '#42000000'; Separator = '#1A000000'
        Fill = '#0F000000'; Hover = '#12000000'; Pressed = '#1F000000'; RowHover = '#0A000000'
        Section = '#59FFFFFF'; SectionRim = '#80FFFFFF'; Track = '#14000000'; Scroll = '#59000000'
        TrafficOff = '#26000000'; TrafficOffRim = '#14000000'; OnTint = '#FFFFFFFF'
        Tooltip = '#F7FFFFFF'; RedSoft = '#26FF383C'
        Red = '#FF383C'; Orange = '#FF8D28'; Yellow = '#FFCC00'; Green = '#34C759'; Mint = '#00C8B3'; Teal = '#00C3D0'
        Cyan = '#00C0E8'; Blue = '#0088FF'; Indigo = '#6155F5'; Purple = '#CB30E0'; Pink = '#FF2D55'; Gray = '#8E8E93'
        PurgeTint = '#E6FF2D55'; ThumbTint = '#F2FFFFFF'; HotDangTint = '#E6FF8D28'; GuardTint = '#E634C759'
        BodyTint = '#8CF5F6FA'; Sheen = '#40FFFFFF'; InnerRim = '#4DFFFFFF'; RimHi = '#F2FFFFFF'; RimMid = '#40FFFFFF'; RimLo = '#99FFFFFF'; HudTint = '#D9FFFFFF'
        ChromeFace = 0.3; ChromeStroke = 0.6; ChromeShadow = 0.12; ThumbShadow = 0.16; HudFace = 0.5
    }
}

function Resolve-ThemeName {
    if ($ThemeOption -match '^(?i)(light|dark)$') { return (Get-Culture).TextInfo.ToTitleCase($ThemeOption.ToLowerInvariant()) }
    try {
        $v = (Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize' -Name AppsUseLightTheme -ErrorAction Stop).AppsUseLightTheme
        if ($v -eq 1) { return 'Light' }
    } catch {}
    return 'Dark'
}

# ---------------------------------------------------------------------------------------------------------------
# Window
# ---------------------------------------------------------------------------------------------------------------
$xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        xmlns:lg="clr-namespace:LiquidGlass;assembly=__ASM__"
        Title="Safe Background Task Killer" Width="560" Height="740"
        WindowStartupLocation="CenterScreen" WindowStyle="None" AllowsTransparency="True" Background="Transparent"
        ResizeMode="NoResize" Icon="__ICO__" UseLayoutRounding="True" SnapsToDevicePixels="True"
        FontFamily="SF Pro Text, Segoe UI Variable Text, Segoe UI" FontSize="13"
        Foreground="{DynamicResource Label}" TextOptions.TextFormattingMode="Ideal">
    <Window.Resources>
        <FontFamily x:Key="Display">SF Pro Display, Segoe UI Variable Display, Segoe UI</FontFamily>
        <FontFamily x:Key="Rounded">SF Pro Rounded, Segoe UI Variable Display, Segoe UI</FontFamily>

        <Style x:Key="Bare" TargetType="Button">
            <Setter Property="Background" Value="Transparent"/>
            <Setter Property="Foreground" Value="{DynamicResource Label}"/>
            <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
            <Setter Property="Padding" Value="0"/>
            <Setter Property="HorizontalContentAlignment" Value="Center"/>
            <Setter Property="VerticalContentAlignment" Value="Center"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Border Background="{TemplateBinding Background}" Padding="{TemplateBinding Padding}">
                            <ContentPresenter HorizontalAlignment="{TemplateBinding HorizontalContentAlignment}" VerticalAlignment="{TemplateBinding VerticalContentAlignment}"/>
                        </Border>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <!-- Toolbar item inside a glass capsule: a platter fades in on hover (macOS Tahoe) -->
        <Style x:Key="ToolButton" TargetType="Button">
            <Setter Property="Width" Value="36"/>
            <Setter Property="Height" Value="36"/>
            <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Grid Background="Transparent">
                            <Ellipse x:Name="Platter" Width="30" Height="30" Fill="{DynamicResource Hover}" Opacity="0"/>
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Grid>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsMouseOver" Value="True">
                                <Trigger.EnterActions>
                                    <BeginStoryboard><Storyboard><DoubleAnimation Storyboard.TargetName="Platter" Storyboard.TargetProperty="Opacity" To="1" Duration="0:0:0.12"/></Storyboard></BeginStoryboard>
                                </Trigger.EnterActions>
                                <Trigger.ExitActions>
                                    <BeginStoryboard><Storyboard><DoubleAnimation Storyboard.TargetName="Platter" Storyboard.TargetProperty="Opacity" To="0" Duration="0:0:0.22"/></Storyboard></BeginStoryboard>
                                </Trigger.ExitActions>
                            </Trigger>
                            <Trigger Property="IsPressed" Value="True">
                                <Setter TargetName="Platter" Property="Fill" Value="{DynamicResource Pressed}"/>
                            </Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <!-- Traffic lights (14pt, 23pt pitch) -->
        <Style x:Key="Traffic" TargetType="Button">
            <Setter Property="Width" Value="14"/>
            <Setter Property="Height" Value="14"/>
            <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="Button">
                        <Grid>
                            <Ellipse Fill="{TemplateBinding Background}" Stroke="{TemplateBinding BorderBrush}" StrokeThickness="0.8"/>
                            <Ellipse x:Name="Shade" Fill="#000000" Opacity="0"/>
                            <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
                        </Grid>
                        <ControlTemplate.Triggers>
                            <Trigger Property="IsPressed" Value="True"><Setter TargetName="Shade" Property="Opacity" Value="0.22"/></Trigger>
                        </ControlTemplate.Triggers>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <Style x:Key="Chip" TargetType="Border">
            <Setter Property="CornerRadius" Value="10"/>
            <Setter Property="Padding" Value="8,3,9,3"/>
            <Setter Property="Margin" Value="0,0,6,6"/>
            <Setter Property="Background" Value="{DynamicResource Fill}"/>
            <Setter Property="TextElement.FontSize" Value="11"/>
            <Setter Property="TextElement.FontWeight" Value="Medium"/>
            <Setter Property="TextElement.Foreground" Value="{DynamicResource Secondary}"/>
        </Style>

        <!-- Overlay scrollbar that appears on hover -->
        <Style TargetType="ScrollBar">
            <Setter Property="OverridesDefaultStyle" Value="True"/>
            <Setter Property="Width" Value="10"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="ScrollBar">
                        <Track x:Name="PART_Track" IsDirectionReversed="True">
                            <Track.Thumb>
                                <Thumb>
                                    <Thumb.Template>
                                        <ControlTemplate TargetType="Thumb">
                                            <Border x:Name="Knob" Background="{DynamicResource Scroll}" CornerRadius="3" Width="6" HorizontalAlignment="Center"/>
                                            <ControlTemplate.Triggers>
                                                <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Knob" Property="Width" Value="8"/><Setter TargetName="Knob" Property="CornerRadius" Value="4"/></Trigger>
                                            </ControlTemplate.Triggers>
                                        </ControlTemplate>
                                    </Thumb.Template>
                                </Thumb>
                            </Track.Thumb>
                        </Track>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>

        <Style x:Key="TaskActionButton" TargetType="Button" BasedOn="{StaticResource ToolButton}">
            <Setter Property="Width" Value="32"/>
            <Setter Property="Height" Value="32"/>
            <Setter Property="FocusVisualStyle">
                <Setter.Value>
                    <Style>
                        <Setter Property="Control.Template">
                            <Setter.Value>
                                <ControlTemplate>
                                    <Border Margin="1" CornerRadius="15" BorderThickness="1" BorderBrush="{DynamicResource Secondary}"/>
                                </ControlTemplate>
                            </Setter.Value>
                        </Setter>
                    </Style>
                </Setter.Value>
            </Setter>
        </Style>

        <ControlTemplate x:Key="OverlayScroll" TargetType="ScrollViewer">
            <Grid Background="Transparent">
                <ScrollContentPresenter Margin="{TemplateBinding Padding}" CanContentScroll="{TemplateBinding CanContentScroll}"/>
                <ScrollBar x:Name="PART_VerticalScrollBar" HorizontalAlignment="Right" Margin="0,10,3,70" Opacity="0"
                           Maximum="{TemplateBinding ScrollableHeight}" ViewportSize="{TemplateBinding ViewportHeight}"
                           Value="{Binding VerticalOffset, Mode=OneWay, RelativeSource={RelativeSource TemplatedParent}}"
                           Visibility="{TemplateBinding ComputedVerticalScrollBarVisibility}"/>
            </Grid>
            <ControlTemplate.Triggers>
                <Trigger Property="IsMouseOver" Value="True">
                    <Trigger.EnterActions>
                        <BeginStoryboard><Storyboard><DoubleAnimation Storyboard.TargetName="PART_VerticalScrollBar" Storyboard.TargetProperty="Opacity" To="1" Duration="0:0:0.15"/></Storyboard></BeginStoryboard>
                    </Trigger.EnterActions>
                    <Trigger.ExitActions>
                        <BeginStoryboard><Storyboard><DoubleAnimation Storyboard.TargetName="PART_VerticalScrollBar" Storyboard.TargetProperty="Opacity" To="0" Duration="0:0:0.5"/></Storyboard></BeginStoryboard>
                    </Trigger.ExitActions>
                </Trigger>
            </ControlTemplate.Triggers>
        </ControlTemplate>

        <Style TargetType="ToolTip">
            <Setter Property="OverridesDefaultStyle" Value="True"/>
            <Setter Property="HasDropShadow" Value="True"/>
            <Setter Property="Template">
                <Setter.Value>
                    <ControlTemplate TargetType="ToolTip">
                        <Border Background="{DynamicResource Tooltip}" BorderBrush="{DynamicResource Separator}" BorderThickness="0.8" CornerRadius="7" Padding="9,4,9,5" Margin="0,0,6,8">
                            <Border.Effect><DropShadowEffect BlurRadius="10" ShadowDepth="2" Direction="270" Opacity="0.25"/></Border.Effect>
                            <ContentPresenter TextElement.Foreground="{DynamicResource Label}" TextElement.FontSize="11.5" TextElement.FontFamily="SF Pro Text, Segoe UI"/>
                        </Border>
                    </ControlTemplate>
                </Setter.Value>
            </Setter>
        </Style>
        <!-- Lists fade out under the floating action bar (normal window only) -->
        <LinearGradientBrush x:Key="ListFade" StartPoint="0,0" EndPoint="0,1">
            <GradientStop Color="#FF000000" Offset="0"/>
            <GradientStop Color="#FF000000" Offset="0.8"/>
            <GradientStop Color="#10000000" Offset="1"/>
        </LinearGradientBrush>
    </Window.Resources>

    <Grid x:Name="Root" RenderTransformOrigin="0.5,0.5">
        <Grid.RenderTransform><ScaleTransform x:Name="RootScale" ScaleX="1" ScaleY="1"/></Grid.RenderTransform>

        <Grid x:Name="SceneContainer">
            <!-- Window: a clear slab of Liquid Glass - whatever is behind the window shows through it -->
            <Border x:Name="Body" CornerRadius="8" Background="{DynamicResource BodyTint}"/>
            <Border CornerRadius="8" IsHitTestVisible="False">
                <Border.Background>
                    <LinearGradientBrush StartPoint="0,0" EndPoint="0,1">
                        <GradientStop Color="{DynamicResource SheenColor}" Offset="0"/>
                        <GradientStop Color="#00FFFFFF" Offset="0.45"/>
                    </LinearGradientBrush>
                </Border.Background>
            </Border>
            <Border CornerRadius="6.5" Margin="1.5" IsHitTestVisible="False" BorderThickness="1" BorderBrush="{DynamicResource InnerRim}"/>
            <Border CornerRadius="8" IsHitTestVisible="False" BorderThickness="1.2">
                <Border.BorderBrush>
                    <LinearGradientBrush StartPoint="0,0" EndPoint="0.7,1">
                        <GradientStop Color="{DynamicResource RimHiColor}" Offset="0"/>
                        <GradientStop Color="{DynamicResource RimMidColor}" Offset="0.45"/>
                        <GradientStop Color="{DynamicResource RimLoColor}" Offset="1"/>
                    </LinearGradientBrush>
                </Border.BorderBrush>
            </Border>

            <Grid x:Name="Scene" Margin="12,0,12,12">
                <Grid.RowDefinitions>
                    <RowDefinition Height="52"/>
                    <RowDefinition Height="Auto"/>
                    <RowDefinition Height="Auto"/>
                    <RowDefinition Height="*"/>
                </Grid.RowDefinitions>
                <!-- Maximized: a side rail (memory, biggest users, actions) and the three lists side by side -->
                <Grid.ColumnDefinitions>
                    <ColumnDefinition x:Name="SideCol" Width="0"/>
                    <ColumnDefinition Width="*"/>
                </Grid.ColumnDefinitions>

                <!-- Unified toolbar (draggable) -->
                <Grid x:Name="TitleBar" Grid.Row="0" Grid.ColumnSpan="2" Background="Transparent">
                    <Grid.ColumnDefinitions>
                        <ColumnDefinition Width="Auto"/>
                        <ColumnDefinition Width="Auto"/>
                        <ColumnDefinition Width="*"/>
                        <ColumnDefinition Width="Auto"/>
                    </Grid.ColumnDefinitions>

                    <StackPanel x:Name="Traffic" Orientation="Horizontal" VerticalAlignment="Center" Margin="4,0,0,0" Background="Transparent">
                        <Button x:Name="BtnClose" Style="{StaticResource Traffic}" Background="#FF5F57" BorderBrush="#E0443E" ToolTip="Close">
                            <Path x:Name="GlyphClose" Data="M0,0 L6,6 M6,0 L0,6" Stroke="#A64D0000" StrokeThickness="1.3" StrokeStartLineCap="Round" StrokeEndLineCap="Round" Opacity="0"/>
                        </Button>
                        <Button x:Name="BtnMinimize" Style="{StaticResource Traffic}" Background="#FEBC2E" BorderBrush="#DEA123" Margin="9,0,0,0" ToolTip="Minimize">
                            <Path x:Name="GlyphMin" Data="M0,0 L7,0" Stroke="#B3995700" StrokeThickness="1.4" StrokeStartLineCap="Round" StrokeEndLineCap="Round" Opacity="0"/>
                        </Button>
                        <Button x:Name="BtnZoom" Style="{StaticResource Traffic}" Background="#28C840" BorderBrush="#1AAB29" Margin="9,0,0,0" ToolTip="Show everything on one screen (F11)">
                            <Path x:Name="GlyphZoom" Data="M0.7,0.7 L4.6,0.7 L0.7,4.6 Z M6.3,6.3 L2.4,6.3 L6.3,2.4 Z" Fill="#B3005A00" Opacity="0"/>
                        </Button>
                    </StackPanel>

                    <Border x:Name="AppIcon" Grid.Column="1" Width="28" Height="28" CornerRadius="7" Margin="18,0,10,0" VerticalAlignment="Center">
                        <Border.Effect><DropShadowEffect BlurRadius="6" ShadowDepth="1" Direction="270" Opacity="0.3"/></Border.Effect>
                    </Border>

                    <StackPanel Grid.Column="2" VerticalAlignment="Center">
                        <TextBlock Text="Safe Background Task Killer" FontSize="15" FontWeight="SemiBold" TextTrimming="CharacterEllipsis"/>
                        <TextBlock x:Name="TxtSubtitle" Text="Scanning&#x2026;" FontSize="11" Foreground="{DynamicResource Secondary}" Margin="0,1,0,0" TextTrimming="CharacterEllipsis"/>
                    </StackPanel>

                    <lg:GlassSurface x:Name="Tools" Grid.Column="3" Height="36" CornerRadius="-1" VerticalAlignment="Center" SourceName="Body"
                                     Refraction="10" Bezel="14" Profile="4" OuterRefraction="2" OuterBand="4" Dispersion="0.06" Saturation="1.3"
                                     Face="{DynamicResource ChromeFace}" Glint="0.9" GlintBand="2.2" Stroke="{DynamicResource ChromeStroke}"
                                     ShadowOpacity="{DynamicResource ChromeShadow}" ShadowBlur="14" ShadowDepth="3">
                        <StackPanel Orientation="Horizontal" Margin="2,0">
                            <Button x:Name="BtnRescan" Style="{StaticResource ToolButton}" ToolTip="Rescan (Ctrl+R)">
                                <Path Data="M14.98,5.82 A6.5,6.5 0 1 1 10,3.5 M7.9,1.2 L10.2,3.5 L7.9,5.8" Width="20" Height="20" Stretch="None"
                                      Stroke="{DynamicResource Label}" StrokeThickness="1.7" StrokeStartLineCap="Round" StrokeEndLineCap="Round" StrokeLineJoin="Round"
                                      RenderTransformOrigin="0.5,0.5">
                                    <Path.RenderTransform><RotateTransform x:Name="RescanSpin"/></Path.RenderTransform>
                                </Path>
                            </Button>
                            <Button x:Name="BtnConfig" Style="{StaticResource ToolButton}" ToolTip="Edit targets.json (Ctrl+,)">
                                <Path x:Name="IcoGear" Width="17" Height="17" Stretch="None" Fill="{DynamicResource Label}"/>
                            </Button>
                        </StackPanel>
                    </lg:GlassSurface>
                </Grid>

                <!-- Memory overview -->
                <Border x:Name="Hero" Grid.Row="1" Grid.ColumnSpan="2" CornerRadius="14" Background="{DynamicResource Section}" BorderBrush="{DynamicResource SectionRim}" BorderThickness="0.8" Padding="18,16,16,10">
                    <Grid>
                        <Grid.ColumnDefinitions>
                            <ColumnDefinition Width="Auto"/>
                            <ColumnDefinition Width="*"/>
                        </Grid.ColumnDefinitions>
                        <Grid Width="96" Height="96" VerticalAlignment="Top" Margin="0,0,0,6">
                            <lg:Ring x:Name="Ring" StrokeWidth="12" TrackBrush="{DynamicResource Track}" StartColor="{DynamicResource CyanColor}" EndColor="{DynamicResource BlueColor}" HighlightColor="{DynamicResource PinkColor}"/>
                            <StackPanel VerticalAlignment="Center" HorizontalAlignment="Center">
                                <lg:NumberText x:Name="TxtPercent" Suffix="%" FontFamily="{StaticResource Rounded}" FontWeight="SemiBold" FontSize="20" HorizontalAlignment="Center" Typography.NumeralAlignment="Tabular"/>
                                <TextBlock Text="of RAM" FontSize="10" Foreground="{DynamicResource Secondary}" HorizontalAlignment="Center" Margin="0,-2,0,0"/>
                            </StackPanel>
                        </Grid>
                        <StackPanel Grid.Column="1" Margin="20,2,0,0" VerticalAlignment="Center">
                            <TextBlock Text="Memory in Use" FontSize="12" FontWeight="Medium" Foreground="{DynamicResource Secondary}"/>
                            <StackPanel Orientation="Horizontal" ToolTip="The same figure as Task Manager's Memory page: everything in use right now, by all apps and by Windows itself.">
                                <lg:NumberText x:Name="TxtUsedValue" Decimals="1" FontFamily="{StaticResource Rounded}" FontWeight="SemiBold" FontSize="38" Typography.NumeralAlignment="Tabular"/>
                                <TextBlock x:Name="TxtUsedTotal" Text="GB" FontFamily="{StaticResource Rounded}" FontWeight="SemiBold" FontSize="20" Foreground="{DynamicResource Secondary}" Margin="5,0,0,7" VerticalAlignment="Bottom"/>
                            </StackPanel>
                            <StackPanel Orientation="Horizontal" Margin="1,-1,0,0" ToolTip="Working sets of eligible tasks, including shared memory. Actual memory freed can be lower.">
                                <Ellipse Width="7" Height="7" Fill="{DynamicResource Pink}" Margin="0,1,7,0" VerticalAlignment="Center"/>
                                <lg:NumberText x:Name="TxtReclaimValue" FontFamily="{StaticResource Rounded}" FontWeight="SemiBold" FontSize="14" Typography.NumeralAlignment="Tabular"/>
                                <TextBlock x:Name="TxtReclaimUnit" Text="MB" FontFamily="{StaticResource Rounded}" FontWeight="SemiBold" FontSize="14" Margin="3,0,0,0"/>
                                <TextBlock Text="in purge targets" FontSize="12.5" Foreground="{DynamicResource Secondary}" Margin="5,0,0,0" VerticalAlignment="Center"/>
                            </StackPanel>
                            <WrapPanel Margin="0,7,0,0">
                                <Border Style="{StaticResource Chip}">
                                    <StackPanel Orientation="Horizontal">
                                        <Ellipse Width="6" Height="6" Fill="{DynamicResource Pink}" Margin="0,0,6,0" VerticalAlignment="Center"/>
                                        <TextBlock x:Name="ChipTargets" Text="0 processes"/>
                                    </StackPanel>
                                </Border>
                                <Border Style="{StaticResource Chip}">
                                    <StackPanel Orientation="Horizontal">
                                        <Ellipse Width="6" Height="6" Fill="{DynamicResource Green}" Margin="0,0,6,0" VerticalAlignment="Center"/>
                                        <TextBlock x:Name="ChipProtected" Text="0 protected"/>
                                    </StackPanel>
                                </Border>
                                <Border x:Name="ChipAdmin" Style="{StaticResource Chip}">
                                    <StackPanel Orientation="Horizontal">
                                        <Path x:Name="ChipAdminIcon" Data="M7,0.8 L12.6,2.9 L12.6,7.2 C12.6,10.6 10.3,13.1 7,14.4 C3.7,13.1 1.4,10.6 1.4,7.2 L1.4,2.9 Z" Width="9" Height="11" Stretch="Uniform" Margin="0,0,6,0" VerticalAlignment="Center"/>
                                        <TextBlock x:Name="ChipAdminText"/>
                                    </StackPanel>
                                </Border>
                                <Border x:Name="ChipSimulation" Style="{StaticResource Chip}" Visibility="Collapsed">
                                    <StackPanel Orientation="Horizontal">
                                        <Ellipse Width="6" Height="6" Fill="{DynamicResource Blue}" Margin="0,0,6,0" VerticalAlignment="Center"/>
                                        <TextBlock Text="Simulation"/>
                                    </StackPanel>
                                </Border>
                            </WrapPanel>
                        </StackPanel>
                    </Grid>
                </Border>

                <!-- Segmented control with a Liquid Glass thumb -->
                <Grid x:Name="Seg" Grid.Row="2" Grid.ColumnSpan="2" Height="32" Margin="0,12,0,12">
                    <Border CornerRadius="16" Background="{DynamicResource Fill}"/>
                    <Grid x:Name="SegTrack" Margin="2">
                        <lg:GlassSurface x:Name="SegThumb" HorizontalAlignment="Left" CornerRadius="-1" SourceName="Body"
                                         Refraction="8" Bezel="12" Profile="4" OuterRefraction="1.5" OuterBand="3" Dispersion="0.05" Saturation="1.3"
                                         TintColor="{DynamicResource ThumbTintColor}" Face="0" Glint="1" GlintBand="2" Stroke="{DynamicResource ChromeStroke}"
                                         ShadowOpacity="{DynamicResource ThumbShadow}" ShadowBlur="8" ShadowDepth="2"/>
                        <Grid>
                            <Grid.ColumnDefinitions>
                                <ColumnDefinition/>
                                <ColumnDefinition/>
                                <ColumnDefinition/>
                            </Grid.ColumnDefinitions>
                            <Button x:Name="TabBackground" Style="{StaticResource Bare}">
                                <StackPanel Orientation="Horizontal">
                                    <TextBlock x:Name="TabBackgroundLabel" Text="Background" FontSize="12" FontWeight="SemiBold"/>
                                    <TextBlock x:Name="TabBackgroundCount" Text="0" FontSize="12" Foreground="{DynamicResource Secondary}" Margin="6,0,0,0" Typography.NumeralAlignment="Tabular"/>
                                </StackPanel>
                            </Button>
                            <Button x:Name="TabProtected" Grid.Column="1" Style="{StaticResource Bare}">
                                <StackPanel Orientation="Horizontal">
                                    <TextBlock x:Name="TabProtectedLabel" Text="Protected" FontSize="12" FontWeight="Medium" Foreground="{DynamicResource Secondary}"/>
                                    <TextBlock x:Name="TabProtectedCount" Text="0" FontSize="12" Foreground="{DynamicResource Secondary}" Margin="6,0,0,0" Typography.NumeralAlignment="Tabular"/>
                                </StackPanel>
                            </Button>
                            <Button x:Name="TabRunning" Grid.Column="2" Style="{StaticResource Bare}" ToolTip="Every process and active service (Ctrl+3)">
                                <StackPanel Orientation="Horizontal">
                                    <TextBlock x:Name="TabRunningLabel" Text="All Running" FontSize="12" FontWeight="Medium" Foreground="{DynamicResource Secondary}"/>
                                    <TextBlock x:Name="TabRunningCount" Text="0" FontSize="12" Foreground="{DynamicResource Secondary}" Margin="6,0,0,0" Typography.NumeralAlignment="Tabular"/>
                                </StackPanel>
                            </Button>
                        </Grid>
                    </Grid>
                </Grid>

                <!-- Side rail card, maximized only: who uses the memory -->
                <Border x:Name="SideCard" Grid.Row="3" Visibility="Collapsed" Margin="0,12,12,0" CornerRadius="14" Background="{DynamicResource Section}" BorderBrush="{DynamicResource SectionRim}" BorderThickness="0.8">
                    <Grid>
                        <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition/></Grid.RowDefinitions>
                        <StackPanel Margin="18,14,16,8">
                            <TextBlock Text="Biggest Memory Users" FontSize="15" FontWeight="SemiBold"/>
                            <TextBlock Text="Click one to find it in All Running." FontSize="11.5" Foreground="{DynamicResource Secondary}" Margin="0,2,0,0"/>
                        </StackPanel>
                        <ScrollViewer Grid.Row="1" Template="{StaticResource OverlayScroll}" VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Disabled"
                                      CanContentScroll="False" lg:SmoothScroll.Enabled="True" Padding="0,0,0,84" OpacityMask="{StaticResource ListFade}">
                            <StackPanel x:Name="PnlTop"/>
                        </ScrollViewer>
                    </Grid>
                </Border>

                <!-- Lists. Normal window: one card at a time, picked with the tabs. Maximized: all three side by side. -->
                <Grid x:Name="Lists" Grid.Row="3" Grid.ColumnSpan="2">
                    <Grid.ColumnDefinitions>
                        <ColumnDefinition Width="*"/>
                        <ColumnDefinition Width="*"/>
                        <ColumnDefinition Width="*"/>
                    </Grid.ColumnDefinitions>
                    <Border x:Name="CardBackground" Grid.ColumnSpan="3" CornerRadius="14" Background="{DynamicResource Section}" BorderBrush="{DynamicResource SectionRim}" BorderThickness="0.8">
                        <Grid x:Name="BodyBackground" OpacityMask="{StaticResource ListFade}">
                            <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition/></Grid.RowDefinitions>
                            <StackPanel x:Name="HeadBackground" Visibility="Collapsed" Margin="18,14,16,6">
                                <StackPanel Orientation="Horizontal">
                                    <TextBlock Text="Background" FontSize="15" FontWeight="SemiBold"/>
                                    <TextBlock Text="{Binding Text, ElementName=TabBackgroundCount}" FontSize="15" Foreground="{DynamicResource Secondary}" Margin="7,0,0,0" Typography.NumeralAlignment="Tabular"/>
                                </StackPanel>
                                <TextBlock Text="Runs without a window. What Purge closes comes first." FontSize="11.5" Foreground="{DynamicResource Secondary}" Margin="0,2,0,0" TextTrimming="CharacterEllipsis"/>
                            </StackPanel>
                            <ScrollViewer x:Name="ScrollTargets" Grid.Row="1" Template="{StaticResource OverlayScroll}" VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Disabled"
                                          CanContentScroll="False" lg:SmoothScroll.Enabled="True" Padding="0,6,0,76">
                                <StackPanel x:Name="PnlTargetApps"/>
                            </ScrollViewer>
                        </Grid>
                    </Border>
                    <Border x:Name="CardProtected" Grid.ColumnSpan="3" Visibility="Collapsed" CornerRadius="14" Background="{DynamicResource Section}" BorderBrush="{DynamicResource SectionRim}" BorderThickness="0.8">
                        <Grid x:Name="BodyProtected" OpacityMask="{StaticResource ListFade}">
                            <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition/></Grid.RowDefinitions>
                            <StackPanel x:Name="HeadProtected" Visibility="Collapsed" Margin="18,14,16,6">
                                <StackPanel Orientation="Horizontal">
                                    <TextBlock Text="Protected" FontSize="15" FontWeight="SemiBold"/>
                                    <TextBlock Text="{Binding Text, ElementName=TabProtectedCount}" FontSize="15" Foreground="{DynamicResource Secondary}" Margin="7,0,0,0" Typography.NumeralAlignment="Tabular"/>
                                </StackPanel>
                                <TextBlock Text="Open on screen, kept by you, or in a terminal." FontSize="11.5" Foreground="{DynamicResource Secondary}" Margin="0,2,0,0" TextTrimming="CharacterEllipsis"/>
                            </StackPanel>
                            <ScrollViewer x:Name="ScrollProtected" Grid.Row="1" Template="{StaticResource OverlayScroll}" VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Disabled"
                                          CanContentScroll="False" lg:SmoothScroll.Enabled="True" Padding="0,6,0,76">
                                <StackPanel x:Name="PnlProtectedApps"/>
                            </ScrollViewer>
                        </Grid>
                    </Border>
                    <Border x:Name="CardRunning" Grid.ColumnSpan="3" Visibility="Collapsed" CornerRadius="14" Background="{DynamicResource Section}" BorderBrush="{DynamicResource SectionRim}" BorderThickness="0.8">
                        <Grid x:Name="BodyRunning" OpacityMask="{StaticResource ListFade}">
                        <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition/></Grid.RowDefinitions>
                        <StackPanel x:Name="HeadRunning" Visibility="Collapsed" Margin="18,14,16,0">
                            <StackPanel Orientation="Horizontal">
                                <TextBlock Text="All Running" FontSize="15" FontWeight="SemiBold"/>
                                <TextBlock Text="{Binding Text, ElementName=TabRunningCount}" FontSize="15" Foreground="{DynamicResource Secondary}" Margin="7,0,0,0" Typography.NumeralAlignment="Tabular"/>
                            </StackPanel>
                            <TextBlock Text="Every process and active service, one row each." FontSize="11.5" Foreground="{DynamicResource Secondary}" Margin="0,2,0,0" TextTrimming="CharacterEllipsis"/>
                        </StackPanel>
                        <Grid x:Name="RunningView" Grid.Row="1">
                            <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition/></Grid.RowDefinitions>
                            <Grid Margin="12,9,12,5">
                                <Grid.ColumnDefinitions><ColumnDefinition/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
                                <Border Background="{DynamicResource Fill}" CornerRadius="9" Padding="9,5">
                                    <Grid>
                                        <TextBlock x:Name="SearchHint" Text="Search apps, PID, user or service" FontSize="12" Foreground="{DynamicResource Secondary}" IsHitTestVisible="False"/>
                                        <TextBox x:Name="TaskSearch" Background="Transparent" BorderThickness="0" Padding="0" FontSize="12"
                                                 Foreground="{DynamicResource Label}" CaretBrush="{DynamicResource Label}" AutomationProperties.Name="Search running tasks"
                                                 ToolTip="Filter these rows only (Ctrl+F). Purge always uses the full target list."/>
                                    </Grid>
                                </Border>
                                <StackPanel Grid.Column="1" Orientation="Horizontal" Margin="8,0,0,0">
                                    <Button x:Name="SortMemory" Style="{StaticResource Bare}" Content="RAM" FontSize="12" Padding="6,3" ToolTip="Largest working set first"/>
                                    <Button x:Name="SortCpu" Style="{StaticResource Bare}" Content="CPU" FontSize="12" Padding="6,3" ToolTip="Highest sampled CPU use first"/>
                                    <Button x:Name="SortIo" Style="{StaticResource Bare}" Content="I/O" FontSize="12" Padding="6,3" ToolTip="Highest sampled read and write rate first"/>
                                    <Button x:Name="SortName" Style="{StaticResource Bare}" Content="A-Z" FontSize="12" Padding="6,3" ToolTip="Sort by name"/>
                                </StackPanel>
                            </Grid>
                            <ScrollViewer x:Name="ScrollRunning" Grid.Row="1" Template="{StaticResource OverlayScroll}" VerticalScrollBarVisibility="Auto"
                                          HorizontalScrollBarVisibility="Disabled" CanContentScroll="False" lg:SmoothScroll.Enabled="True" Padding="0,0,0,76">
                                <StackPanel x:Name="PnlRunning"/>
                            </ScrollViewer>
                        </Grid>
                        </Grid>
                    </Border>
                        <StackPanel x:Name="EmptyState" Grid.ColumnSpan="3" VerticalAlignment="Center" HorizontalAlignment="Center" Margin="0,0,0,64" Visibility="Collapsed">
                            <Grid Width="52" Height="52" HorizontalAlignment="Center">
                                <Ellipse x:Name="EmptyBadge" Fill="{DynamicResource Green}"/>
                                <Viewbox Width="26" Height="26">
                                    <Path x:Name="EmptyGlyph" Width="20" Height="20" Stretch="None" Stroke="White" StrokeThickness="2.2"
                                          StrokeStartLineCap="Round" StrokeEndLineCap="Round" StrokeLineJoin="Round"/>
                                </Viewbox>
                            </Grid>
                            <TextBlock x:Name="EmptyTitle" FontSize="17" FontWeight="SemiBold" HorizontalAlignment="Center" Margin="0,12,0,3"/>
                            <TextBlock x:Name="EmptyBody" FontSize="12" Foreground="{DynamicResource Secondary}" HorizontalAlignment="Center" TextAlignment="Center" TextWrapping="Wrap" MaxWidth="290"/>
                        </StackPanel>
                </Grid>
            </Grid>
        </Grid>

        <!-- Floating prominent action: tinted Liquid Glass refracting the list scrolling beneath it -->
        <StackPanel x:Name="ActionBar" Orientation="Horizontal" VerticalAlignment="Bottom" HorizontalAlignment="Center" Margin="0,0,0,24">
        <lg:GlassSurface x:Name="PurgeBar" SourceName="SceneContainer"
                         Height="48" CornerRadius="-1" BlurRadius="6" Refraction="14" Bezel="20" Profile="5" OuterRefraction="3" OuterBand="5"
                         Dispersion="0.07" Saturation="1.4" TintColor="{DynamicResource PurgeTintColor}" Face="0" Glint="1" GlintBand="2.5" Stroke="0.22"
                         Interactive="True" ShadowOpacity="0.38" ShadowBlur="26" ShadowDepth="8">
            <Button x:Name="BtnPurge" Style="{StaticResource Bare}" Padding="24,0,28,0">
                <StackPanel Orientation="Horizontal">
                    <Grid Width="18" Height="18" Margin="0,0,8,0" VerticalAlignment="Center">
                        <Path x:Name="IcoPurge" Data="M11.6,1.5 L4.2,11.2 L9.3,11.2 L8.2,18.5 L15.8,8.6 L10.7,8.6 Z" Fill="{DynamicResource OnTint}" Stretch="Uniform"/>
                        <lg:Ring x:Name="PurgeSpinner" StrokeWidth="2.2" Progress="0.3" Visibility="Collapsed" TrackBrush="#40FFFFFF" StartColor="#FFFFFFFF" EndColor="#FFFFFFFF" RenderTransformOrigin="0.5,0.5">
                            <lg:Ring.RenderTransform><RotateTransform x:Name="PurgeSpin"/></lg:Ring.RenderTransform>
                        </lg:Ring>
                    </Grid>
                    <TextBlock x:Name="TxtPurge" Text="Scan and Purge" FontSize="14" FontWeight="SemiBold" Foreground="{DynamicResource OnTint}" VerticalAlignment="Center"/>
                </StackPanel>
            </Button>
        </lg:GlassSurface>

        <!-- Hot Dang: aggressive lockdown, then Bodyguard keeps watching until it is clicked again -->
        <lg:GlassSurface x:Name="HotDangBar" SourceName="SceneContainer" Margin="10,0,0,0"
                         Height="48" CornerRadius="-1" BlurRadius="6" Refraction="14" Bezel="20" Profile="5" OuterRefraction="3" OuterBand="5"
                         Dispersion="0.07" Saturation="1.4" TintColor="{DynamicResource HotDangTintColor}" Face="0" Glint="1" GlintBand="2.5" Stroke="0.22"
                         Interactive="True" ShadowOpacity="0.38" ShadowBlur="26" ShadowDepth="8">
            <Button x:Name="BtnHotDang" Style="{StaticResource Bare}" Padding="18,0,22,0"
                    ToolTip="Hot Dang: close everything except open apps, apps you keep and what Windows needs. Then Bodyguard keeps it that way.">
                <StackPanel Orientation="Horizontal">
                    <Grid Width="18" Height="18" Margin="0,0,8,0" VerticalAlignment="Center">
                        <Path x:Name="IcoHotDang" Data="M10,1.5 C11,5 15.5,7 15.5,12 C15.5,15.6 13,18.5 10,18.5 C7,18.5 4.5,15.6 4.5,12.3 C4.5,9.6 6,8 7.2,6.6 C7.4,8.6 8.3,9.8 9.4,10.2 C8.8,7 9.2,4 10,1.5 Z"
                              Fill="{DynamicResource OnTint}" Stretch="Uniform"/>
                    </Grid>
                    <TextBlock x:Name="TxtHotDang" Text="Hot Dang" FontSize="14" FontWeight="SemiBold" Foreground="{DynamicResource OnTint}" VerticalAlignment="Center"/>
                </StackPanel>
            </Button>
        </lg:GlassSurface>
        </StackPanel>

        <!-- Notification HUD -->
        <lg:GlassSurface x:Name="Hud" SourceName="SceneContainer" VerticalAlignment="Top" HorizontalAlignment="Center" Margin="0,8,0,0"
                         MinWidth="300" Height="58" CornerRadius="22" BlurRadius="10" Refraction="12" Bezel="18" Profile="4" OuterRefraction="2" OuterBand="4"
                         Dispersion="0.06" Saturation="1.4" Face="{DynamicResource HudFace}" TintColor="{DynamicResource HudTintColor}" Glint="0.9" GlintBand="2.5" Stroke="{DynamicResource ChromeStroke}"
                         ShadowOpacity="0.35" ShadowBlur="28" ShadowDepth="8" Opacity="0" Visibility="Collapsed" IsHitTestVisible="False">
            <StackPanel Orientation="Horizontal" Margin="13,0,24,0" VerticalAlignment="Center">
                <Grid Width="32" Height="32" Margin="0,0,11,0">
                    <Ellipse x:Name="HudBadge" Fill="{DynamicResource Green}"/>
                    <Viewbox Width="17" Height="17">
                        <Path x:Name="HudGlyph" Width="20" Height="20" Stretch="None" Stroke="White" StrokeThickness="2.4"
                              StrokeStartLineCap="Round" StrokeEndLineCap="Round" StrokeLineJoin="Round"/>
                    </Viewbox>
                </Grid>
                <StackPanel VerticalAlignment="Center">
                    <TextBlock x:Name="HudTitle" FontSize="13" FontWeight="SemiBold"/>
                    <TextBlock x:Name="HudBody" FontSize="12" Foreground="{DynamicResource Secondary}" Margin="0,1,0,0"/>
                </StackPanel>
            </StackPanel>
        </lg:GlassSurface>
    </Grid>
</Window>
'@

$xaml = $xaml.Replace('__ASM__', [LiquidGlass.GlassSurface].Assembly.GetName().Name).Replace('__ICO__', $iconIcoPath)
$reader = [System.Xml.XmlReader]::Create([System.IO.StringReader]::new($xaml))
$window = [System.Windows.Markup.XamlReader]::Load($reader)

# Get Controls
$ui = @{}
foreach ($name in @(
        'Root', 'RootScale', 'SceneContainer', 'Body', 'TitleBar', 'Traffic', 'BtnClose', 'BtnMinimize', 'BtnZoom', 'GlyphClose', 'GlyphMin', 'GlyphZoom', 'Scene', 'SideCol', 'Hero', 'Seg', 'Lists', 'SideCard', 'PnlTop', 'ActionBar',
        'CardBackground', 'CardProtected', 'CardRunning', 'BodyBackground', 'BodyProtected', 'BodyRunning', 'HeadBackground', 'HeadProtected', 'HeadRunning',
        'AppIcon', 'TxtSubtitle', 'Tools', 'BtnRescan', 'RescanSpin', 'BtnConfig', 'IcoGear', 'Ring', 'TxtPercent', 'TxtUsedValue', 'TxtUsedTotal', 'TxtReclaimValue', 'TxtReclaimUnit',
        'ChipTargets', 'ChipProtected', 'ChipAdmin', 'ChipAdminIcon', 'ChipAdminText', 'ChipSimulation', 'SegTrack', 'SegThumb',
        'TabBackground', 'TabBackgroundLabel', 'TabBackgroundCount', 'TabProtected', 'TabProtectedLabel', 'TabProtectedCount',
        'TabRunning', 'TabRunningLabel', 'TabRunningCount', 'RunningView', 'TaskSearch', 'SearchHint', 'ScrollRunning', 'PnlRunning',
        'SortMemory', 'SortCpu', 'SortIo', 'SortName',
        'ScrollTargets', 'PnlTargetApps', 'ScrollProtected', 'PnlProtectedApps', 'EmptyState', 'EmptyBadge', 'EmptyGlyph', 'EmptyTitle', 'EmptyBody',
        'PurgeBar', 'BtnPurge', 'IcoPurge', 'PurgeSpinner', 'PurgeSpin', 'TxtPurge', 'HotDangBar', 'BtnHotDang', 'IcoHotDang', 'TxtHotDang', 'Hud', 'HudBadge', 'HudGlyph', 'HudTitle', 'HudBody')) {
    $ui[$name] = $window.FindName($name)
}

$Glyphs = @{
    Check  = 'M5,10.4 L8.6,14 L15.2,6.4'
    Alert  = 'M10,4.2 L10,11.6 M10,15.4 L10,15.5'
    Info   = 'M10,8.8 L10,15.2 M10,4.9 L10,5'
    Shield = 'M10,2.2 L16.2,4.6 L16.2,9.4 C16.2,13.2 13.6,16 10,17.6 C6.4,16 3.8,13.2 3.8,9.4 L3.8,4.6 Z'
    EndTask = [System.Windows.Media.Geometry]::Parse('M4,4 L12,12 M12,4 L4,12')
    StopService = [System.Windows.Media.Geometry]::Parse('M4.5,3 L11.5,3 Q13,3 13,4.5 L13,11.5 Q13,13 11.5,13 L4.5,13 Q3,13 3,11.5 L3,4.5 Q3,3 4.5,3 Z')
    LockedTask = [System.Windows.Media.Geometry]::Parse('M5,7 L5,5 A3,3 0 0 1 11,5 L11,7 M4.5,7 L11.5,7 Q13,7 13,8.5 L13,12.5 Q13,14 11.5,14 L4.5,14 Q3,14 3,12.5 L3,8.5 Q3,7 4.5,7 Z M8,10 L8,11.5')
    AdminRequired = [System.Windows.Media.Geometry]::Parse('M8,2 L13.5,4 L13.5,8 Q13.5,11.5 8,14.5 Q2.5,11.5 2.5,8 L2.5,4 Z M5.8,8.3 L8,6.1 L10.2,8.3 M8,6.1 L8,10.9')
}

function Set-Theme([string]$name) {
    $script:ThemeName = $name
    $palette = $Palettes[$name]
    foreach ($key in $palette.Keys) {
        $value = $palette[$key]
        if ($value -is [string]) {
            $color = [System.Windows.Media.ColorConverter]::ConvertFromString($value)
            $window.Resources["$($key)Color"] = $color
            $brush = [System.Windows.Media.SolidColorBrush]::new($color)
            $brush.Freeze()
            $window.Resources[$key] = $brush
        } else {
            $window.Resources[$key] = [double]$value
        }
    }
    Update-WindowActiveState
}

function Update-WindowActiveState {
    $active = $window.IsActive -or -not $window.IsLoaded
    if ($active) {
        $ui.BtnClose.Background = [System.Windows.Media.BrushConverter]::new().ConvertFromString('#FF5F57')
        $ui.BtnClose.BorderBrush = [System.Windows.Media.BrushConverter]::new().ConvertFromString('#E0443E')
        $ui.BtnMinimize.Background = [System.Windows.Media.BrushConverter]::new().ConvertFromString('#FEBC2E')
        $ui.BtnMinimize.BorderBrush = [System.Windows.Media.BrushConverter]::new().ConvertFromString('#DEA123')
        $ui.BtnZoom.Background = [System.Windows.Media.BrushConverter]::new().ConvertFromString('#28C840')
        $ui.BtnZoom.BorderBrush = [System.Windows.Media.BrushConverter]::new().ConvertFromString('#1AAB29')
    } else {
        foreach ($b in @($ui.BtnClose, $ui.BtnMinimize, $ui.BtnZoom)) {
            $b.SetResourceReference([System.Windows.Controls.Control]::BackgroundProperty, 'TrafficOff')
            $b.SetResourceReference([System.Windows.Controls.Control]::BorderBrushProperty, 'TrafficOffRim')
        }
    }
}

Set-Theme (Resolve-ThemeName)

# App icon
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
    $ui.AppIcon.Background = $iconBrush
} catch {}

$ui.IcoGear.Data = [LiquidGlass.Symbols]::Gear(17, 8)
$ui.EmptyGlyph.Data = [System.Windows.Media.Geometry]::Parse($Glyphs.Check)

if ($isAdmin) {
    $ui.ChipAdminText.Text = 'Administrator'
    $ui.ChipAdminIcon.SetResourceReference([System.Windows.Shapes.Shape]::FillProperty, 'Green')
    $ui.ChipAdmin.ToolTip = 'Running as administrator. Windows protections still apply.'
} else {
    $ui.ChipAdminText.Text = 'Run as admin'
    $ui.ChipAdmin.Cursor = 'Hand'
    $ui.ChipAdmin.Add_MouseLeftButtonUp({
        param($sender, $eventArgs)
        $eventArgs.Handled = $true
        if ($script:Busy -or $script:Ending -or $script:HotDangChecking -or $script:Guard) {
            Show-Hud 'Finish the current action first' 'Turn off Bodyguard before switching to administrator.' 'info'
        } elseif (Start-AdminDashboard) { Close-Animated }
        else { Show-Hud 'Running as standard user' 'Administrator permission was not granted.' 'info' }
    })
    $ui.ChipAdminIcon.SetResourceReference([System.Windows.Shapes.Shape]::FillProperty, 'Orange')
    $ui.ChipAdmin.ToolTip = 'Standard user. Click to request administrator access through Windows.'
}
if ($SimulateOnly) { $ui.ChipSimulation.Visibility = 'Visible' }

# ---------------------------------------------------------------------------------------------------------------
# Motion helpers
# ---------------------------------------------------------------------------------------------------------------
function Fade($element, [double]$to, [int]$ms) {
    [LiquidGlass.Motion]::Ease($element, [System.Windows.UIElement]::OpacityProperty, $to, $ms)
}

function Start-AppearAnimation($element, [int]$delayMs) {
    $element.Opacity = 0
    $shift = [System.Windows.Media.TranslateTransform]::new(0, 10)
    $element.RenderTransform = $shift
    $fade = [System.Windows.Media.Animation.DoubleAnimation]::new(1, [System.Windows.Duration]::new([TimeSpan]::FromMilliseconds(260)))
    $fade.BeginTime = [TimeSpan]::FromMilliseconds($delayMs)
    $element.BeginAnimation([System.Windows.UIElement]::OpacityProperty, $fade)
    $rise = [System.Windows.Media.Animation.DoubleAnimation]::new(0, [System.Windows.Duration]::new([TimeSpan]::FromMilliseconds(660)))
    $rise.BeginTime = [TimeSpan]::FromMilliseconds($delayMs)
    $rise.EasingFunction = [LiquidGlass.SpringEase]::new(0.2)
    $shift.BeginAnimation([System.Windows.Media.TranslateTransform]::YProperty, $rise)
}

function Start-Spin($rotate, [int]$ms) {
    $spin = [System.Windows.Media.Animation.DoubleAnimation]::new(0, 360, [System.Windows.Duration]::new([TimeSpan]::FromMilliseconds($ms)))
    $spin.RepeatBehavior = [System.Windows.Media.Animation.RepeatBehavior]::Forever
    $rotate.BeginAnimation([System.Windows.Media.RotateTransform]::AngleProperty, $spin)
}

function Stop-Spin($rotate) {
    $rotate.BeginAnimation([System.Windows.Media.RotateTransform]::AngleProperty, $null)
    $rotate.Angle = 0
}

function Invoke-Later([int]$ms, [scriptblock]$action) {
    $t = [System.Windows.Threading.DispatcherTimer]::new()
    $t.Interval = [TimeSpan]::FromMilliseconds($ms)
    $t.Tag = $action
    $t.Add_Tick({ param($s, $e) $s.Stop(); & $s.Tag })
    $t.Start()
}

function Format-Bytes([double]$bytes) {
    if ($bytes -ge 1GB) { return ('{0:N2} GB' -f ($bytes / 1GB)) }
    if ($bytes -ge 1MB) { return ('{0:N0} MB' -f ($bytes / 1MB)) }
    return ('{0:N0} KB' -f ($bytes / 1KB))
}

# ---------------------------------------------------------------------------------------------------------------
# List rows
# ---------------------------------------------------------------------------------------------------------------
$MonogramKeys = @('Blue', 'Indigo', 'Purple', 'Pink', 'Red', 'Orange', 'Green', 'Teal', 'Cyan', 'Mint')
$script:IconQueue = [System.Collections.Queue]::new()

function New-Monogram([string]$name) {
    $seed = 7
    foreach ($ch in $name.ToCharArray()) { $seed = ($seed * 31 + [int]$ch) % 1000003 }
    $color = $window.Resources["$($MonogramKeys[$seed % $MonogramKeys.Count])Color"]
    $top = [System.Windows.Media.Color]::FromRgb([byte](($color.R + 255 * 0.35) / 1.35), [byte](($color.G + 255 * 0.35) / 1.35), [byte](($color.B + 255 * 0.35) / 1.35))
    $tile = [System.Windows.Controls.Border]::new()
    $tile.CornerRadius = [System.Windows.CornerRadius]::new(7)
    $tile.Background = [System.Windows.Media.LinearGradientBrush]::new($top, $color, 90)
    $letter = [System.Windows.Controls.TextBlock]::new()
    $letter.Text = if ($name) { $name.Substring(0, 1).ToUpperInvariant() } else { '?' }
    $letter.FontFamily = $window.FindResource('Rounded')
    $letter.FontWeight = [System.Windows.FontWeights]::SemiBold
    $letter.FontSize = 14
    $letter.Foreground = [System.Windows.Media.Brushes]::White
    $letter.HorizontalAlignment = 'Center'
    $letter.VerticalAlignment = 'Center'
    $tile.Child = $letter
    return $tile
}

# Only rows Test-UserEndable (PurgeEngine.ps1) allows get an End button: background items, the app itself when it is
# open on screen, and apps you kept. Windows, drivers, security, audio, input and the like never get one.

function New-SectionHeader([string]$Title, [int]$Count, [bool]$First) {
    $header = [System.Windows.Controls.TextBlock]::new()
    $header.Text = "$($Title.ToUpperInvariant())  $Dot  $Count"
    $header.FontSize = 10.5
    $header.FontWeight = [System.Windows.FontWeights]::SemiBold
    $header.Margin = [System.Windows.Thickness]::new(18, $(if ($First) { 4 } else { 14 }), 12, 4)
    $header.SetResourceReference([System.Windows.Controls.TextBlock]::ForegroundProperty, 'Secondary')
    return $header
}

# The real program (or service) name, as Task Manager shows it: "ChatGPT.exe x14", "WSearch service"
function Get-NameTag($Item) {
    if ($Item.Kind -eq 'service') { return "$($Item.Name) service" }
    $tag = if ($Item.Name -in 'System','Idle','Registry','Memory Compression','Secure System') { $Item.Name } else { "$($Item.Name).exe" }
    if ([int]$Item.Count -gt 1) { $tag += " $([char]0x00D7)$($Item.Count)" }
    $tag
}
# True when the title already says the program name (so it isn't repeated)
function Test-TitleShowsName($Item) {
    $a = ([string]$Item.Title -replace '[^A-Za-z0-9]', '').ToLowerInvariant()
    $b = ([string]$Item.Name -replace '[^A-Za-z0-9]', '').ToLowerInvariant()
    $b -and $a.Contains($b)
}
# Where an item lives, for the All Running tab: "Background" or the Protected section it is in
function Get-WhereText($Item) {
    $section = if ($script:Sections -and $script:Sections.Contains($Item.Section)) { $script:Sections[$Item.Section].Title } else { [string]$Item.Section }
    if ($Item.Closable) { "Background: $section" }
    elseif (@('window', 'kept', 'terminal') -contains $Item.Protection) { "Protected: $section" }
    else { "Background, Purge skips it: $section" }
}

function New-AppRow {
    param($Item, [bool]$Last, [int]$Index, [bool]$ShowWhere = $false)

    $Title = [string]$Item.Title
    $closable = [bool]$Item.Closable
    $protection = [string]$Item.Protection
    $canEnd = Test-UserEndable $Item
    $countText = if ($Item.Kind -eq 'service') { 'Service' } elseif ($Item.Count -eq 1) { '1 process' } else { "$($Item.Count) processes" }
    $nameTag = Get-NameTag $Item
    $pidText = if ($Item.Pids.Count -gt 0) { "PID $($Item.Pids -join ', ')" } else { 'No PID' }
    $Subtitle = if ($ShowWhere) {
                    $summary = if ($Item.Kind -eq 'service') { $Item.State }
                        elseif ($Item.CpuPercent -ge 0) { '{0:N1}% CPU' -f $Item.CpuPercent } else { 'Details limited' }
                    if ($Item.Kind -eq 'process' -and $script:RunningSort -eq 'Io' -and $Item.IoPerSecond -ge 0) {
                        $summary = "$(Format-Bytes $Item.IoPerSecond)/s"
                    }
                    "$pidText $Dot $summary $Dot $nameTag"
                }
                elseif (-not (Test-TitleShowsName $Item)) {
                    if ($closable -and $Item.NeedsAdmin) { "$nameTag $Dot Needs administrator $Dot $($Item.Reason)" }
                    elseif ($closable) { "$nameTag $Dot $($Item.Reason)" }
                    else { "$nameTag $Dot $($Item.Reason)" }
                }
                elseif ($closable -and $Item.NeedsAdmin) { "Needs administrator $Dot $($Item.Reason)" }
                elseif ($closable) { "$countText $Dot $($Item.Reason)" }
                else { "$($Item.Reason) $Dot $countText" }

    $row = [System.Windows.Controls.Grid]::new()
    $row.Height = 46
    $row.Margin = [System.Windows.Thickness]::new(6, 0, 6, 0)
    $row.Background = [System.Windows.Media.Brushes]::Transparent

    $hover = [System.Windows.Controls.Border]::new()
    $hover.CornerRadius = [System.Windows.CornerRadius]::new(10)
    $hover.SetResourceReference([System.Windows.Controls.Border]::BackgroundProperty, 'RowHover')
    $hover.Opacity = 0
    [void]$row.Children.Add($hover)

    $grid = [System.Windows.Controls.Grid]::new()
    $grid.Margin = [System.Windows.Thickness]::new(10, 0, 8, 0)
    foreach ($width in @('Auto', '*', 'Auto', 'Auto')) {
        $column = [System.Windows.Controls.ColumnDefinition]::new()
        $column.Width = if ($width -eq '*') { [System.Windows.GridLength]::new(1, 'Star') } else { [System.Windows.GridLength]::Auto }
        $grid.ColumnDefinitions.Add($column)
    }

    $iconHost = [System.Windows.Controls.Grid]::new()
    $iconHost.Width = 28
    $iconHost.Height = 28
    $iconHost.VerticalAlignment = 'Center'
    [void]$iconHost.Children.Add((New-Monogram $Title))
    [void]$grid.Children.Add($iconHost)
    if ($Item.Path) { $script:IconQueue.Enqueue(@{ Path = [string]$Item.Path; Host = $iconHost }) }

    $texts = [System.Windows.Controls.StackPanel]::new()
    $texts.Margin = [System.Windows.Thickness]::new(12, 0, 10, 0)
    $texts.VerticalAlignment = 'Center'
    $titleText = [System.Windows.Controls.TextBlock]::new()
    $titleText.Text = $Title
    $titleText.FontSize = 13
    $titleText.FontWeight = [System.Windows.FontWeights]::Medium
    $titleText.TextTrimming = 'CharacterEllipsis'
    $subText = [System.Windows.Controls.TextBlock]::new()
    $subText.Text = $Subtitle
    $subText.FontSize = 11
    $subText.Margin = [System.Windows.Thickness]::new(0, 1, 0, 0)
    $subText.TextTrimming = 'CharacterEllipsis'
    $subText.SetResourceReference([System.Windows.Controls.TextBlock]::ForegroundProperty, 'Secondary')
    [void]$texts.Children.Add($titleText)
    [void]$texts.Children.Add($subText)
    [System.Windows.Controls.Grid]::SetColumn($texts, 1)
    [void]$grid.Children.Add($texts)
    if ($closable -and $Item.NeedsAdmin) { $texts.Opacity = 0.6 }

    # Trailing: memory for everything, plus a shield on protected rows (green = open on screen, blue = kept by you,
    # gray = Windows or hardware needs it)
    $trail = [System.Windows.Controls.StackPanel]::new()
    $trail.Orientation = 'Horizontal'
    $trail.VerticalAlignment = 'Center'
    $bytesText = [System.Windows.Controls.TextBlock]::new()
    $bytesText.Text = if ([long]$Item.Bytes -gt 0) { Format-Bytes $Item.Bytes } else { '' }
    $bytesText.FontSize = 12
    $bytesText.FontWeight = [System.Windows.FontWeights]::Medium
    $bytesText.VerticalAlignment = 'Center'
    [System.Windows.Documents.Typography]::SetNumeralAlignment($bytesText, 'Tabular')
    $bytesText.SetResourceReference([System.Windows.Controls.TextBlock]::ForegroundProperty, 'Secondary')
    [void]$trail.Children.Add($bytesText)
    if (-not $closable) {
        $shield = [System.Windows.Shapes.Path]::new()
        $shield.Data = [System.Windows.Media.Geometry]::Parse($Glyphs.Shield)
        $shield.Width = 12
        $shield.Height = 14
        $shield.Stretch = 'Uniform'
        $shield.Margin = [System.Windows.Thickness]::new(8, 0, 0, 0)
        $shield.VerticalAlignment = 'Center'
        $shieldColor = switch ($protection) { 'kept' { 'Blue' } 'window' { 'Green' } 'terminal' { 'Green' } default { 'Gray' } }
        $shield.SetResourceReference([System.Windows.Shapes.Shape]::FillProperty, $shieldColor)
        $shield.ToolTip = "Protected: $($Item.Reason)"
        [void]$trail.Children.Add($shield)
    }
    [System.Windows.Controls.Grid]::SetColumn($trail, 2)
    [void]$grid.Children.Add($trail)

    $end = [System.Windows.Controls.Button]::new()
    $end.Style = $window.Resources['TaskActionButton']
    $end.Margin = [System.Windows.Thickness]::new(6, 0, 0, 0)
    $end.VerticalAlignment = 'Center'
    if ($canEnd) {
        $isService = $Item.Kind -eq 'service'
        $glyph = if ($isService) { $Glyphs.StopService } else { $Glyphs.EndTask }
        $action = if ($isService) { 'Stop' } else { 'End task' }
        $color = if ($closable) { 'Red' } else { 'Secondary' }
        $end.Cursor = 'Hand'
        $status = if ($closable) { 'Eligible for Purge' } else { "Manual only. $($Item.Reason)" }
        $end.ToolTip = "$action $Title ($pidText)`n$status"
        $end.Tag = $Item
        $end.Add_Click({ param($s, $e) $e.Handled = $true; Kill-SpecificProcess $s.Tag })
    } else {
        $end.IsEnabled = $false
        $end.Focusable = $false
        [System.Windows.Controls.ToolTipService]::SetShowOnDisabled($end, $true)
        if ($Item.NeedsAdmin) {
            $glyph = $Glyphs.AdminRequired
            $action = 'Administrator required'
            $color = 'Orange'
            $end.ToolTip = 'Use Run as admin above to rescan with administrator rights.'
        } else {
            $glyph = $Glyphs.LockedTask
            $action = 'Locked'
            $color = 'Secondary'
            $end.ToolTip = if ($Item.Block) { $Item.Block } else { $Item.Reason }
        }
    }
    [System.Windows.Automation.AutomationProperties]::SetName($end, "$action $Title ($pidText)")
    [System.Windows.Automation.AutomationProperties]::SetHelpText($end, [string]$end.ToolTip)
    $icon = [System.Windows.Shapes.Path]::new()
    $icon.Data = $glyph
    $icon.Width = 14
    $icon.Height = 14
    $icon.Stretch = 'Uniform'
    $icon.StrokeThickness = 1.5
    $icon.StrokeStartLineCap = 'Round'
    $icon.StrokeEndLineCap = 'Round'
    $icon.StrokeLineJoin = 'Round'
    $icon.IsHitTestVisible = $false
    $icon.SetResourceReference([System.Windows.Shapes.Shape]::StrokeProperty, $color)
    $end.Content = $icon
    [System.Windows.Controls.Grid]::SetColumn($end, 3)
    [void]$grid.Children.Add($end)
    [void]$row.Children.Add($grid)

    if (-not $Last) {
        $separator = [System.Windows.Shapes.Rectangle]::new()
        $separator.Height = 0.8
        $separator.VerticalAlignment = 'Bottom'
        $separator.Margin = [System.Windows.Thickness]::new(50, 0, 10, 0)
        $separator.SetResourceReference([System.Windows.Shapes.Shape]::FillProperty, 'Separator')
        [void]$row.Children.Add($separator)
    }

    $row.Tag = @{ Hover = $hover; Item = $Item }
    # Details on hover, plus what a double-click does
    $details = [System.Collections.Generic.List[string]]::new()
    $details.Add("$Title  $Dot  $pidText")
    if ($ShowWhere) {
        $owner = if ($Item.Owner) { $Item.Owner } else { 'Unavailable' }
        $details.Add("Owner: $owner  $Dot  Session: $($Item.SessionId)")
        if ($Item.Kind -eq 'process') {
            if ($Item.ParentIds[0]) { $details.Add("Parent: $($Item.Parents[0]) (PID $($Item.ParentIds[0]))") }
            if ($Item.Company) { $details.Add("Company: $($Item.Company)") }
            if ($Item.Starts[0] -gt 0) { $details.Add("Started: $([datetime]::FromFileTime($Item.Starts[0]).ToString('g'))") }
            if ($Item.CpuPercent -ge 0) { $details.Add(('Sampled CPU: {0:N1}%' -f $Item.CpuPercent)) }
            if ($Item.IoPerSecond -ge 0) { $details.Add("Read + write: $(Format-Bytes $Item.IoPerSecond)/s") }
            if ($Item.Services -and $Item.Services[0]) { $details.Add("Hosts: $($Item.Services -join ', ')") }
        }
    }
    if ($Item.Kind -eq 'service') { $details.Add("Service: $($Item.Name)$(if ($Item.HostName) { " (in $($Item.HostName))" })") }
    elseif ($Item.Name -ne $Title) { $details.Add("Process: $($Item.Name)") }
    $details.Add($(if ($Item.NeedsAdmin -and $closable) { "Skipped until elevated: $($Item.Reason)" } elseif ($closable) { "Purge closes it: $($Item.Reason)" } else { "Kept: $($Item.Reason)" }))
    $details.Add("$(Get-WhereText $Item) $Dot $countText")
    if ($Item.Path) { $details.Add([string]$Item.Path) }
    $details.Add($(if ($ShowWhere) { 'Keep and release rules are edited on Background and Protected.' }
                   elseif ($Item.Category -eq 'released') { 'Double-click to protect it again' }
                   elseif ($closable) { 'Double-click to always keep it' }
                   elseif ($protection -eq 'kept') { 'Double-click to stop keeping it' }
                   elseif ($Item.Releasable) { 'Purge skips it. Double-click to release it (Purge and Hot Dang will then close it)' }
                   elseif ($Item.Block) { "Can't be released: $($Item.Block)" }
                   else { 'Purge skips it' }))
    $row.ToolTip = $details -join "`n"
    if (-not $ShowWhere) { $row.Add_MouseLeftButtonDown({ param($s, $e) if ($e.ClickCount -eq 2) { $e.Handled = $true; Switch-KeptApp $s.Tag.Item } }) }
    $row.Add_MouseEnter({ param($s, $e) Fade $s.Tag.Hover 1 110 })
    $row.Add_MouseLeave({ param($s, $e) Fade $s.Tag.Hover 0 220 })

    if ($Index -ge 0) { Start-AppearAnimation $row ([Math]::Min($Index, 14) * 24) }
    return $row
}

$script:IconTimer = [System.Windows.Threading.DispatcherTimer]::new([System.Windows.Threading.DispatcherPriority]::Background)
$script:IconTimer.Interval = [TimeSpan]::FromMilliseconds(12)
$script:IconTimer.Add_Tick({
    $budget = 3
    while ($script:IconQueue.Count -gt 0 -and $budget -gt 0) {
        $item = $script:IconQueue.Dequeue()
        $budget--
        $source = [LiquidGlass.ProcInfo]::Icon($item.Path)
        if (-not $source) { continue }
        $image = [System.Windows.Controls.Image]::new()
        $image.Source = $source
        $image.Width = 28
        $image.Height = 28
        $image.Opacity = 0
        [System.Windows.Media.RenderOptions]::SetBitmapScalingMode($image, 'HighQuality')
        [void]$item.Host.Children.Add($image)
        Fade $image 1 200
        Fade $item.Host.Children[0] 0 200
    }
    if ($script:IconQueue.Count -eq 0) { $script:IconTimer.Stop() }
})

# ---------------------------------------------------------------------------------------------------------------
# State -> UI
# ---------------------------------------------------------------------------------------------------------------
$script:ActiveTab = 'Background'
$script:Busy = $false
$script:Scanning = $false
$script:ScanQueued = $false
$script:HasScanned = $false
$script:TargetGroupCount = 0
$script:ProtectedCount = 0

$thumbScale = [System.Windows.Media.ScaleTransform]::new(1, 1)
$thumbShift = [System.Windows.Media.TranslateTransform]::new(0, 0)
$thumbTransform = [System.Windows.Media.TransformGroup]::new()
$thumbTransform.Children.Add($thumbScale)
$thumbTransform.Children.Add($thumbShift)
$ui.SegThumb.RenderTransform = $thumbTransform
$ui.SegThumb.RenderTransformOrigin = [System.Windows.Point]::new(0.5, 0.5)

$hudScale = [System.Windows.Media.ScaleTransform]::new(1, 1)
$hudShift = [System.Windows.Media.TranslateTransform]::new(0, 0)
$hudTransform = [System.Windows.Media.TransformGroup]::new()
$hudTransform.Children.Add($hudScale)
$hudTransform.Children.Add($hudShift)
$ui.Hud.RenderTransform = $hudTransform
$ui.Hud.RenderTransformOrigin = [System.Windows.Point]::new(0.5, 0.5)

$script:TabOrder = @('Background', 'Protected', 'Running')
# Zoomed = the green button: the window fills the screen and shows all three lists at once, with no tabs
$script:Zoomed = $false
$script:ZoomBusy = $false
$script:RailWidth = 0
function Test-TabShown([string]$tab) { $script:Zoomed -or $script:ActiveTab -eq $tab }
function Get-TabParts([string]$tab) {
    switch ($tab) {
        'Running'   { @{ Label = $ui.TabRunningLabel; Scroll = $ui.CardRunning } }
        'Protected' { @{ Label = $ui.TabProtectedLabel; Scroll = $ui.CardProtected } }
        default     { @{ Label = $ui.TabBackgroundLabel; Scroll = $ui.CardBackground } }
    }
}
function Update-ThumbGeometry {
    $tabWidth = [Math]::Max(0.0, $ui.SegTrack.ActualWidth / $script:TabOrder.Count)
    $ui.SegThumb.Width = $tabWidth
    $thumbShift.BeginAnimation([System.Windows.Media.TranslateTransform]::XProperty, $null)
    $thumbShift.X = $tabWidth * [Math]::Max(0, [array]::IndexOf($script:TabOrder, $script:ActiveTab))
}

function Update-EmptyState {
    $showEmpty = $false
    # One shared badge: it sits over the whole list, or over the empty column when all three are on screen
    $column = 0
    if ($script:Zoomed -and $script:TargetGroupCount -gt 0) { $column = 1 }
    [System.Windows.Controls.Grid]::SetColumn($ui.EmptyState, $column)
    [System.Windows.Controls.Grid]::SetColumnSpan($ui.EmptyState, $(if ($script:Zoomed) { 1 } else { 3 }))
    if ($script:HasScanned) {
        if ((Test-TabShown 'Background') -and $script:TargetGroupCount -eq 0) {
            $showEmpty = $true
            $ui.EmptyBadge.SetResourceReference([System.Windows.Shapes.Shape]::FillProperty, 'Green')
            $ui.EmptyGlyph.Data = [System.Windows.Media.Geometry]::Parse($Glyphs.Check)
            $ui.EmptyGlyph.Fill = $null
            $ui.EmptyTitle.Text = 'All Clear'
            $ui.EmptyBody.Text = 'Nothing is running in the background right now.'
        } elseif ((Test-TabShown 'Protected') -and $script:ProtectedCount -eq 0) {
            $showEmpty = $true
            $ui.EmptyBadge.SetResourceReference([System.Windows.Shapes.Shape]::FillProperty, 'Blue')
            $ui.EmptyGlyph.Data = [System.Windows.Media.Geometry]::Parse($Glyphs.Shield)
            $ui.EmptyGlyph.Fill = [System.Windows.Media.Brushes]::White
            $ui.EmptyTitle.Text = 'No Open Windows'
            $ui.EmptyBody.Text = 'Apps you have open on screen or in the taskbar are protected automatically.'
        }
    }
    $ui.EmptyState.Visibility = if ($showEmpty) { 'Visible' } else { 'Collapsed' }
}

function Select-Tab([string]$tab, [bool]$animate = $true) {
    if ($script:Zoomed) { return }   # every list is already on screen
    if ($tab -eq $script:ActiveTab -and $animate) { return }
    $script:ActiveTab = $tab
    if ($tab -eq 'Running' -and $script:RunningDirty) { Update-RunningView }
    $tabWidth = [Math]::Max(0.0, $ui.SegTrack.ActualWidth / $script:TabOrder.Count)
    $target = $tabWidth * [Math]::Max(0, [array]::IndexOf($script:TabOrder, $tab))
    if ($animate) {
        [LiquidGlass.Motion]::Spring($thumbShift, [System.Windows.Media.TranslateTransform]::XProperty, $target, 420, 0.28)
        foreach ($axis in @(@([System.Windows.Media.ScaleTransform]::ScaleXProperty, 1.16), @([System.Windows.Media.ScaleTransform]::ScaleYProperty, 1.1))) {
            $swell = [System.Windows.Media.Animation.DoubleAnimationUsingKeyFrames]::new()
            $out = [System.Windows.Media.Animation.CubicEase]::new()
            $out.EasingMode = 'EaseOut'
            [void]$swell.KeyFrames.Add([System.Windows.Media.Animation.EasingDoubleKeyFrame]::new($axis[1], [System.Windows.Media.Animation.KeyTime]::FromTimeSpan([TimeSpan]::FromMilliseconds(130)), $out))
            [void]$swell.KeyFrames.Add([System.Windows.Media.Animation.EasingDoubleKeyFrame]::new(1, [System.Windows.Media.Animation.KeyTime]::FromTimeSpan([TimeSpan]::FromMilliseconds(720)), [LiquidGlass.SpringEase]::new(0.35)))
            $thumbScale.BeginAnimation($axis[0], $swell)
        }
        [LiquidGlass.GlassSurface]::TrackAll(900)
    } else {
        $thumbShift.BeginAnimation([System.Windows.Media.TranslateTransform]::XProperty, $null)
        $thumbShift.X = $target
    }

    foreach ($name in $script:TabOrder) {
        $parts = Get-TabParts $name
        if ($name -eq $tab) {
            $parts.Label.FontWeight = [System.Windows.FontWeights]::SemiBold
            $parts.Label.SetResourceReference([System.Windows.Controls.TextBlock]::ForegroundProperty, 'Label')
        } else {
            $parts.Label.FontWeight = [System.Windows.FontWeights]::Medium
            $parts.Label.SetResourceReference([System.Windows.Controls.TextBlock]::ForegroundProperty, 'Secondary')
            $parts.Scroll.Visibility = 'Collapsed'
        }
    }
    $show = (Get-TabParts $tab).Scroll
    $show.Visibility = 'Visible'
    if ($animate) { $show.Opacity = 0; Fade $show 1 200 }
    Update-EmptyState
}

# Defer creation of the heavier glass rows until they are close to the visible area.
$script:RunningSort = 'Memory'
$script:RunningItems = @()
$script:Filtered = @()
function Add-RunningBatch {
    $panel = $ui.PnlRunning
    $endIndex = [Math]::Min($panel.Children.Count + 32, $script:Filtered.Count)
    for ($i = $panel.Children.Count; $i -lt $endIndex; $i++) {
        $row = New-AppRow -Item $script:Filtered[$i] -Last ($i -eq $script:Filtered.Count - 1) -Index -1 -ShowWhere $true
        [void]$panel.Children.Add($row)
    }
    if ($script:IconQueue.Count) { $script:IconTimer.Start() }
}

function Update-RunningView {
    $script:RunningDirty = $false
    $query = $ui.TaskSearch.Text.Trim()
    $ui.SearchHint.Visibility = if ($query) { 'Collapsed' } else { 'Visible' }
    $rows = $script:RunningItems
    if ($query) {
        $rows = @(foreach ($it in $rows) {
            if ($query -match '^\d+$') {
                if ($it.Pids -contains $query) { $it }
            } else {
                $search = "$($it.Name).exe $($it.Title) $($it.Path) $($it.HostName) $($it.Owner) $($it.Company) $($it.Parents) $($it.Reason) $($it.Kind)"
                if ($search.IndexOf($query, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $it }
            }
        })
    }
    $property = @{ Memory = 'Bytes'; Cpu = 'CpuPercent'; Io = 'IoPerSecond'; Name = 'Name' }[$script:RunningSort]
    $script:Filtered = @($rows | Sort-Object @{Expression = $property; Descending = ($script:RunningSort -ne 'Name')}, Name, OnlyPid)
    foreach ($key in 'Memory','Cpu','Io','Name') {
        $button = $ui["Sort$key"]
        $button.FontWeight = if ($key -eq $script:RunningSort) { 'Bold' } else { 'Normal' }
        $button.SetResourceReference([System.Windows.Controls.Control]::ForegroundProperty, $(if ($key -eq $script:RunningSort) { 'Label' } else { 'Secondary' }))
    }
    $ui.TabRunningCount.Text = "$($script:Filtered.Count)"
    $ui.ScrollRunning.ScrollToTop()
    $ui.PnlRunning.Children.Clear()
    if ($script:Filtered.Count) { Add-RunningBatch }
    elseif ($script:HasScanned) { [void]$ui.PnlRunning.Children.Add((New-SectionHeader 'No matching tasks' 0 $true)) }
}

$script:SearchTimer = [System.Windows.Threading.DispatcherTimer]::new()
$script:SearchTimer.Interval = [TimeSpan]::FromMilliseconds(180)
$script:SearchTimer.Add_Tick({ $script:SearchTimer.Stop(); Update-RunningView })
$ui.TaskSearch.Add_TextChanged({ $script:SearchTimer.Stop(); $script:SearchTimer.Start() })
$ui.ScrollRunning.Add_ScrollChanged({
    param($s, $e)
    if ((Test-TabShown 'Running') -and $e.VerticalChange -gt 0 -and $s.ScrollableHeight - $s.VerticalOffset -lt 360) { Add-RunningBatch }
})
foreach ($key in 'Memory','Cpu','Io','Name') {
    $ui["Sort$key"].Tag = $key
    $ui["Sort$key"].Add_Click({ param($s,$e) $script:RunningSort = $s.Tag; Update-RunningView })
}

function Update-PurgeButton {
    if ($script:Busy) {
        $ui.IcoPurge.Visibility = 'Collapsed'
        $ui.PurgeSpinner.Visibility = 'Visible'
        Start-Spin $ui.PurgeSpin 800
        $ui.TxtPurge.Text = "Purging$Ellipsis"
        $ui.PurgeBar.Interactive = $false
        return
    }
    Stop-Spin $ui.PurgeSpin
    $ui.PurgeSpinner.Visibility = 'Collapsed'
    $ui.IcoPurge.Visibility = 'Visible'
    $ui.TxtPurge.Text = 'Scan and Purge'
    $ui.BtnPurge.ToolTip = 'Check all background apps again, including apps recently closed to the tray.'
    $ui.PurgeBar.Interactive = $true
}

function Update-Hero([double]$bytes, [double]$physical) {
    $useGb = $bytes -ge 1GB
    $value = if ($useGb) { $bytes / 1GB } else { $bytes / 1MB }
    $from = $ui.TxtReclaimValue.Value
    if ($script:HeroUnitGb -ne $useGb) { $from = if ($useGb) { $from / 1024 } else { $from * 1024 } }
    $script:HeroUnitGb = $useGb
    $ui.TxtReclaimUnit.Text = if ($useGb) { 'GB' } else { 'MB' }
    $ui.TxtReclaimValue.Decimals = if ($useGb) { 2 } else { 0 }
    $ui.TxtReclaimValue.Value = $from
    $count = [System.Windows.Media.Animation.DoubleAnimation]::new($value, [System.Windows.Duration]::new([TimeSpan]::FromMilliseconds(900)))
    $ease = [System.Windows.Media.Animation.QuarticEase]::new()
    $ease.EasingMode = 'EaseOut'
    $count.EasingFunction = $ease
    $ui.TxtReclaimValue.BeginAnimation([LiquidGlass.NumberText]::ValueProperty, $count)

    $script:ReclaimBytes = $bytes
    Update-Memory
}

# Memory in use, read from Windows the way Task Manager does (total minus available). Runs on a timer, so the ring, the
# percent and the big number follow Task Manager without a rescan. The pink end of the ring is what Purge can free.
$script:ReclaimBytes = [double]0
$script:ShownMem = @{ Gb = -1.0; Pct = -1; Share = -1.0; Hl = -1.0; Total = -1.0 }
function Update-Memory {
    $m = [TaskbarDetector]::PhysicalMemory()
    $total = [double]$m[0]
    if ($total -le 0) { return }
    $used = [Math]::Max(0.0, $total - [double]$m[1])
    $share = [Math]::Min(1.0, $used / $total)
    $hl = [Math]::Min($share, $script:ReclaimBytes / $total)
    if ($script:ReclaimBytes -gt 0) { $hl = [Math]::Min($share, [Math]::Max($hl, 0.015)) }   # always visible when there is something
    $gb = [Math]::Round($used / 1GB, 1)
    $pct = [int][Math]::Round($share * 100)
    $s = $script:ShownMem
    $ms = [System.Windows.Duration]::new([TimeSpan]::FromMilliseconds(700))
    $ease = [System.Windows.Media.Animation.QuarticEase]::new(); $ease.EasingMode = 'EaseOut'
    if ($s.Total -ne $total) { $s.Total = $total; $ui.TxtUsedTotal.Text = 'GB of {0:N1} GB' -f ($total / 1GB) }
    if ($s.Gb -ne $gb) {
        $s.Gb = $gb
        $a = [System.Windows.Media.Animation.DoubleAnimation]::new($gb, $ms); $a.EasingFunction = $ease
        $ui.TxtUsedValue.BeginAnimation([LiquidGlass.NumberText]::ValueProperty, $a)
    }
    if ($s.Pct -ne $pct) {
        $s.Pct = $pct
        $a = [System.Windows.Media.Animation.DoubleAnimation]::new([double]$pct, $ms); $a.EasingFunction = $ease
        $ui.TxtPercent.BeginAnimation([LiquidGlass.NumberText]::ValueProperty, $a)
    }
    if ([Math]::Abs($s.Share - $share) -ge 0.002 -or [Math]::Abs($s.Hl - $hl) -ge 0.002) {
        $s.Share = $share; $s.Hl = $hl
        [LiquidGlass.Motion]::Ease($ui.Ring, [LiquidGlass.Ring]::ProgressProperty, $share, 700)
        [LiquidGlass.Motion]::Ease($ui.Ring, [LiquidGlass.Ring]::HighlightProperty, $hl, 700)
    }
}
$script:MemTimer = [System.Windows.Threading.DispatcherTimer]::new([System.Windows.Threading.DispatcherPriority]::Background)
$script:MemTimer.Interval = [TimeSpan]::FromMilliseconds(1500)
$script:MemTimer.Add_Tick({ try { Update-Memory } catch {} })

function Update-FromScan($data) {
    $script:HasScanned = $true
    $script:RunningItems = @($data.Running)
    $script:RunningDirty = $true
    $ui.TabRunningCount.Text = "$($script:RunningItems.Count)"
    $script:CurrentItems = @($data.Items)
    $script:CurrentTargets = @($data.Targets)
    # Background: everything running without a window, what Purge closes first, then what it skips (shield).
    # Protected: what you are using: apps open on screen, apps you keep, and what runs in a terminal.
    $mineTab = @('window', 'kept', 'terminal')
    $background = @($script:CurrentItems | Where-Object { $_.Closable -or $mineTab -notcontains $_.Protection })
    $protected = @($script:CurrentItems | Where-Object { -not $_.Closable -and $mineTab -contains $_.Protection })
    $script:TargetGroupCount = $background.Count
    $script:ProtectedCount = $protected.Count

    $processes = [int](($script:CurrentTargets | Where-Object { $_.Kind -eq 'process' } | Measure-Object -Property Count -Sum).Sum)
    $ui.ChipTargets.Text = if ($processes -eq 1) { '1 process' } else { "$processes processes" }
    $ui.ChipProtected.Text = "$($script:CurrentItems.Count - $script:CurrentTargets.Count) skipped"
    $ui.TabBackgroundCount.Text = "$($background.Count)"
    $ui.TabProtectedCount.Text = "$($protected.Count)"
    $ui.TxtSubtitle.Text = "$($data.ProcessCount) processes $Dot $($data.ServiceCount) services $Dot $($data.HiddenCount) limited"
    $ui.TxtSubtitle.ToolTip = "Last scan $(Get-Date -Format 'HH:mm:ss'). Windows hid details for $($data.HiddenCount) processes. F5 to refresh."

    $script:IconQueue.Clear()
    $ui.PnlTargetApps.Children.Clear()
    $ui.PnlProtectedApps.Children.Clear()
    $ui.PnlRunning.Children.Clear()
    if (Test-TabShown 'Running') { Update-RunningView }

    # Rows arrive sorted by section; each section gets a small header. Only the first rows animate in.
    foreach ($list in @(@{ Items = $background; Panel = $ui.PnlTargetApps; Tab = 'Background' }, @{ Items = $protected; Panel = $ui.PnlProtectedApps; Tab = 'Protected' })) {
        $items = $list.Items
        $sectionCounts = @{}
        foreach ($it in $items) { $sectionCounts[$it.Section] = 1 + [int]$sectionCounts[$it.Section] }
        $lastSection = $null
        $skipCount = @($items | Where-Object { -not $_.Closable }).Count
        $shownSkip = $false
        for ($i = 0; $i -lt $items.Count; $i++) {
            $it = $items[$i]
            # In Background, the rows Purge skips come after a divider that says so
            if ($list.Tab -eq 'Background' -and -not $it.Closable -and -not $shownSkip) {
                $shownSkip = $true
                if ($null -eq $lastSection) {
                    $clear = New-SectionHeader "All clear $Dot nothing for Purge to close" 0 $true
                    $clear.Text = "ALL CLEAR  $Dot  NOTHING FOR PURGE TO CLOSE"
                    $clear.SetResourceReference([System.Windows.Controls.TextBlock]::ForegroundProperty, 'Green')
                    [void]$list.Panel.Children.Add($clear)
                    $lastSection = '__clear__'
                }
                $div = [System.Windows.Controls.StackPanel]::new()
                $div.Margin = [System.Windows.Thickness]::new(18, $(if ($null -eq $lastSection) { 4 } else { 20 }), 18, 2)
                $rule = [System.Windows.Controls.Border]::new(); $rule.Height = 1; $rule.Margin = [System.Windows.Thickness]::new(0, 0, 0, 10)
                $rule.SetResourceReference([System.Windows.Controls.Border]::BackgroundProperty, 'Separator')
                $divTitle = [System.Windows.Controls.TextBlock]::new()
                $divTitle.Text = "Purge skips these  $Dot  $skipCount"; $divTitle.FontSize = 13; $divTitle.FontWeight = [System.Windows.FontWeights]::SemiBold
                $divTitle.SetResourceReference([System.Windows.Controls.TextBlock]::ForegroundProperty, 'Label')
                $divBody = [System.Windows.Controls.TextBlock]::new()
                $divBody.Text = 'Hover for details. Kill or Stop is a one-time action. Double-click to change eligible rules.'
                $divBody.FontSize = 11.5; $divBody.TextWrapping = [System.Windows.TextWrapping]::Wrap; $divBody.Margin = [System.Windows.Thickness]::new(0, 2, 0, 0)
                $divBody.SetResourceReference([System.Windows.Controls.TextBlock]::ForegroundProperty, 'Secondary')
                if ($null -ne $lastSection) { [void]$div.Children.Add($rule) }
                [void]$div.Children.Add($divTitle); [void]$div.Children.Add($divBody)
                [void]$list.Panel.Children.Add($div)
                $lastSection = '__divider__'
            }
            if ($it.Section -ne $lastSection) {
                $title = if ($script:Sections -and $script:Sections.Contains($it.Section)) { $script:Sections[$it.Section].Title } else { $it.Section }
                [void]$list.Panel.Children.Add((New-SectionHeader $title $sectionCounts[$it.Section] ($null -eq $lastSection)))
                $lastSection = $it.Section
            }
            $isLast = ($i -eq $items.Count - 1) -or ($items[$i + 1].Section -ne $it.Section)
            $index = if ((Test-TabShown $list.Tab) -and $i -lt 20) { $i } else { -1 }
            [void]$list.Panel.Children.Add((New-AppRow -Item $it -Last $isLast -Index $index))
        }
    }
    if ($script:IconQueue.Count -gt 0) { $script:IconTimer.Start() }

    Update-Hero ([double]$data.TargetBytes) ([double]$data.PhysicalBytes)
    Update-PurgeButton
    Update-EmptyState
    if ($script:Zoomed) { Update-TopUsers }
}

# ---------------------------------------------------------------------------------------------------------------
# Zoom: the green button. Everything on one screen: memory and the biggest users on the left, then Background,
# Protected and All Running side by side. The same rows and the same scan as the small window; only the layout moves.
# ---------------------------------------------------------------------------------------------------------------
function Get-WorkAreaDip {
    # The screen the window is on, without the taskbar, in WPF units
    $hwnd = [System.Windows.Interop.WindowInteropHelper]::new($window).Handle
    $area = [System.Windows.Forms.Screen]::FromHandle($hwnd).WorkingArea
    $toDip = [System.Windows.PresentationSource]::FromVisual($window).CompositionTarget.TransformFromDevice
    $topLeft = $toDip.Transform([System.Windows.Point]::new($area.Left, $area.Top))
    $bottomRight = $toDip.Transform([System.Windows.Point]::new($area.Right, $area.Bottom))
    [System.Windows.Rect]::new($topLeft, $bottomRight)
}

# Side rail: memory added up per app ("chrome x23"), which the one-row-per-process list does not show
function Update-TopUsers {
    $panel = $ui.PnlTop
    $panel.Children.Clear()
    $groups = @($script:RunningItems | Where-Object { $_.Kind -ne 'service' -and $_.Bytes -gt 0 } | Group-Object Name | ForEach-Object {
            [pscustomobject]@{ Name = $_.Name; Count = $_.Count; Bytes = [double](($_.Group | Measure-Object -Property Bytes -Sum).Sum) }
        } | Sort-Object Bytes -Descending | Select-Object -First 14)
    if ($groups.Count -eq 0) { return }
    $max = [Math]::Max(1.0, $groups[0].Bytes)
    foreach ($group in $groups) {
        $row = [System.Windows.Controls.Border]::new()
        $row.Padding = [System.Windows.Thickness]::new(18, 7, 16, 8)
        $row.Background = [System.Windows.Media.Brushes]::Transparent
        $row.Cursor = [System.Windows.Input.Cursors]::Hand
        $row.Tag = "$($group.Name).exe"
        $row.ToolTip = "Show $($group.Name).exe in All Running. Click again to clear."
        $stack = [System.Windows.Controls.StackPanel]::new()
        $line = [System.Windows.Controls.DockPanel]::new()
        $size = [System.Windows.Controls.TextBlock]::new()
        $size.Text = Format-Bytes $group.Bytes
        $size.FontSize = 12; $size.FontWeight = [System.Windows.FontWeights]::SemiBold
        $size.FontFamily = $window.FindResource('Rounded')
        [System.Windows.Controls.DockPanel]::SetDock($size, 'Right')
        $name = [System.Windows.Controls.TextBlock]::new()
        $name.FontSize = 12.5; $name.TextTrimming = [System.Windows.TextTrimming]::CharacterEllipsis
        $nameRun = [System.Windows.Documents.Run]::new($group.Name)
        $nameRun.FontWeight = [System.Windows.FontWeights]::Medium
        [void]$name.Inlines.Add($nameRun)
        if ($group.Count -gt 1) {
            $countRun = [System.Windows.Documents.Run]::new("  x$($group.Count)")
            $countRun.SetResourceReference([System.Windows.Documents.TextElement]::ForegroundProperty, 'Secondary')
            [void]$name.Inlines.Add($countRun)
        }
        [void]$line.Children.Add($size); [void]$line.Children.Add($name)
        # A bar: this app against the biggest one
        $bar = [System.Windows.Controls.Grid]::new()
        $bar.Height = 4; $bar.Margin = [System.Windows.Thickness]::new(0, 6, 0, 0)
        $share = [Math]::Max(0.02, [Math]::Min(1.0, $group.Bytes / $max))
        $used = [System.Windows.Controls.ColumnDefinition]::new(); $used.Width = [System.Windows.GridLength]::new($share, 'Star')
        $rest = [System.Windows.Controls.ColumnDefinition]::new(); $rest.Width = [System.Windows.GridLength]::new(1 - $share, 'Star')
        $bar.ColumnDefinitions.Add($used); $bar.ColumnDefinitions.Add($rest)
        $track = [System.Windows.Controls.Border]::new(); $track.CornerRadius = [System.Windows.CornerRadius]::new(2)
        $track.SetResourceReference([System.Windows.Controls.Border]::BackgroundProperty, 'Fill')
        [System.Windows.Controls.Grid]::SetColumnSpan($track, 2)
        $fill = [System.Windows.Controls.Border]::new(); $fill.CornerRadius = [System.Windows.CornerRadius]::new(2)
        $fill.Background = [System.Windows.Media.LinearGradientBrush]::new($window.FindResource('CyanColor'), $window.FindResource('BlueColor'), 0)
        [void]$bar.Children.Add($track); [void]$bar.Children.Add($fill)
        [void]$stack.Children.Add($line); [void]$stack.Children.Add($bar)
        $row.Child = $stack
        $row.Add_MouseEnter({ param($s, $e) $s.SetResourceReference([System.Windows.Controls.Border]::BackgroundProperty, 'RowHover') })
        $row.Add_MouseLeave({ param($s, $e) $s.Background = [System.Windows.Media.Brushes]::Transparent })
        $row.Add_MouseLeftButtonUp({
            param($s, $e)
            $ui.TaskSearch.Text = if ($ui.TaskSearch.Text -eq $s.Tag) { '' } else { $s.Tag }
            $e.Handled = $true
        })
        [void]$panel.Children.Add($row)
    }
}

# The action bar floats over the bottom of the list (small window) or of the side rail (zoomed)
function Update-ActionBarPlace {
    if ($script:Zoomed) {
        $inner = $script:RailWidth - 12
        $ui.ActionBar.HorizontalAlignment = 'Left'
        $ui.ActionBar.Margin = [System.Windows.Thickness]::new(12 + [Math]::Max(0.0, ($inner - $ui.ActionBar.ActualWidth) / 2), 0, 0, 24)
    } else {
        $ui.ActionBar.HorizontalAlignment = 'Center'
        $ui.ActionBar.Margin = [System.Windows.Thickness]::new(0, 0, 0, 24)
    }
}

function Set-ZoomLayout([bool]$on) {
    $script:Zoomed = $on
    if ($on) {
        $script:RestoreBounds = @($window.Left, $window.Top, $window.Width, $window.Height)
        $area = Get-WorkAreaDip
        $window.Left = $area.Left; $window.Top = $area.Top; $window.Width = $area.Width; $window.Height = $area.Height
    } elseif ($script:RestoreBounds) {
        $window.Width = $script:RestoreBounds[2]; $window.Height = $script:RestoreBounds[3]
        $window.Left = $script:RestoreBounds[0]; $window.Top = $script:RestoreBounds[1]
    }
    $grid = [System.Windows.Controls.Grid]
    $script:RailWidth = if ($on) { [Math]::Round([Math]::Max(372, [Math]::Min(420, $window.Width * 0.215))) } else { 0 }
    $ui.SideCol.Width = [System.Windows.GridLength]::new($script:RailWidth)
    $ui.Seg.Visibility = if ($on) { 'Collapsed' } else { 'Visible' }
    $ui.SideCard.Visibility = if ($on) { 'Visible' } else { 'Collapsed' }
    $grid::SetColumnSpan($ui.Hero, $(if ($on) { 1 } else { 2 }))
    $ui.Hero.Margin = [System.Windows.Thickness]::new(0, 0, $(if ($on) { 12 } else { 0 }), 0)
    $grid::SetColumn($ui.Lists, $(if ($on) { 1 } else { 0 }))
    $grid::SetColumnSpan($ui.Lists, $(if ($on) { 1 } else { 2 }))
    $grid::SetRow($ui.Lists, $(if ($on) { 1 } else { 3 }))
    $grid::SetRowSpan($ui.Lists, $(if ($on) { 3 } else { 1 }))

    $fade = $window.FindResource('ListFade')
    $scrolls = @{ Background = $ui.ScrollTargets; Protected = $ui.ScrollProtected; Running = $ui.ScrollRunning }
    for ($i = 0; $i -lt $script:TabOrder.Count; $i++) {
        $tab = $script:TabOrder[$i]
        $card = $ui["Card$tab"]
        $grid::SetColumn($card, $(if ($on) { $i } else { 0 }))
        $grid::SetColumnSpan($card, $(if ($on) { 1 } else { 3 }))
        $card.Margin = [System.Windows.Thickness]::new(0, 0, $(if ($on -and $i -lt 2) { 12 } else { 0 }), 0)
        $card.BeginAnimation([System.Windows.UIElement]::OpacityProperty, $null)
        $card.Opacity = 1
        $card.Visibility = if ($on -or $tab -eq $script:ActiveTab) { 'Visible' } else { 'Collapsed' }
        $ui["Head$tab"].Visibility = if ($on) { 'Visible' } else { 'Collapsed' }
        # Nothing floats over these lists when zoomed, so they run to the bottom edge without the fade
        $ui["Body$tab"].OpacityMask = if ($on) { $null } else { $fade }
        $pad = $scrolls[$tab].Padding
        $scrolls[$tab].Padding = [System.Windows.Thickness]::new(0, $pad.Top, 0, $(if ($on) { 10 } else { 76 }))
    }
    $ui.GlyphZoom.Data = [System.Windows.Media.Geometry]::Parse($(if ($on) { 'M3.3,3.3 L3.3,0 L0,3.3 Z M3.7,3.7 L7,3.7 L3.7,7 Z' } else { 'M0.7,0.7 L4.6,0.7 L0.7,4.6 Z M6.3,6.3 L2.4,6.3 L6.3,2.4 Z' }))
    $ui.BtnZoom.ToolTip = if ($on) { 'Back to the small window (F11 or Esc)' } else { 'Show everything on one screen (F11)' }
    if ($on) {
        if ($script:RunningDirty) { Update-RunningView }
        Update-TopUsers
    }
    Update-ActionBarPlace
    Update-EmptyState
}

function Switch-Zoom {
    if ($script:ZoomBusy -or $script:Closing) { return }
    $script:ZoomBusy = $true
    # A see-through window cannot be resized smoothly: fade out, change, fade back in
    Fade $ui.Root 0 110
    Invoke-Later 125 {
        try { Set-ZoomLayout (-not $script:Zoomed) }
        finally {
            Fade $ui.Root 1 220
            [LiquidGlass.GlassSurface]::TrackAll(900)
            $script:ZoomBusy = $false
            Invoke-Later 40 { Update-ThumbGeometry; Update-ActionBarPlace }
        }
    }
}

# Lists from targets.json: "whitelistProcesses" / "keepServices" (never close) and "releasedProcesses" /
# "releasedServices" (protected items you released by double-click, so Purge and Hot Dang close them).
# Broken = the file exists but can't be read: Purge then refuses to run, so nothing you kept is closed by mistake.
function Get-UserKeep { Read-KeepConfig $configFile }

# The arguments every engine call shares
function Get-EngineArgs($keep) {
    @{ EnginePath = $EnginePath; UserKeep = $keep.Processes; UserKeepServices = $keep.Services; IsAdmin = [bool]$isAdmin
       Released = $keep.Released; ReleasedServices = $keep.ReleasedServices; HotDang = [bool]$script:HotDangOn }
}

# Adds or removes one name in a targets.json list. Returns $false, and leaves the file alone, if it exists but can't
# be read as JSON (so a hand-edited file with a typo is never overwritten).
function Set-KeptName([string]$Name, [bool]$Keep, [string]$Key = 'whitelistProcesses') {
    $config = [PSCustomObject]@{ whitelistProcesses = @() }
    if (Test-Path $configFile) {
        try {
            $text = [System.IO.File]::ReadAllText($configFile)
            if ([string]::IsNullOrWhiteSpace($text)) { return $false }
            $config = $text | ConvertFrom-Json -ErrorAction Stop
        } catch { return $false }
        if ($config -isnot [System.Management.Automation.PSCustomObject]) { return $false }
    }
    $names = [System.Collections.Generic.List[string]]::new()
    foreach ($item in @($config.$Key)) { if ($item -and ([string]$item -ine $Name)) { $names.Add([string]$item) } }
    if ($Keep) { $names.Add($Name) }
    $config | Add-Member -NotePropertyName $Key -NotePropertyValue $names.ToArray() -Force
    if ($Key -ne 'whitelistProcesses' -and $names.Count -eq 0 -and -not $Keep) { $config.PSObject.Properties.Remove($Key) }

    $props = @($config.PSObject.Properties)
    $simple = $true
    foreach ($prop in $props) { foreach ($v in @($prop.Value)) { if ($null -ne $v -and $v -isnot [string]) { $simple = $false } } }
    if ($simple) {
        # Same layout as the file ships with: one name per line
        $blocks = foreach ($prop in $props) {
            $values = @($prop.Value | Where-Object { $null -ne $_ })
            $body = if ($values.Count -gt 0) { "`r`n" + (($values | ForEach-Object { '    ' + (ConvertTo-Json ([string]$_)) }) -join ",`r`n") + "`r`n  " } else { '' }
            "  $(ConvertTo-Json $prop.Name): [$body]"
        }
        $json = "{`r`n" + ($blocks -join ",`r`n") + "`r`n}`r`n"
    } else {
        $json = $config | ConvertTo-Json -Depth 10
    }
    # Written to a temporary file first and swapped in, so Bodyguard and Quick Purge never read a half-written file
    # (Bodyguard may be reading it at that moment: try again a few times before giving up)
    $tmp = "$configFile.$([guid]::NewGuid()).saving"
    for ($try = 1; $try -le 6; $try++) {
        try {
            [System.IO.File]::WriteAllText($tmp, $json, [System.Text.UTF8Encoding]::new($false))
            if (Test-Path $configFile) { [System.IO.File]::Replace($tmp, $configFile, [NullString]::Value) } else { [System.IO.File]::Move($tmp, $configFile) }
            return $true
        } catch [System.IO.IOException], [System.UnauthorizedAccessException] {
            if ($try -lt 6) { Start-Sleep -Milliseconds 120 }
        } catch { break }
    }
    Remove-Item -LiteralPath $tmp -ErrorAction SilentlyContinue
    return $false
}

# A warning question in a standard Windows dialog. Returns the button pressed ('Yes', 'No', 'OK' or 'Cancel').
function Show-Question([string]$Text, [string]$Title, [string]$Buttons = 'YesNo') {
    $default = if ($Buttons -eq 'OKCancel') { 'Cancel' } else { 'No' }
    [string][System.Windows.MessageBox]::Show($window, $Text, $Title, $Buttons, 'Warning', $default)
}

# Asks before releasing something vital. Returns $true to go ahead.
function Confirm-Release($item) {
    if (-not $item.Warning) { return $true }
    $after = 'Future purges and Bodyguard can close it whenever the safety checks allow it.'
    $text = "$($item.Warning)`r`n`r`nIt is protected because: $($item.Reason).`r`n`r`nRelease it anyway? $after`r`nTo undo, double-click its row again."
    $answer = Show-Question $text "Release $($item.Title)?" 'YesNo'
    return $answer -eq 'Yes'
}

# Double-click on a row:
#  - a background item becomes "always kept" (Protected tab); a kept item goes back
#  - a protected item is released to Background (with a warning first if it is vital); a released item goes back
#  - things Windows can't run without, or blocks closing, can't be released: it says why
function Switch-KeptApp($item) {
    if ($SimulateOnly) { Show-Hud 'Simulation' 'Your saved rules have not changed.' 'info'; return }
    if ($script:Busy -or $script:Ending -or -not $item -or [string]::IsNullOrWhiteSpace($item.Name)) { return }
    if ((Get-UserKeep).Broken) { Show-Hud 'Cannot edit rules' 'Fix targets.json first.' 'warning'; return }
    $isService = $item.Kind -eq 'service'
    $key = if ($isService) { 'keepServices' } else { 'whitelistProcesses' }
    $releaseKey = if ($isService) { 'releasedServices' } else { 'releasedProcesses' }
    # A per-user service is saved by its base name: its suffix (_845b2) changes at every sign-in
    $saveName = if ($isService) { $item.Name -replace '_[0-9a-f]{4,8}$', '' } else { $item.Name }
    $alsoName = if ($saveName -ne $item.Name) { $item.Name } else { $null }
    if ($item.Category -eq 'released') {
        if ($alsoName) { [void](Set-KeptName $alsoName $false $releaseKey) }
        if (-not (Set-KeptName $saveName $false $releaseKey)) { Show-Hud "Couldn't Save" 'targets.json could not be read or written. Check it with Ctrl+,' 'warning'; return }
        Show-Hud "$($item.Title) Is Protected Again" 'Purge skips it again.' 'success'
        Start-Scan
        return
    }
    if ($item.Closable) { $keep = $true }
    elseif ($item.Protection -eq 'kept') { $keep = $false }
    elseif ($item.Protection -eq 'window' -or $item.Protection -eq 'terminal') {
        $why = if ($item.Block) { $item.Block } else { 'Apps open on screen, and anything running in a terminal, are kept: use Kill to close it once.' }
        Show-Hud "$($item.Title) Is Open" $why 'info'
        return
    } elseif ($item.Releasable) {
        if (-not (Confirm-Release $item)) { return }
        if (-not (Set-KeptName $saveName $true $releaseKey)) { Show-Hud "Couldn't Save" 'targets.json could not be read or written. Check it with Ctrl+,' 'warning'; return }
        # Releasing also takes it off your keep list, or the keep would win
        [void](Set-KeptName $saveName $false $key)
        if ($alsoName) { [void](Set-KeptName $alsoName $false $key) }
        $how = if ($item.NeedsAdmin -or $item.Level -eq 'system') { ' (system items need administrator)' } else { '' }
        Show-Hud "Released $($item.Title)" "Purge$(if (-not $item.Minimum) { ' and Hot Dang' }) will close it$how. Double-click it again to undo." 'info'
        Start-Scan
        return
    } else {
        $why = if ($item.Block) { $item.Block } else { "$($item.Reason). Windows can't run without it, or blocks closing it." }
        Show-Hud "$($item.Title) Can't Be Released" $why 'warning'
        return
    }
    if ($alsoName) { [void](Set-KeptName $alsoName $false $key) }
    if (-not (Set-KeptName $saveName $keep $key)) {
        Show-Hud "Couldn't Save" 'targets.json could not be read or written. Check it with Ctrl+,' 'warning'
        return
    }
    # Keeping something also takes it off the released list
    if ($keep) { [void](Set-KeptName $saveName $false $releaseKey); if ($alsoName) { [void](Set-KeptName $alsoName $false $releaseKey) } }
    # A service can also be kept through the name of the one process that runs it: release that too (never a shared
    # Windows host such as svchost, which only ever keeps by service name)
    if (-not $keep -and $isService -and $item.HostName -and $item.HostName -ne 'svchost') { [void](Set-KeptName $item.HostName $false 'whitelistProcesses') }
    if ($keep) { Show-Hud "Moved $($item.Title) to Protected" 'It will never be closed. Double-click it there to undo.' 'success' }
    else { Show-Hud "Moved $($item.Title) to Background" 'Purge will close it again when it runs in the background.' 'info' }
    Start-Scan
}

function Start-Scan {
    if ($script:Scanning) { $script:ScanQueued = $true; return }
    $script:Scanning = $true
    Start-Spin $ui.RescanSpin 900
    $keep = Get-UserKeep
    if ($keep.Broken -and -not $script:WarnedBrokenConfig) {
        $script:WarnedBrokenConfig = $true
        Show-Hud "targets.json Can't Be Read" 'Purge is off until it is fixed, so nothing you kept gets closed. Fix it with Ctrl+,' 'warning'
    }
    if (-not $keep.Broken) { $script:WarnedBrokenConfig = $false }
    $script:LastAsyncError = $null
    Invoke-Async $ScanWork (Get-EngineArgs $keep) {
        param($data)
        $script:Scanning = $false
        Stop-Spin $ui.RescanSpin
        if ($data -and $data.Items) { Update-FromScan $data }
        else {
            $ui.TxtSubtitle.Text = "Scan failed $Dot press Rescan"
            $script:CurrentTargets = @()
            Update-PurgeButton
            Show-Hud 'Scan Failed' $(if ($script:LastAsyncError) { $script:LastAsyncError } else { 'Rescan before closing tasks.' }) 'warning'
        }
        if ($script:ScanQueued) { $script:ScanQueued = $false; Start-Scan }
        # Give back the transient scan objects once the list has settled
        Invoke-Later 1500 { [System.GC]::Collect(); [System.GC]::WaitForPendingFinalizers() }
    }
}

# ---------------------------------------------------------------------------------------------------------------
# HUD
# ---------------------------------------------------------------------------------------------------------------
$script:HudTimer = [System.Windows.Threading.DispatcherTimer]::new()
$script:HudTimer.Interval = [TimeSpan]::FromMilliseconds(3400)
$script:HudTimer.Add_Tick({
    $script:HudTimer.Stop()
    Fade $ui.Hud 0 240
    [LiquidGlass.Motion]::Ease($hudShift, [System.Windows.Media.TranslateTransform]::YProperty, -10, 240)
    [LiquidGlass.GlassSurface]::TrackAll(300)
})

function Show-Hud([string]$Title, [string]$Body, [string]$Kind = 'success') {
    $ui.HudTitle.Text = $Title
    $ui.HudBody.Text = $Body
    switch ($Kind) {
        'warning' { $ui.HudBadge.SetResourceReference([System.Windows.Shapes.Shape]::FillProperty, 'Orange'); $ui.HudGlyph.Data = [System.Windows.Media.Geometry]::Parse($Glyphs.Alert) }
        'info'    { $ui.HudBadge.SetResourceReference([System.Windows.Shapes.Shape]::FillProperty, 'Blue'); $ui.HudGlyph.Data = [System.Windows.Media.Geometry]::Parse($Glyphs.Info) }
        default   { $ui.HudBadge.SetResourceReference([System.Windows.Shapes.Shape]::FillProperty, 'Green'); $ui.HudGlyph.Data = [System.Windows.Media.Geometry]::Parse($Glyphs.Check) }
    }
    $ui.Hud.Visibility = 'Visible'
    $hudShift.BeginAnimation([System.Windows.Media.TranslateTransform]::YProperty, $null)
    $hudShift.Y = -16
    $hudScale.ScaleX = 0.94
    $hudScale.ScaleY = 0.94
    Fade $ui.Hud 1 120
    [LiquidGlass.Motion]::Spring($hudShift, [System.Windows.Media.TranslateTransform]::YProperty, 0, 460, 0.3)
    [LiquidGlass.Motion]::Spring($hudScale, [System.Windows.Media.ScaleTransform]::ScaleXProperty, 1, 460, 0.3)
    [LiquidGlass.Motion]::Spring($hudScale, [System.Windows.Media.ScaleTransform]::ScaleYProperty, 1, 460, 0.3)
    [LiquidGlass.GlassSurface]::TrackAll(900)
    $script:HudTimer.Stop()
    $script:HudTimer.Start()
}

# ---------------------------------------------------------------------------------------------------------------
# Actions
# ---------------------------------------------------------------------------------------------------------------
# Keep the force action explicit, with Cancel as the safe default. The dialog is bound to the
# original selection. Only the separate All Running view can turn a group into an individual PID.
function Confirm-TaskAction($item) {
    $service = $item.Kind -eq 'service'
    $prompt = [System.Windows.Window]::new()
    $prompt.Owner = $window
    $prompt.WindowStartupLocation = 'CenterOwner'
    $prompt.ResizeMode = 'NoResize'
    $prompt.SizeToContent = 'Height'
    $prompt.ShowInTaskbar = $false
    $prompt.Width = 430
    $prompt.Title = if ($service) { 'Stop service' } else { 'End task' }
    $prompt.Background = $window.Resources['Tooltip']
    $prompt.Foreground = $window.Resources['Label']
    $body = [System.Windows.Controls.StackPanel]::new()
    $body.Margin = [System.Windows.Thickness]::new(20)
    $prompt.Content = $body
    $heading = [System.Windows.Controls.TextBlock]::new()
    $heading.Text = $item.Title
    $heading.FontWeight = 'SemiBold'; $heading.FontSize = 16; $heading.TextWrapping = 'Wrap'
    [void]$body.Children.Add($heading)
    $description = [System.Windows.Controls.TextBlock]::new()
    $selection = "$($item.Name)  $Dot  PID $($item.Pids -join ', ')"
    if ($item.Count -gt 1) { $selection = "$($item.Count) processes selected. Use All Running to select just one.`n$selection" }
    $warning = if ($service) { 'Stopping this service may interrupt other apps. Its startup settings will stay the same.' }
               else { 'Try close allows two seconds to exit and leaves responsive windows open. Kill now ends the selection immediately and can discard unsaved work.' }
    $description.Text = "$selection`n$($item.Path)`n`n$warning"
    $description.TextWrapping = 'Wrap'; $description.FontSize = 13
    $description.Margin = [System.Windows.Thickness]::new(0,8,0,18)
    [void]$body.Children.Add($description)
    $buttons = [System.Windows.Controls.StackPanel]::new()
    $buttons.Orientation = 'Horizontal'; $buttons.HorizontalAlignment = 'Right'
    [void]$body.Children.Add($buttons)
    $choices = if ($service) { 'Stop service','Cancel' } else { 'Try close','Kill now','Cancel' }
    foreach ($choice in $choices) {
        $button = [System.Windows.Controls.Button]::new()
        $button.Content = $choice; $button.Tag = $prompt
        $button.Margin = [System.Windows.Thickness]::new(8,0,0,0)
        $button.Padding = [System.Windows.Thickness]::new(15,6,15,6)
        if ($choice -eq 'Cancel') { $button.IsDefault = $true; $button.IsCancel = $true }
        else {
            if ($choice -ne 'Try close') { $button.Foreground = [System.Windows.Media.Brushes]::DarkRed }
            $button.Add_Click({ param($s,$e) $s.Tag.Tag = $s.Content; $s.Tag.DialogResult = $true })
        }
        [void]$buttons.Children.Add($button)
    }
    if ($prompt.ShowDialog()) { return $prompt.Tag }
}

function Kill-SpecificProcess ($item) {
    if ($script:Busy -or $script:Ending -or -not $item -or [string]::IsNullOrWhiteSpace($item.Name)) { return }
    if (-not (Test-UserEndable $item)) {
        Show-Hud "Can't End $($item.Title)" "$($item.Reason). Closing it could make Windows unstable." 'warning'
        return
    }
    if ($script:HotDangChecking) { return }
    $choice = if ($SimulateOnly) { 'Simulation' } else { Confirm-TaskAction $item }
    if (-not $choice) { return }
    $keep = Get-UserKeep
    if ($keep.Broken) { Show-Hud 'Cannot verify settings' 'Fix targets.json before ending tasks.' 'warning'; return }
    $script:Ending = $true
    $script:LastAsyncError = $null
    Show-Hud "Checking $($item.Name)" 'Verifying the selected task and its permissions.' 'info'
    Invoke-Async $KillWork ((Get-EngineArgs $keep) + @{ Item = $item; WhatIf = [bool]$SimulateOnly; Force = ($choice -eq 'Kill now') }) {
        param($result)
        $script:Ending = $false
        $n = if ($result) { [int]$result.Closed } else { 0 }
        $failed = if ($result) { [int]$result.Failed } else { 1 }
        $name = if ($result -and $result.Name) { $result.Name } else { 'It' }
        $waiting = if ($result -and $result.Waiting) { [int]$result.Waiting } else { 0 }
        $what = if ($n -eq 1) { '1 instance' } else { "$n instances" }
        if (-not $result) { Show-Hud "Could not finish" $script:LastAsyncError 'warning' }
        elseif ($n -eq 0 -and $result.Message -and $waiting -eq 0) { Show-Hud "Could not end $name" $result.Message 'warning' }
        elseif ($SimulateOnly) { Show-Hud "Would End $name" "$what $Dot simulation, nothing was closed" 'info' }
        elseif ($waiting -gt 0) { Show-Hud "$name Is Waiting for You" 'It may be asking to save your changes. Answer it there.' 'info' }
        elseif ($n -eq 0 -and $failed -gt 0) { Show-Hud "Couldn't End $name" 'It already closed, Windows refused, or it is protected now.' 'warning' }
        elseif ($failed -gt 0) { Show-Hud "Ended $name" "$what closed $Dot $failed refused to close" 'warning' }
        else { Show-Hud "Ended $name" "$what closed" 'success' }
        Invoke-Later 350 { Start-Scan }
    }
}

function Start-Purge {
    if ($script:Busy -or $script:Ending -or $script:Scanning -or $script:HotDangChecking) { return }
    if (-not $script:HasScanned) { Start-Scan; return }
    if ($script:ActiveTab -eq 'Running' -and $ui.TaskSearch.Text.Trim()) {
        if ((Show-Question 'Search only filters the list. Purge will check all eligible background tasks, including hidden results. Continue?' 'Purge all targets?' 'OKCancel') -ne 'OK') { return }
    }
    $keep = Get-UserKeep
    if ($keep.Broken) {
        Show-Hud "Purge Is Off" 'targets.json can''t be read, so your kept apps aren''t known. Fix it with Ctrl+,' 'warning'
        return
    }
    $script:Busy = $true
    Update-PurgeButton
    Update-HotDangButton
    $i = 0
    foreach ($row in @($ui.PnlTargetApps.Children | Where-Object { $_.Tag -is [hashtable] -and $_.Tag.Item -and $_.Tag.Item.Closable -and -not $_.Tag.Item.NeedsAdmin })) {
        $dim = [System.Windows.Media.Animation.DoubleAnimation]::new(0.35, [System.Windows.Duration]::new([TimeSpan]::FromMilliseconds(260)))
        $dim.BeginTime = [TimeSpan]::FromMilliseconds([Math]::Min($i, 16) * 18)
        $row.BeginAnimation([System.Windows.UIElement]::OpacityProperty, $dim)
        $i++
    }

    Invoke-Async $PurgeWork ((Get-EngineArgs $keep) + @{ Listed = @($script:CurrentTargets); WhatIf = [bool]$SimulateOnly }) {
        param($result)
        $script:Busy = $false
        Update-HotDangButton
        $closed = if ($result) { [int]$result.Closed } else { 0 }
        $failed = if ($result) { [int]$result.Failed } else { 0 }
        $freed = Format-Bytes $(if ($result) { [double]$result.Bytes } else { 0 })
        $noun = if ($closed -eq 1) { 'item' } else { 'items' }
        # A purge while Bodyguard is on can stop Hot Dang's Windows services too: start them again when it is turned off
        if ($result -and $script:Guard) { $script:HotDangStoppedAuto = @(@($script:HotDangStoppedAuto) + @($result.StoppedAuto) | Where-Object { $_ } | Select-Object -Unique) }
        if (-not $result) { Show-Hud "Purge Didn't Run" 'Something went wrong. Press Rescan and try again.' 'warning' }
        elseif ($closed -eq 0 -and $failed -eq 0) { Show-Hud 'No eligible targets' 'Hover over a shield or a gray action icon for the reason.' 'info' }
        elseif ($SimulateOnly) { Show-Hud "Would Free About $freed" "$closed background $noun $Dot simulation" 'info' }
        elseif ($failed -gt 0) { Show-Hud "Freed $freed" "Closed $closed background $noun $Dot $failed refused to close" 'warning' }
        else { Show-Hud "Freed $freed" "Closed $closed background $noun" 'success' }
        Update-PurgeButton
        # Allow OS kernel 600ms to finalize process teardown before updating the UI
        Invoke-Later 600 { Start-Scan }
    }
}

# ---------------------------------------------------------------------------------------------------------------
# Hot Dang and Bodyguard
# ---------------------------------------------------------------------------------------------------------------
$Glyphs.Flame = 'M10,1.5 C11,5 15.5,7 15.5,12 C15.5,15.6 13,18.5 10,18.5 C7,18.5 4.5,15.6 4.5,12.3 C4.5,9.6 6,8 7.2,6.6 C7.4,8.6 8.3,9.8 9.4,10.2 C8.8,7 9.2,4 10,1.5 Z'
$Glyphs.Guard = 'M10,1.6 L16.6,4.2 L16.6,9.4 C16.6,13.5 13.8,16.6 10,18.4 C6.2,16.6 3.4,13.5 3.4,9.4 L3.4,4.2 Z'

function Update-HotDangButton {
    $guard = [bool]$script:Guard
    $ui.IcoHotDang.Data = [System.Windows.Media.Geometry]::Parse($(if ($guard) { $Glyphs.Guard } else { $Glyphs.Flame }))
    $ui.HotDangBar.SetResourceReference([LiquidGlass.GlassSurface]::TintColorProperty, $(if ($guard) { 'GuardTintColor' } else { 'HotDangTintColor' }))
    if ($script:HotDangChecking) { $ui.TxtHotDang.Text = "Checking$Ellipsis" }
    elseif ($guard) {
        $closed = [int]$script:Guard.State.Closed
        $ui.TxtHotDang.Text = if ($closed -gt 0) { "Bodyguard On $Dot $closed" } else { 'Bodyguard On' }
        $ui.BtnHotDang.ToolTip = 'Bodyguard is closing anything that starts again. Click to turn it off.'
    } else {
        $ui.TxtHotDang.Text = 'Hot Dang'
        $ui.BtnHotDang.ToolTip = 'Hot Dang: close everything except open apps, apps you keep and what Windows needs. Then Bodyguard keeps it that way.'
    }
    $ui.HotDangBar.Interactive = -not ($script:Busy -or $script:HotDangChecking)
}

function Start-HotDang {
    if ($script:Guard) { Stop-Bodyguard; return }
    if ($script:Busy -or $script:Ending -or $script:Scanning -or $script:HotDangChecking) { return }
    $keep = Get-UserKeep
    if ($keep.Broken) {
        Show-Hud 'Hot Dang Is Off' 'targets.json can''t be read, so your kept apps aren''t known. Fix it with Ctrl+,' 'warning'
        return
    }
    # 1. See what Hot Dang would close right now, and ask
    $script:HotDangChecking = $true
    Update-HotDangButton
    $scanArgs = Get-EngineArgs $keep
    $scanArgs.HotDang = $true
    Invoke-Async $ScanWork $scanArgs {
        param($data)
        $script:HotDangChecking = $false
        Update-HotDangButton
        if (-not ($data -and $data.Items)) { Show-Hud "Hot Dang Didn't Run" 'The check failed. Press Rescan and try again.' 'warning'; return }
        $targets = @($data.Targets)
        $count = [int](($targets | Where-Object { $_.Kind -ne 'service' } | Measure-Object -Property Count -Sum).Sum) + @($targets | Where-Object { $_.Kind -eq 'service' }).Count
        $adminOnly = @($data.Items | Where-Object { $_.Closable -and $_.NeedsAdmin }).Count
        $hd = @($targets | Where-Object { $_.Category -eq 'hotdang' })
        $extra = [int](($hd | Where-Object { $_.Kind -ne 'service' } | Measure-Object -Property Count -Sum).Sum) + @($hd | Where-Object { $_.Kind -eq 'service' }).Count
        $text = "Hot Dang closes $count items now (about $(Format-Bytes ([double]$data.TargetBytes))), $extra of them parts that Purge normally leaves alone: " +
                "Windows extras (search, widgets, Xbox, phone sync, diagnostics, printing), driver and hardware helpers, audio enhancers and updaters.`r`n`r`n" +
                "It keeps: apps open on screen, apps you keep, and the Windows minimum (network and Wi-Fi, sound, display, keyboard and mouse, sign-in and security). " +
                "Security stays protected. VPN, remote access, virtual machines, databases and sync tools are kept by default.`r`n`r`n" +
                "Then Bodyguard keeps watching and closes anything that starts again, until you click the button again or close this window. " +
                "Some Windows features stay off while it is on; they come back when you turn it off or restart."
        if ($adminOnly -gt 0) { $text += "`r`n`r`n$adminOnly system items need administrator and will be left running." }
        if ($SimulateOnly) { $text += "`r`n`r`nSimulation: nothing will really be closed." }
        $answer = Show-Question $text 'Hot Dang?' 'OKCancel'
        if ($answer -ne 'OK') { return }
        Invoke-HotDangPurge $targets
    }
}

# 2. Close everything Hot Dang lists (the engine checks every item again first), then start Bodyguard
function Invoke-HotDangPurge($targets) {
    $keep = Get-UserKeep
    if ($keep.Broken) { Show-Hud 'Hot Dang Is Off' 'targets.json can''t be read. Fix it with Ctrl+,' 'warning'; return }
    $script:HotDangOn = $true
    $script:Busy = $true
    Update-PurgeButton
    Update-HotDangButton
    Invoke-Async $PurgeWork ((Get-EngineArgs $keep) + @{ Listed = $targets; WhatIf = [bool]$SimulateOnly }) {
        param($result)
        $script:Busy = $false
        $closed = if ($result) { [int]$result.Closed } else { 0 }
        $failed = if ($result) { [int]$result.Failed } else { 0 }
        $freed = Format-Bytes $(if ($result) { [double]$result.Bytes } else { 0 })
        $script:HotDangStoppedAuto = @(if ($result) { $result.StoppedAuto })
        $script:HotDangStoppedServices = @(if ($result) { $result.StoppedServices })
        if (-not $result) {
            $script:HotDangOn = $false
            Show-Hud "Hot Dang Didn't Finish" 'Bodyguard was not started. Rescan before trying again.' 'warning'
            Update-PurgeButton; Update-HotDangButton; Start-Scan; return
        }
        elseif ($SimulateOnly) { Show-Hud "Hot Dang Would Free About $freed" "$closed items $Dot simulation $Dot Bodyguard on" 'info' }
        elseif ($failed -gt 0) { Show-Hud "Hot Dang Freed $freed" "Closed $closed $Dot $failed refused $Dot Bodyguard on" 'warning' }
        else { Show-Hud "Hot Dang Freed $freed" "Closed $closed items $Dot Bodyguard on" 'success' }
        Start-Bodyguard
        Update-PurgeButton
        Invoke-Later 600 { Start-Scan }
    }
}

function Start-Bodyguard {
    if ($script:Guard) { return }
    $state = [hashtable]::Synchronized(@{
        Run = $true; Closed = 0; Bytes = [long]0; Passes = 0; LastError = $null; ErrorSeq = 0; LogTotal = 0
        Log = [System.Collections.ArrayList]::Synchronized([System.Collections.ArrayList]::new())
        GiveUp = [System.Collections.ArrayList]::Synchronized([System.Collections.ArrayList]::new())
        StoppedAuto = [System.Collections.ArrayList]::Synchronized([System.Collections.ArrayList]::new())
    })
    $ps = [powershell]::Create()
    [void]$ps.AddScript($BodyguardWork.ToString())
    [void]$ps.AddParameters(@{ EnginePath = $EnginePath; State = $state; ConfigFile = $configFile; IsAdmin = [bool]$isAdmin; WhatIf = [bool]$SimulateOnly
                               StoppedByHotDang = @($script:HotDangStoppedServices) })
    $script:Guard = @{ State = $state; PS = $ps; Handle = $ps.BeginInvoke(); SeenTotal = 0; SeenErrors = 0; LastClosed = 0 }
    $script:HotDangOn = $true
    $script:GuardTimer.Start()
    Update-HotDangButton
}

function Stop-Bodyguard([bool]$Quiet = $false) {
    $g = $script:Guard
    if (-not $g) { return }
    $g.State.Run = $false
    $script:GuardTimer.Stop()
    $script:Guard = $null
    $script:HotDangOn = $false
    # The loop notices within a quarter of a second; it is disposed once it has finished its pass
    $wait = [System.Windows.Threading.DispatcherTimer]::new()
    $wait.Interval = [TimeSpan]::FromMilliseconds(250)
    # Services set to start automatically that Hot Dang or Bodyguard stopped are started again, once the pass it is
    # in has ended (so a service it stops in that last pass is included)
    $restart = @(@($script:HotDangStoppedAuto) + @($g.State.StoppedAuto.ToArray()) | Where-Object { $_ } | Select-Object -Unique)
    $wait.Tag = @{ G = $g; Early = @($script:HotDangStoppedAuto) }
    $script:HotDangStoppedAuto = @(); $script:HotDangStoppedServices = @()
    $wait.Add_Tick({ param($s, $e)
        $g = $s.Tag.G
        if (-not $g.Handle.IsCompleted) { return }
        $s.Stop()
        try { $g.PS.EndInvoke($g.Handle) } catch {}; try { $g.PS.Dispose() } catch {}
        $names = @(@($s.Tag.Early) + @($g.State.StoppedAuto.ToArray()) | Where-Object { $_ } | Select-Object -Unique)
        if ($names.Count -gt 0 -and -not $SimulateOnly) { Invoke-Async $RestartWork @{ Names = $names } { param($n) if ($n -gt 0) { Invoke-Later 400 { Start-Scan } } } }
    })
    $wait.Start()
    if (-not $Quiet) {
        $n = [int]$g.State.Closed
        $verb = if ($SimulateOnly) { 'Would have closed' } else { 'Closed' }
        $back = if ($restart.Count -gt 0) { "Starting $($restart.Count) Windows services again; the rest come back when needed." } else { 'Windows starts its parts again when they are needed.' }
        Show-Hud 'Bodyguard Off' "$verb $n items while it was on. $back" 'info'
        Update-HotDangButton
        Start-Scan
    }
}

# Shows what Bodyguard does, and refreshes the list after it closes something
$script:GuardTimer = [System.Windows.Threading.DispatcherTimer]::new()
$script:GuardTimer.Interval = [TimeSpan]::FromMilliseconds(1000)
$script:GuardTimer.Add_Tick({
    $g = $script:Guard
    if (-not $g) { $script:GuardTimer.Stop(); return }
    if ($g.Handle.IsCompleted) {
        # The loop ended on its own (an error it could not recover from): say so
        $msg = $null
        try { [void]$g.PS.EndInvoke($g.Handle) } catch { $msg = $_.Exception.Message }
        Stop-Bodyguard $true
        Show-Hud 'Bodyguard Stopped' $(if ($msg) { $msg } elseif ($g.State.LastError) { $g.State.LastError } else { 'It stopped unexpectedly. Press Hot Dang to start again.' }) 'warning'
        Update-HotDangButton
        return
    }
    Update-HotDangButton
    # New log lines since the last tick (counted by a total that only goes up, so it keeps working past 200 lines)
    $total = [int]$g.State.LogTotal
    $log = @($g.State.Log.ToArray())
    $newCount = [Math]::Min($total - $g.SeenTotal, $log.Count)
    $fresh = if ($newCount -gt 0) { @($log | Select-Object -Last $newCount) } else { @() }
    $g.SeenTotal = $total
    $closedLine = @($fresh | Where-Object { $_ -match '  (Closed|Would close) ' } | Select-Object -Last 1)
    $giveLine = @($fresh | Where-Object { $_ -match 'left alone' } | Select-Object -Last 1)
    $errSeq = [int]$g.State.ErrorSeq
    if ($giveLine) { Show-Hud 'Bodyguard Left Something Alone' (($giveLine[0] -split '  ', 2)[1]) 'info' }
    elseif ($closedLine) { Show-Hud 'Bodyguard' (($closedLine[0] -split '  ', 2)[1]) 'success' }
    elseif ($errSeq -ne $g.SeenErrors -and $g.State.LastError) {
        $title = if ($g.State.LastError -like 'targets.json*') { 'Bodyguard Is Paused' } else { 'Bodyguard Hit a Problem' }
        Show-Hud $title $g.State.LastError 'warning'
    }
    $g.SeenErrors = $errSeq
    # Refresh the list after it closes something (at most every 5 seconds)
    if ([int]$g.State.Closed -ne $g.LastClosed -and -not $script:Busy -and ([DateTime]::UtcNow - $script:LastGuardScan).TotalSeconds -ge 5) {
        $g.LastClosed = [int]$g.State.Closed
        $script:LastGuardScan = [DateTime]::UtcNow
        Start-Scan
    }
})
$script:LastGuardScan = [DateTime]::MinValue

function Open-Config {
    if (Test-Path $configFile) {
        Start-Process "$env:SystemRoot\System32\notepad.exe" -ArgumentList "`"$configFile`""
    }
}

function Close-Animated {
    if ($script:Closing) { return }
    $script:Closing = $true
    Fade $ui.Root 0 120
    Invoke-Later 130 { $window.Close() }
}

# ---------------------------------------------------------------------------------------------------------------
# Wiring
# ---------------------------------------------------------------------------------------------------------------
$ui.TitleBar.Add_MouseLeftButtonDown({
    param($s, $e)
    if ($e.ClickCount -eq 2) { Switch-Zoom }
    elseif ($e.ClickCount -eq 1 -and -not $script:Zoomed) { try { $window.DragMove() } catch {} }
})
$ui.BtnZoom.Add_Click({ Switch-Zoom })
$ui.ActionBar.Add_SizeChanged({ if ($script:Zoomed) { Update-ActionBarPlace } })
$ui.BtnClose.Add_Click({ Close-Animated })
$ui.BtnMinimize.Add_Click({ $window.WindowState = [System.Windows.WindowState]::Minimized })
$ui.Traffic.Add_MouseEnter({ Fade $ui.GlyphClose 1 100; Fade $ui.GlyphMin 1 100; Fade $ui.GlyphZoom 1 100 })
$ui.Traffic.Add_MouseLeave({ Fade $ui.GlyphClose 0 160; Fade $ui.GlyphMin 0 160; Fade $ui.GlyphZoom 0 160 })
$ui.BtnRescan.Add_Click({ Start-Scan })
$ui.BtnConfig.Add_Click({ Open-Config })
$ui.BtnPurge.Add_Click({ Start-Purge })
$ui.BtnHotDang.Add_Click({ Start-HotDang })
$ui.TabBackground.Add_Click({ Select-Tab 'Background' })
$ui.TabProtected.Add_Click({ Select-Tab 'Protected' })
$ui.TabRunning.Add_Click({ Select-Tab 'Running' })
$ui.SegTrack.Add_SizeChanged({ Update-ThumbGeometry })

$window.Add_Activated({ Update-WindowActiveState })
$window.Add_Deactivated({ Update-WindowActiveState })


$window.Add_PreviewKeyDown({
    param($s, $e)
    $ctrl = ([System.Windows.Input.Keyboard]::Modifiers -band [System.Windows.Input.ModifierKeys]::Control) -ne 0
    if ($e.Key -eq 'F5' -or ($ctrl -and $e.Key -eq 'R')) { Start-Scan; $e.Handled = $true }
    elseif ($ctrl -and $e.Key -eq 'F') { Select-Tab 'Running'; [void]$ui.TaskSearch.Focus(); $ui.TaskSearch.SelectAll(); $e.Handled = $true }
    elseif ($e.Key -eq 'F11') { Switch-Zoom; $e.Handled = $true }
    elseif ($e.Key -eq 'Escape' -and (Test-TabShown 'Running') -and $ui.TaskSearch.Text) { $ui.TaskSearch.Clear(); $e.Handled = $true }
    elseif ($e.Key -eq 'Escape' -and $script:Zoomed) { Switch-Zoom; $e.Handled = $true }
    elseif ($e.Key -eq 'Escape' -or ($ctrl -and $e.Key -eq 'W')) { Close-Animated; $e.Handled = $true }
    elseif ($ctrl -and $e.Key -eq 'D1') { Select-Tab 'Background'; $e.Handled = $true }
    elseif ($ctrl -and $e.Key -eq 'D2') { Select-Tab 'Protected'; $e.Handled = $true }
    elseif ($ctrl -and $e.Key -eq 'D3') { Select-Tab 'Running'; $e.Handled = $true }
    elseif ($ctrl -and $e.Key -eq 'OemComma') { Open-Config; $e.Handled = $true }
})

$window.Add_SourceInitialized({
    $hwnd = [System.Windows.Interop.WindowInteropHelper]::new($window).Handle
    # Clear glass with a light live blur of whatever is behind; Windows 11 rounds and clips it
    [LiquidGlass.Native]::RoundDwmCorners($hwnd)
    [void][LiquidGlass.Native]::EnableBlurBehind($hwnd)
    $script:Watcher = [LiquidGlass.SystemWatcher]::new($window)
    $script:Watcher.add_Changed({
        param($kind)
        if ($kind -eq 'theme' -and $ThemeOption -eq 'Auto') {
            $name = Resolve-ThemeName
            if ($name -ne $script:ThemeName) { Set-Theme $name }
        }
    })
})

# Materialize: the glass pane appears and its content fades in
$ui.Root.Opacity = 0
$window.Add_ContentRendered({
    Fade $ui.Root 1 220
    [LiquidGlass.GlassSurface]::TrackAll(600)
    # Memory in use follows Task Manager from the first frame, before the first scan is back
    try { Update-Memory } catch {}
    $script:MemTimer.Start()
})

$window.Add_Closed({
    $script:MemTimer.Stop()
    $script:SearchTimer.Stop()
    $script:IconTimer.Stop()
    # Bodyguard only runs while this window is open: let it finish the pass it is in (a few seconds at most)
    if ($script:Guard) {
        $g = $script:Guard
        $g.State.Run = $false
        try { [void]$g.Handle.AsyncWaitHandle.WaitOne(8000) } catch {}
        # Start again the Windows services Hot Dang and Bodyguard stopped (closing the window turns Bodyguard off)
        $names = @(@($script:HotDangStoppedAuto) + @($g.State.StoppedAuto.ToArray()) | Where-Object { $_ } | Select-Object -Unique)
        if ($names.Count -gt 0 -and -not $SimulateOnly) { try { [void](& $RestartWork $names) } catch {} }
    }
    try { $script:Pool.Close() } catch {}
    # Troubleshooting: set PROCESSPURGE_DEBUGLOG to a file path to capture any script errors raised by the UI
    if ($env:PROCESSPURGE_DEBUGLOG) {
        try { $Error | ForEach-Object { "$_`r`n$($_.InvocationInfo.PositionMessage)`r`n" } | Out-File -FilePath $env:PROCESSPURGE_DEBUGLOG -Encoding utf8 } catch {}
    }
})

Update-PurgeButton
Update-HotDangButton
Select-Tab 'Background' $false

# Initial Scan & Show (the scan runs in the background while the window materializes)
Start-Scan
$window.ShowDialog() | Out-Null
