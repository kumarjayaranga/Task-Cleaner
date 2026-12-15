# Safe Background Task Killer - what may be closed, and why everything else is kept.
#
# Read by PurgeEngine.ps1 (dashboard and Quick Purge). Each rule matches a process by exact name, name prefix, path
# pattern or company pattern (regular expressions, case-insensitive). The FIRST matching rule wins, so specific rules
# come before broad ones. Level 'user' = only in your own session, 'system' = only outside it (services, session 0);
# no Level = both.
#
# Categories Purge may close: user-app, updater, vendor-utility, windows-extra. Every other category is kept.
# What no rule matches: in your session it is a background app (closable); outside your session it is kept
# ("not on the safe list"). Missing information never makes something closable.
#
# To keep one of your own apps, double-click it in the dashboard (or add it to targets.json) instead of editing here.

$script:ProcessRules = @(
    # ---- Never: the parts Windows itself is made of ------------------------------------------------------------
    @{ Category = 'windows-core'; Reason = 'Windows core: closing it can crash Windows'
       ExactNames = @('System', 'Idle', 'Registry', 'Memory Compression', 'Secure System', 'smss', 'csrss', 'wininit',
                      'services', 'lsass', 'LsaIso', 'winlogon', 'fontdrvhost', 'dwm', 'LogonUI', 'userinit', 'svchost',
                      'WmiPrvSE', 'unsecapp', 'WMIADAP', 'AggregatorHost', 'sppsvc', 'SppExtComObj', 'TrustedInstaller',
                      'TiWorker', 'MoUsoCoreWorker', 'usocoreworker', 'wuauclt', 'msiexec', 'dllhost', 'taskhostw',
                      'RuntimeBroker', 'sihost', 'CompPkgSrv', 'SecHealthUI', 'wermgr', 'WerFault', 'consent', 'Ngen',
                      'ngentask', 'mscorsvw', 'backgroundTaskHost', 'SystemSettingsBroker', 'smartscreen', 'MemCompression',
                      'Interrupts', 'BioIso', 'FsIso', 'NgcIso', 'wlms', 'dasHost', 'SecurityHealthHost',
                      'CredentialUIBroker', 'DismHost', 'SIHClient', 'WaaSMedicAgent', 'WerFaultSecure', 'sedlauncher',
                      'sedsvc', 'uhssvc') }
    @{ Category = 'windows-shell'; Reason = 'Windows desktop: taskbar, Start, search or lock screen'
       ExactNames = @('explorer', 'ShellHost', 'StartMenuExperienceHost', 'ShellExperienceHost', 'SearchHost',
                      'SearchApp', 'LockApp', 'DataExchangeHost', 'ApplicationFrameHost', 'TextInputHost',
                      'ScreenClippingHost', 'SnippingTool', 'SearchUI', 'Cortana', 'PeopleExperienceHost', 'FESearchHost',
                      'SearchProviderHost') }

    # ---- Security --------------------------------------------------------------------------------------------
    @{ Category = 'security'; Reason = 'Security: virus and threat protection'
       ExactNames = @('MsMpEng', 'NisSrv', 'MpDefenderCoreService', 'SecurityHealthService', 'SecurityHealthSystray',
                      'SgrmBroker', 'DefenderSessionHelper', 'DefenderAiPlatformHost', 'MpCmdRun', 'MsSense',
                      'SenseCncProxy', 'SenseIR', 'SenseNdr', 'SenseTVM', 'MBAMService', 'mbamtray', 'ekrn', 'egui',
                      'avp', 'avpui', 'bdagent', 'vsserv', 'bdservicehost', 'AvastSvc', 'AvastUI', 'AVGSvc', 'AVGUI',
                      'NortonSecurity', 'mcshield', 'mfemms', 'ModuleCoreService', 'CSFalconService', 'SentinelAgent',
                      'MpSigStub', 'MpDlpService', 'SenseCE', 'SenseSampleUploader', 'mfevtps', 'McUICnt', 'PEFService',
                      'NortonUI', 'SophosUI', 'SophosHealth', 'SAVService', 'PccNTMon', 'Ntrtscan', 'coreServiceShell',
                      'WRSA', 'fshoster32', 'fshoster64', 'CSFalconContainer', 'SentinelServiceHost', 'SentinelUI',
                      'CylanceSvc', 'ccSvcHst', 'Smc', 'avguard', 'Avira.ServiceHost', 'cmdagent', 'cistray', 'a2service',
                      'PSANHost', 'AVKService', '360Tray', 'ZhuDongFangYu', 'HipsDaemon', 'HipsTray', 'QQPCRTP',
                      'QQPCTray', 'xagt', 'HuntressAgent', 'elastic-endpoint', 'ir_agent', 'anti_ransomware_service')
       Companies = @('Malwarebytes', 'ESET', 'Kaspersky', 'Bitdefender', 'Avast', '^AVG ', 'NortonLifeLock', 'Gen Digital',
                     'McAfee', 'Sophos', 'Trend Micro', 'CrowdStrike', 'SentinelOne', 'Sentinel Labs', 'Webroot', 'F-Secure',
                     'Avira', 'Panda Security', 'WatchGuard', 'G DATA', 'Emsisoft', 'Comodo', 'Xcitium', 'K7 Computing',
                     'Quick Heal', 'Qihoo', 'Huorong', 'Cylance', 'BlackBerry', 'Carbon Black', 'Elastic', 'Rapid7',
                     'Tanium', 'Qualys', 'Trellix', 'FireEye', 'Cybereason', 'Huntress', 'ThreatLocker',
                     'Absolute Software', 'Netskope', 'Forcepoint', 'BeyondTrust', 'CyberArk', 'Heimdal',
                     'Safer-Networking', 'Zemana') }
    @{ Category = 'security'; Reason = 'Device management or parental control: your organisation or family set it up'
       ExactNames = @('Microsoft.Management.Services.IntuneWindowsAgent', 'omadmclient', 'DeviceEnroller', 'CcmExec',
                      'IntuneManagementExtension', 'WpcMon', 'WpcTok')
       Companies = @('Qustodio', 'Net Nanny', 'Kaspersky Safe Kids') }

    # ---- Audio -----------------------------------------------------------------------------------------------
    @{ Category = 'audio'; Reason = 'Audio: sound would stop or change'
       ExactNames = @('audiodg', 'AudioCaptureService', 'RtkAudUService64', 'RtkAudUService', 'RAVBg64', 'RAVCpl64',
                      'DAX3API', 'DAX2API', 'DolbyDAX2API', 'NahimicSvc64', 'NahimicSvc32', 'Nahimic3', 'WavesSvc64',
                      'WavesSysSvc64', 'MaxxAudioPro', 'SECOMN64', 'IntelAudioService', 'AMDRSServ_Audio', 'VoiceMeeter',
                      'voicemeeter', 'voicemeeterpro', 'voicemeeter8', 'voicemeeter8x64', 'audiorelay', 'SteelSeriesSonar',
                      'SS3Svc64', 'SS3Svc32', 'DTSAPO3Service', 'DTSAPO4Service', 'FMAPOService', 'CxAudioSvc', 'CxUtilSvc',
                      'CxMonSvc', 'SmartAudio3', 'CxAudMsg64', 'RtkNGUI64', 'RtHDVBg', 'RtHDVCpl', 'DolbyDAX2TrayIcon',
                      'AMDNoiseSuppression', 'NVIDIA Broadcast', 'NvBroadcast.Container', 'VoicemodDesktop', 'Voicemod',
                      'WaveLink', 'WaveLinkSE', 'krisp', 'FxSound', 'Boom3D', 'GoXLR App', 'UA Mixer Engine',
                      'SteelSeriesGG', 'SteelSeriesEngine', 'EarTrumpet', 'SoundSwitch', 'Equalizer APO')
       Prefixes = @('Nahimic', 'RtkAud', 'Waves')
       PathPatterns = @('\\NVIDIA Broadcast\\', '\\NvBroadcast\.Container\\', '\\Voicemod', '\\Elgato\\Wave', '\\Krisp\\',
                        '\\FxSound', '\\EqualizerAPO\\')
       Companies = @('Dolby', 'Waves Audio', 'A-Volute', 'Nahimic', 'Conexant', 'Cirrus Logic', 'VB-Audio', 'Voicemod',
                     'Krisp', 'Focusrite', 'Universal Audio', 'Steinberg', 'Music Tribe', 'Fortemedia', '^DTS', 'FxSound') }

    # ---- Input: keyboard, mouse, touch, pen, controllers, accessibility --------------------------------------
    @{ Category = 'input'; Reason = 'Input: keyboard, mouse, touch, pen or controller'
       ExactNames = @('ctfmon', 'TabTip', 'osk', 'Narrator', 'Magnify', 'AtBroker', 'wisptis', 'PenService',
                      'GameInputRedistService', 'GameInputSvc', 'GameInputRawInputProxy', 'XboxService',
                      'XboxGameBarWidgets', 'ETDCtrl', 'ETDService', 'SynTPEnh', 'SynTPHelper', 'Wacom_Tablet',
                      'WTabletServicePro', 'WTabletServiceCon', 'PowerToys.KeyboardManagerEngine', 'AutoHotkey',
                      'AutoHotkey64', 'AutoHotkeyU64', 'OSDwindow', 'HidMonitorSvc', 'logioptionsplus_agent',
                      'LogiOptionsMgr', 'lghub_agent', 'lghub_updater', 'DS4Windows', 'ViGEmBus', 'x360ce',
                      # accessibility: closing it can strand someone who relies on it
                      'Utilman', 'VoiceAccess', 'LiveCaptions', 'sapisvr', 'SpeechRuntime', 'nvda', 'nvda_slave', 'nvda_dmp',
                      'jfw', 'ZoomText', 'natspeak',
                      # remappers, macro and controller tools
                      'AutoHotkey32', 'AutoHotkeyU32', 'AutoHotkeyUX', 'kanata', 'kmonad', 'XMouseButtonControl',
                      'reWASDEngine', 'reWASDTray', 'DSX', 'JoyToKey', 'AntiMicroX', 'StreamDeck', 'LoupedeckConfig',
                      'TourBox Console', 'LogiOptions', 'SetPoint', 'KHALMNPR',
                      # input methods for other languages
                      'WeaselServer', 'GoogleIMEJaConverter', 'GoogleIMEJaRenderer', 'GoogleIMEJaBroker', 'keyman', 'kmshell',
                      'ChsIME', 'ChtIME',
                      # touchpad, pen and 3D mouse helpers
                      'Apoint', 'ApntEx', 'ETDTouch', 'ETDGesture', 'ETDCtrlHelper', 'ETDAniConf', 'AsusPTPService',
                      'AsusNumPadService', 'Wacom_TabletUser', 'Wacom_TouchUser', 'WacomHost', 'Pen_Tablet', 'Pen_TabletUser',
                      'PenTablet', 'PentabletService', 'TabletDriverCore', 'TabletDriverService', '3DxService', '3DxNLServer',
                      # laptop Fn keys and on-screen display
                      'HControlUser', 'hcontrol', 'ATKOSD2', 'AsusOSD', 'AsHidSrv', 'TPHKLOAD', 'TPHKSVC', 'shtctky',
                      'TpKmapAp', 'FnHotkeyUtility', 'FnHotkeyCapsLKNumLK', 'LenovoFnAndFunctionKeys', 'HotKeyServiceUWP',
                      'HPHotkeyMonitor', 'hpqwmiex', 'TCrdMain')
       Prefixes = @('PowerToys', 'OpenTabletDriver')
       PathPatterns = @('\\PowerToys\\', '\\Keyman\\', '\\Rime\\', '\\SogouInput\\', '\\Google Japanese Input\\',
                        '\\System Control Manager\\')
       Companies = @('ELAN Microelectronic', 'Synaptics', 'Wacom', 'Logitech', 'NV Access', 'Huion', 'XP-?PEN', 'Hanvon',
                     '3Dconnexion', '^Alps', 'AutoHotkey', 'Tobii', 'Freedom Scientific') }

    # ---- Drivers and hardware --------------------------------------------------------------------------------
    @{ Category = 'driver-hardware'; Reason = 'Driver or hardware control: display, power, Bluetooth or USB'
       ExactNames = @('WUDFHost', 'WUDFCompanionHost', 'spoolsv', 'nvcontainer', 'NVDisplay.Container', 'nvsphelper64',
                      'NVIDIA Share', 'atieclxx', 'atiesrxx', 'amdfendrsr', 'amdpmfservice', 'amdpmfserviceuser',
                      'AmdPpkgSvc', 'amdacphpdsvc', 'AMDRSServ', 'RadeonSoftware', 'igfxCUIService', 'igfxEM',
                      'igfxHK', 'igfxTray', 'IntelCpHDCPSvc', 'IntelCpHeciSvc', 'esif_uf', 'jhi_service', 'LMS',
                      'RstMwService', 'IAStorDataMgrSvc', 'RtkBtManServ', 'ibtsiva', 'BTHSAmpPalService',
                      'Gbt.GpuPowerGear.Proxy', 'Gbt.GpuPowerGear.Service', 'GCC', 'GprocSrvc', 'GimateServiceHelper',
                      'GiMATEService', 'AIVisualPIPESvr', 'cncmd', 'Lenovo.Modern.ImController',
                      'LenovoVantageService', 'AsusOptimization', 'ArmouryCrateControlInterface', 'atkexComSvc',
                      'DellSupportAssistRemedationService', 'HPPrintScanDoctorService', 'TbtP2pShortcutService',
                      'ThunderboltService', 'DptfPolicyLpmService', 'SurfaceService',
                      # laptop and desktop control suites: fans, power, lighting, battery
                      'ArmouryCrate.Service', 'ArmourySocketServer', 'ArmouryCrate.UserSessionHelper', 'ASUSSystemAnalysis',
                      'AsusFanControlService', 'AsusCertService', 'LightingService', 'ImControllerService', 'LITSSVC',
                      'LenovoUtilityService', 'LegionZone', 'LenovoLegionToolkit', 'ibmpmsvc', 'OmenCommandCenterBackground',
                      'OmenCap', 'HPOmenCap', 'HPSysInfoCap', 'HPAudioSwitch', 'LANWlanWwanSwitchingServiceUWP',
                      'Dell.TechHub', 'DellOptimizer', 'AWCCService', 'DellClientManagementService', 'MSI.CentralServer',
                      'MSI_Center_Service', 'MSI.TerminalServer', 'MSIService', 'LEDKeeper2', 'QASvc', 'QAAgent',
                      'QAAdminAgent', 'ACCSvc', 'PSSvc', 'PSAdminAgent', 'NitroSense', 'PredatorSense', 'SurfaceDTX',
                      'SurfaceIntegrationService', 'SamsungSystemSupportService', 'GHelper',
                      # fan, clock and cooling tools
                      'FanControl', 'MSIAfterburner', 'RTSS', 'RTSSHooksLoader64', 'PrecisionX_x64', 'GPUTweakII',
                      'GPUTweakIII', 'ThrottleStop', 'XtuService', 'NZXT CAM', 'iCUE', 'iCUEDevicePluginHost',
                      'Corsair.Service', 'CorsairDeviceControlService', 'CorsairLLAService', 'CueLLAccessService',
                      'CorsairCpuIdService', 'Argus Monitor', 'SpeedFan', 'LibreHardwareMonitor', 'OpenHardwareMonitor',
                      'HWiNFO64', 'HWiNFO32',
                      # Intel and GPU helpers, docks and extra screens
                      'ipf_uf', 'ipfsvc', 'ipfhelper', 'IAStorIcon', 'iaStorAfsService', 'iaStorAfsNative', 'tbtsvc', 'IGCC',
                      'IGCCTray', 'OneApp.IGCC.WinService', 'ArcControlAssist', 'AMDRSSrcExt', 'amdow', 'NVIDIA Overlay',
                      'NvBackend', 'nvtray', 'nvsvc', 'nvxdsync', 'NVIDIA app', 'DisplayLinkManager', 'DisplayLinkUserAgent',
                      'DisplayLinkTrayApp', 'spacedeskService', 'spacedeskConsole', 'duet',
                      # Bluetooth stacks, disk cache and RAID
                      'BtwRSupportService', 'btwdins', 'BTStackServer', 'BTTray', 'TosBtSrv', 'Ath_CoexAgent', 'AthBtTray',
                      'BtvStack', 'QcomWlanSrv', 'PrimoCache')
       Prefixes = @('Lenovo.Modern.ImController')
       PathPatterns = @('\\DriverStore\\FileRepository\\', '\\System32\\drivers\\', '\\GIGABYTE\\Control Center\\',
                        '\\ARMOURY CRATE', '\\DisplayLink')
       Companies = @('Corsair', 'SteelSeries', 'NZXT', 'EVGA', 'DisplayLink', 'Romex Software') }

    # ---- Network and VPN ---------------------------------------------------------------------------------------
    @{ Category = 'network'; Reason = 'Network or VPN: your connection could drop'
       ExactNames = @('openvpn', 'openvpnserv', 'openvpn-gui', 'wireguard', 'tailscaled', 'tailscale-ipn', 'warp-svc',
                      'Cloudflare WARP', 'nordvpn-service', 'NordVPN', 'expressvpnd', 'ExpressVPN', 'ProtonVPNService',
                      'ProtonVPN', 'zerotier-one_x64', 'KillerNetworkService', 'RivetNetworks', 'NetworkUXBroker',
                      'ProtonVPN.WireGuardService', 'Surfshark.Service', 'pia-service', 'pia-client', 'mullvad-daemon',
                      'WindscribeService', 'CyberGhost8Service', 'vpnagent', 'vpnui', 'csc_ui', 'acumbrellaagent', 'PanGPS',
                      'PanGPA', 'FortiClient', 'FortiTray', 'FortiSSLVPNdaemon', 'PulseSecureService', 'ZSATunnel', 'ZSATray',
                      'ZSAService', 'stAgentSvc', 'hamachi-2', 'Hamachi2Svc', 'RvControlSvc', 'vpnclient', 'openconnect',
                      'openconnect-gui', 'ssh', 'plink', 'autossh', 'wlanext',
                      # proxies, DNS filters and firewalls: your internet may go through them
                      'clash', 'clash-verge', 'verge-mihomo', 'mihomo', 'v2rayN', 'v2ray', 'xray', 'sing-box', 'nekoray',
                      'nekobox', 'ss-local', 'privoxy', 'psiphon3', 'Outline', 'OutlineService', 'tor', 'Adguard',
                      'AdguardSvc', 'NextDNSService', 'dnscrypt-proxy', 'AcrylicDNSProxySvc', 'YogaDNS', 'simplewall',
                      'TinyWall', 'wfc', 'wfcs', 'portmaster-core', 'portmaster-start', 'GlassWire', 'GWCtlSrv', 'NLSvc',
                      'xTendSoftAPService', 'SmartByteNetworkService')
       Companies = @('Rivet Networks', 'Tailscale', 'WireGuard', 'OpenVPN', 'Nord Security', 'Proton AG', 'Cloudflare',
                     'Fortinet', 'Palo Alto Networks', 'Cisco', 'Ivanti', 'Pulse Secure', 'SonicWall', 'Check Point',
                     'Zscaler', 'Private Internet Access', 'Mullvad', 'Windscribe', 'Surfshark', 'ExpressVPN', 'Kape',
                     'TunnelBear', 'AdGuard', 'GlassWire', 'Safing', 'LogMeIn Hamachi') }

    # ---- Remote access: someone (or you) may be connected right now ------------------------------------------
    @{ Category = 'remote-access'; Reason = 'Remote access: a remote session could be cut off'
       ExactNames = @('RustDesk', 'rustdesk', 'AnyDesk', 'TeamViewer', 'TeamViewer_Service', 'tv_w32', 'tv_x64',
                      'parsecd', 'pservice', 'sunshine', 'remoting_host', 'remoting_desktop', 'rdpclip', 'msrdc',
                      'RDCMan', 'Splashtop', 'SRService', 'SRManager', 'ScreenConnect.ClientService', 'vncserver',
                      'winvnc', 'tvnserver', 'uvnc_service', 'MeshAgent', 'chrome_remote_desktop_host', 'kdeconnectd',
                      'kdeconnect-indicator', 'kdeconnect-app', 'kdeconnect-sms', 'kdeconnect-handler', 'sshd', 'nxnode',
                      'nxserver', 'nxplayer', 'nxservice', 'nxservice64', 'SRAgent', 'SRFeature', 'LogMeIn', 'LMIGuardianSvc',
                      'LogMeInSystray', 'ScreenConnect.WindowsClient', 'bomgar-scc', 'DWRCS', 'UltraViewer_Service',
                      'UltraViewer_Desktop', 'TeamViewer_Desktop', 'SunshineService', 'AirDroid', 'AsusLinkNear',
                      'AsusLinkRemote', 'QuickAssist',
                      # one keyboard and mouse shared between PCs
                      'barrier', 'barriers', 'barrierc', 'synergy', 'synergy-core', 'synergys', 'synergyc', 'input-leap',
                      'input-leaps', 'input-leapc', 'deskflow', 'deskflow-server', 'deskflow-client', 'MouseWithoutBorders',
                      'MouseWithoutBordersHelper',
                      # tunnels others use to reach this PC
                      'cloudflared', 'ngrok', 'frpc', 'frps', 'zrok', 'playit', 'localtonet')
       PathPatterns = @('\\KDE Connect\\')
       Companies = @('TeamViewer', 'AnyDesk', 'Splashtop', 'Parsec', 'RealVNC', 'ConnectWise', 'Purslane', 'NoMachine',
                     'LogMeIn', 'GoTo ', 'GlavSoft', 'SolarWinds', 'Symless') }

    # Desktop clients use the same window, owner and activity checks as other tray apps.
    # Claude Code can also be called claude.exe. Match desktop install paths before CLI rules.
    @{ Category = 'user-app'; Level = 'user'; Reason = 'Desktop app running in the background'
       ExactNames = @('ChatGPT')
       PathPatterns = @('\\WindowsApps\\Claude_[^\\]+\\(?:app\\)?claude\.exe$',
                        '\\(?:Programs\\)?Claude\\(?:app-[^\\]+\\)?claude\.exe$') }

    # ---- Work in progress: AI agents, VMs, dev tools, file sync, installers ----------------------------------
    @{ Category = 'live-work'; Reason = 'Work in progress: an AI agent, VM, dev tool, sync or install may be running'
       ExactNames = @('claude', 'cowork-svc', 'codex-code-mode-host', 'codex-computer-use-swift', 'chrome-native-host', 'codex', 'codex-windows-sandbox-service', 'node',
                      'python', 'pythonw', 'py', 'git', 'git-remote-https', 'bash', 'sh', 'wsl', 'wslhost',
                      'wslservice', 'wslrelay', 'vmcompute', 'vmmem', 'vmmemWSL', 'vmwp', 'vmms', 'docker',
                      'dockerd', 'com.docker.backend', 'com.docker.build', 'Docker Desktop', 'VBoxSVC', 'VBoxHeadless',
                      'VirtualBoxVM', 'vmware-vmx', 'vmware-authd', 'qemu-system-x86_64', 'java', 'javaw', 'dotnet',
                      'MSBuild', 'VBCSCompiler', 'cargo', 'rustc', 'go', 'gopls', 'deno', 'bun', 'ollama',
                      'ollama app', 'LM Studio', 'Code', 'Cursor', 'Windsurf', 'Antigravity IDE', 'Antigravity',
                      'language_server_windows_x64', 'OpenConsole', 'WindowsTerminal', 'wt', 'powershell', 'pwsh',
                      'cmd', 'conhost', 'OneDrive', 'OneDrive.Sync.Service', 'FileCoAuth', 'Dropbox', 'GoogleDriveFS',
                      'MEGAsync', 'iCloudDrive', 'iCloudServices', 'Nextcloud', 'Syncthing', 'syncthing', 'rclone',
                      'setup', 'Setup', 'unins000', 'TrustedInstallerWorker', 'Macrium', 'ReflectService',
                      'veeam.endpoint.service', 'obs64', 'obs-ffmpeg-mux', 'ffmpeg', 'HandBrake', 'qbittorrent',
                      'steamservice', 'steamwebhelper', 'EpicGamesLauncher', 'Battle.net', 'mintty',
                      # VMs, containers and emulators
                      'vmware-tray', 'vmware-hostd', 'vmnat', 'vmnetdhcp', 'vmware-usbarbitrator64', 'VBoxSDS', 'VBoxNetDHCP',
                      'VBoxNetNAT', 'qemu-system-aarch64', 'emulator', 'HD-Player', 'HD-Agent', 'BstkSVC', 'dnplayer',
                      'Ld9BoxHeadless', 'NoxVMHandle', 'MEmuHeadless', 'WsaClient', 'WsaService', 'WindowsSandbox',
                      'WindowsSandboxClient', 'multipassd', 'vpnkit', 'gvproxy', 'win-sshproxy', 'podman',
                      # databases and servers
                      'sqlservr', 'mysqld', 'mariadbd', 'postgres', 'pg_ctl', 'mongod', 'mongos', 'redis-server', 'memurai',
                      'httpd', 'nginx', 'php-cgi', 'Plex Media Server', 'PlexScriptHost', 'jellyfin', 'EmbyServer',
                      'bedrock_server', 'srcds',
                      # runtimes and dev tools that may be mid-task
                      'ruby', 'php', 'perl', 'Rscript', 'julia', 'ollama_llama_server', 'llama-server', 'jupyter', 'scp',
                      'sftp', 'rsync', 'gpg-agent', 'make', 'cmake', 'ninja', 'gradle', 'mvn', 'npm', 'yarn', 'pnpm',
                      # sync, backup and mounted drives
                      'Box', 'BoxUI', 'nextcloud', 'owncloud', 'seadrive', 'seafile-applet', 'pCloud', 'cloud-drive-ui',
                      'cloud-drive-daemon', 'SyncTrayzor', 'Resilio Sync', 'Insync', 'iCloudPhotos', 'bztray', 'bzbui',
                      'bzserv', 'bztransmit64', 'TrueImage', 'TrueImageMonitor', 'mms', 'ReflectUI', 'Veeam.EndPoint.Tray',
                      'Veeam.EndPoint.Service', 'ABService', 'ABCore', 'Duplicati.GUI.TrayIcon', 'Duplicati.WindowsService',
                      'KopiaUI', 'RealTimeSync', 'SyncBackPro', 'SyncBackFree', 'UrBackupClientBackend', 'Cryptomator',
                      'VeraCrypt', 'RaiDrive', 'Mountain Duck', 'ExpanDrive', 'FileSyncHelper', 'Microsoft.SharePoint',
                      'Tresorit', 'Proton Drive',
                      # keep-awake and time tracking
                      'caffeine', 'caffeine64', 'DontSleep', 'MouseJiggle', 'Hubstaff', 'TimeDoctor', 'DeskTime',
                      'RescueTime', 'Clockify', 'Toggl Track',
                      # VR and virtual cameras
                      'vrserver', 'vrmonitor', 'vrcompositor', 'OVRServer_x64', 'OVRServiceLauncher',
                      'VirtualDesktop.Streamer', 'VirtualDesktop.Service', 'PiService', 'ManyCam', 'Camo', 'IriunWebcam',
                      'DroidCamApp', 'Elgato Camera Hub', 'Camera Hub',
                      # game launchers (a game may be running) and installers
                      'steam', 'upc', 'UbisoftConnect', 'EADesktop', 'EABackgroundService', 'RiotClientServices',
                      'GalaxyClient', 'winget', 'AppInstallerCLI', 'WindowsPackageManagerServer', 'Update', 'Squirrel',
                      'ISBEW64', 'IDriver', 'RadeonInstaller')
       Prefixes = @('unins0', 'vmware-')
       PathPatterns = @('\\WindowsApps\\OpenAI\.Codex_[^\\]+\\app\\resources\\',
                        '\\usr\\bin\\', '\\mingw(32|64)\\bin\\', '\\msys(32|64)?\\', '\\cygwin(64)?\\',
                        '\\WindowsApps\\MicrosoftCorporationII\.WindowsSubsystemFor', '\\Microsoft\\OneDrive\\',
                        '\\Microsoft OneDrive\\', '\\pCloud Drive\\', '\\Cryptomator\\', '\\Synology\\SynologyDrive\\',
                        '\\Box\\Box\\', '\\xampp\\', '\\MariaDB', '\\PostgreSQL\\', '\\VMware\\', '\\Oracle\\VirtualBox\\',
                        '\\Rancher Desktop\\', '\\Podman Desktop\\', '\\Google\\Update\\Install\\',
                        '\\BraveSoftware\\Update\\Install\\')
       Companies = @('Docker Inc', 'Oracle Corporation', 'VMware', 'JetBrains', 'Skymatic', 'Synology',
                     'Resilio', 'Tresorit', 'pCloud', 'MariaDB', 'PostgreSQL Global', 'Redis', '^Box, Inc', 'Valve') }
    @{ Category = 'live-work'; Reason = 'Game anti-cheat: a game may kick you or need a restart'
       ExactNames = @('EasyAntiCheat', 'EasyAntiCheat_EOS', 'BEService', 'vgc', 'vgtray', 'FACEITService', 'faceit',
                      'EAAntiCheat.GameService', 'PnkBstrA', 'PnkBstrB', 'GameMon') }

    # Installers and setup programs: closing one halfway leaves a program half installed
    @{ Category = 'live-work'; Reason = 'Installer or setup: closing it can leave a program half installed'
       PathPatterns = @('\\[^\\]*(setup|install|uninst)[^\\]*\.(exe|tmp)$', '\\AppData\\Local\\Temp\\[^\\]+\.tmp\\') }

    # ---- Windows features that break when closed, or come straight back --------------------------------------
    @{ Category = 'windows-feature'; Reason = 'Windows feature: it would break, or restart straight away'
       ExactNames = @('SearchIndexer', 'SearchProtocolHost', 'SearchFilterHost', 'GameBar', 'GameBarFTServer',
                      'gamingservices', 'gamingservicesnet', 'Widgets', 'SystemSettings', 'MsoSync',
                      'PhoneExperienceHost', 'YourPhone', 'YourPhoneServer', 'MicrosoftEdgeUpdateBroker', 'ClickToDo') }
    @{ Category = 'windows-feature'; Reason = 'Printing: a print job may be running'
       ExactNames = @('splwow64', 'PrintIsolationHost') }

    # ---- Needed by your apps: closing it breaks an app or a connected device ---------------------------------
    @{ Category = 'app-support'; Reason = 'Needed by your apps: closing it can break one'
       ExactNames = @('OfficeClickToRun', 'OfficeC2RClient', 'CrossDeviceService') }
    @{ Category = 'app-support'; Reason = 'Office needs it to open and update'; Prefixes = @('OfficeClickToRun') }

    # ---- Closable: updaters, crash reporters and vendor extras -----------------------------------------------
    @{ Category = 'updater'; Reason = 'Updater or crash reporter: it starts again when needed'
       ExactNames = @('AdobeARM', 'AdobeUpdateService', 'AGSService', 'AGMService', 'AdobeIPCBroker',
                      'GoogleUpdate', 'GoogleCrashHandler', 'GoogleCrashHandler64', 'GoogleUpdater',
                      'MicrosoftEdgeUpdate', 'BraveCrashHandler', 'BraveCrashHandler64', 'BraveUpdate',
                      'maintenanceservice', 'DropboxUpdate', 'jusched',
                      'SoftwareUpdate', 'crashpad_handler', 'CrashReporter', 'ZoomUpdater') }
    # Any other program named like an updater may be installing an update right now (the known ones above are closable)
    @{ Category = 'live-work'; Reason = 'Updater: it may be installing an update right now'
       PathPatterns = @('\\[^\\]*updat(e|er|ing)[^\\]*\.exe$') }
    @{ Category = 'vendor-utility'; Reason = 'Extra from your PC maker: lighting, game modes or promotions'
       ExactNames = @('GameManagerService3', 'GameManagerService', 'RazerCortex', 'RzSDKServer', 'RzSDKService',
                      'RzChromaStreamServer', 'RzChromaConnectServer', 'RzEngineMon')
       Prefixes = @('RzChroma', 'Razer Chroma') }

    # Everything else from Razer (Synapse: key remaps, macros, mouse settings) counts as input and is kept
    @{ Category = 'input'; Reason = 'Input: your mouse or keyboard settings and macros'
       Prefixes = @('Razer', 'Rz'); Companies = @('Razer') }

    # ---- Broad catch-alls, after every specific rule ----------------------------------------------------------
    @{ Category = 'driver-hardware'; Level = 'system'; Reason = 'Hardware maker service: may control your hardware'
       Companies = @('NVIDIA', 'Advanced Micro Devices', 'Intel', 'Realtek', 'Qualcomm', 'MediaTek', 'Broadcom',
                     'GIGA-BYTE', 'ASUSTeK', 'Micro-Star', 'Lenovo', 'Dell', 'HP Inc', 'Hewlett', 'Acer', 'Samsung') }
    @{ Category = 'audio'; Reason = 'Audio: sound would stop or change'; Companies = @('Realtek') }
)

# Plain-language reasons for well-known items Purge may close.
$script:ReasonsByName = @{
    'WhatsApp.Root'              = 'WhatsApp running in the background'
    'msedgewebview2'             = 'Web content for a background app'
    'Discord'                    = 'Discord running in the background'
    'DiscordSystemHelper'        = 'Discord helper'
    'MicrosoftStartFeedProvider' = 'Start menu news feed'
    'WidgetBoard'                = 'Widgets board'
    'WidgetService'              = 'Widgets service'
    'AppActions'                 = 'App Actions (Copilot+ feature)'
    'CrossDeviceResume'          = 'Resume from your phone'
    'UserOOBEBroker'             = 'Leftover from Windows setup screens'
}

# Services: matched by service name (ExactNames / Prefixes) or by the executable path (PathPatterns).
# What no rule matches is kept: a Windows service, or a service not on the safe list.
$script:ServiceRules = @(
    @{ Category = 'windows-core'; Reason = 'Windows core service: Windows stops working without it'
       ExactNames = @('LSM', 'RpcSs', 'RpcEptMapper', 'DcomLaunch', 'BrokerInfrastructure', 'SamSs', 'EventLog',
                      'Schedule', 'ProfSvc', 'UserManager', 'CoreMessagingRegistrar', 'SystemEventsBroker', 'gpsvc',
                      'Winmgmt', 'CryptSvc', 'KeyIso', 'Themes', 'FontCache', 'EventSystem', 'SENS', 'Appinfo',
                      'TimeBrokerSvc', 'DispBrokerDesktopSvc', 'VaultSvc', 'NgcSvc', 'NgcCtnrSvc', 'TrustedInstaller',
                      'msiserver', 'sppsvc', 'StorSvc', 'ShellHWDetection', 'DeviceInstall', 'DevQueryBroker') }
    @{ Category = 'security'; Reason = 'Security: virus and threat protection'
       ExactNames = @('WinDefend', 'WdNisSvc', 'MDCoreSvc', 'SecurityHealthService', 'Sense', 'wscsvc', 'mpssvc', 'BFE',
                      'SgrmBroker', 'webthreatdefsvc', 'webthreatdefusersvc', 'MBAMService', 'ekrn', 'AVP')
       PathPatterns = @('\\Windows Defender\\', '\\Microsoft\\Windows Defender', '\\Malwarebytes\\', '\\ESET\\',
                        '\\Kaspersky Lab\\', '\\Bitdefender\\', '\\Avast Software\\', '\\AVG\\', '\\Norton', '\\McAfee\\',
                        '\\Avira\\', '\\Sophos\\', '\\Trend Micro\\', '\\CrowdStrike\\', '\\SentinelOne\\', '\\Webroot\\',
                        '\\F-Secure\\', '\\Panda Security\\', '\\G DATA\\', '\\Emsisoft\\', '\\COMODO\\', '\\Cylance\\') }
    @{ Category = 'security'; Reason = 'Sign-in, encryption or device management: closing it can lock you out'
       ExactNames = @('BDESVC', 'SCardSvr', 'ScDeviceEnum', 'CertPropSvc', 'TBS', 'seclogon', 'NaturalAuthentication',
                      'WpcMonSvc', 'IntuneManagementExtension', 'CcmExec', 'dmwappushservice', 'DmEnrollmentSvc',
                      'WbioSrvc', 'EFS', 'Netlogon') }
    @{ Category = 'audio'; Reason = 'Audio: sound would stop'
       ExactNames = @('Audiosrv', 'AudioEndpointBuilder', 'RtkAudioUniversalService', 'DolbyDAXAPI', 'NahimicService',
                      'WavesSysSvc') }
    @{ Category = 'input'; Reason = 'Input: keyboard, mouse, touch, pen or controller'
       ExactNames = @('TabletInputService', 'TextInputManagementService', 'hidserv', 'GameInputSvc',
                      'GameInputRedistService', 'XboxGipSvc', 'WacomProfessionalService', 'ETDService', 'SynTPEnhService',
                      'XboxService', 'Razer Synapse Service', 'Razer Central Service', 'RzActionSvc', 'Razer Elevation Service',
                      'LGHUBUpdaterService', 'LogiFacecamService', 'logi_lamparray_service', 'WTabletServicePro',
                      'WTabletServiceCon', 'HidMonitorSvc', 'AsusPTPService', 'AsusNumPadService', '3DxService',
                      'PentabletService', 'TabletDriverService', 'reWASDService')
       Prefixes = @('PenService_') }
    @{ Category = 'driver-hardware'; Reason = 'Driver or hardware control: display, power, Bluetooth or USB'
       ExactNames = @('NvContainerLocalSystem', 'NVDisplay.ContainerLocalSystem', 'AMD External Events Utility', 'AMD Crash Defender Service',
                      'amdfendr', 'AmdPpkgSvc', 'amdacpbus', 'AMDRyzenMasterDriverV22', 'Gbt.GpuPowerGear.Service',
                      'RtkBtManServ', 'bthserv', 'BthAvctpSvc', 'BTAGService', 'DeviceAssociationService', 'PlugPlay',
                      'Power', 'DsmSvc', 'WUDFRd', 'igccservice', 'jhi_service', 'LMS', 'esifsvc', 'cplspcon',
                      'RstMwService', 'Intel(R) TPM Provisioning Service', 'amdpmfservice', 'SensrSvc', 'SensorService',
                      'SensorDataService', 'Spooler', 'StiSvc', 'WiaRpc', 'GiMATEService', 'GprocSrvc', 'DisplayEnhancementService',
                      'FrameServer', 'FrameServerMonitor', 'BluetoothUserService', 'WMIRegistrationService',
                      'DisplayLinkService', 'ArmouryCrateService', 'AsusFanControlService', 'AsusCertService', 'LITSSVC',
                      'ImControllerService', 'LenovoVantageService', 'DellClientManagementService', 'AWCCService',
                      'MSI_Center_Service', 'QASvc', 'SurfaceService', 'SamsungSystemSupportService', 'ThunderboltService',
                      'tbtsvc', 'ipfsvc', 'XtuService', 'IAStorDataMgrSvc', 'iaStorAfsService', 'PrimoCache', 'vds',
                      'CorsairService', 'CorsairLLAService', 'CorsairDeviceControlService', 'BtwRSupportService',
                      'btwdins', 'BTStackServer', 'TosBtSrv', 'Ath_CoexAgent', 'BtvStack', 'QcomWlanSrv')
       Prefixes = @('BluetoothUserService_', 'DeviceAssociationBrokerSvc', 'DevicePickerUserSvc', 'DevicesFlowUserSvc')
       PathPatterns = @('\\DriverStore\\FileRepository\\', '\\NVIDIA Corporation\\', '\\AMD\\', '\\Intel\\', '\\Realtek\\',
                        '\\GIGABYTE\\', '\\ASUS\\', '\\Lenovo\\', '\\Dell\\', '\\MSI\\', '\\Corsair\\', '\\DisplayLink') }
    @{ Category = 'network'; Reason = 'Network: your connection could drop'
       ExactNames = @('Dhcp', 'Dnscache', 'NlaSvc', 'nsi', 'netprofm', 'WlanSvc', 'Wcmsvc', 'WinHttpAutoProxySvc',
                      'iphlpsvc', 'LanmanWorkstation', 'LanmanServer', 'RasMan', 'SstpSvc', 'IKEEXT', 'PolicyAgent',
                      'Tailscale', 'WireGuardManager', 'OpenVPNService', 'CloudflareWARP', 'NordVPN Service',
                      'ProtonVPN Service', 'KillerNetworkService', 'icssvc', 'EapHost', 'wlpasvc', 'NcaSvc', 'NetSetupSvc',
                      'WebClient', 'CscService', 'lltdsvc', 'Wcncsvc', 'RasAuto', 'TapiSrv', 'OpenVPNServiceInteractive',
                      'ExpressVpnService', 'ProtonVPN.WireGuardService', 'Surfshark.Service', 'WindscribeService',
                      'CyberGhost8Service', 'PanGPS', 'FortiSSLVPNdaemon', 'PulseSecureService', 'ZSAService', 'ZSATunnel',
                      'stAgentSvc', 'Hamachi2Svc', 'RvControlSvc', 'AdguardSvc', 'NextDNSService', 'AcrylicDNSProxySvc',
                      'dnscrypt-proxy', 'GWCtlSrv', 'NLSvc', 'xTendSoftAPService', 'SmartByteNetworkService', 'csc_vpnagent',
                      'vpnagent', 'mullvad-daemon', 'nordvpn-service', 'PIAService', 'ZeroTierOneService', 'Dnscache')
       Prefixes = @('WireGuardTunnel$', 'OpenVPN') }
    @{ Category = 'remote-access'; Reason = 'Remote access: a remote session could be cut off'
       ExactNames = @('RustDesk', 'AnyDesk', 'TeamViewer', 'TermService', 'UmRdpService', 'SessionEnv', 'Parsec',
                      'chromoting', 'SplashtopRemoteService', 'tvnserver', 'uvnc_service', 'Mesh Agent', 'sshd', 'WinRM',
                      'RemoteRegistry', 'LMIGuardianSvc', 'LogMeIn', 'UltraViewService', 'SunshineService', 'Cloudflared',
                      'nxservice', 'PowerToys.MouseWithoutBordersService', 'Synergy', 'Barrier', 'InputLeap')
       Prefixes = @('ScreenConnect Client', 'TeamViewer') }
    @{ Category = 'live-work'; Reason = 'An AI agent may be using this service'
       ExactNames = @('CoworkVMService'); Prefixes = @('CodexSandboxService') }
    @{ Category = 'live-work'; Reason = 'Work in progress: a VM, dev tool, sync or install may be running'
       ExactNames = @('WSLService', 'LxssManager', 'vmcompute', 'vmms', 'HvHost', 'com.docker.service',
                      'docker', 'VBoxSDS', 'VMAuthdService', 'VMnetDHCP', 'VMware NAT Service', 'msiserver',
                      'TrustedInstaller', 'wuauserv', 'BITS', 'UsoSvc', 'DoSvc', 'OneSyncSvc', 'FileSyncHelper',
                      'GoogleDriveFS', 'DbxSvc', 'MEGAsync', 'Steam Client Service', 'VSS', 'swprv', 'wbengine', 'SDRSVC',
                      'VMUSBArbService', 'BstkSVC', 'WsaService', 'MSSQLSERVER', 'SQLSERVERAGENT', 'MSDTC', 'WinFsp.Launcher',
                      'fhsvc', 'workfolderssvc', 'VeeamEndpointBackupSvc', 'uhssvc', 'EasyAntiCheat', 'EasyAntiCheat_EOS',
                      'BEService', 'vgc', 'FACEITService', 'EAAntiCheatService', 'PnkBstrA', 'PnkBstrB', 'Plex Media Server',
                      'Apache2.4', 'nginx', 'Jellyfin')
       Prefixes = @('OneDrive', 'MSSQL$', 'SQLAgent$', 'MySQL', 'postgresql-', 'MongoDB', 'Redis',
                    'Memurai', 'MariaDB', 'CaptureService_')
       PathPatterns = @('\\VMware\\', '\\Oracle\\VirtualBox\\', '\\Docker\\') }
    @{ Category = 'windows-feature'; Reason = 'Windows feature: it would break, or restart straight away'
       ExactNames = @('GamingServices', 'GamingServicesNet', 'XblAuthManager', 'XblGameSave', 'XboxNetApiSvc',
                      'WSearch', 'TokenBroker', 'LicenseManager', 'ClipSVC', 'AppXSvc', 'InstallService', 'StateRepository',
                      'camsvc', 'PhoneSvc', 'cbdhsvc', 'CDPSvc', 'CDPUserSvc', 'WpnService', 'WpnUserService',
                      'OneSyncSvc', 'PimIndexMaintenanceSvc', 'UnistoreSvc', 'UserDataSvc', 'MessagingService', 'SysMain',
                      'DiagTrack', 'InventorySvc', 'SSDPSRV', 'WerSvc', 'WaaSMedicSvc', 'edgeupdate', 'edgeupdatem',
                      'MicrosoftEdgeElevationService', 'lfsvc', 'PrintNotify', 'DPS', 'WdiSystemHost', 'WdiServiceHost')
       Prefixes = @('PrintWorkflowUserSvc_', 'BcastDVRUserService_') }
    @{ Category = 'app-support'; Reason = 'Office needs it to open and update'; ExactNames = @('ClickToRunSvc') }

    # Closable: updaters and vendor extras that start again on their own when needed
    @{ Category = 'updater'; Reason = 'Updater: it starts again when an update is due'
       ExactNames = @('AdobeARMservice', 'AdobeUpdateService', 'AGSService', 'AGMService', 'gupdate',
                      'gupdatem', 'brave', 'bravem',
                      'BraveElevationService', 'GoogleChromeElevationService', 'MozillaMaintenance', 'dbupdate',
                      'dbupdatem', 'ZoomCptService')
       Prefixes = @('GoogleUpdater') }
    @{ Category = 'vendor-utility'; Reason = 'Extra from your PC maker: lighting, game modes or promotions'
       ExactNames = @('Razer Chroma SDK Diagnostic Service', 'Razer Chroma SDK Server', 'Razer Chroma SDK Service',
                      'Razer Chroma Stream Server', 'Razer Game Manager Service 3', 'Razer Game Manager Service',
                      'RazerExperienceService', 'RGS')
       Prefixes = @('Razer Chroma') }
    @{ Category = 'windows-extra'; Reason = 'Windows extra: back after a restart'
       ExactNames = @('PcaSvc', 'TrkWks') }

    # Protection only: Windows parts that live outside the Windows folder (the reason is clearer than "not on the list")
    @{ Category = 'windows-service'; Reason = 'Windows service'
       PathPatterns = @('\\Program Files( \(x86\))?\\(Windows Defender|Common Files\\microsoft shared)\\', '\\WindowsApps\\Microsoft\.') }
)

$script:ServiceReasons = @{
    'AdobeARMservice' = 'Adobe updater; back after a restart'
    'PcaSvc'          = 'Program Compatibility Assistant; starts again when needed'
    'TrkWks'          = 'Tracks moved shortcut targets on NTFS; back after a restart'
}

# ---------------------------------------------------------------------------------------------------------------
# Hot Dang: the Windows minimum. Hot Dang closes every protected item that Windows lets anyone close, except these,
# apps open on screen (and what runs inside them), things you keep, and the floors in PurgeEngine.ps1
# ($script:HotDangFloorCategories). Reason: shown in the list. Warning: shown before you release it by hand.
# ---------------------------------------------------------------------------------------------------------------
function New-MinimumTable([object[]]$Groups) {
    $t = @{}
    foreach ($g in $Groups) { foreach ($n in $g.Names) { $t[$n] = @{ Reason = $g.Reason; Warning = $g.Warning } } }
    $t
}

$script:HotDangKeepProcesses = New-MinimumTable @(
    @{ Reason = 'what draws your screen'; Warning = 'The screen goes black for a moment while Windows restarts it.'
       Names = @('dwm', 'fontdrvhost') }
    @{ Reason = 'the administrator (UAC) and sign-in prompts'; Warning = 'An administrator or password prompt that is open now closes as if you said No.'
       Names = @('consent', 'CredentialUIBroker', 'userinit') }
    @{ Reason = 'an install in progress'; Warning = 'A program being installed or removed now can be left half installed.'
       Names = @('msiexec', 'DismHost') }
    @{ Reason = 'desktop, taskbar and Start'; Warning = 'Your taskbar, Start menu and desktop disappear for a few seconds while Windows restarts Explorer. Open File Explorer windows close.'
       Names = @('explorer', 'sihost', 'StartMenuExperienceHost', 'ShellExperienceHost', 'ShellHost', 'ApplicationFrameHost', 'RuntimeBroker', 'dllhost', 'taskhostw') }
    @{ Reason = 'keyboard, typing and touch input'; Warning = 'Typing, the keyboard layout or the emoji/touch keyboard may stop working.'
       Names = @('ctfmon', 'TextInputHost', 'TabTip', 'GameInputRawInputProxy', 'GameInputRedistService') }
    @{ Reason = 'your input method (typing in another language or script)'; Warning = 'Typing in your other language or script may stop working.'
       Names = @('ChsIME', 'ChtIME', 'IMEBroker', 'WeaselServer', 'GoogleIMEJaBroker', 'GoogleIMEJaConverter', 'GoogleIMEJaRenderer', 'keyman', 'kmshell', 'SogouCloud', 'QQPinyinTray') }
    @{ Reason = 'an accessibility tool (screen reader, magnifier, on-screen keyboard, voice)'; Warning = 'Your screen reader, magnifier, on-screen keyboard or voice control will stop.'
       Names = @('Narrator', 'osk', 'Magnify', 'AtBroker', 'Utilman', 'nvda', 'nvda_slave', 'nvda_dmp', 'jfw', 'ZoomText', 'VoiceAccess', 'sapisvr', 'LiveCaptions') }
    @{ Reason = 'it carries your sound (virtual audio mixer)'; Warning = 'Sound routed through it will stop.'
       Names = @('voicemeeter', 'voicemeeter8', 'voicemeeter8x64', 'voicemeeterpro', 'voicemeeterpro_x64', 'voicemeeter_x64', 'SteelSeriesSonar', 'audiorelay') }
    @{ Reason = 'the driver helper that runs your touchpad, pen or extra screen'; Warning = 'Your touchpad gestures, pen or extra (USB or wireless) screen may stop working.'
       Names = @('SynTPEnh', 'SynTPHelper', 'SynTPEnhService', 'ETDCtrl', 'ETDCtrlHelper', 'ETDService', 'ETDTouch', 'ETDGesture', 'Apoint', 'ApntEx',
                 'ApMsgFwd', 'Hidfind', 'AsusPTPService', 'WTabletServicePro', 'WTabletServiceCon', 'Wacom_Tablet', 'Wacom_TabletUser', 'WacomHost',
                 'Pen_Tablet', 'DisplayLinkManager', 'DisplayLinkUserAgent', 'DisplayLinkTrayApp', 'spacedeskService', 'spacedeskConsole') }
    @{ Reason = 'Windows starts it for an app you are using (Settings, devices, app tasks, drag and drop)'; Warning = 'Settings pages, device pairing, app notifications or drag and drop may stop working.'
       Names = @('SystemSettingsBroker', 'CompPkgSrv', 'backgroundTaskHost', 'DataExchangeHost', 'dasHost', 'WerFault', 'WerFaultSecure', 'wermgr') }
    @{ Reason = 'Windows audio'; Warning = 'Sound will stop until Windows restarts the audio engine.'
       Names = @('audiodg') }
    @{ Reason = 'device drivers that run as programs (touchpad, sensors, USB)'; Warning = 'Some devices (touchpad, sensors, USB gadgets) may stop working.'
       Names = @('WUDFHost', 'WUDFCompanionHost') }
    @{ Reason = 'Wi-Fi'; Warning = 'Your Wi-Fi may disconnect.'
       Names = @('wlanext') }
    @{ Reason = 'sign-in, lock screen and security'; Warning = 'The lock screen, sign-in or Windows Security may stop working.'
       Names = @('LockApp', 'SecurityHealthSystray', 'SecurityHealthHost', 'smartscreen', 'DefenderSessionHelper', 'DefenderAiPlatformHost') }
    @{ Reason = 'this app needs it to see what is running'; Warning = 'This app (and others) can no longer read what is running.'
       Names = @('WmiPrvSE', 'unsecapp', 'conhost') }
)

$script:HotDangKeepServices = New-MinimumTable @(
    @{ Reason = 'Windows audio'; Warning = 'Sound will stop.'
       Names = @('Audiosrv', 'AudioEndpointBuilder') }
    @{ Reason = 'the sound card driver service (headphone jack, mic, speakers)'; Warning = 'Sound, the headphone jack or the microphone may stop working.'
       Names = @('RtkAudioUniversalService', 'RtkAudioService', 'amdacphpdsvc', 'IntelAudioService', 'CxAudioSvc', 'CxUtilSvc') }
    @{ Reason = 'network and Wi-Fi'; Warning = 'Your internet connection or Wi-Fi may drop.'
       Names = @('Dhcp', 'Dnscache', 'NlaSvc', 'nsi', 'netprofm', 'Wcmsvc', 'WlanSvc', 'WinHttpAutoProxySvc', 'BFE', 'mpssvc', 'dot3svc', 'WwanSvc', 'RmSvc', 'DusmSvc', 'lmhosts') }
    @{ Reason = 'Windows audio and media keys'; Warning = 'The media keys (play, pause, volume) and the media controls may stop working.'
       Names = @('NPSMSvc', 'ApxSvc') }
    @{ Reason = 'display, keyboard, mouse and devices'; Warning = 'Some devices, the screen settings or input may stop working.'
       Names = @('hidserv', 'TextInputManagementService', 'TabletInputService', 'DispBrokerDesktopSvc', 'DisplayEnhancementService', 'DeviceInstall', 'DeviceAssociationService', 'DevicesFlowUserSvc', 'bthserv', 'BTAGService', 'BthAvctpSvc', 'UsbUserSvc', 'FrameServer', 'UdkUserSvc',
                 'BluetoothUserService', 'DeviceAssociationBrokerSvc', 'DevicePickerUserSvc', 'DsmSvc', 'GameInputSvc', 'XboxGipSvc', 'GameInputRedistService', 'SensorService', 'SensrSvc', 'SensorDataService',
                 'AMD External Events Utility', 'ETDService', 'WTabletServicePro', 'TabletServicePen', 'AsusPTPService', 'DisplayLinkService', 'spacedeskService', 'SynTPEnhService', 'RtkBtManServ') }
    @{ Reason = 'Windows itself'; Warning = 'Windows may become unstable or stop responding.'
       Names = @('RpcSs', 'RpcEptMapper', 'DcomLaunch', 'LSM', 'Power', 'PlugPlay', 'BrokerInfrastructure', 'SystemEventsBroker', 'Schedule', 'ProfSvc', 'EventLog', 'Winmgmt', 'StateRepository', 'CoreMessagingRegistrar', 'UserManager', 'EventSystem', 'SENS', 'gpsvc', 'Themes', 'camsvc', 'ClipSVC', 'TokenBroker', 'W32Time', 'tzautoupdate', 'SamSs', 'KeyIso', 'CryptSvc', 'VaultSvc', 'Appinfo', 'seclogon') }
    @{ Reason = 'notifications from your apps'; Warning = 'Notifications from your apps (messages, reminders) stop appearing.'
       Names = @('WpnService', 'WpnUserService') }
    @{ Reason = 'sign-in and security'; Warning = 'Sign-in, Windows Hello, the firewall or Windows Security may stop working.'
       Names = @('WinDefend', 'WdNisSvc', 'SecurityHealthService', 'wscsvc', 'Sense', 'WbioSrvc', 'NgcSvc', 'NgcCtnrSvc', 'EFS', 'webthreatdefsvc', 'webthreatdefusersvc', 'CredentialEnrollmentManagerUserSvc') }
    @{ Reason = 'installs, driver setup and backups in progress'; Warning = 'An install, driver setup or backup that is running could be left broken.'
       Names = @('msiserver', 'TrustedInstaller', 'VSS', 'swprv', 'NetSetupSvc') }
)

# Kept only while they are needed right now (PurgeEngine.ps1 checks what is running at each scan):
#  - the Windows Update stack while an update or program is being installed (closing it then can break the install)
#  - WSL and virtual machine services while a Linux or virtual machine is running
$script:HotDangWhileRunning = @(
    @{ When = @('TiWorker', 'TrustedInstaller', 'msiexec', 'DismHost', 'OfficeC2RClient', 'setuphost', 'SetupPrep')
       Reason = 'an update or install is running'; Warning = 'The update or install that is running now could be left broken.'
       Services = @('wuauserv', 'UsoSvc', 'BITS', 'DoSvc', 'InstallService', 'ClickToRunSvc', 'AppXSvc', 'TrustedInstaller', 'msiserver')
       Processes = @('MoUsoCoreWorker', 'usocoreworker', 'OfficeClickToRun') }
    @{ When = @('vmmem', 'vmmemWSL', 'vmwp', 'wsl', 'wslhost', 'VBoxHeadless', 'vmware-vmx', 'vmcompute', 'vmms', 'cowork-svc')
       Reason = 'a Linux or virtual machine is running'; Warning = 'The Linux or virtual machine that is running now will stop.'
       Services = @('WSLService', 'LxssManager', 'vmcompute', 'hns', 'HvHost', 'vmms', 'SharedAccess', 'nvagent')
       Processes = @('wslservice') }
    # A Windows Update check you started in Settings (or that Windows is running): its worker stays until it ends
    @{ When = @('MoUsoCoreWorker', 'usocoreworker', 'wuauclt', 'SIHClient')
       Reason = 'Windows Update is checking or downloading'; Warning = 'The update check or download that is running now will stop.'
       Services = @('wuauserv', 'UsoSvc', 'BITS', 'DoSvc'); Processes = @('MoUsoCoreWorker', 'usocoreworker', 'wuauclt', 'SIHClient') }
    # Helpers that live outside an open app's own folder and process tree
    @{ When = @('SystemSettings'); Reason = 'Settings is open'; Warning = 'Settings pages may stop working.'
       Services = @(); Processes = @('SystemSettingsBroker') }
    @{ When = @('PhoneExperienceHost'); Reason = 'Phone Link is open'; Warning = 'Phone Link loses its connection to your phone.'
       Services = @('CDPSvc', 'CDPUserSvc'); Processes = @('CrossDeviceService') }
    @{ When = @('WINWORD', 'EXCEL', 'POWERPNT', 'OUTLOOK', 'ONENOTE', 'MSACCESS', 'MSPUB', 'VISIO', 'WINPROJ', 'lync')
       Reason = 'an Office app is open'; Warning = 'The open Office app may stop working or fail to save.'
       Services = @('ClickToRunSvc'); Processes = @('OfficeClickToRun') }
    @{ When = @('XboxPcApp', 'XboxApp', 'GameBar', 'gamelaunchhelper', 'GameBarFTServer')
       Reason = 'a game or the Xbox app is running'; Warning = 'The game or the Xbox app may stop working.'
       Services = @('GamingServices', 'GamingServicesNet', 'XblAuthManager', 'XboxNetApiSvc', 'XblGameSave'); Processes = @('GamingServices', 'GamingServicesNet', 'XboxService') }
    @{ When = @('WinStore.App', 'AppInstaller', 'AppInstallerCLI', 'winget')
       Reason = 'the Store or App Installer is open'; Warning = 'An app being installed or updated could be left broken.'
       Services = @('InstallService', 'AppXSvc', 'ClipSVC', 'LicenseManager', 'StorSvc', 'wlidsvc'); Processes = @() }
)

# Even saved release entries must wait for work using these services to finish.
$script:HotDangWhileRunning += @(
    @{ When = @('codex', 'ChatGPT', 'claude', 'cowork-svc'); Reason = 'an AI app is running'
       Services = @('CodexSandboxService', 'CoworkVMService'); Processes = @() }
)

# Never released, never closed by Hot Dang: Windows restarts the shell straight away (and closing it can open the
# Shut Down dialog), and the console hosts carry every terminal and this app's own console
$script:NeverReleaseProcesses = @('conhost', 'OpenConsole')

# Services that are never stopped, not even by hand: Windows, or this app, stops working without them
# Only what Windows cannot survive (it restarts, logs off or hangs) and WMI, which this app needs to see anything.
# The scan also checks Windows protection levels, dependencies and active workloads.
$script:ServiceNeverStop = @('RpcSs', 'RpcEptMapper', 'DcomLaunch', 'LSM', 'Power', 'PlugPlay', 'BrokerInfrastructure', 'SystemEventsBroker',
    'ProfSvc', 'CoreMessagingRegistrar', 'UserManager', 'SamSs', 'Winmgmt')
