// Safe Background Task Killer - process engine shared by the dashboard (KillBackgroundApps_GUI.ps1) and Quick Purge
// (KillBackgroundApps.ps1): finds visible windows, works out which processes they protect, takes a snapshot of every
// process on the PC, and ends processes safely.

using System;
using System.Runtime.InteropServices;
using System.Text;
using System.Collections.Generic;
using System.Diagnostics;
using System.Threading;
using System.ComponentModel;
using System.Security.Principal;

public class TaskbarDetector {
    [DllImport("user32.dll", SetLastError = true)]
    public static extern IntPtr OpenDesktop(string lpszDesktop, uint dwFlags, bool fInherit, uint dwDesiredAccess);

    [DllImport("user32.dll", SetLastError = true)]
    public static extern bool CloseDesktop(IntPtr hDesktop);

    public delegate bool EnumDesktopWindowsProc(IntPtr hWnd, IntPtr lParam);

    [DllImport("user32.dll", SetLastError = true)]
    public static extern bool EnumDesktopWindows(IntPtr hDesktop, EnumDesktopWindowsProc lpfn, IntPtr lParam);

    [DllImport("user32.dll")]
    static extern IntPtr GetForegroundWindow();

    public delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

    [DllImport("user32.dll", SetLastError = true)]
    public static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);

    [DllImport("user32.dll")]
    public static extern bool IsWindowVisible(IntPtr hWnd);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern int GetWindowText(IntPtr hWnd, StringBuilder lpString, int nMaxCount);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern int GetWindowTextLength(IntPtr hWnd);

    [DllImport("user32.dll")]
    public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

    [DllImport("user32.dll")]
    public static extern bool IsIconic(IntPtr hWnd);

    [DllImport("user32.dll")]
    public static extern int GetWindowLong(IntPtr hWnd, int nIndex);

    [DllImport("user32.dll")]
    public static extern IntPtr GetWindow(IntPtr hWnd, uint uCmd);

    [DllImport("dwmapi.dll")]
    public static extern int DwmGetWindowAttribute(IntPtr hwnd, int dwAttribute, out int pvAttribute, int cbAttribute);

    [DllImport("user32.dll")]
    public static extern bool GetWindowRect(IntPtr hWnd, out RECT lpRect);

    [StructLayout(LayoutKind.Sequential)]
    public struct RECT {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    public const int DWMWA_CLOAKED = 14;
    public const int GWL_EXSTYLE = -20;
    public const uint WS_EX_TOOLWINDOW = 0x00000080;
    public const uint WS_EX_APPWINDOW = 0x00040000;
    public const uint GW_OWNER = 4;

    public class WinItem {
        public uint Pid;
        public string Title;
        public bool IsIconic;
    }

    private static void CheckHwnd(IntPtr hWnd, List<WinItem> list, HashSet<uint> seenPids, uint currentPid) {
        if (!IsWindowVisible(hWnd)) return;

        uint pid;
        GetWindowThreadProcessId(hWnd, out pid);
        if (pid == 0 || pid == currentPid || IsShellWindow(hWnd)) return;

        // Skip only windows the app itself has hidden (DWM_CLOAKED_APP). Windows on another virtual desktop are
        // cloaked by the shell (DWM_CLOAKED_SHELL): they are still open and stay protected.
        int cloak;
        if (DwmGetWindowAttribute(hWnd, DWMWA_CLOAKED, out cloak, sizeof(int)) == 0 && (cloak & 1) != 0 && (cloak & 2) == 0) return;

        int exStyle = GetWindowLong(hWnd, GWL_EXSTYLE);
        bool isTool = (exStyle & (int)WS_EX_TOOLWINDOW) != 0;
        bool isApp = (exStyle & (int)WS_EX_APPWINDOW) != 0;

        // A tool window in the foreground, or an owned dialog, can be the only visible work.
        if (isTool && !isApp && hWnd != GetForegroundWindow() && GetWindow(hWnd, GW_OWNER) == IntPtr.Zero) return;

        bool isIconic = IsIconic(hWnd);

        RECT rect;
        GetWindowRect(hWnd, out rect);
        int width = rect.Right - rect.Left;
        int height = rect.Bottom - rect.Top;

        if (isIconic || (width > 50 && height > 50)) {
            var sb = new StringBuilder(512);
            GetWindowText(hWnd, sb, sb.Capacity);
            string title = sb.ToString().Trim();
            if (title.Length == 0) title = "Untitled window";
            if (seenPids.Add(pid)) {
                list.Add(new WinItem { Pid = pid, Title = title, IsIconic = isIconic });
            }
            // UWP / Store apps draw inside ApplicationFrameHost: also protect the real app process that owns the content
            uint framePid = pid;
            EnumChildWindows(hWnd, (child, lp) => {
                uint cpid = 0;
                GetWindowThreadProcessId(child, out cpid);
                if (cpid > 0 && cpid != framePid && cpid != currentPid && !seenPids.Contains(cpid)) {
                    seenPids.Add(cpid);
                    list.Add(new WinItem { Pid = cpid, Title = title, IsIconic = isIconic });
                }
                return true;
            }, IntPtr.Zero);
        }
    }

    [DllImport("user32.dll")]
    public static extern bool EnumChildWindows(IntPtr hWndParent, EnumWindowsProc lpEnumFunc, IntPtr lParam);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool Process32FirstW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool Process32NextW(IntPtr hSnapshot, ref PROCESSENTRY32W lppe);

    [DllImport("kernel32.dll")]
    static extern bool CloseHandle(IntPtr hObject);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct PROCESSENTRY32W {
        public uint dwSize; public uint cntUsage; public uint th32ProcessID; public IntPtr th32DefaultHeapID;
        public uint th32ModuleID; public uint cntThreads; public uint th32ParentProcessID; public int pcPriClassBase;
        public uint dwFlags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string szExeFile;
    }

    // Terminals and shells: everything running inside them is interactive work (a dev server, a CLI, a script).
    static readonly HashSet<string> TerminalRoots = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
        "cmd.exe", "powershell.exe", "pwsh.exe", "bash.exe", "wsl.exe", "wslhost.exe",
        "OpenConsole.exe", "conhost.exe", "WindowsTerminal.exe", "wt.exe" };

    // Shell hosts launch nearly every app (tray apps included), so protection never flows through them.
    static readonly HashSet<string> NoInherit = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
        "explorer.exe", "svchost.exe", "sihost.exe", "ApplicationFrameHost.exe", "RuntimeBroker.exe",
        "ShellExperienceHost.exe", "StartMenuExperienceHost.exe", "SearchHost.exe", "ShellHost.exe",
        "TextInputHost.exe", "dwm.exe", "winlogon.exe", "userinit.exe", "services.exe", "wininit.exe",
        "csrss.exe", "taskhostw.exe", "ctfmon.exe", "System", "[System Process]" };

    // Windows parts kept by name whose web content runs in WebView2 child processes (Search, Quick Settings):
    // those WebView2 processes are kept too, otherwise Windows simply rebuilds them straight away.
    static readonly HashSet<string> WebViewHosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
        "SearchHost.exe", "ShellHost.exe", "StartMenuExperienceHost.exe", "TextInputHost.exe" };

    // The window and process checks must never silently succeed with an empty parent map.
    static Dictionary<int, int> ReadParents(Dictionary<int, string> names) {
        var parents = new Dictionary<int, int>();
        IntPtr snap = CreateToolhelp32Snapshot(0x00000002 /*TH32CS_SNAPPROCESS*/, 0);
        if (snap == IntPtr.Zero || snap == new IntPtr(-1)) throw new Win32Exception();
        try {
            var e = new PROCESSENTRY32W();
            e.dwSize = (uint)Marshal.SizeOf(typeof(PROCESSENTRY32W));
            if (!Process32FirstW(snap, ref e)) throw new Win32Exception();
            do {
                int id = (int)e.th32ProcessID;
                if (names != null) names[id] = e.szExeFile;
                parents[id] = (int)e.th32ParentProcessID;
            } while (Process32NextW(snap, ref e));
            int error = Marshal.GetLastWin32Error();
            if (error != 18 /*ERROR_NO_MORE_FILES*/) throw new Win32Exception(error);
        } finally { CloseHandle(snap); }
        return parents;
    }

    public static HashSet<int> GetProtectedPids(List<WinItem> windows) {
        var names = new Dictionary<int, string>();
        var parents = ReadParents(names);
        var children = new Dictionary<int, List<int>>();
        foreach (var kv in parents) {
            if (kv.Value == kv.Key || !names.ContainsKey(kv.Value)) continue;
            List<int> list;
            if (!children.TryGetValue(kv.Value, out list)) { list = new List<int>(); children[kv.Value] = list; }
            list.Add(kv.Key);
        }

        var roots = new List<int>();
        roots.Add(System.Diagnostics.Process.GetCurrentProcess().Id);
        foreach (var w in windows) {
            int id = (int)w.Pid;
            roots.Add(id);
            string n; int pp;
            if (names.TryGetValue(id, out n) && (string.Equals(n, "conhost.exe", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(n, "OpenConsole.exe", StringComparison.OrdinalIgnoreCase)) && parents.TryGetValue(id, out pp)) roots.Add(pp);
        }
        foreach (var kv in names) if (TerminalRoots.Contains(kv.Value)) roots.Add(kv.Key);
        foreach (var kv in names) {
            string pn; int pp;
            if (string.Equals(kv.Value, "msedgewebview2.exe", StringComparison.OrdinalIgnoreCase) && parents.TryGetValue(kv.Key, out pp) &&
                names.TryGetValue(pp, out pn) && WebViewHosts.Contains(pn)) roots.Add(kv.Key);
        }

        var result = new HashSet<int>();
        var queue = new Queue<int>();
        foreach (int r in roots) if (result.Add(r)) queue.Enqueue(r);
        while (queue.Count > 0) {
            int id = queue.Dequeue();
            string n;
            if (names.TryGetValue(id, out n) && NoInherit.Contains(n)) continue;
            List<int> kids;
            if (children.TryGetValue(id, out kids)) foreach (int c in kids) if (result.Add(c)) queue.Enqueue(c);
        }
        return result;
    }

    [DllImport("user32.dll")]
    static extern bool PostMessage(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

    [StructLayout(LayoutKind.Sequential)]
    class MEMORYSTATUSEX {
        public uint dwLength = (uint)Marshal.SizeOf(typeof(MEMORYSTATUSEX));
        public uint dwMemoryLoad; public ulong ullTotalPhys; public ulong ullAvailPhys;
        public ulong ullTotalPageFile; public ulong ullAvailPageFile; public ulong ullTotalVirtual;
        public ulong ullAvailVirtual; public ulong ullAvailExtendedVirtual;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GlobalMemoryStatusEx([In, Out] MEMORYSTATUSEX lpBuffer);

    /// Free physical memory right now, in bytes (Task Manager's "Available"). Measured before and after a purge
    /// so the "Freed" figure is what Windows really got back, not an estimate.
    public static long AvailablePhysicalMemory() {
        var m = new MEMORYSTATUSEX();
        return GlobalMemoryStatusEx(m) ? (long)m.ullAvailPhys : 0;
    }

    /// { total, available } physical memory in bytes, from one call. total - available is Task Manager's "In use",
    /// and total is the figure above its graph (installed memory minus what the hardware reserves).
    public static long[] PhysicalMemory() {
        var m = new MEMORYSTATUSEX();
        return GlobalMemoryStatusEx(m) ? new long[] { (long)m.ullTotalPhys, (long)m.ullAvailPhys } : new long[] { 0, 0 };
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Last line of defence. Whatever the rules decide, Terminate never touches these: ending them crashes or
    // destabilises Windows, or takes down many services at once (services are stopped through the Service Control
    // Manager instead, never by ending their host process). Windows' own "critical process" flag is checked too.
    // ---------------------------------------------------------------------------------------------------------------
    public static readonly HashSet<string> NeverTerminate = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
        "System", "Idle", "Registry", "Memory Compression", "Secure System", "smss", "csrss", "wininit", "services",
        "lsass", "LsaIso", "winlogon", "fontdrvhost", "dwm", "svchost", "explorer", "sihost", "audiodg", "WUDFHost",
        "WUDFCompanionHost", "spoolsv", "MsMpEng", "NisSrv", "MpDefenderCoreService", "SecurityHealthService",
        "SgrmBroker", "ctfmon", "conhost", "dllhost", "taskhostw", "RuntimeBroker", "StartMenuExperienceHost",
        "ShellExperienceHost", "TextInputHost", "SearchHost", "ShellHost", "LockApp", "LogonUI", "userinit",
        "WmiPrvSE", "unsecapp", "SearchIndexer", "AggregatorHost", "ApplicationFrameHost", "MemCompression",
        "Interrupts", "BioIso", "FsIso", "NgcIso", "consent", "CredentialUIBroker", "SecurityHealthSystray",
        "SecurityHealthHost", "TrustedInstaller", "TiWorker", "msiexec", "DismHost", "wlanext", "WerFault",
        "WerFaultSecure", "splwow64", "PrintIsolationHost" };

    /// The part of NeverTerminate that stays refused even for items the user released by hand or Hot Dang closes:
    /// ending them blue-screens or logs off Windows, Windows itself blocks ending them (protected processes), a
    /// shared service host would take unrelated Windows services down with it, or ending them mid-update can corrupt
    /// Windows' own files. Everything else may be ended when the user asks for it explicitly.
    public static readonly HashSet<string> CrashSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
        "System", "Idle", "Registry", "Memory Compression", "MemCompression", "Secure System", "Interrupts", "smss",
        "csrss", "wininit", "services", "lsass", "LsaIso", "BioIso", "FsIso", "NgcIso", "winlogon", "LogonUI",
        "fontdrvhost", "svchost", "MsMpEng", "NisSrv", "MpDefenderCoreService", "SecurityHealthService", "SgrmBroker",
        "TrustedInstaller", "TiWorker" };

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    static extern int GetClassName(IntPtr h, StringBuilder sb, int max);

    /// The desktop and taskbar windows of Explorer: closing those opens the Shut Down dialog instead of closing
    /// Explorer, so a released Explorer is ended without asking them.
    static bool IsShellWindow(IntPtr h) {
        var sb = new StringBuilder(64);
        GetClassName(h, sb, 64);
        string c = sb.ToString();
        return c == "Progman" || c == "WorkerW" || c == "Shell_TrayWnd" || c == "Shell_SecondaryTrayWnd";
    }

    [DllImport("kernel32.dll")]
    static extern bool IsProcessCritical(IntPtr hProcess, out bool critical);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool QueryFullProcessImageName(IntPtr h, int flags, StringBuilder sb, ref int size);

    const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;

    /// True when Windows marks the process critical (ending it bug-checks the machine), or when that cannot be
    /// checked at all (no access): in both cases the process must not be ended.
    public static bool IsCriticalOrUnknown(int pid) {
        IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h == IntPtr.Zero) return true;
        try {
            bool critical;
            if (!IsProcessCritical(h, out critical)) return true;
            return critical;
        } finally { CloseHandle(h); }
    }

    /// Whether Terminate is allowed to touch this process at all (independent of every rule in the scripts).
    /// released = the user explicitly released it, or Hot Dang is closing it: then only CrashSet is refused.
    public static bool MayTerminate(Process p) { return MayTerminate(p, false); }
    public static bool MayTerminate(Process p, bool released) {
        try {
            if (p.Id <= 4 || p.Id == Process.GetCurrentProcess().Id) return false;
            if (CrashSet.Contains(p.ProcessName)) return false;
            if (!released && NeverTerminate.Contains(p.ProcessName)) return false;
            return !IsCriticalOrUnknown(p.Id);
        } catch { return false; }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool TerminateProcess(IntPtr h, uint exitCode);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern uint WaitForSingleObject(IntPtr h, uint ms);
    [DllImport("user32.dll")]
    static extern bool IsHungAppWindow(IntPtr h);

    const uint PROCESS_TERMINATE = 0x0001, SYNCHRONIZE = 0x00100000;

    static bool HandleExited(IntPtr h) { return WaitForSingleObject(h, 0) == 0; }

    // Preserve responsive windows, including untitled save dialogs and other virtual desktops.
    static bool ShowsResponsiveWindow(int pid) {
        bool found = false;
        bool ok = EnumWindows((h, l) => {
            uint wp;
            GetWindowThreadProcessId(h, out wp);
            if (wp == (uint)pid && IsWindowVisible(h) && !IsHungAppWindow(h) && !IsShellWindow(h)) {
                found = true;
                return false;
            }
            return true;
        }, IntPtr.Zero);
        return found || !ok;
    }

    static bool SameInstance(IntPtr h, long expected) {
        long created, exited, kernel, user;
        return expected > 0 && GetProcessTimes(h, out created, out exited, out kernel, out user) && created == expected;
    }

    /// Ends processes the way Task Manager's End task does: first asks each one to close (WM_CLOSE to every one of
    /// its top-level windows, hidden tray windows included, so it can save and exit cleanly), waits up to graceMs,
    /// then force-ends whatever is still running, unless it is now showing a window (a save prompt): that one is left
    /// for the user. Processes that fail MayTerminate are left alone. startTimes (required, same order as pids) are
    /// the creation times seen by the scan: a PID that now belongs to a different process is skipped. Each process
    /// is held open from the check to the kill, so its PID cannot be reused in between. Returns every PID whose exit we did
    /// not confirm, including expired selections and access failures.
    public static int[] Terminate(int[] pids, long[] startTimes, int graceMs) { return Terminate(pids, startTimes, graceMs, false); }

    public static int[] Terminate(int[] pids, long[] startTimes, int graceMs, bool released) {
        var held = new Dictionary<int, IntPtr>();
        var survivors = new List<int>();
        var noAsk = new HashSet<uint>();
        try {
            for (int i = 0; i < pids.Length; i++) {
                int id = pids[i];
                if (held.ContainsKey(id)) continue;
                Process p;
                try { p = Process.GetProcessById(id); } catch { survivors.Add(id); continue; }
                bool allowed;
                using (p) { allowed = MayTerminate(p, released); }
                if (!allowed) { survivors.Add(id); continue; }
                IntPtr h = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, false, id);
                if (h == IntPtr.Zero) { survivors.Add(id); continue; }
                long expected = (startTimes != null && i < startTimes.Length) ? startTimes[i] : 0;
                bool critical;
                if (!SameInstance(h, expected) || HandleExited(h) || !IsProcessCritical(h, out critical) || critical) {
                    CloseHandle(h);
                    survivors.Add(id);
                    continue;
                }
                held[id] = h;
                // Explorer is never asked to close: its desktop and taskbar would open the Shut Down dialog and its
                // helper windows would be torn down one by one. It is ended directly, and Windows restarts it.
                try { using (var q = Process.GetProcessById(id)) { if (string.Equals(q.ProcessName, "explorer", StringComparison.OrdinalIgnoreCase)) noAsk.Add((uint)id); } } catch { }
            }

            var ids = new HashSet<uint>();
            foreach (var id in held.Keys) ids.Add((uint)id);
            if (graceMs > 0 && ids.Count > 0) {
                // An app with visible windows is asked through those only (like Task Manager), so it can ask to save;
                // closing its hidden helper windows can make it quit without asking. A background app has only hidden
                // windows (tray icon, message window), and those are asked instead.
                var hasVisible = new HashSet<uint>();
                EnumWindows((h, l) => {
                    uint pid;
                    GetWindowThreadProcessId(h, out pid);
                    if (ids.Contains(pid) && IsWindowVisible(h)) hasVisible.Add(pid);
                    return true;
                }, IntPtr.Zero);
                EnumWindows((h, l) => {
                    uint pid;
                    GetWindowThreadProcessId(h, out pid);
                    if (ids.Contains(pid) && !noAsk.Contains(pid) && (!hasVisible.Contains(pid) || IsWindowVisible(h)) && !IsShellWindow(h)) PostMessage(h, 0x0010 /*WM_CLOSE*/, IntPtr.Zero, IntPtr.Zero);
                    return true;
                }, IntPtr.Zero);
                var clock = Stopwatch.StartNew();
                while (clock.ElapsedMilliseconds < graceMs) {
                    bool all = true;
                    foreach (var h in held.Values) if (!HandleExited(h)) { all = false; break; }
                    if (all) break;
                    Thread.Sleep(100);
                }
            }
            foreach (var kv in held) {
                if (HandleExited(kv.Value)) continue;
                if (graceMs > 0 && !noAsk.Contains((uint)kv.Key) && ShowsResponsiveWindow(kv.Key)) continue;   // waiting on the user (save prompt)
                bool critical;
                if (IsProcessCritical(kv.Value, out critical) && !critical) TerminateProcess(kv.Value, 1);
            }
            foreach (var kv in held) {
                if (WaitForSingleObject(kv.Value, 1000) != 0) survivors.Add(kv.Key);
            }
        } finally {
            foreach (var h in held.Values) CloseHandle(h);
        }
        return survivors.ToArray();
    }

    // ---------------------------------------------------------------------------------------------------------------
    // Deep scan: one fast snapshot of every process on the PC, every session included
    // ---------------------------------------------------------------------------------------------------------------
    public class ProcFact {
        public int Id; public int ParentId; public string Name; public string ParentName; public int SessionId;
        public string Path; public string Company; public string Description; public long WorkingSet;
        public bool Critical; public bool CriticalKnown; public bool DetailsHidden;
        public bool IsCurrentUser; public string Owner;
        public double CpuPercent = -1; public long IoPerSecond = -1;
        internal long CpuTime, SampleTicks, IoBytes = -1;
        public long StartTime;   // FILETIME of creation, 0 when Windows will not say (used to reject reused PIDs)
        public bool ServiceAccount;   // runs as SYSTEM, LOCAL/NETWORK SERVICE or a service SID, or its owner is unreadable
    }

    static readonly Dictionary<string, string[]> VersionCache = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase);

    static string[] VersionInfo(string path) {
        string[] v;
        lock (VersionCache) { if (VersionCache.TryGetValue(path, out v)) return v; }
        v = new string[] { null, null };
        try {
            var fvi = FileVersionInfo.GetVersionInfo(path);
            v[0] = string.IsNullOrWhiteSpace(fvi.CompanyName) ? null : fvi.CompanyName.Trim();
            v[1] = string.IsNullOrWhiteSpace(fvi.FileDescription) ? null : fvi.FileDescription.Trim();
        } catch { }
        lock (VersionCache) { VersionCache[path] = v; }
        return v;
    }

    /// Every running process with what the rules need: image path, company and description (from the file's
    /// version resource), session, parent and Windows' critical flag. Details Windows will not reveal (protected
    /// processes, or no administrator rights) are left empty and DetailsHidden is set.
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetProcessTimes(IntPtr h, out long creation, out long exit, out long kernel, out long user);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern IntPtr OpenSCManager(string machine, string database, uint access);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern IntPtr OpenService(IntPtr scm, string name, uint access);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool QueryServiceConfig2(IntPtr service, uint infoLevel, out uint buffer, uint size, out uint needed);
    [DllImport("advapi32.dll")]
    static extern bool CloseServiceHandle(IntPtr h);

    /// Windows' own protection level for a service (SERVICE_CONFIG_LAUNCH_PROTECTED): 0 = none, 1 = Windows,
    /// 2 = Windows light, 3 = antimalware light; -1 when it cannot be read. A protected service is never stopped.
    public static int ServiceLaunchProtection(string name) {
        IntPtr scm = OpenSCManager(null, null, 0x0001 /*SC_MANAGER_CONNECT*/);
        if (scm == IntPtr.Zero) return -1;
        try {
            IntPtr svc = OpenService(scm, name, 0x0001 /*SERVICE_QUERY_CONFIG*/);
            if (svc == IntPtr.Zero) return -1;
            try {
                uint level, needed;
                return QueryServiceConfig2(svc, 12 /*SERVICE_CONFIG_LAUNCH_PROTECTED*/, out level, 4, out needed) ? (int)level : -1;
            } finally { CloseServiceHandle(svc); }
        } finally { CloseServiceHandle(scm); }
    }

    [StructLayout(LayoutKind.Sequential)]
    struct ServiceStatus {
        public uint Type, State, Accepted, Error, SpecificError, Checkpoint, WaitHint, Pid, Flags;
    }
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool QueryServiceStatusEx(IntPtr service, int info, out ServiceStatus status, int size, out int needed);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool ControlService(IntPtr service, uint control, out ServiceStatus status);

    // ServiceController.Stop() can recursively stop dependents. Request only the selected service.
    // The SCM rejects the request if a new dependent started after the scan.
    public static void StopSelectedService(string name, int pid, long started) {
        IntPtr scm = OpenSCManager(null, null, 1);
        if (scm == IntPtr.Zero) throw new Win32Exception();
        try {
            IntPtr service = OpenService(scm, name, 0x25 /*QUERY_CONFIG | QUERY_STATUS | STOP*/);
            if (service == IntPtr.Zero) throw new Win32Exception();
            try {
                uint level, size;
                if (!QueryServiceConfig2(service, 12, out level, 4, out size) || level != 0)
                    throw new InvalidOperationException("Windows protects this service or its protection level is unavailable.");
                ServiceStatus status;
                int needed;
                if (!QueryServiceStatusEx(service, 0, out status, Marshal.SizeOf(typeof(ServiceStatus)), out needed))
                    throw new Win32Exception();
                if (status.State != 4 || (status.Accepted & 1) == 0 || pid <= 4 || status.Pid != pid)
                    throw new InvalidOperationException("The service changed or no longer accepts a stop request.");
                IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
                if (h == IntPtr.Zero) throw new Win32Exception();
                try {
                    if (!SameInstance(h, started)) throw new InvalidOperationException("Service host changed. Rescan first.");
                    if (!ControlService(service, 1 /*SERVICE_CONTROL_STOP*/, out status)) throw new Win32Exception();
                } finally { CloseHandle(h); }
            } finally { CloseServiceHandle(service); }
        } finally { CloseServiceHandle(scm); }
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool GetTokenInformation(IntPtr token, int infoClass, IntPtr info, int length, out int returned);

    static void ReadOwner(IntPtr process, ProcFact fact, SecurityIdentifier current) {
        fact.ServiceAccount = true;
        IntPtr token;
        if (!OpenProcessToken(process, 0x0008 /*TOKEN_QUERY*/, out token)) return;
        try {
            int len;
            GetTokenInformation(token, 1 /*TokenUser*/, IntPtr.Zero, 0, out len);
            if (len <= 0) return;
            IntPtr buf = Marshal.AllocHGlobal(len);
            try {
                if (!GetTokenInformation(token, 1, buf, len, out len)) return;
                var sid = new SecurityIdentifier(Marshal.ReadIntPtr(buf));
                string s = sid.Value;
                fact.IsCurrentUser = sid.Equals(current);
                fact.Owner = fact.IsCurrentUser ? Environment.UserName :
                    s == "S-1-5-18" ? "SYSTEM" : s == "S-1-5-19" ? "LOCAL SERVICE" :
                    s == "S-1-5-20" ? "NETWORK SERVICE" : s;
                fact.ServiceAccount = s == "S-1-5-18" || s == "S-1-5-19" || s == "S-1-5-20" ||
                    s.StartsWith("S-1-5-80-") || s.StartsWith("S-1-5-82-") || s.StartsWith("S-1-5-90-") || s.StartsWith("S-1-5-96-");
            } finally { Marshal.FreeHGlobal(buf); }
        } catch { fact.ServiceAccount = true; }
        finally { CloseHandle(token); }
    }

    [StructLayout(LayoutKind.Sequential)]
    struct IoCounters {
        public long Reads, Writes, Other, ReadBytes, WriteBytes, OtherBytes;
    }
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetProcessIoCounters(IntPtr h, out IoCounters counters);

    // Take the second sample after the service and driver queries, off the UI thread.
    public static void MeasureActivity(List<ProcFact> facts) {
        long latest = 0;
        foreach (var f in facts) latest = Math.Max(latest, f.SampleTicks);
        if (latest == 0) return;
        int delay = 300 - (int)((Stopwatch.GetTimestamp() - latest) * 1000 / Stopwatch.Frequency);
        if (delay > 0) Thread.Sleep(delay);
        foreach (var f in facts) {
            if (f.StartTime <= 0) continue;
            IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, f.Id);
            if (h == IntPtr.Zero) continue;
            try {
                long created, exited, kernel, user;
                if (!GetProcessTimes(h, out created, out exited, out kernel, out user) || created != f.StartTime) continue;
                double seconds = (Stopwatch.GetTimestamp() - f.SampleTicks) / (double)Stopwatch.Frequency;
                if (seconds <= 0) continue;
                f.CpuPercent = Math.Min(100, Math.Max(0, (kernel + user - f.CpuTime) / (100000.0 * seconds * Environment.ProcessorCount)));
                IoCounters io;
                if (f.IoBytes >= 0 && GetProcessIoCounters(h, out io))
                    f.IoPerSecond = Math.Max(0L, (long)((io.ReadBytes + io.WriteBytes - f.IoBytes) / seconds));
            } finally { CloseHandle(h); }
        }
    }

    public static List<ProcFact> Snapshot() {
        var parents = ReadParents(null);
        SecurityIdentifier current;
        using (var identity = WindowsIdentity.GetCurrent()) current = identity.User;
        var list = new List<ProcFact>();
        var names = new Dictionary<int, string>();
        foreach (var p in Process.GetProcesses()) {
            using (p) {
                var f = new ProcFact();
                try {
                    f.Id = p.Id; f.Name = p.ProcessName; f.SessionId = p.SessionId;
                    try { f.WorkingSet = p.WorkingSet64; } catch { }
                } catch { continue; }
                int pp; f.ParentId = parents.TryGetValue(f.Id, out pp) ? pp : 0;
                names[f.Id] = f.Name;

                IntPtr h = f.Id > 4 ? OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, f.Id) : IntPtr.Zero;
                if (h != IntPtr.Zero) {
                    try {
                        var sb = new StringBuilder(1024);
                        int size = sb.Capacity;
                        if (QueryFullProcessImageName(h, 0, sb, ref size)) f.Path = sb.ToString(0, size);
                        bool critical;
                        f.CriticalKnown = IsProcessCritical(h, out critical);
                        f.Critical = f.CriticalKnown && critical;
                        long created, exited, kernel, user;
                        if (GetProcessTimes(h, out created, out exited, out kernel, out user)) {
                            f.StartTime = created;
                            f.CpuTime = kernel + user;
                            f.SampleTicks = Stopwatch.GetTimestamp();
                            IoCounters io;
                            if (GetProcessIoCounters(h, out io)) f.IoBytes = io.ReadBytes + io.WriteBytes;
                        }
                        ReadOwner(h, f, current);
                    } finally { CloseHandle(h); }
                }
                else f.ServiceAccount = true;
                if (f.Path != null) { var v = VersionInfo(f.Path); f.Company = v[0]; f.Description = v[1]; }
                else f.DetailsHidden = true;
                list.Add(f);
            }
        }
        foreach (var f in list) { string n; if (names.TryGetValue(f.ParentId, out n)) f.ParentName = n; }
        return list;
    }


    public static List<WinItem> GetTaskbarWindows() {
        var list = new List<WinItem>();
        var seenPids = new HashSet<uint>();
        uint currentPid = (uint)System.Diagnostics.Process.GetCurrentProcess().Id;

        IntPtr hDesk = OpenDesktop("Default", 0, false, 0x0100 | 0x0040 | 0x0001);
        EnumWindowsProc visit = (hWnd, lParam) => {
            CheckHwnd(hWnd, list, seenPids, currentPid);
            return true;
        };
        if (hDesk != IntPtr.Zero) {
            try {
                if (!EnumDesktopWindows(hDesk, (hwnd, arg) => visit(hwnd, arg), IntPtr.Zero)) throw new Win32Exception();
            } finally { CloseDesktop(hDesk); }
        } else if (!EnumWindows(visit, IntPtr.Zero)) throw new Win32Exception();

        return list;
    }
}
