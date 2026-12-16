<p align="center"><img src="icon.png" width="128" alt="Safe Background Task Killer icon"></p>

<h1 align="center">Safe Background Task Killer</h1>

<p align="center">Inspect Windows processes and services, end a selected task, or clear eligible background apps.<br>With a clear <b>Liquid Glass</b> interface inspired by Apple's macOS Tahoe.</p>

---

## Install (1 minute)

1. **Download**: click the green **Code** button → **Download ZIP**, then unzip it anywhere (for example `Documents\Safe Background Task Killer`).
2. **Double-click `Install.cmd`**. It creates the shortcuts:
   - **Safe Background Task Killer**: the dashboard (Desktop + Start Menu)
   - **Safe Background Task Killer (Quick Purge)**: one click, no window, shows a small summary
3. Open **Safe Background Task Killer**. Press **Ctrl+F** to find a task, or review **Background** before using **Purge**.

The dashboard requests administrator access through Windows UAC. Declining opens standard mode. Click **Run as admin** to ask again. The elevated window rescans, so you can check your selection before taking action. Run this app only from a trusted folder. The elevated dashboard runs the PowerShell and C# code in that folder.

Quick Purge uses the permissions of its launcher. To request elevation for that command, use its `-Elevate` switch. The Quick Purge shortcut does not request elevation.

To remove the shortcuts, run `Install.cmd -Uninstall`, then delete the folder.

**Requirements:** Windows 10 or 11. Everything it needs is built into Windows: PowerShell 5.1 and .NET Framework 4.8. No downloads and no installers.

## Inspect and end a task

- **All Running** (`Ctrl+3`) shows one row per process and one per active service. A service host has its own process row. Its memory appears only once on this tab. The other tabs group related instances, and can show a dedicated host under its service.
- **Search** (`Ctrl+F`) matches the process name, display name, service, owner, path, parent, company or reason. A number matches an exact PID, including any service rows for that PID. Sort by RAM, CPU, I/O or name. Hover for owner, session, parent, start time and path when available. **F5** takes a new snapshot. The RAM ring updates live. Per-task CPU and I/O are samples taken during the scan.
- The **× icon** opens a confirmation showing the selected IDs. On a grouped row, it applies to those instances as a group. For one process use **All Running**. **Try close** sends a close request, waits up to two seconds and can force-end the process if no responsive window remains. **Kill now** ends the selection immediately. Either option can lose unsaved work. Cancel leaves the selection running.
- The **square icon** requests a stop for an eligible service through Windows. It checks for running dependents, verifies the service host and leaves startup settings unchanged. The dashboard never uses Kill to stop a service host.
- A **padlock** marks a task unavailable for manual action, including critical or unverifiable processes, security tools, service hosts, essential components, other users' apps, the dashboard and its launch chain. A **shield with an up arrow** indicates a need for additional permissions. Administrator access does not guarantee access to every protected process. Windows can hide details or refuse an action.
- **Red action icons** indicate tasks eligible at the last scan. **Gray action icons** allow a one-time manual action. Hover to see why Purge skips that task. Manual actions leave saved rules intact.

## How Purge works

The **green button** next to minimize (or `F11`, or a double-click on the title bar) fills the screen and shows everything at once, with no tabs: memory and the biggest memory users per app on the left, then Background, Protected and All Running side by side. Click an app under Biggest Memory Users to filter All Running to it. Click the green button again to go back to the small window.

**Background** (`Ctrl+1`) lists potential targets first and skipped items below. **Protected** (`Ctrl+2`) includes open apps, terminal work and kept apps. Search filters only the All Running view. Purge checks the full set of eligible targets.

The shared engine reads processes across sessions and Windows services that are running, paused or transitioning. It checks windows, parent relationships, user identity, service hosts, configuration and rules for Windows components, hardware, security, network connections and work in progress. If service discovery fails, it stops the scan. Missing or invalid `targets.json` blocks cleanup.

The engine spares ordinary user apps for the first 20 seconds. It also spares instances of the same executable when one uses at least 20% of one CPU core, reads or writes a combined 1 MB/s, or cannot be sampled. These are short samples. A quiet app could still contain unsaved work. Claude and ChatGPT desktop apps follow the same background checks as other tray apps. A hidden session can lose work if the app is idle during sampling. Open or minimized windows, terminal jobs and saved keep rules take priority.

Purge can close windowless user apps and selected updaters and utilities. **Scan and Purge** refreshes the eligible user apps when clicked, even if the previous scan found none. This includes apps you have since closed to the tray. The dashboard keeps system targets within the previous selection. The engine verifies PID and creation time before acting. Quick Purge uses the scan it just completed. Both check windows and service hosts again before closing processes. A one-time purge leaves newly started copies alone. Responsive windows such as save prompts are spared during automatic force closure.

The pink part of the ring estimates the working sets of eligible targets. Shared memory and changes in other apps affect the result. **Freed** shows the positive change in available physical memory across the operation.

### Saved rules and aggressive cleanup

Double-click an eligible row in Background or Protected to keep or release it. The lists in `targets.json` apply by name to future runs, including Quick Purge. `whitelistProcesses` and `keepServices` keep items, while `releasedProcesses` and `releasedServices` allow automatic closure where the safety rules permit it. Windows essentials, security tools and detected active dependencies stay protected. Use `Ctrl+,` to inspect the file. Avoid releasing services that run work you need.

**Hot Dang** asks before a more aggressive cleanup that can interrupt Windows features and vendor utilities. **Bodyguard** then watches for new background tasks and restarts. Turn it off with the shield button or close the dashboard. It attempts to restart automatic services it stopped under the additional Hot Dang rules. Some features may need a restart. Services you explicitly released are outside this restoration list.

### Try it without closing tasks

Run these commands from the application folder in Windows PowerShell 5.1.

```powershell
powershell.exe -NoProfile -STA -ExecutionPolicy Bypass -File .\KillBackgroundApps_GUI.ps1 -WhatIf
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\KillBackgroundApps.ps1 -WhatIf -NoPopup
```

The dashboard simulation opens without a UAC prompt. Its Kill and Purge actions show previews and double-clicking does not change saved rules. Add `-Elevate` to preview administrator mode. Use `-NoAutoElevate` for a standard launch, and `-Theme Light` or `-Theme Dark` to override the system theme.

### Verification

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Smoke.ps1
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Smoke.ps1 -LiveFixture
```

The first command checks the inventory and safety rules without closing anything. The second also creates two disposable instances of a temporary test app, checks that Kill ends exactly the selected one, and cleans up the other.

## Liquid Glass

The window is a clear pane of glass: whatever is behind it shows through. Its edges catch the light with specular highlights. The floating controls (the Purge button, the toolbar capsule, the tab selector and notifications) are real refracting glass, drawn by a small pixel shader that bends the content beneath them toward the rim, like Apple's Liquid Glass. The shader is compiled at launch with Windows' own `d3dcompiler_47.dll`. If the graphics card can't run it (for example over Remote Desktop), everything falls back to simple frosted glass.

## Files

| File | What it is |
| --- | --- |
| `Install.cmd` / `Install.ps1` | Creates or removes the shortcuts |
| `KillBackgroundApps_GUI.ps1` | The dashboard |
| `KillBackgroundApps.ps1` | Quick Purge (no window) plus its notification. Options include `-WhatIf`, `-NoPopup`, `-Quiet`, `-Elevate` |
| `PurgeEngine.ps1` / `PurgeEngine.cs` | The scan and Purge engine shared by both: finds windows, lists every process and service, closes things safely |
| `ProcessRules.ps1` | The rules: what is safe to close, and why everything else is kept |
| `LiquidGlass.cs` | The glass rendering engine. The C# sources are compiled at launch |
| `targets.json` | The keep lists (`whitelistProcesses`, `keepServices`) and released by you (`releasedProcesses`, `releasedServices`) |
| `run_app.vbs`, `run_gui.vbs`, `run_silent.vbs` | Silent launchers used by the shortcuts |

## Privacy

It runs entirely on your PC. No internet access, no telemetry, nothing is sent anywhere.

## License

[MIT](LICENSE). Free to use, change and share.
