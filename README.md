# Pangolin Newt Installer (Windows)

One exe that a technician double-clicks on a new Windows computer. It connects
that computer to our Pangolin network as a "site", installs the connector as a
Windows service that starts with the machine, and turns on SSH for remote
support.

Nothing is opened inbound for the tunnel: the connector dials **out** to the
Pangolin server on TCP 443.

## Download

The current build is attached to this repository's
[Releases page](../../releases/latest). Download `PangolinNewtInstaller.exe`
from the latest release - no account is needed.

- Installer version: 1.0.0
- Bundled connector: newt 1.22.2 (pinned, SHA-256 verified at install time)
- The release build may carry a default Pangolin server address; the command
  copied from the dashboard always overrides it.

---

## The easy way (what a technician does)

1. Copy `PangolinNewtInstaller.exe` to the computer and double-click it.
2. Click **Yes** on the Windows "Administrator" prompt.
3. In the Pangolin dashboard, open the site and copy the install command.
   It looks like this (one line):

   ```
   newt.exe --id 31frd0uzbjvp721 --secret h51mlk... --endpoint https://pangolin.example.com
   ```

4. Paste that whole line into the black window and press **Enter**.
5. Check the details it shows, press **Enter** again to accept.
6. Wait. It downloads the connector, tests the code, installs the service and
   starts SSH. This usually takes 1-3 minutes.
7. When it says **SUCCESS**, the site should show **ONLINE** in Pangolin within
   a minute.

If you only have the ID and Secret (not the full command), paste them when
asked. If the command does not include the server address, press Enter to
accept the default, or type the address shown in the dashboard.

### What success looks like

```
  RESULT: SUCCESS - this computer is now connected to Pangolin
  Service         : NewtWireguardService - running - automatic start
  SSH access      : enabled - sshd running, inbound TCP 22 allowed
```

### If it does not work

The program explains what failed and writes a log. Send the log file it names
(under `C:\ProgramData\PangolinSetup\logs\`) to IT. Common messages:

| Message | Meaning |
|---|---|
| `the server rejected the site code` | Wrong ID/secret or the site was deleted. Copy the command from the dashboard again. |
| `cannot reach the Pangolin server` | Internet, proxy or firewall problem on this computer. |
| `Could not download the connector program` | GitHub is blocked. Put `newt_windows_amd64.exe` next to the installer (or use `--newt-exe`) and run again. |
| `the tunnel has not confirmed yet` | Service is installed and retrying. Check the dashboard in a minute. |

---

## Command line (for IT)

```
PangolinNewtInstaller.exe                        guided install
PangolinNewtInstaller.exe --command "<paste>"    unattended install
PangolinNewtInstaller.exe --id <id> --secret <secret> [--endpoint <url>]
PangolinNewtInstaller.exe --provisioning-key spk-... [--name SITE-NAME]
PangolinNewtInstaller.exe --status               what is installed, is it healthy
PangolinNewtInstaller.exe --uninstall [--purge]  remove the service
PangolinNewtInstaller.exe --enable-ssh           only install OpenSSH + firewall rule
```

Useful switches:

| Switch | Effect |
|---|---|
| `--ssh-key <key-or-file>` | Authorise a public key for Administrator logins (keyless SSH) |
| `--no-ssh` | Do not touch SSH during install |
| `--ssh-private-only` | Allow TCP 22 on Domain + Private profiles only (default: all) |
| `--skip-test` | Skip the 30-second credential test before installing |
| `--debug-log` | Write the connector's debug log (more detail for support) |
| `--verbose` | Show technical detail on screen as well as in the setup log |
| `--yes` | Do not ask for confirmation |
| `--newt-exe <path>` | Use a pre-staged `newt.exe` instead of downloading |

Exit codes: `0` installed/running, `1` failed or the server rejected the site,
`2` no site code supplied, `3` elevation problem.

### What it changes on the computer

| Path / object | Purpose |
|---|---|
| `C:\Program Files\newt\newt.exe` | The Pangolin connector (newt 1.22.2, pinned + SHA-256 verified) |
| `C:\ProgramData\newt\newt-client\config.json` | Credentials; ACL restricted to SYSTEM + Administrators |
| `C:\ProgramData\newt\service_args.json` | Makes the service read the config file (keeps secrets off the command line) |
| `C:\ProgramData\newt\logs\newt.log` | Connector log |
| `C:\ProgramData\PangolinSetup\logs\install-*.log` | Installer log (secrets redacted) |
| Service `NewtWireguardService` | Runs as LocalSystem, Automatic start, restart-on-failure |
| Service `sshd` + firewall rule `OpenSSH-Server-In-TCP` | Only when the SSH step runs |

The installer is idempotent: running it again stops and replaces the existing
service, backs up the old config, and restores it if the new code is rejected.

### Security notes

* The secret is never printed, never logged, and never placed on a service
  command line. It lives only in the ACL-restricted config file.
* The connector binary is downloaded from the official GitHub release and
  checked against a pinned SHA-256 (`272ff70d…3be7`). A mismatch aborts.
* If GitHub is blocked, the installer can fall back to a mirror configured at
  build time (`mirror_base` in `build_config.json`) serving the same pinned
  `newt_windows_amd64.exe`.
* The exe is **not code-signed**. Windows SmartScreen may show "Windows
  protected your PC" the first time it is run from a downloaded copy - choose
  **More info → Run anyway**, or sign the exe with the company certificate.

---

## Building it

Needs Python 3.11 and internet access for PyInstaller's dependencies.

### Build-time defaults

`src/build_config.json` holds the generic defaults (`default_endpoint`,
`mirror_base`). To build for a specific deployment without changing the
published source, create `local/build_config.json` (gitignored) with the same
keys - `build.ps1` embeds that file instead. The command copied from the
dashboard always overrides the default.

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
```

The result is `dist\PangolinNewtInstaller.exe`. The build pins newt's version
and hash in `src\pangolin_newt_installer.py` (`NEWT_VERSION`, `NEWT_SHA256`);
update both together when deliberately bumping the connector.

### Layout

```
src\pangolin_newt_installer.py   the whole installer (single file, commented)
version_info.txt                 Windows version resource for the exe
assets\app.ico                   icon
tools\make_icon.py               regenerates the icon
build.ps1                        reproducible build
dist\PangolinNewtInstaller.exe   the deliverable
```
