# Installation

This chapter covers installing x-raygun and the external tools it uses, and checking your setup with `xraygun doctor`. It also covers Windows and WSL2.

## Basic installation

You need Python 3.10 or later.

```bash
git clone https://github.com/g2hsec/x-raygun.git
cd x-raygun
python3 -m venv .venv
. .venv/bin/activate                 # on Windows, use the commands in the Windows section
pip install -e .
xraygun --version                    # xraygun 0.1.0
```

You can explore the interface in a simulation without a device or an app. Run this command, then open `http://127.0.0.1:8765` in your browser. The interface, reports, and checklist are in Korean.

```bash
xraygun serve --demo android
```

To test a real app, install the packages and tools you need from the sections below, then continue with [Preparing devices](devices.md) and [Configuration file](configuration.md).

## Optional packages

```bash
pip install -e '.[apk]'               # direct APK analysis
pip install -e '.[hooks]'             # Frida hooks and dumps
pip install -e '.[traffic]'           # direct import of .mitm files
pip install -e '.[dev]'               # running the tests
pipx install --python 3.12 mitmproxy  # mitmdump for live traffic capture (separate environment)
```

| Extra | Installs | Notes |
|---|---|---|
| `apk` | androguard 4.1 or later | Reads `AndroidManifest.xml` straight from the APK. Not needed if your configuration points to a manifest decoded with apktool |
| `hooks` | frida 17.26 or later, below 18 | Must be the same version as `frida-server` on the device |
| `traffic` | mitmproxy 12 | Installed only on Python 3.12 or later |
| `dev` | pytest, starlette 1.7 or later | Needed only if you work on the tool itself |

- Install `mitmdump` with pipx or in its own virtual environment, not in the project's environment. It needs Python 3.12 or later.
- On Python 3.10 and 3.11 you cannot import `.mitm` files directly. Replay them with `mitmdump` from a separate environment, or export them as HAR and import that. See [Traffic and proxies](traffic.md).
- You do not need `frida-tools`. It pins `websockets` below 14, so if you want it, install it in a separate virtual environment.

## External tools

Install only the tools for the platform you test, and add them to `PATH`.

### Android

| Tool | Purpose | Without it |
|---|---|---|
| `adb` (SDK Platform-Tools) | Device connection, device checks, `xraygun pull` | No device checks |
| `apktool` (Java 11 or later) | Decodes the manifest and `res/xml` from the APK | jadx output or androguard is used instead. androguard cannot read the rule files in `res/xml` |
| `jadx` (Java 11 or later) | Recovers Java source from the APK | No input for the source and secret checks |
| `apksigner` (SDK Build-Tools, optional) | Records the signer fingerprint during `xraygun pull` | The record has no signer information |

### iOS

| Tool | Purpose | Without it |
|---|---|---|
| `idevice_id`, `ideviceinfo` (libimobiledevice) | Device identification and details | The connection and basic details (name, model, version) are read through usbmuxd |
| `idevicesyslog`, `idevicescreenshot` (libimobiledevice) | System log, screenshots | No log checks or screenshots |
| `ideviceinstaller` (1.1.x, or 1.2.0 or later) | List of installed apps | The device information and jailbreak detection checks end as `확인필요` (Needs review) or an error |
| `pymobiledevice3` (optional) | Screenshots on iOS 17 or later. You run it yourself | Take the screenshot on the device |
| `ssh`, `scp`, `ssh-keyscan` (OpenSSH, optional) | [Reading app files](dump.md#connect-to-a-jailbroken-iphone-over-ssh) on a jailbroken device, `xraygun ca check --ssh` | Use dumps for app files. Check certificate trust on the device screen and record it |

`idevicescreenshot` does not support iOS 17 or later. `xraygun ca check --ssh` supports public key authentication only.

### Hooks and traffic

| Tool | Purpose | Without it |
|---|---|---|
| `frida-server` (on the device) | Hooks and [Frida dumps](dump.md). Rooted Android 10–15, jailbroken iOS 15–17 | The hook status is `분리됨` (Detached) and hook checks stay `미점검` (Not tested) |
| `mitmdump` (mitmproxy 12) | Live traffic capture, `.mitm` replay | No live capture. You can still import files |
| Burp Suite 2025 with the forwarder extension | Live capture of Burp traffic. Build with JDK 21 and Gradle 8 | Import a Save items XML file |
| `node` 20.6 or later | Builds the Caido forwarder plugin | Import a Caido export file |

- Use the same version of `frida-server` as `frida` on your PC. [Preparing devices](devices.md) explains how to install it.
- Build and setup guides (in Korean): [Burp forwarder extension](../../../contrib/burp-xraygun-forwarder/README.md), [Caido forwarder plugin](../../../contrib/caido-xraygun-forwarder/README.md).

### Install commands by operating system

```bash
# Debian, Ubuntu
sudo apt install adb apktool libimobiledevice-utils ideviceinstaller
# jadx: unpack the zip from https://github.com/skylot/jadx/releases and add its bin folder to PATH
# apksigner: add the build-tools/<version> folder of the Android SDK to PATH

# macOS (Homebrew)
brew install --cask android-platform-tools
brew install apktool jadx libimobiledevice ideviceinstaller
```

### Proxy CA files

The file to use for the `traffic.ca_file` setting and the `xraygun ca` commands depends on your proxy.

| Proxy | File | Download address on the device |
|---|---|---|
| mitmproxy | `.mitmproxy/mitmproxy-ca-cert.pem` in your home folder (the default) | `http://mitm.it` |
| Burp Suite | `cacert.der` exported from the Proxy settings | `http://burpsuite` |
| Caido | The downloaded `ca.crt` | `http://<host>:8080/ca.crt` |

## Check your setup

```bash
xraygun doctor                       # tools and connected devices
xraygun doctor -p xraygun.yaml       # also the project's device, hooks, and proxy
xraygun doctor --demo ios            # simulated project
```

The command prints a table with the purpose, platform, and status of each component: `설치` (Installed), `미설치` (Not installed), `연결됨` (Connected), or `미연결` (Not connected). Connected devices and suggested fixes follow the table.

- You can ignore `미설치` for tools the platform you test does not need.
- If hooks or traffic are not turned on in the configuration, their rows show `비활성` (Disabled). This is not an installation problem.
- With a project, the command also checks the device connection and users, whether the `frida-server` version matches, and traffic reception. On Android it also checks the device proxy and the proxy CA.
- Add `--json` to use the result in another program. [Commands](commands.md) has sample output.

## Windows

### What is supported

| Task | Windows |
|---|---|
| Android checks | Supported |
| iOS static checks (IPA, `.app`) | Supported |
| iOS connection check, hooks, dumps, SSH over USB | Supported. Needs iTunes or the Apple Devices app |
| iOS system log, screenshots, installed app list | Not supported. Use WSL2, macOS, or Linux |

libimobiledevice has no official Windows build. If a third-party build is on `PATH`, x-raygun tries it but the results are not guaranteed.

### Install with PowerShell

Run these commands in the folder where you cloned the repository. Change the tool folders to match your PC, and add Java 11 or later to `PATH` as well.

```powershell
py -3.13 -m venv .venv
Set-ExecutionPolicy -Scope Process Bypass        # allow scripts in this window only
.\.venv\Scripts\Activate.ps1
pip install -e '.[apk,hooks]'
$env:PYTHONUTF8 = "1"                            # to make it permanent: setx PYTHONUTF8 1
$env:Path += ";C:\platform-tools;C:\apktool;C:\jadx\bin"
adb start-server
xraygun doctor
```

Install `mitmdump` with the installer from mitmproxy.org or with the pipx command above.

### Things to watch for

- If the `xraygun` command is not found, activate the virtual environment in the repository folder. To run it without activating, use `.\.venv\Scripts\python.exe -m xraygun`.
- Do not run commands inside a folder that holds the app under test, such as decompiled output. Windows looks for executables in the current folder before `PATH`.
- Do not use spaces, `&`, `^`, `%`, or exclamation marks in the paths of the APK and output folders. `apktool.bat` and `jadx.bat` interpret them differently.
- In `xraygun.yaml`, put paths in single quotes, as in `'C:\work\app.apk'`, or write `C:/work/app.apk`. `\w` inside double quotes is a YAML error.
- Put notes that contain `$` in single quotes. Inside double quotes PowerShell expands it as a variable.
- Save reports with `xraygun report -o report.md` instead of redirection. `Tee-Object` in PowerShell 5.1 writes UTF-16.
- Run the terminal UI (`xraygun start`, `xraygun tui`) in Windows Terminal. PowerShell ISE is not supported.

## Connect devices to WSL2

To check the iOS system log, screenshots, and app list on a Windows PC as well, pass the USB device to WSL2 with usbipd-win. Run `bind` once in an administrator PowerShell, and `attach` each time you reconnect the device.

```powershell
winget install usbipd
usbipd list                                      # find the BUSID of the device
usbipd bind --busid <BUSID>
usbipd attach --wsl --busid <BUSID>
```

Install the tools and run the server in Ubuntu on WSL2. Install x-raygun separately inside WSL2.

```bash
sudo apt install adb apktool libimobiledevice-utils ideviceinstaller usbmuxd
adb devices                                      # allow USB debugging on the device again
xraygun serve -p xraygun.yaml                    # open http://127.0.0.1:8765 in your Windows browser
```

- Keep the default server address `127.0.0.1`. Your Windows browser can reach it directly.
- iOS devices must trust the computer, and screenshots also need a developer disk image. See [Preparing devices](devices.md).
- To use an Android device without passing it through, run `adb kill-server` on Windows, then keep `adb -a nodaemon server start` running, and set the environment variable `ADB_SERVER_SOCKET=tcp:<Windows IP>:5037` in WSL2. Both sides need the same adb version. `-a` also accepts connections from other PCs, so use it only on a network you trust.

## Use a separate PC to control the server

You can connect the device to a Linux or macOS machine and control it from Windows. The controlling PC does not need adb or libimobiledevice. First start an SSH server and `xraygun serve` on the machine with the device.

```powershell
ssh -N -L 8765:127.0.0.1:8765 user@engine-host   # leave this window open and run the next command in a new one
xraygun status --server http://127.0.0.1:8765
```

- Open `http://127.0.0.1:8765` in your browser. Commands that connect to a running server, such as `tui`, `status`, `store`, and `report`, take its address with `--server`. The default is `http://127.0.0.1:8765`, so you can omit it if you use the same port.
- Use SSH rather than opening the server with `--host 0.0.0.0`. [Security and limits](security.md) explains why.

## Troubleshooting

| Message | What to do |
|---|---|
| `포트 사용 중: …` (Port in use) | Choose another port with `--port`, or stop the x-raygun that is already running |
| `오류: 상태 파일을 읽지 못함: …` (Cannot read the state file) | Close the program that has the file open (editor, antivirus, sync tool) and start again |
| `오류: 트래픽 기록 파일을 읽지 못함: …` (Cannot read the traffic record file) | Same as above |
| `상태 파일 저장 실패 (…)` (Failed to save the state file) | Check file locks and write permission. x-raygun keeps running and tries again at the next save |

- If the state file (`.xraygun/state.json` by default) or the traffic records cannot be read, x-raygun stops with exit code 1 so that it does not overwrite your saved verdicts.
- A damaged state file is kept as `state.json.<time>.bak`, and x-raygun starts without the saved verdicts. Damaged traffic records are copied too.
