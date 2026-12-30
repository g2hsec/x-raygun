# Preparing devices

Connect the Android device or iPhone you want to test, and give the tool the access it needs to read app data, attach hooks, and check traffic. When you finish, follow [Undo the changes](#undo-the-changes) to put the device back to its original state.

See [Installation](install.md) for the tools you need on the PC. The commands in this chapter read `xraygun.yaml` in the current folder. If you do not have one yet, create it with `xraygun init` ([Configuration file](configuration.md)). To use another file, add `-p FILE`.

What you need to prepare depends on what you want to test.

| Task | Android | iOS |
|---|---|---|
| Device information, logs, and screen checks | USB debugging | USB connection and trust |
| Reading the files and databases an app stores | Rooted device, or a debug build of the app | Jailbroken device with an SSH account, or a saved dump |
| Hooks | Rooted device with `frida-server` | Jailbroken device with the Frida package |
| Traffic | Device proxy and proxy CA | Wi-Fi proxy and proxy CA (set by hand) |

## Find and select a device

```bash
xraygun devices                       # connected devices, root or jailbreak, target app, frida-server
xraygun devices --use emulator-5554   # select the device to test (writes target.device)
xraygun doctor                        # check the PC tools and the device together
```

`xraygun devices` only reads state and writes nothing to the device. If you need to do something, it is listed under `조치` (Actions) below the table.

| State | Meaning | What to do |
|---|---|---|
| `사용 가능` (Ready) | You can test this device | Nothing |
| `승인 필요` (Unauthorized) | USB debugging is not allowed yet (Android) | Allow it in the USB debugging prompt on the device. If there is no prompt, tap Revoke USB debugging authorizations in Developer options and reconnect the cable |
| `신뢰 필요` (Not trusted) | The iPhone does not trust the PC (iOS) | Unlock the iPhone and tap Trust in the Trust This Computer prompt. If there is no prompt, reconnect the cable. On macOS and Linux, run `idevicepair pair` |
| `잠김` (Locked) | The device was not unlocked after a reboot, or the iPhone is locked | Unlock the screen |
| `응답 없음` (No response) | The device or `adb` does not answer | Reconnect the cable. If it continues, run `adb kill-server` and try again |
| `오류` (Error) | Recovery mode, no permission to access USB, and similar | Follow the text under `조치` |

- If two or more devices of the same platform are connected, you must choose one. Until you do, device checks are on hold.
- `--use` changes only `target.device` in the configuration file. Restart a running server to apply it.
- If you write `target.device` yourself, put quotes around a numeric serial that starts with `0`, as in `"0123456"`. Without quotes, YAML reads it as an octal number and the value changes.
- The server checks the connection every 5 seconds and shows the reason for a disconnect on the screen and in the run log. Change the interval with `engine.device_poll` ([Configuration file](configuration.md)).

## Android

### USB debugging

1. Open Settings > About phone and tap the build number 7 times to turn on Developer options.
2. Turn on USB debugging in Developer options.
3. Connect the USB cable and allow the USB debugging prompt on the device.
4. Run `xraygun devices` and check that the state is `사용 가능`.

### Work profile and Secure Folder

An app installed only in a work profile or in Samsung Secure Folder belongs to a different Android user id. The tool looks for the user that has the app, starting with the main user (0). If several users have the app, set the one you want to test.

```bash
adb shell pm list users     # find the user id
xraygun pull --list         # apps of the user set in target.extra.user
```

```yaml
target:
  platform: android
  package: com.example.app
  extra:
    user: 10                # 0 main user, 10 work profile, 150 Secure Folder. Can differ by device
```

If the value is not an integer of 0 or more, device checks end with `오류`. The `기기 사용자` (Device user) row of `xraygun doctor` shows whether the user exists on the device.

### Rooted devices and emulators

Reading the app data folder (`/data/data/<package>`) requires a debug build of the app or root access. If you test a released app on a device without root, the storage checks stay at `확인필요` (Needs review). Use a rooted device, or an emulator that supports `adb root` (a Google APIs image without Google Play).

- On a Magisk device, a superuser prompt appears on first access. Allow `Shell` (`com.android.shell`) right away, because Magisk denies the request by itself after a short time (10 seconds by default). If you miss it, that check ends without access. Allow `Shell` in the superuser list of the Magisk app, and the tool reads the data in the next cycle.
- On an emulator with `adb root`, `su` has no `-c` option. Run the `adb shell "su -c 'COMMAND'"` lines in this chapter as `adb shell "COMMAND"`. `adb root` can remove `adb reverse`, so run it before you set the proxy.
- If you hide root from the target app with Magisk's Zygisk DenyList or Shamiko, the app may not see root or `frida-server`. If you then see no warning, that does not prove the app has no detection. Turn hiding off before you test detection.

### Install frida-server

You need it for hooks and memory dumps. It runs on rooted devices with Android 10 or later. `frida-server` on the device and `frida` on the PC must be the same version.

1. If `frida` is not installed on the PC, install the `hooks` extra from [Optional packages](install.md#optional-packages). Run `pip show frida` to get the version on the PC. Find the CPU type of the device in the operating system column of `xraygun devices`.
2. Download `frida-server-<version>-android-<type>.xz` from the [Frida releases page](https://github.com/frida/frida/releases). The type is `arm64` (`arm64-v8a`), `arm` (`armeabi-v7a`), `x86_64`, or `x86`.
3. Extract the file, copy it to the device, and run it as root. Replace the version in the example below with the version on your PC.

```bash
unxz frida-server-17.26.2-android-arm64.xz                       # on Windows, extract it with an archive tool
adb push frida-server-17.26.2-android-arm64 /data/local/tmp/frida-server
adb shell "chmod 755 /data/local/tmp/frida-server"
adb shell "su -c '/data/local/tmp/frida-server -D'"              # run in the background
xraygun devices                                                  # frida-server should be running and match the version on the PC
```

To stop and remove it:

```bash
adb shell "su -c 'killall frida-server'"
adb shell "rm -f /data/local/tmp/frida-server"
```

- `frida-server` stops when the device reboots. To test again, repeat only the command that runs it.
- You do not need `adb forward`. If `hooks.enabled: true` is set, the server connects on its own when it starts. If the app is not running, it waits in the `앱 대기` (Waiting for app) state. See [Hooks](hooks.md).
- Different major versions cannot connect. Smaller differences only cause a warning. With `hooks.version_policy: strict`, they are treated as errors.
- If you cannot use adb with the device, run `frida-server -l 0.0.0.0:27042` and set `hooks.remote` to `host:port`. Anyone on the same network can connect to it, so use it only on a test network and stop it when you finish.

### Set the proxy

Start the proxy on the PC first ([Traffic and proxies](traffic.md)). The commands below change the proxy for the whole device, so traffic from other apps also goes through the PC.

```bash
xraygun proxy set --usb 8080            # USB: adb reverse and device proxy 127.0.0.1:8080
xraygun proxy set 192.168.0.10:8080     # Wi-Fi: LAN address of the PC
xraygun proxy status                    # global and Wi-Fi proxy, adb reverse, reachability
xraygun proxy probe                     # check that the device can reach the proxy
```

To undo it:

```bash
xraygun proxy clear                     # turn the proxy off and remove the adb reverse the tool created
xraygun proxy restore                   # put back the proxy value from before the tool changed it
```

- The setting stays on the device after the command ends. If you stop the proxy on the PC without clearing the setting, apps on the device cannot connect.
- If the device already used a proxy, undo with `restore`, not `clear`. The previous value is kept per device in `flows/device_state.json` in the evidence folder, so connect the device whose proxy you changed and run it before you delete the evidence.
- If you press Ctrl-C while `proxy set` is running, it puts the previous value back and exits.
- A proxy you entered on the Wi-Fi settings screen is a separate value. `clear` does not remove it, so turn it off on the same screen.

Set the connection method in `traffic.transport`.

| Value | Method | Required setup |
|---|---|---|
| `usb` (default) | USB cable and `adb reverse` | The proxy can listen on `127.0.0.1` on the PC |
| `wifi` | PC address on the same Wi-Fi | Set the proxy and `traffic.proxy_listen` to the LAN address. Check whether the router isolates clients |
| `wireguard` | mitmproxy WireGuard mode | Use it for apps that ignore the proxy setting, such as apps with Flutter, raw sockets, or QUIC |
| `manual` | You set it up yourself | None |

For `wireguard`, add only the target app to Included Applications in the WireGuard app, and put the same package in `traffic.wireguard_apps`. The tool then treats the tunnel traffic as coming from the target app. When you finish, turn off the tunnel in the WireGuard app and delete it.

### Install the proxy CA

To see HTTPS content, the device must trust the CA of your proxy. Do not install the CA right away. To judge how the app validates certificates, capture in this order: without the CA, with the CA in the user store, then with the CA in the system store. [Traffic and proxies](traffic.md) describes the capture session for each step.

The tool looks for the CA file in `--file`, then `traffic.ca_file`, then the default mitmproxy location. mitmproxy creates its CA the first time it runs. Run `xraygun ca check` to see the current state. Without root it cannot read the user store, so look at Trusted credentials on the device instead.

User store (no root needed):

```bash
xraygun ca push             # copy the certificate to Download and /data/local/tmp on the device
```

1. Open Settings > Security > Encryption & credentials > Install a certificate > CA certificate. Menu names can differ by manufacturer.
2. Select `mitmproxy-ca.cer` in the `Download` folder. The first part of the file name is the tool set in `traffic.proxy_tool`.

An app with targetSdk 24 or later trusts a CA in the user store only if it is a debug build or its network security configuration allows it.

System store (root needed):

```bash
xraygun ca install --dry-run            # show the script and conditions, issue a confirmation token. Writes nothing to the device
xraygun ca install --confirm TOKEN      # install with the token (once, within 10 minutes)
xraygun ca uninstall                    # remove the installation
```

- This does not change `/system` on disk. It mounts a temporary store, with the existing certificates plus the proxy CA, over the original one. The temporary store is gone after a reboot.
- It can fail because of the manufacturer's security policy or the `su` implementation. If it fails partway, it unmounts the temporary store automatically. If HTTPS still does not work on the device after that, run `xraygun ca uninstall` or reboot.

`ca uninstall` does not remove a CA from the user store. Delete it yourself in Settings > Security > Trusted credentials > User tab.

### Device state during checks

These checks give useful results only when the device and the app are in the right state. If nothing was wrong at the moment of the check, treat that only as supporting evidence ([Verdict rules](verdicts.md)).

| Check | Required state |
|---|---|
| Storage | After you log in and use the main features |
| Logs | With the app running, while you use sensitive features such as login and payment |
| Screenshot protection, screenshots | The screen to test is in the foreground. Open each sensitive screen in turn |
| WebView debugging | A WebView screen is open, on a device with a `user` build |
| Whether the app is debuggable | A device with a `user` build. On `userdebug` and `eng` devices, every app is open to debuggers, so the check cannot tell them apart |
| Clipboard | Right after you copy a value on a sensitive screen. Android 12 and later hides the content, so use a hook or look at the device |
| Root, emulator, and instrumentation detection | The app is running on a rooted device, an emulator, or a device with `frida-server` running, respectively. For root and instrumentation, look at the screen yourself for warnings or blocked features |

### When storage checks stay at Needs review

Storage checks do not give `양호` (Pass), even when they find no plain text. If the evidence lists files that could not be read or interpreted, use the reason to decide what to do. If everything was read, look at the values in the `저장소` (Stores) tab and set the verdict yourself.

| Reason | What to do |
|---|---|
| No access to the app data folder | Allow the root request, or test a debug build |
| No stored files or entries | Log in, use the main features, and check again |
| `미판정 N개, 사유 ...` (N files not judged, with the reason) | Check the named files yourself. The tool cannot judge encrypted databases, Realm files, protobuf with an unknown structure, and similar |
| `1회 읽기 상한 초과` (Read limit per run exceeded) | With many files, wait, because reading continues in the next cycle. If the number does not go down, raise `max_total_bytes` |
| `크기 초과` (File too large) | The rest of a large file is not read. Raise `max_bytes` |
| `암호문 추정` (Probably ciphertext), `해시 추정` (Probably a hash) | Check where the key is kept, and check the hash algorithm, salt, and iteration count |

- The limits are check parameters in the checklist. See [Adding items and plugins](extending.md) to change them.
- A random value with the same length as a token can be marked `취약` (Vulnerable) even if it is ciphertext. If the app encrypted it, check where the key is kept and change the verdict.
- `해독 불가 인코딩 값 N개 별도` (N undecodable values, counted separately) in the summary is the number of values left out of the verdict because their content is unknown. Find out what they are for and whether they are encrypted, from the source or with a hook.
- The tool cannot tell which app created a file in a shared folder such as `Download`, so check those files yourself.
- The evidence and `state.json` keep the values found in their original form ([Security and limits](security.md)).

[Checks and standards](checks.md) and [section 5 of the design document](../../SPEC.md#5-플러그인-api-와-로스터) (in Korean) describe what each check reads and how it decides.

## iOS

The iOS steps have not been verified on a real iPhone yet.

### Connection and trust

1. Unlock the iPhone, connect it by USB, and tap Trust in the Trust This Computer prompt.
2. Run `xraygun devices` to see the UDID and the state. If there are two or more, choose one with `--use`. If you do not set a UDID, the tool uses only a device connected by USB.
3. Find the bundle ID of the target app and set it in `target.package`.

```bash
ideviceinstaller list --user            # list installed apps (1.2.0 or later)
ideviceinstaller -l                     # list installed apps (1.1.x)
```

On Windows, the tool needs iTunes or the Apple Devices app to find the iPhone. `libimobiledevice`, which the app list, system log, and screenshot checks use, has no official Windows release. Run those checks on macOS, Linux, or WSL2. Hooks and reading storage over SSH also work on Windows.

If the tool cannot find the app's logs, set `target.extra.process` to the name of the app's executable (`CFBundleExecutable`).

### What you can check with and without a jailbreak

| Check | Not jailbroken | Jailbroken |
|---|---|---|
| Device information, installed apps | Yes | Yes |
| System log | Yes | Yes |
| Screenshots | iOS 16 or earlier. On 17 or later, capture by hand | Same |
| Static analysis | Needs a decrypted IPA or `.app` | Same |
| Jailbreak detection | No, stays at `확인필요` | The tool collects facts and you decide |
| App storage | No, check by hand with the steps in the item | With an SSH account or a dump |
| Keychain | No | `xraygun dump keychain` |
| Proxy CA trust | Look at the settings screen and record it in the session yourself | `xraygun ca check --ssh` |
| Hooks | No | Yes |

Once you register an SSH account, the tool reads the files the app stores directly from the device. See [Dumps and iPhone access](dump.md) to add and remove accounts.

### System log and screenshots

iOS can hide values in the log as `<private>`. If only hidden values appear, the tool does not count them as exposed and leaves the item at `확인필요`. Install Apple's logging profile to see the values. When you finish, remove the profile in Settings > General > VPN & Device Management.

How to take a screenshot depends on the version.

- iOS 16 or earlier: mount the Developer Disk Image first (`ideviceimagemounter`).
- iOS 17 or later: the tool cannot take the screenshot and records `확인필요` once. Capture on the device, or use [pymobiledevice3](https://github.com/doronz88/pymobiledevice3). Put the file in `screenshots/` in the evidence folder and write its path in the note.

```bash
sudo pymobiledevice3 remote tunneld                     # keep it running and continue in another terminal
pymobiledevice3 mounter auto-mount                      # only if needed
pymobiledevice3 developer dvt screenshot screen.png
```

### Install Frida (jailbroken device)

This works on jailbroken iOS 15 to 17. Add the `https://build.frida.re` repository to the package manager on the device, and install the Frida package with the same version as `frida` on the PC. To undo it, remove the Frida package and the repository in the package manager. To choose the process to attach to, set `target.extra.process` to its name or pid.

### Proxy and CA

You cannot set these from the command line on iOS. `xraygun proxy guide --ios` shows the steps with the address of your PC filled in. Commands such as `proxy set`, `ca push`, and `ca install` are refused for iOS projects.

The proxy on the PC must listen on a LAN address. An iPhone cannot reach the default `127.0.0.1:8080`, so change both the proxy and `traffic.proxy_listen` to the LAN address.

1. Open Settings > Wi-Fi > (i) > Configure Proxy > Manual and enter the LAN address of the PC and the port. The setting applies only to that Wi-Fi network, not to cellular traffic.
2. Download the CA in Safari. The address is `http://mitm.it` for mitmproxy, `http://burpsuite` for Burp Suite, and `http://<PC address>:8080/ca.crt` for Caido.
3. Install the downloaded profile in Settings > General > VPN & Device Management.
4. Turn on full trust for the root certificate in Settings > General > About > Certificate Trust Settings.
5. Record the trust state in the capture session. The tool checks it on a jailbroken device. Otherwise, enter what you see on the screen.

```bash
xraygun ca check --ssh root@192.168.0.20                # jailbroken device: read and judge the trust state
xraygun flows session update --ca-trust system          # record it by hand. Use none if full trust is off
```

`ca check --ssh` logs in with a public key only and refuses an unknown host key. Connect once with `ssh root@192.168.0.20` first to register the host key. It does not use accounts added with `xraygun ssh add`.

To undo this, set Configure Proxy to Off, turn off full trust in Certificate Trust Settings, and remove the profile in VPN & Device Management.

If a jailbroken device cannot use the same Wi-Fi network, connect it through USB. Keep the two commands below running in separate terminals, and set the Wi-Fi proxy on the device to `127.0.0.1:8080`. On Debian and Ubuntu, `iproxy` is in the `libusbmuxd-tools` package.

```bash
iproxy 2222 22
ssh -R 8080:localhost:8080 mobile@localhost -p 2222
```

If you turned on a tool that disables certificate validation, such as SSL Kill Switch, record it in the session with `xraygun flows session start --tweak ssl-kill-switch`. Otherwise, the app can be wrongly judged as having no pinning. Turn the tool off when the capture ends.

### Prepare the IPA

For static analysis, set `target.ipa` to a decrypted IPA, or set `target.app_dir` to an extracted `.app` folder.

- The simplest way is to get an IPA that the development team exported from Xcode (Development, Ad Hoc, or Enterprise).
- Apps from the App Store are encrypted, so the executable checks stay at `확인필요`. Make a decrypted IPA on a jailbroken device with a tool such as frida-ios-dump.
- If you need only the executable, you can save it with `xraygun dump module` ([Dumps and iPhone access](dump.md)).

## Undo the changes

Stop `xraygun serve` first, and run these commands before you delete the evidence folder. Skip anything you did not set up.

Android:

```bash
xraygun proxy clear                         # if the device had its own proxy, use xraygun proxy restore
xraygun ca uninstall                        # remove the CA from the system store
adb shell "su -c 'killall frida-server'"
adb shell "rm -f /data/local/tmp/frida-server /data/local/tmp/c8750f0d.0 /sdcard/Download/mitmproxy-ca.cer"
xraygun proxy status                        # check for a remaining proxy or adb reverse
```

`c8750f0d.0` and `mitmproxy-ca.cer` are the names for mitmproxy. For another proxy, use the hash that `xraygun ca hash FILE` prints, and `burp-ca.cer` or `caido-ca.cer`. These two files exist only if you ran `ca push`.

Undo these yourself:

| What changed | Android | iOS |
|---|---|---|
| Proxy CA | Delete it on the User tab of Trusted credentials | Turn off full trust and remove the profile |
| Wi-Fi proxy | If you entered one, turn it off in the settings of that network | Set Configure Proxy to Off |
| WireGuard tunnel | Turn it off and delete it | Same |
| Instrumentation tools | Revoke the `Shell` permission in the root manager app | Remove the Frida package and turn off SSL Kill Switch |
| Logging profile | Not applicable | Remove it in VPN & Device Management |
| PC connection | Tap Revoke USB debugging authorizations and turn off USB debugging | Delete the registered account with `xraygun ssh remove` |

A reboot also stops `frida-server` and removes the CA from the system store. The global proxy setting, a CA in the user store, and files copied to the device stay after a reboot.

## Troubleshooting

| Symptom | What to check |
|---|---|
| `프록시 도달 실패: 연결 거부` (Proxy not reachable: connection refused) | Check that the proxy on the PC is running and that the port and address are correct. For USB, run `xraygun proxy set --usb` again |
| `프록시 도달 실패: 시간 초과` (Proxy not reachable: timed out) | Check Wi-Fi client isolation and the PC firewall, or switch to USB |
| Apps cannot reach the internet after the test | Look for a remaining proxy with `xraygun proxy status`, then run `xraygun proxy clear` |
| The CA is installed but HTTPS content does not appear | Run `xraygun ca check` to see which store has the CA. It needs root to see the user store. The app may not trust the user store, or it may use certificate pinning |
| `시스템 CA 주입 사전 조건 미충족` (Conditions for the system CA not met) | Check that a root shell is available and allow the `Shell` permission |
| HTTPS content does not appear after a reboot | The CA in the system store is gone. Start again from `--dry-run` |
| `frida-server 프로토콜 불일치` (Protocol mismatch) | Replace `frida-server` with the same version as `frida` on the PC |
| `frida-server 연결 실패` (Connection failed) | Check that it runs as root on the device. Once it runs, the tool reconnects within 30 seconds |

For the full list of hook errors, see [troubleshooting in the hook script guide](../../HOOKS.md#19-문제-해결) (in Korean).
