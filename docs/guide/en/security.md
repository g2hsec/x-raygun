# Security and limits

This chapter explains how to handle the server and the assessment data safely, how to restore the device and the PC afterwards, and how far you can trust the results.

> **`--host 0.0.0.0` puts raw data on the network without a login.** Anyone on the same network can read the passwords and tokens stored by the app, change verdicts, and run hooks and dumps. Keep the default address `127.0.0.1`. If you need to view the dashboard from another PC, use an [SSH tunnel](#connect-from-another-pc).

## Before you start

- Use the tool only on apps you are authorized to assess and on test devices. Hooking injects code into the app process, and traffic capture decrypts TLS with a proxy CA.
- The screens, command output, reports and evidence show passwords, tokens and personal data in the clear. Check them before you share your screen or send a file.
- `--demo` results come from built-in data. Look for `시뮬레이션` (Simulation) at the top of the screen and `demo(시뮬레이션)` in the report.

## Access to the server

The API and the dashboard have no login. Only the same PC can reach the default address `127.0.0.1`. If you open another address with `--host` or `server.host` in the configuration file, the server prints a warning at startup. If you must open it, do so only on an isolated assessment network.

The server rejects requests that other websites send through your browser ([design document, section 6](../../SPEC.md#6-엔진--api--클라이언트), in Korean). This does not replace a login.

### Connect from another PC

On the PC where you want to view the dashboard, keep the command below running and open `http://127.0.0.1:8765` in a browser. The PC that runs xraygun needs an SSH server.

```bash
ssh -N -L 8765:127.0.0.1:8765 user@pc.example.com    # account and address of the PC that runs xraygun
```

### Do not expose the server port to the device

Do not connect the server port (8765 by default) to the test device with `adb reverse` or any other tunnel. Requests that arrive through a tunnel look like requests from the same PC, so every app on the device, including the one you are assessing, could change verdicts and control hooks. Use `adb reverse` only for the proxy port (`xraygun proxy set --usb`).

### Traffic ingest token

By default the server accepts traffic from a proxy (`POST /api/flows`) only from the same PC. If the proxy has to run on another PC, open the SSH tunnel above from that PC.

- To accept traffic without a tunnel, you have to open the server to the network and set both `traffic.allow_remote_ingest: true` and `traffic.ingest_token` (16 characters or more). The token protects traffic ingest only, so all other screens and APIs are open without a login. Prefer the tunnel.
- Pass the token in the environment variable `XRAYGUN_INGEST_TOKEN`. A token on the command line is visible in the process list.
- The Burp extension does not save the token in the Burp settings. To keep it, set the environment variable in the shell that starts Burp, or write it to `$HOME/.xraygun/burp-forwarder.properties` and make that file readable only by its owner. In Caido, register it as a secret variable.

## Where raw data is stored

These are the default locations. You can change them with `state_file` and `target.evidence_dir` ([Configuration file](configuration.md)).

| Location | Contents |
|---|---|
| `.xraygun/state.json` | Verdicts, evidence, notes, recent log matches |
| `.xraygun/values.json` | Registered test values and `민감 표시` (Sensitive mark) entries |
| `.xraygun/evidence/screenshots/` | Screenshots of the app as it was |
| `.xraygun/evidence/hooks/`, `.xraygun/evidence/flows/` | Function arguments, and the headers, cookies and bodies of requests and responses |
| `.xraygun/evidence/dump/` | Original values from app files, memory and the Keychain |
| `.xraygun/evidence/ipa/`, `.xraygun/apk/` | Extracted app files |
| `mitmdump -w` files, exported HAR and XML files | Traffic you saved with the proxy tool. `mask_mode` does not apply |
| Reports, CSV files | Raw evidence, device model and identifiers (UDID, serial number, MAC), hashes of the app files |
| `~/.xraygun/` | SSH accounts for jailbroken iPhones ([Dumps and iPhone access](dump.md)) |

- Anyone who can open the dashboard can download every file in the evidence folder except `dump/`. Do not point `target.evidence_dir` at a folder that holds source code or configuration files, or at `.xraygun/` itself.
- Values read by the `저장소` (Stores) tab and `xraygun store` stay in server memory. If you save a table as CSV, the raw values end up in a file.
- The server keeps reading the stores on the device while it runs. Turn this off with `실시간` (Live) on the screen or `stores.watch: false` in the configuration file.

### File permissions

On Linux and macOS, only the user who runs xraygun can read the files it creates (0600). The permissions of folders that already existed do not change. On Windows, files follow the permissions of the project folder. On a shared PC, run the tool in a folder that only you can read.

### Store values masked

`traffic.mask_mode` sets how traffic and hook records are stored.

| Value | How data is stored |
|---|---|
| `off` (default) | Raw |
| `partial` | Masks secrets and personal data. In JWTs found in traffic, masks only the signature and sensitive claims |
| `full` | Masks all secrets and personal data |

API names, hosts, paths and header names remain even when values are masked. Logs, values stored by the app, screenshots, dumps and binary files sent by hook scripts are never masked, whatever the setting.

## What the tool does to the device, and how to undo it

| Feature | Effect on the device |
|---|---|
| Store and app checks | Reads app data with `run-as` or `su`, and runs `pm`, `dumpsys` and `screencap` |
| Hooks | Injects code into the app process through a frida-server that runs as root. Observation scripts do not change return values |
| `xraygun proxy set` | Changes the global proxy setting. `--usb` also registers an `adb reverse` port |
| `xraygun ca push` | Copies the proxy CA certificate to `Download` and `/data/local/tmp` |
| `xraygun ca install` | Temporarily adds the proxy CA to the system CA store. A reboot removes the added CA, and the files sent for the installation are deleted when it ends. It runs only with the confirmation token printed by `--dry-run` |
| `xraygun ca check --ssh` | Only reads the trust store of a jailbroken iPhone. It connects with a public key and deletes its copy right away |

The tool does not modify `/system`, and it does not run `avbctl`, `remount` or `iptables` or install Magisk modules. Scripts that bypass a protection run only when you apply them yourself, and the verdicts of related items are put on hold while they are applied. Detection probe scripts can terminate an app that has runtime protection.

When you finish, restore the device.

```bash
xraygun proxy clear               # remove the device proxy and the adb reverse ports added by the tool
xraygun ca uninstall              # remove the proxy CA from the system store (or reboot the device)
```

1. If the device had another proxy before the assessment, run `xraygun proxy restore` instead of `xraygun proxy clear` to bring back the old value. Use it as well when the connection dropped with the proxy still set.
2. Remove a CA that you installed in the Android user store under Settings > Security > Trusted credentials > User. On an iPhone, remove the proxy and the CA in the Settings app. The command that deletes the files copied by `ca push` and `ca install` is in [Preparing devices](devices.md#undo-the-changes).
3. Stop frida-server on the device, and revoke the superuser permission you gave to `Shell` in Magisk.
4. Move or delete the `.xraygun/` folder, reports, CSV files and files saved with the proxy tool according to your data retention rules. Do this last, because the folder also holds the previous proxy value.

## Requests that leave your PC

| Check | Destination | Data sent | How to turn it off |
|---|---|---|---|
| `sca.osv` | `api.osv.dev` | Names and versions of the libraries the app uses | Set `offline: true` in the `params` of this check in the checklist ([Adding items and plugins](extending.md)) |
| `net.tls_scan` | The servers in `target.api_hosts` | TLS connection tests, through `HTTPS_PROXY` or the PC's system proxy if one is set | Leave `target.api_hosts` empty |

When `sca.osv` is off or the lookup fails, the list of libraries remains as evidence. Compare it with a vulnerability database yourself.

On a corporate network with a TLS inspection device, Windows PCs also use the company certificates installed in Trusted Root Certification Authorities for this lookup, so the device can see its contents. To choose the trusted certificates yourself, set the environment variable `SSL_CERT_FILE` or `SSL_CERT_DIR`.

## Limits of automatic detection

The tool marks sensitive values by the name and shape of the stored value, so it finds only some of them. These results come from a sample of 15 apps created without looking at the detection rules.

| Condition | Share found of 254 sensitive values |
|---|---|
| No registered values | 53% |
| With login values seen in traffic | 59% |
| With the test values typed into the app also registered | 71% |

- Even with every test value registered, the tool missed about three in ten. It also marked 45 of 861 values that were not sensitive. The rates for other apps can differ.
- A value without a mark is not a safe value. It is a value the tool did not recognize. Look through all stored values and mark the sensitive ones ([Testing workflow and screens](usage.md)).
- Do not treat stores the tool cannot read (`[수동]`, Manual) or the items in the `수동 점검표` (Manual checklist) as a pass until you have checked them.

## Tested environments

| Environment | Status |
|---|---|
| One rooted Android 15 device with a Windows 11 PC | Stores, hooks, the proxy and the system CA, dumps and verdicts confirmed. Installing the CA in the user store is not confirmed |
| Other Android versions and manufacturers | Not confirmed |
| Physical iOS devices | Not confirmed. Tested only with the simulation, a test SSH server and generated files |
| Real Burp Suite and Caido | Not confirmed. Tested only by sending requests from environments that imitate the two programs to an xraygun server |

In an environment that is not confirmed, verify the results by other means as well. The remaining checks are listed in [Architecture and development](development.md#checks-on-physical-devices).

## Limits by feature

### Hooks

- An app can terminate because of its own protection or a hook conflict. The tool records the termination as evidence and does not restart the app.
- Use the same version of `frida` on the PC and `frida-server` on the device. With a small version difference the tool only warns and continues, but correct behavior is not guaranteed.
- If you stop the tool or unplug USB while it starts the app for hooking (spawn), the app can stay frozen. Force stop the app on the device and start it again.
- After a server restart, the tool continues with observations from the last 24 hours (`hooks.restore_hours`). If you reinstalled the app or cleared its data, start over with `xraygun hooks restart`.

For implementations that hooks cannot see and for fixes by error message, see sections [18](../../HOOKS.md#18-운용-주의-사항) and [19](../../HOOKS.md#19-문제-해결) of the hooks document (in Korean).

### Traffic

- The tool estimates whether a request came from the target app by scoring several clues. Requests that score below `traffic.min_attribution` (0.6 by default) are left out of pass and vulnerable verdicts and reported as `귀속 불확실 N건 제외` (N requests of uncertain origin excluded).
- Over USB (`adb reverse`), the tool cannot look up which app owns a connection and relies on the other clues. Wi-Fi routers, emulators, tethering, per-app WireGuard tunnels and the SDK sandbox of Android 13 and later are not confirmed on a physical device.
- Adding the system CA can fail on manufacturer builds of Android 14 and later. If it fails, undo it with `xraygun ca uninstall` or a reboot.
- Importing Burp log text is experimental and has not been checked against real files. Use the XML from Save items in Burp.

### Burp Suite and Caido

The two extensions send less information than the mitmproxy addon. Use mitmproxy to assess certificate pinning (NETWORK-04, 05, 06) and TLS settings. For the information they leave out and the cases where requests are lost, see [Traffic and proxies](traffic.md#limits-of-the-extensions). The README files of the [Burp extension](../../../contrib/burp-xraygun-forwarder/README.md) and the [Caido plugin](../../../contrib/caido-xraygun-forwarder/README.md) list all limits (in Korean).

- The Burp extension sends only responses that passed through Proxy. It does not send Repeater or Intruder requests.
- Neither extension decompresses zstd, and the Caido plugin does not decompress br.

### iOS and Windows

- Depending on the iOS version and the jailbreak, `xraygun ca check --ssh` can fail to read the file or misread the state. Compare the result with Settings > General > About > Certificate Trust Settings on the device. If they differ, record the state yourself, for example with `xraygun flows session update --ca-trust none`.
- On Windows, do not run commands inside the folder of an extracted app. Windows looks for tools in the current folder first, so a file such as `jadx.bat` in that folder could run.

## Features that are not provided

| Feature | Reason | What to use instead |
|---|---|---|
| Replaying, modifying or fuzzing HTTP requests | It changes the state of the target server and needs a separate agreement on scope | Check with Burp Repeater, Caido Replay or `mitmdump -C`, and record the result in a note |
| Re-signing apps with Frida Gadget | Signature and integrity results differ from the original app, so they are not valid evidence | Run frida-server on a rooted or jailbroken device |
| A built-in list of tracking domains | The redistribution terms of the public lists could not be confirmed | Set `traffic.tracker_list` to a list you downloaded. Without one, the result is `확인필요` (Needs review) |

Whether a token still works after logout (AUTH-08) is only estimated from observed requests, so the item stays at `확인필요`. Check it with one of the replay tools above and set the verdict with `xraygun set`.

## License

- The code is licensed under the Apache License 2.0 ([LICENSE](../../../LICENSE)).
- The checklist, the standards data and the vulnerability descriptions are based on OWASP MAS material and are licensed under CC BY-SA 4.0. [NOTICE](../../../NOTICE) lists the files.
- The bundled Frida bridges are licensed under LGPL-2.0-or-later WITH WxWindows-exception-3.1 and other terms ([THIRD_PARTY_NOTICES.txt](../../../xraygun/hooks/bridges/THIRD_PARTY_NOTICES.txt)). Review these terms before you redistribute the tool.
