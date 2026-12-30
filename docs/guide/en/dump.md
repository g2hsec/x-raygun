# Dumps and iPhone access

This chapter shows how to copy the data an app leaves on the device and in memory to your PC, and how to read an app's files directly from a jailbroken iPhone over SSH.

## Dumps

There are two kinds of dump.

- Full dump: copies the files the app stored on the device, that is, its data folder. On Android it does not need Frida.
- Frida dump: takes memory, DEX, native modules, and the iOS Keychain from the running app. `frida-server` must be running on the device.

| Group | Type | What you get | What you need |
|---|---|---|---|
| Full dump | `files` | Settings, databases, files, cache | Android: a rooted device or a debuggable app. iOS: a jailbroken device, Frida, and the running app |
| Frida dump | `memory` | Passwords, tokens, and keys left in memory | Frida and the running app |
| Frida dump | `dex` | Executable code loaded in memory (Android) | Frida and the running app |
| Frida dump | `module` | Native modules the app loaded. On iOS, the decrypted executable | Frida and the running app |
| Frida dump | `keychain` | Keychain items and when each one is accessible (iOS) | Frida and the running app |

To use Frida, install [`frida-server`](devices.md#install-frida-server) on a rooted or jailbroken device and the same version of the [`frida` package](install.md#optional-packages) on your PC.

### Run a dump

Bring the app to the foreground before you run a Frida dump. If the screen is off or the app is in the background, Android freezes the app and the dump fails.

```bash
xraygun dump -p xraygun.yaml                               # available types and recent results
xraygun dump files -p xraygun.yaml                         # app data folder. Add --external for Android external storage
xraygun dump memory -p xraygun.yaml --search 'Test-1234'   # find a value left in memory. --hex for bytes, --markers for registered test values
xraygun dump memory -p xraygun.yaml --save                 # save writable memory to files
xraygun dump dex -p xraygun.yaml                           # add --deep to find DEX files with erased headers
xraygun dump module 'libapp*.so' -p xraygun.yaml           # omit the name to get every module shipped with the app
xraygun dump keychain -p xraygun.yaml
```

- You can also choose a type and options in the `덤프` (Dumps) tab of the dashboard or the terminal UI. Use the `덤프 시작` (Start dump) and `중단` (Stop) buttons in the dashboard, or the `d` key in the terminal UI. Only one dump runs at a time. If you stop it, the files saved so far are kept.
- Dumps do not run in simulation (`--demo`).
- A Frida dump covers one process. Other processes of the app are listed under `미수집` (Not collected). Run a separate dump for each with `--process`.
- For the remaining options, such as the size limit (`--max-mb`), see [section 21 of HOOKS.md](../../HOOKS.md#21-앱-파일메모리-덤프-xraygun-dump) (in Korean).

### Results

- Results go to `dump/<time>_<type>/` under the `target.evidence_dir` folder set in the configuration file (`.xraygun/evidence` by default). `manifest.json` lists the device path and SHA-256 of each file, and what could not be saved and why. If you see `미수집` (`가져오지 못한 것` in the dashboard), something is missing from the dump, so check the reason.
- Dump files contain passwords, tokens, and personal data in plain text. Values found in memory and Keychain values also appear on screen in plain text. The dashboard does not serve the files under `/evidence/`. Do not attach them anywhere, and delete the folder when the assessment is over.
- The `저장소` (Stores) tab and `xraygun store` (needs a running server) read the connected device directly. If they cannot, they show the latest `files` dump as tables. iOS Keychain items come from the latest `keychain` dump.
- Values read by a `keychain` dump stay in the app's memory. Restart the app before you search its memory.
- iOS dumps have not been verified on a real jailbroken device.

## Connect to a jailbroken iPhone over SSH

You can read the app's files on the device without making a dump. Nothing is written to the device. Once you register an account, the `저장소` tab, live change detection, and the iOS storage checks use this connection. If no account is registered or the connection fails, they read a saved dump instead.

Your PC needs `ssh` and `ssh-keyscan` from OpenSSH. A USB connection also needs usbmuxd. On Windows, install iTunes or the Apple Devices app to get it.

### First connection

```bash
xraygun ssh add iphone --user mobile             # device on USB. Confirm the fingerprint, then enter the password
xraygun ssh test iphone -p xraygun.yaml          # check privileges, jailbreak type, and the app's folders
xraygun ssh scan -p xraygun.yaml                 # read the stores once and show exposed values in plain text
```

- Compare the fingerprint that `ssh add` shows with the one on the device. The command to run on the device is shown as well.
- The default user is `root`. Rootless jailbreaks often use `mobile`.
- The default port is 22. Jailbreak tools that use dropbear may listen on 44 or 2222. Set the port with `--port`.

### Other commands

```bash
xraygun ssh add iphone --host 192.168.0.20:22 --key ~/.ssh/id_ed25519   # network and private key. Use --agent for ssh-agent
xraygun ssh list                                 # registered accounts and fingerprints
xraygun ssh use iphone -p xraygun.yaml           # choose the account for this project when you have several
xraygun ssh scan -p xraygun.yaml --store ud      # every row of one store. Add --full to see whole values
xraygun ssh trust iphone                         # confirm and register a changed host key
xraygun ssh remove iphone                        # delete the account, password, and host key
```

To change the password or address, run `ssh add` again with the same name. Values you do not specify stay the same, except that the port goes back to 22 if you give `--host` or `--usb` without one. You are asked for a saved password again. After you change the account with `ssh use`, restart a running server to apply it. If you choose the account under `iOS SSH` in the `기기` (Device) tab of the dashboard, it applies immediately.

### Passwords and host keys

- Accounts are stored in `~/.xraygun/ssh_accounts.json`. Set the `XRAYGUN_HOME` environment variable to use another folder.
- On Windows the password is encrypted with DPAPI. On macOS it goes to the login keychain. On Linux it is stored unencrypted in a file that only you can read. The command tells you where it was stored. Add `--no-remember` to skip saving and enter the password on each connection.
- You cannot pass the password on the command line, and it never appears on screen, in logs, or in API responses. Where you cannot type it, use `--password -` to read it from standard input.
- If the host key fingerprint changes, the connection stops before the password is sent. If you did replace the device or reinstall its SSH server, register the new key with `ssh trust`. Outside a terminal, pass the fingerprint you verified with `--fingerprint`.

### What is read, and limits

- It reads the app data folder, the App Groups listed in the app's entitlements, app extension folders, iCloud copies on the device, and the app's crash reports.
- It cannot read Keychain values or file protection classes. Use `xraygun dump keychain` and `xraygun dump files` for those.
- This was tested only with a test SSH server and prepared folders. It has not been verified on a real iPhone.
