# Traffic and proxies

This chapter explains how to capture app traffic with mitmproxy, Burp Suite, or Caido and collect it in x-raygun. The tool uses the collected requests to check cleartext traffic, certificate validation, pinning, and how the app sends tokens and personal data.

> - Use this only on apps and devices you are authorized to test.
> - By default, headers, cookies, and bodies are stored unmasked. Passwords and personal data stay in the evidence folder, so delete them when the assessment is over. To mask values, change `traffic.mask_mode` ([Configuration file](configuration.md)).
> - The commands in this chapter change proxy and certificate settings on the device. [Undo them](#undo-the-changes-after-testing) when you finish.

## Quick start

Turn on traffic analysis in `xraygun.yaml`. It is off by default. The other keys are described in [Configuration file](configuration.md).

```yaml
traffic:
  enabled: true
  proxy_tool: mitmproxy            # mitmproxy, burp, caido
  proxy_listen: 127.0.0.1:8080     # address the proxy listens on
  transport: usb                   # usb, wifi, wireguard, manual
  first_party_hosts: ["*.example.com"]   # the app vendor's servers, needed for pinning verdicts
```

### Android (mitmproxy, USB)

1. Start the server in the project folder. If you do not have `mitmdump`, install it first ([Installation](install.md)).

   ```bash
   xraygun serve
   ```

2. In a second terminal, print the command that starts mitmproxy with the x-raygun addon, then copy and run the part after `mitmdump 명령:` (mitmdump command). Add `-w capture.mitm` at the end to keep a raw copy in a file as well. That file is never masked, whatever `mask_mode` is, so delete it when the assessment is over.

   ```bash
   xraygun proxy addon-path
   ```

3. In a third terminal, set the device proxy and start a capture session. `none` means that the proxy CA is not installed yet.

   ```bash
   xraygun proxy set --usb 8080
   xraygun flows session start --ca-trust none --name step1
   ```

4. Use the app and watch the requests in the `트래픽` (Traffic) tab of the dashboard or with `flows list`. When you stop the session, the tool evaluates the traffic items again. Clear the device proxy before you stop `mitmdump`.

   ```bash
   xraygun flows list --limit 20
   xraygun flows session stop
   xraygun proxy clear
   ```

HTTPS content is visible only after you install the [proxy CA](#proxy-ca) on the device. Each installation state covers different items, so read [Capture sessions and test stages](#capture-sessions-and-test-stages) first.

### iOS

The tool cannot set the proxy or the CA on iOS. The command below prints the steps with your PC's address filled in. It also covers connecting a jailbroken device over USB.

```bash
xraygun proxy guide --ios
```

1. Start the server with `xraygun serve`. Then run the `mitmdump` command that `xraygun proxy addon-path --listen-host 192.168.0.10` prints, using your PC's LAN address. If you set `traffic.proxy_listen` to this address, you can omit the option.
2. Open Settings > Wi-Fi > (i) > Configure Proxy > Manual and enter the PC's address and port. This applies to this Wi-Fi network only, not to cellular data.
3. To check NETWORK-04, which needs a device without the CA, use the app in a `--ca-trust none` session first. Then download the CA in Safari. Use `http://mitm.it` for mitmproxy, `http://burpsuite` for Burp, and `http://<host>:8080/ca.crt` for Caido.
4. Install it in Settings > General > VPN & Device Management.
5. Turn on full trust in Settings > General > About > Certificate Trust Settings.
6. Start a session with the trust state. If a session you started is still running, stop it first. `--ca-trust auto` does not work on iOS.

   ```bash
   xraygun flows session start --ca-trust system
   ```

## Capture sessions and test stages

A capture session is a group of requests captured under the same conditions. Which items the tool can check depends on where the proxy CA is installed, so create one session per stage. To move on, stop the current session, change the CA on the device, and start a new session. Verdicts from earlier stages stay.

| Stage | Device state | Session option | Item checked |
|---|---|---|---|
| 1 | No proxy CA | `--ca-trust none` | NETWORK-04 server certificate validation |
| 2 | Installed in the user store (Android) | `--ca-trust user` | NETWORK-05 trust in user-installed CAs |
| 3 | Installed in the system store, or full trust on iOS | `--ca-trust system` | NETWORK-06 pinning |
| 4 | Pinning bypass script loaded | Same as stage 3 | Pinning verdict is withheld, only the content is analyzed |
| TLS | Same as stage 3, and the proxy also accepts TLS 1.0 | Add `--tls-floor-lowered` | NETWORK-03 weak TLS |

In stages 1, 2, and 3, if HTTPS requests to the app vendor's servers are only ever decrypted, the item is `취약` (Vulnerable). If only connection failures are seen, that is evidence that the app rejected the proxy certificate. If both appear, or the cause of the failures is unclear, the item stays at `확인필요` (Needs review). The detailed rules are in [SPEC 13.13](../../SPEC.md#1313-flow-플러그인-의미론-xraygunchecksflowpy-호스트-측-플랫폼-양쪽) (in Korean).

You can also start and stop sessions, add markers, and import files in the `트래픽` tab of the dashboard.

```bash
xraygun flows session status                      # active and past sessions
xraygun flows session stop                        # end the session and evaluate it
xraygun flows session start --ca-trust auto       # check the CA state and start the next stage
xraygun flows session update --ca-trust system    # record the CA state in the active session
xraygun flows session resume cap-20261113-140102  # reopen a past session when none is active
```

- Only one session is active at a time. If a session you started is still running, `stop` it first.
- Starting the server opens a session named `자동 시작` (auto start). It does not know the CA state, so pinning items stay at `확인필요`. When you start your own session, it ends and replaces the automatic one.
- After `stop`, no automatic session opens until you restart the server. Requests that arrive in the meantime are not used as evidence for a pass or vulnerable verdict, so start the next session right away.
- `--ca-trust auto` checks the CA on the Android device and records both the state and the CA fingerprint. Without the fingerprint, the tool may not be able to rule out a missing CA as the cause of a connection failure, so `auto` is recommended in stages 2 and 3. If it returns `unknown` because there is no root access, set the state yourself.
- Use `update` for a session that started without a known CA state. If you change a session that already has a state, the requests captured before the change are left out of the pinning verdict.
- If you omit the ID, `resume` tells you the IDs of recently ended sessions.

| Option | Meaning |
|---|---|
| `--ca-trust` | `auto`, `none`, `user`, `system`, `unknown` |
| `--transport` | `usb`, `wifi`, `wireguard`, `manual` |
| `--tls-floor-lowered` | The session uses a proxy with a lowered minimum TLS version |
| `--tweak` | A tool that changed trust settings for the whole device: `ssl-kill-switch`, `trust-user-certs-module`, or free text. Decrypted content from sessions with one of the first two values is not used as pinning evidence |
| `--name`, `--note` | Session name and note |
| `--retag` | Used with `update --ca-trust`. Also changes requests captured under a different CA state. Use it only if the state you first entered was wrong |

For the TLS stage, stop `mitmdump`, restart it with the command that the first line below prints, and start a new session. The app must trust the proxy CA, because the TLS version is recorded only when the connection succeeds.

```bash
xraygun proxy addon-path --phase tls-floor
xraygun flows session start --ca-trust auto --tls-floor-lowered
```

You can mark the moment you accept a privacy consent screen, or the start of a test step. Use this to check whether the app contacted analytics or ad servers before the `consent` marker. You cannot delete a marker.

```bash
xraygun flows mark consent --label agree
xraygun flows mark phase --label login
```

To mark a moment in the past, give an ISO time with `--at`. Without it, the marker gets the current time.

## View requests

```bash
xraygun flows list --host "*.example.com" --kind http --limit 20
xraygun flows show f-0217d9ea2b87 --body
xraygun flows hosts
xraygun flows stats
xraygun flows watch
xraygun flows pin f-0217d9ea2b87 --item AUTH-02 --note "token request"
xraygun flows unpin f-0217d9ea2b87 --item AUTH-02
```

| Command | What it does |
|---|---|
| `list` | Lists requests. 50 by default, 500 at most |
| `show ID` | Shows the headers and verdict evidence of one request. `--body` prints the whole stored body |
| `hosts` | Shows request, decryption, and connection failure counts per server, with first and last times |
| `stats` | Shows overall statistics and counts per source |
| `watch` | Prints new requests one per line. `--timeout SEC` sets when to stop |
| `pin`, `unpin` | Attaches a request to a checklist item as evidence, or removes it |

Narrow `list` with `--session ID`, `--host`, `--kind` (`http`, `websocket`, `tls_failed`, `tls_ok`, `tcp`), `--tag`, `--attr-min`, `--since`, `--until`, and `--q` (part of the host or path). Use `--session unsessioned` to see requests outside any session. Write times in ISO 8601 or as epoch seconds.

These commands query the running server. If the server is not at `http://127.0.0.1:8765`, add `--server URL`. Every command except `watch` supports `--json`.

```
$ xraygun flows list --limit 4
플로우 (총 30건)
 ID               시각       종류       메서드   호스트                경로      상태   TLS       귀속   플래그             세션
 f-0217d9ea2b87   11:12:06   TCP        -        telemetry.demo.test   -         -      -         높음   cleartext          cap-demo
 f-7d00c7c30f23   11:12:06   TLS 협상   -        legacy.demo.test      -         -      TLSv1     높음   tls_legacy         cap-demo
 f-f8bd6d2ef5f0   11:12:06   TLS 협상   -        api.demo.test         -         -      TLSv1.3   높음   -                  cap-demo
 f-d0b17082e280   11:12:06   TLS 실패   -        pinned.demo.test      -         실패   TLSv1.3   높음   handshake_failed   cap-demo
플로우 4/30건 표시
```

The columns are ID, time, kind, method, host, path, status, TLS version, attribution, flags, and session. `TLS 협상` is a completed TLS handshake. `TLS 실패` is a failed TLS connection between the app and the proxy, which is what you see when the app rejects the proxy certificate. `귀속` (attribution) is how likely it is that the target app sent the request.

### Check that the target app sent a request

Traffic from other apps and the operating system also reaches the proxy. The tool assigns an attribution level to each request. Requests that score below `traffic.min_attribution` (0.6 by default) are not used as evidence for a pass or vulnerable verdict.

| Level | Score | Meaning |
|---|---|---|
| `확정` (Confirmed) | 1.0 | The target app owns the connection |
| `높음` (High) | 0.8 | Sent to the app vendor's servers during a session, or matches a connection seen by a hook |
| `중간` (Medium) | 0.6 | Any other request during a session |
| `낮음` (Low) | 0.4 | Requests outside a session, and similar |
| `제외` (Excluded) | 0.1 | Traffic from the operating system or another app |

The evidence below raises the level. To see it, select a request in the `트래픽` tab and look at `보낸 앱` (sending app), or run `xraygun flows show ID --json`.

| Evidence | Raised to | Conditions |
|---|---|---|
| Socket owner UID | `확정`, or `높음` if another app shares the UID | Android, with the mitmproxy addon and Wi-Fi or WireGuard transport. Some devices need `adb root` or `su`. Does not apply to USB transport |
| WireGuard per-app tunnel | `확정` | Android. Requires `transport: wireguard`, with only the target app listed in both Included Applications in the WireGuard app and `traffic.wireguard_apps` |
| Connection seen by a hook | `높음` | Same host and port as a connection seen by the `network_apis_android` or `network_apis_ios` script, within 2 seconds |

The level is not raised for requests outside a session or requests whose socket belongs to another app. Evidence that arrives late appears when you load the list again. Not all of this has been confirmed on real devices ([Security and limits](security.md)). The calculation is described in [SPEC 13.12](../../SPEC.md#1312-플로우-서비스-xraygunflowsservicepy-수집가져오기분류귀속트리거) (in Korean).

## Import saved files

You can import files exported from a proxy tool. Run the command as is when the server is running, or name the project with `-p` when it is not.

```bash
xraygun flows import capture.har
xraygun flows import burp_items.xml --session cap-20261113-140102
xraygun flows import capture.har -p xraygun.yaml
```

| Format (`--kind`) | How to create it |
|---|---|
| `har` | HAR 1.2 from mitmproxy, Chrome, Firefox, Fiddler, and others. The size limit is `traffic.import_max_mb` (64 MB by default) |
| `burp_xml` | In Burp, select items in Proxy > HTTP history, then Save items. base64 is recommended |
| `burp_log` | Burp project log text. Experimental. It pairs requests and responses by order, so check the result. Pass a response file with `--responses` |
| `caido_json`, `caido_csv` | Caido export |
| `mitm` | mitmproxy flow file. Requires mitmproxy in the server's environment |

- If you omit `--kind`, the tool detects the format from the extension and content.
- When importing through the server, it reads only files inside the project folder, the evidence folder, or `traffic.import_dirs`. `-p` has no location limit, but it is refused while that project's server is running.
- Without `--session`, each request goes to the session that covers its time. If there is none, it is kept without a session. To put a file imported without a session into one, import it again with `--session ID`.
- Files with the same content are skipped. `--force` reads them again, but it can create duplicate requests.
- The exit code is 2 if any file had rejected requests and no accepted ones.
- Files placed in the `traffic.watch_dir` folder are imported automatically once they stay unchanged for 3 seconds.

To read `.mitm` files directly, you need `pip install -e '.[traffic]'` on Python 3.12 or later. In other environments, replay the file to the running server. Replace `ADDON_PATH` with the path in the first line printed by `xraygun proxy addon-path`.

```bash
mitmdump -nr capture.mitm -s ADDON_PATH --set xraygun_url=http://127.0.0.1:8765/api/flows
```

## Device proxy

These commands change the global HTTP proxy of an Android device over adb. In an iOS project, `status` and `guide` print manual steps, and the commands that change the device are refused.

```bash
xraygun proxy set --usb 8080             # USB
xraygun proxy set 192.168.0.10:8080      # Wi-Fi, the PC's LAN address
xraygun proxy status                     # current settings and connection check
xraygun proxy probe                      # check the connection from device to proxy
xraygun proxy clear                      # turn the proxy off
xraygun proxy restore                    # restore the value from before the tool changed it
xraygun proxy guide --tool burp          # transport and CA setup guide, with the PC's LAN address
```

If your project file is not `xraygun.yaml` in the current folder, add `-p FILE` to the `proxy` and `ca` commands and to `flows session start --ca-trust auto`. `ca hash` does not use a project. Use `--demo` to see the output without a device.

| Transport | Setup |
|---|---|
| `usb` | `proxy set --usb` registers `adb reverse` and points the device proxy at `127.0.0.1`. The proxy only needs to listen on `127.0.0.1` on the PC |
| `wifi` | Run the proxy on the PC's LAN address and pass the same address to `proxy set`. The host can contain only letters, digits, `-`, and `.` (no IPv6 addresses) |
| `wireguard` | mitmproxy only. Use it for apps that ignore the system proxy, such as apps using Flutter, their own sockets, or QUIC. Instead of running `proxy set`, run the command from `addon-path`, enter the client configuration it prints in the WireGuard app on the device, and turn the tunnel on |
| `manual` | You set it up yourself |

- The setting stays on the device after `proxy set` finishes. If you then stop the proxy, the device loses its internet connection, so run `proxy clear` first. Pressing Ctrl-C while `proxy set` is running restores the previous value.
- Before changing anything, `proxy set` saves the previous value to `flows/device_state.json` in the evidence folder. If the command was interrupted, restore it with `proxy restore`.
- Use `adb reverse` only for the proxy port. If you forward the x-raygun server port (8765), every app on the device can call the server's control API.

`proxy set`, `status`, and `probe` also report the connection result.

| Result | What to do |
|---|---|
| `HTTP 응답 수신` (HTTP response received) | Working |
| `연결 거부` (connection refused) | For USB, run `proxy set --usb` again. For Wi-Fi, check that the proxy is running and that the address and port are correct |
| `프록시 응답 없음` (no response from the proxy) | The connection opened but no HTTP response came back. Check that the proxy on the PC is running and uses the same port |
| `시간 초과` (timed out) | Check for Wi-Fi client isolation and the PC firewall. Switch to USB transport |
| `경로 없음` (no route) | Check that the PC and the device are on the same network |
| `Request destination unknown` | mitmproxy received transparent proxy requests in regular mode. Use WireGuard mode, or invisible proxying in Burp or Caido |

## Proxy CA

The commands below are for Android, except `ca hash`, which needs no device. For iOS, see [Check the iOS trust store](#check-the-ios-trust-store).

```bash
xraygun ca hash "$HOME/.mitmproxy/mitmproxy-ca-cert.pem"   # CA file details
xraygun ca check                         # installation state on the device
xraygun ca push                          # copy the CA file to the device
xraygun ca install --dry-run             # preview the system store installation and get a token
xraygun ca install --confirm TOKEN       # install with the token
xraygun ca uninstall                     # undo the system store installation
```

The tool looks for the CA file in `--file`, then `traffic.ca_file`, then the mitmproxy default path. The default path is `.mitmproxy/mitmproxy-ca-cert.pem` in your home folder and is used only with `proxy_tool: mitmproxy`. mitmproxy creates this file the first time you run `mitmdump`. For Burp, specify the exported `cacert.der`. For Caido, specify `ca.crt`.

### Install in the user store (Android)

1. Run `xraygun ca push` to copy `Download/mitmproxy-ca.cer`. The first part of the file name is the proxy tool name.
2. On the device, open Settings > Security > Encryption & credentials > Install a certificate > CA certificate and choose this file. Menu names can differ between devices.

Apps with a `targetSdk` of 24 or higher do not trust CAs in the user store by default. Their traffic is decrypted only if the app allows it or is a debuggable build.

### Install in the system store (Android, root required)

```
$ xraygun ca install --dry-run
사전 조건: 루트 셸 확인 (su -c), SDK 33, zygote pid 300
주입 방식: tmpfs 섀도 마운트 + 마운트 네임스페이스 bind (디스크 /system 미수정)
시스템 CA 주입(tmpfs)은 재부팅 시 소멸 → 재부팅 후 재실행 필요
확인 토큰: bedcf652 (10분 유효) → xraygun ca install --confirm bedcf652
주입 스크립트 (기기에서 su 로 실행 예정, 아직 미실행):
...
```

`--dry-run` does not change the device. The output lists the preconditions, the installation method, a note that a reboot removes the CA, the confirmation token, and the script it would run. It also shows how to undo the installation. Review it, then install with the token.

- The token works only with the same CA file and the same device, and it expires after 10 minutes. It is discarded once the script is sent to the device, whatever the result. If the installation fails, start again from `--dry-run`.
- The tool does not modify the `/system` disk. It mounts an in-memory file system over it, which disappears on reboot. For a permanent installation, install a Magisk or KernelSU module yourself.
- If the installation fails partway, HTTPS connections can break for the whole device, so the script undoes its own changes. If problems remain, run `xraygun ca uninstall` or reboot.
- It can fail depending on the vendor's SELinux policy or `su` implementation. The log is saved as `flows/ca_install_<time>.log` in the evidence folder.
- Certificates that are not CAs are refused. If the file also contains a private key, only the certificate is sent to the device.
- On success, the tool changes the CA state of the active capture session to `system`. Run `flows session stop` before you install, so that the session from the previous stage does not change.

### Check the installation state

`ca check` compares CA fingerprints on the device to determine the state.

| Result | Meaning |
|---|---|
| `system` | The same CA is in the system store and takes effect in apps |
| `user` | It is only in the user store |
| `none` | Both stores were checked and it is in neither |
| `unknown` | Could not be checked. Reading the user store requires root |

If you see `동일 해시의 다른 인증서 존재` (a different certificate with the same hash exists), check whether you regenerated the proxy CA and the old one is still on the device. On Android, `ca check` does not record the result in the session. To record it, run `xraygun flows session update --ca-trust auto`.

### Check the iOS trust store

This reads the trust store (`TrustStore.sqlite3`) of a jailbroken device to check whether the CA is fully trusted. It does not change files on the device. Without options, `xraygun ca check` prints the manual steps.

```bash
xraygun ca check --ssh root@192.168.0.20
xraygun ca check --ssh root@127.0.0.1:2222 --ssh-key ~/.ssh/id_ed25519
xraygun ca check --db TrustStore.sqlite3
```

- `--ssh` uses public key authentication only. For a new device, connect once with `ssh root@192.168.0.20` to register its host key. The default user is `root` and the default port is 22. You can also set the user with `--ssh-user`. To connect over USB, run `iproxy 2222 22` and specify `127.0.0.1:2222`.
- `--db` reads a file taken from a backup or a file system dump. It does not change the original, and it also reads the `-wal` and `-journal` files in the same folder.
- `등록·전체 신뢰` (registered, fully trusted) means `system`. `미등록` (not registered) and `등록·전체 신뢰 아님` (registered, not fully trusted) mean `none`. Cases that cannot be decided, such as conditional trust, are `unknown` and are not recorded in the session.
- When there is a clear result, the tool asks whether to record it in the active session. In scripts, use `--yes` to record it right away. `--json` does not ask.
- This has not been confirmed on a real iPhone yet. If reading fails, check the Certificate Trust Settings screen on the device and record the state yourself with `xraygun flows session update --ca-trust system` or `none`.

## The mitmproxy addon

`xraygun proxy addon-path` prints a `mitmdump` command that matches your project settings. The addon sends captured traffic to the running server. Of the three tools, only mitmproxy also passes on TLS connection failures, TLS versions, WebSocket, and non-HTTP TCP connections, so use mitmproxy to check pinning and TLS items.

If you set `traffic.ingest_token`, put the same value in an environment variable in the terminal that runs mitmproxy. A token on the command line is visible in the process list.

```bash
export XRAYGUN_INGEST_TOKEN='YOUR_TOKEN'   # at least 16 characters
```

In PowerShell, use `$env:XRAYGUN_INGEST_TOKEN='...'`. In cmd, use `set XRAYGUN_INGEST_TOKEN=...`.

| Addon option (`--set`) | Default | Meaning |
|---|---|---|
| `xraygun_url` | `http://127.0.0.1:8765/api/flows` | The server's ingest address |
| `xraygun_token` | Empty | Token. If empty, the `XRAYGUN_INGEST_TOKEN` environment variable is used |
| `xraygun_session` | `auto` | Capture session ID. `auto` is the active session |
| `xraygun_body_limit` | `262144` | Maximum body bytes to send. The full size and SHA-256 are always sent |
| `xraygun_mask_mode` | `off` | `off` sends raw values, `partial` masks values but keeps JWT headers and claims, and `full` masks sensitive values completely. Keep it the same as `traffic.mask_mode` |
| `xraygun_mask_headers` | `true` | Masks authentication header and cookie values in `partial` and `full` |
| `xraygun_batch_size`, `xraygun_batch_ms` | `20`, `200` | Requests per batch and the maximum wait in ms |
| `xraygun_queue` | `10000` | Maximum number of queued requests. The size limit is 128 MiB |
| `xraygun_events` | All | Events to send: `response`, `error`, `websocket_message`, `tls_failed_client`, `tls_established_client`, `tcp_end`, `tcp_error` |
| `xraygun_insecure_env_proxy` | `false` | Uses the PC's `HTTPS_PROXY` environment variable when sending to the server |

If the server is down, the addon queues requests and sends them in order when the connection returns. Requests over the limit are dropped. If mitmproxy reports `미전송 N건` (N not sent) when it exits, import the file you saved with `-w` using `xraygun flows import`.

If mitmproxy runs on another PC, open an [SSH tunnel](security.md#connect-from-another-pc) from that PC. The addon's default address then works unchanged.

## Burp Suite and Caido

You can export files and import them, or send traffic live with the extensions in `contrib/`. The extensions only read traffic and do not change it. Both have been tested only in a development environment, not yet in real Burp Suite or Caido.

| | Burp Suite extension | Caido plugin |
|---|---|---|
| Requirements | JDK 21, Gradle 8 | Node.js 20.6 or later |
| Output file | `build/libs/xraygun-burp-forwarder-0.1.0.jar` | `dist/plugin_package.zip` |
| Installation | Extensions > Installed > Add, type Java | Install the package on the Plugins screen |
| Settings | The `xraygun` tab in Burp, or a settings file. Key names match the addon options | `XRAYGUN_URL`, `XRAYGUN_SESSION`, and others on Caido's Environment screen |
| Token | `XRAYGUN_INGEST_TOKEN` in the environment that starts Burp. A value entered in the `xraygun` tab is lost when Burp closes | The Caido variable `XRAYGUN_INGEST_TOKEN`. A secret variable is recommended |
| What is sent | Requests and responses that pass through Proxy. `xraygun_scope_only` limits this to the Target scope | Requests and responses that pass through the proxy. `XRAYGUN_IN_SCOPE_ONLY` limits this to the scope |
| Full description | [Burp extension README](../../../contrib/burp-xraygun-forwarder/README.md) (in Korean) | [Caido plugin README](../../../contrib/caido-xraygun-forwarder/README.md) (in Korean) |

### Build and connect

1. From the repository folder, build the extension you want to use. For the Burp extension:

   ```bash
   cd contrib/burp-xraygun-forwarder
   gradle test jar
   ```

   For the Caido plugin:

   ```bash
   cd contrib/caido-xraygun-forwarder
   node build.mjs
   ```

2. Run `xraygun serve` with a project that has `traffic.enabled: true`. If you use a token, set the same value for the server and the proxy tool.
3. You can test the Burp extension's connection to the server before installing it. Exit code 0 means it works, 1 means refused (wrong token or address), and 2 means the connection failed.

   ```bash
   java -jar build/libs/xraygun-burp-forwarder-0.1.0.jar --url http://127.0.0.1:8765/api/flows
   ```

4. Install the extension and check that `xraygun 전송 시작` (xraygun sending started) appears. Burp shows it in the extension's Output tab, and Caido in the backend log.
5. Set the device proxy and CA, start a capture session, and use the app.
6. Check that the `Burp` or `Caido` count under `출처` (Source) in `xraygun flows stats` goes up.

### Limits of the extensions

- They do not send TLS connection failures, TLS versions, WebSocket messages, or non-HTTP TCP. Use mitmproxy to collect TLS versions for NETWORK-03 and connection failure evidence for NETWORK-04, 05, and 06.
- They do not know the device's port, so socket owner UID evidence does not apply. To use the proxy address as attribution evidence, have Burp listen on the single address the device connects to, and in Caido set `XRAYGUN_LISTENER` to the same value as `traffic.proxy_listen`.
- Bodies in some character sets, such as Japanese and Chinese ones, are replaced with `<masked:N>` even with `off`. If you need the raw content, use mitmproxy or export a file and import it.
- If you close Caido or turn the plugin off, requests not yet sent are lost. For the time the server was down, export the requests from Caido and import them with `xraygun flows import FILE --kind caido_json`.

## Undo the changes after testing

```bash
xraygun flows session stop
xraygun proxy clear
xraygun ca uninstall
```

- If the device used another proxy before, run `xraygun proxy restore` instead of `proxy clear`.
- You need `ca uninstall` only if you installed the CA in the system store. Restart the app after running it. If it reports remaining mounts, reboot the device.
- Remove a CA in the user store yourself in Settings > Security > Trusted credentials > User.
- `Download/mitmproxy-ca.cer` and `/data/local/tmp/<hash>.0`, copied by `ca push`, stay on the device. The command that deletes them is in [Preparing devices](devices.md#undo-the-changes).
- On an iPhone, turn off the Wi-Fi proxy and delete the installed profile. If you used WireGuard, turn off the tunnel and delete it.

## Troubleshooting

| Symptom | What to do |
|---|---|
| The `트래픽` tab or the `flows` commands are disabled | Check `traffic.enabled: true` in `xraygun.yaml`, then restart the server |
| No requests at all | Check the device setting and connection with `xraygun proxy status`, and check that `mitmdump` is running with the addon |
| Requests stop after the connection changes | `adb reverse` can disappear after a USB reconnect or `adb root`. Run `proxy set --usb` again |
| Only `TLS 실패` appears | Check the CA with `xraygun ca check`. If it is installed, the app may use pinning, so check it with a stage 3 session |
| Browser requests appear but app requests do not | The app may ignore the system proxy. Use `transport: wireguard` |
| `1차 도메인 미지정` (no first-party domain set) | Add the app vendor's servers to `traffic.first_party_hosts` or `target.api_hosts` |
| `수집 토큰 불일치(401)` (ingest token mismatch) | Check that `XRAYGUN_INGEST_TOKEN` is the same for the server and the proxy tool |
| `수집 거부(403)` (ingest refused) | The request came from another PC. Use an SSH tunnel |
| `SSH 키 인증 실패` (SSH key authentication failed), `SSH 호스트 키 미등록` (SSH host key not registered) | Check `--ssh-key`, and connect once with `ssh` to register the host key |
