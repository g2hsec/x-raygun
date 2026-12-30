# Guide

English | [한국어](../ko/README.md)

This guide explains, chapter by chapter, how to install x-raygun, test an app, and turn the results into a report. For an introduction and a quick start, see the [README](../../../README.en.md).

If you are new, read [Installation](install.md), [Preparing devices](devices.md), [Configuration file](configuration.md), and [Testing workflow and screens](usage.md) in that order. If you have no device, run `xraygun serve --demo android` to see the screens with a simulated one.

## Get started

| Chapter | Contents |
|---|---|
| [Installation](install.md) | Installing the tool and external programs, checking your setup |
| [Preparing devices](devices.md) | Connecting Android and iPhone, preparing app files, undoing the changes |
| [Configuration file](configuration.md) | Keys and defaults of `xraygun.yaml` |

## Test an app

| Chapter | Contents |
|---|---|
| [Testing workflow and screens](usage.md) | Testing one app step by step, the web dashboard and the terminal UI |
| [Commands](commands.md) | Every command and option |
| [Hooks](hooks.md) | Recording the app's function calls with Frida scripts |
| [Traffic and proxies](traffic.md) | Capturing and checking app traffic with mitmproxy, Burp Suite, and Caido |
| [Dumps and iPhone access](dump.md) | Dumping app data and memory, SSH access to a jailbroken iPhone |

## Read the results

| Chapter | Contents |
|---|---|
| [Verdict rules](verdicts.md) | What verdicts mean, how they are combined, setting them yourself |
| [Checks and standards](checks.md) | Coverage of the OWASP standards, automatic verdicts and manual checks |
| [Reports](reports.md) | Markdown and JSON reports |
| [Security and limits](security.md) | Handling assessment data, how far to trust the results |

## Extend and develop

| Chapter | Contents |
|---|---|
| [Adding items and plugins](extending.md) | Adding check items, patterns and automatic checks |
| [Architecture and development](development.md) | Code structure, tests, files to update together |

## Reference documents

These documents are in Korean.

| Document | Contents |
|---|---|
| [List of check items](../../CHECKLIST.md) | Standard IDs and automatic checks of each item |
| [Writing hook scripts](../../HOOKS.md) | Script headers, `xr.*` helpers, message format |
| [Design](../../SPEC.md) | Data model, API, list of plugins |
