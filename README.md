# SkillGuard for Mac

SkillGuard 1.5.0 is a native macOS 14+ menu-bar app that scans AI agent skills and MCP (Model Context Protocol) configuration files for known malicious indicators and suspicious behavior, such as credential access, data exfiltration, obfuscated commands, and hidden Unicode. It can monitor folders for changes and, in the direct-download version, quarantine and restore suspicious skills. The same scanner is available as the `skillguard-cli` command-line tool.

Scanning runs entirely on your Mac. **SkillGuard never uploads your skills, files, skill names, or file hashes, and it does not collect analytics.**

## Catalog comparison

For licensed users, the signed rules feed includes fingerprints of previously scanned skills. SkillGuard compares installed skills locally and reports whether a skill matches the version scanned on a given date or differs from it. If there is no confident match, no catalog status appears. Findings shown in the app come from the local scan. No findings means that the current rules did not detect a problem.

## Network activity

The direct-download app makes the requests below. Like any internet request, these reveal your IP address to the receiving server, and the system networking stack adds standard HTTP headers such as a user agent.

**Machine hash.** The app reads the Mac's `IOPlatformUUID` locally and computes the lowercase hexadecimal SHA-256 of the UTF-8 string `nightmoose.skillguard.machine.v1:` followed by the trimmed, uppercased UUID. The prefix is a fixed salt embedded in the app. Only this hash is sent; the raw UUID is not. See `Sources/SkillGuardCore/MachineIdentity.swift`.

| Purpose | Request | Data sent |
| --- | --- | --- |
| Activate a license | `POST https://www.nightmoose.com/api/skillguard/activate` | Header `Content-Type: application/json`; JSON body with `key` (your license key) and `machine_hash` |
| Claim an in-app purchase | `POST https://www.nightmoose.com/api/skillguard/claim` | Header `Content-Type: application/json`; JSON body with `machine_hash` |
| Download detection rules (also checks the license) | `GET https://www.nightmoose.com/api/skillguard/rules` | Headers `User-Agent: SkillGuard/1.5.0`, `X-SkillGuard-Key` (license key), `X-SkillGuard-Machine` (machine hash), and, for cached rules, `If-None-Match` and `If-Modified-Since` when available |
| Download the rules signature | `GET https://www.nightmoose.com/api/skillguard/rules?sig=1` | Headers `User-Agent: SkillGuard/1.5.0`, `X-SkillGuard-Key`, and `X-SkillGuard-Machine` |
| Check for app updates with Sparkle | `GET https://www.nightmoose.com/api/skillguard/appcast` | Query parameters `key` (license key) and `machine` (machine hash); Sparkle adds its own standard request headers |
| Download an app update with Sparkle | The update URL returned by the update feed, currently `GET https://www.nightmoose.com/api/skillguard/download?token=…` | Query parameter `token`, a short-lived signed download token provided by the update feed |
| Buy a license | Opens `https://buy.stripe.com/00waEY0sP87T2Iv7Sl4Ja0f?client_reference_id=<machine_hash>` in your browser | Query parameter `client_reference_id`, set to the machine hash. Payment details are entered on Stripe's page, not in the app. |

- Activation happens when you enter a license key or open a `skillguard://activate` link. The activated license is cached locally, so the app works offline.
- Claiming happens when the app is unlicensed: every 4 seconds for up to 5 minutes after you click **Buy license**, and whenever the app becomes active. The claim returns a purchased key only once.
- Licensed copies check for detection rules before each scan unless rule updates are turned off in Settings. The app verifies downloaded rules with an embedded Ed25519 public key and falls back to cached or bundled rules if the download fails.
- Sparkle checks for updates only when the app is licensed, either automatically if enabled or when you choose to check. Sparkle verifies the update with its embedded Ed25519 public key.
- Clicking the team-services or privacy-policy link opens `https://www.nightmoose.com/harden` or `https://www.nightmoose.com/privacy-skillguard.html` in your browser.
- Unlicensed copies send the machine hash only when trying to claim a purchase or when you open checkout. They do not request rule or app updates.
- `skillguard-cli scan`, quarantine, and restore commands work locally. Only `skillguard-cli check-rules --key <license-key>` makes the rules requests above.
- The Mac App Store build (`MAC_APP_STORE` compile flag) does not include the Stripe checkout, licensing, or Sparkle code.

## License and updates

Official signed builds and live rule updates require a license. You can download and try the official build for free with its bundled detection rules. A license, valid on up to 2 Macs, enables live rule updates and automatic app updates. See https://www.nightmoose.com/skillguard.

## Repository layout

- `Sources/SkillGuardApp/`: menu-bar app
- `Sources/SkillGuardCore/`: scanner engine, license and rules client, and bundled rules in `Resources/rules.json`
- `Sources/SkillGuardCLI/`: `skillguard-cli`
- `Sources/SkillGuardMAS/`: Mac App Store resources
- `Tests/SkillGuardCoreTests/`: tests

## Build from source

Requirements: macOS 14 or later and Xcode 16 or later (Swift 5.10+).

Build the scanner and CLI and run the tests:

```
swift build
swift test
swift run skillguard-cli scan --path ~/my-project
```

Build the menu-bar app:

```
brew install xcodegen
xcodegen generate
xcodebuild -project SkillGuard.xcodeproj -scheme SkillGuard -configuration Release -derivedDataPath .build/xcode CODE_SIGNING_ALLOWED=NO build
```

The app is written to `.build/xcode/Build/Products/Release/SkillGuard.app`. To run a locally signed build, open the generated project in Xcode and select your own signing team.

## Source license

This source is available under the [Functional Source License, Version 1.1, MIT Future License](LICENSE) (`FSL-1.1-MIT`). Copyright 2026 NightMoose, Inc.
