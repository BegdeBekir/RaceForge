<div align="center">

# RaceForge

**Race-condition tester: single-packet HTTP/2 attacks, last-byte sync and response clustering.**

[![build](https://github.com/BegdeBekir/RaceForge/actions/workflows/build.yml/badge.svg)](https://github.com/BegdeBekir/RaceForge/actions/workflows/build.yml)
[![release](https://img.shields.io/github/v/release/BegdeBekir/RaceForge?label=release&color=orange)](https://github.com/BegdeBekir/RaceForge/releases/latest)
![Burp Suite](https://img.shields.io/badge/Burp%20Suite-Montoya%20API-FF6633)
![Java](https://img.shields.io/badge/Java-17%2B-007396)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

[Features](#features) · [How it works](#how-it-works) · [Installation](#installation) · [Usage](#usage) · [Reported issues](#reported-issues) · [Build](#building-from-source)

</div>

---

RaceForge sends many copies of one or more requests **at the same instant** — using Burp's **single-packet attack**
over HTTP/2 or last-byte synchronisation over HTTP/1 — and groups the responses so that the odd one out (the second coupon redemption,
the double withdrawal, the bypassed rate-limit) jumps out immediately.

## Features

- Multiple **request editor tabs** — race different endpoints against each other (multi-endpoint races).
- **Modes**: Burp parallel (`AUTO`, `HTTP_2` single-packet, `HTTP_1` last-byte sync) or a **thread barrier** fallback.
- Placeholders: `%i%` (copy number) and `%rand%` (random string) — e.g. unique idempotency keys.
- **Response clustering** by status + normalised body hash (numbers ignored) — the summary shows groups like `200 × 1, 409 × 19`.
- **Anomaly detection**: more than one success, mixed status codes, timing spread.
- **Follow-up control request** (on by default): one more copy is sent *after* the race. If every parallel copy succeeded but the follow-up is
  rejected (`200 × 20` then `409`), the action was performed 20 times — RaceForge reports **Race condition likely!** even though all race responses look identical.
- Timings per request; results table with Send to Repeater.
- **Repeat rounds** (new in 1.2): races are probabilistic — set *Rounds* (1–50) and RaceForge repeats the race until responses differ, labelling every row with its round.
- **Several endpoints in one race** (new in 1.3): queue different requests (e.g. *apply coupon* + *checkout*) and they are released together. Each response is only compared with copies of its own request, so different endpoints no longer look like a race; the summary is shown per request.
- **Reports** (new in 1.3): *Export report…* writes an HTML or Markdown report of a race with the evidence of every deviating response.
- **Setup request** (new in 1.4): tick *Tab 1 is a setup request* and the first tab (e.g. *reset coupon*, *restore balance*, *log in*) is sent alone before every round, so each round starts from the same state.
- **Reproducibility** (new in 1.4): *Measure reproducibility* runs every round instead of stopping at the first anomaly and reports **race won in X of N rounds (P %)** — the number a triager asks for. Race results are saved in the Burp project file.

## Compared with similar extensions

Turbo Intruder and Burp's own "send group in parallel" send requests at the same time; neither tells you whether a race happened. RaceForge does the analysis:

- **Response clustering** and anomaly detection, per request when several endpoints race together.
- **Follow-up control request** that detects single-use actions that succeeded several times even when every response looks identical.
- **Repeat rounds**, a **setup request** before every round and a **reproducibility rate** (race won in X of N rounds), `%i%` / `%rand%` placeholders and reports.

## How it works

All copies are prepared first, then released together. Responses are clustered by a *signature* (status + hash of the body
with digits normalised) and the clusters are compared: a race usually shows as **several successes** where only one should exist.

## Installation

### Prebuilt JAR (recommended)

1. Download **`RaceForge.jar`** from the [latest release](https://github.com/BegdeBekir/RaceForge/releases/latest).
2. In Burp Suite open **Extensions → Installed → Add**.
3. Set **Extension type** to **Java**, select the downloaded JAR and click **Next**.
4. The extension loads without errors and a **RaceForge** tab appears in Burp's main window.

### Requirements

- Burp Suite **Professional** or **Community Edition**, a recent release with the Montoya API (2025.x or newer recommended).
- No extra libraries — the JAR is self-contained. Burp's bundled Java runtime is used.

## Usage

1. Right-click a request → **Send to RaceForge** (select several to add multiple tabs).
2. Set *Copies of each request* (e.g. 20) and the *Mode*.
3. Press **Race!**. Read the summary line and look for the minority group.

## Settings

| Setting | Description |
|---|---|
| Copies of each request | 2–500 |
| Mode | Burp parallel (AUTO / HTTP_2 / HTTP_1) or thread barrier |
| Send a follow-up control request after the race | Sends one sequential copy after the race to prove the action was limited (default on) |
| Rounds | Repeat the race up to 50 times |
| Tab 1 is a setup request | Send the first tab alone before every round |
| Measure reproducibility | Run all rounds and report the success rate |

Settings are stored with Burp's extension preferences and survive restarts.

## Reported issues

RaceForge is an interactive tool; results are shown in its tab (no scanner issues).

## Burp Professional vs Community

| Capability | Professional | Community |
|---|:---:|:---:|
| RaceForge tab and context-menu actions | ✅ | ✅ |

Every results table has **Export report…** (an HTML or Markdown report with the request/response evidence of each finding) and *Export CSV*. Results are also saved in the Burp project file and restored when Burp or the extension restarts (Community edition only has temporary projects, so export a report to keep them).

## Security and performance

- **Burp networking only**: every request goes through Burp (upstream proxies, session handling rules and scope apply).
- **No work on Burp's UI or HTTP threads**: network activity runs in background workers that stop when the extension is unloaded.
- **Large projects**: evidence is kept in Burp temporary files, site-map walks are limited to the target scope.
- **Hostile targets**: values from HTTP traffic are never rendered as HTML in the extension's UI, issues or reports.
- **Offline**: no online service is needed; everything ships in the JAR.

## Building from source

Requires a JDK **17 or newer** (`javac`, `jar` on `PATH`). Nothing else: the build script downloads the Montoya API from Maven Central,
compiles, runs the self-tests and writes `build/RaceForge.jar`.

```bash
git clone https://github.com/BegdeBekir/RaceForge.git
cd RaceForge
./build.sh          # Linux, macOS, Git Bash
```

```powershell
.\build.ps1         # Windows PowerShell
```

### Maven / IntelliJ IDEA

The repository is a standard Maven project (`pom.xml`), so it opens directly in **IntelliJ IDEA**, Eclipse or VS Code:
*File → Open →* select the cloned folder. The Montoya API is a `provided` dependency — compiled against, never bundled.

```bash
mvn package         # compiles, runs the self-tests, writes target/RaceForge.jar
mvn package -DskipTests
```

The Java package is `io.github.begdebekir.burp.raceforge` (reverse-DNS of the author's GitHub Pages domain), so it never clashes with
other extensions loaded in the same Burp instance.

The detection logic lives in plain Java classes that are covered by `src/test/java/.../SelfTest.java`; the same tests run in
[GitHub Actions](https://github.com/BegdeBekir/RaceForge/actions) on every push.

### Project layout

```
src/main/java/io/github/begdebekir/burp/raceforge/    extension + detection logic
src/main/java/io/github/begdebekir/burp/common/   shared helpers (results table, issues, HTTP, similarity, JSON)
src/test/java/                               dependency-free self-tests
pom.xml                                      Maven build (IDE import, `mvn package`)
build.sh / build.ps1                         one-command build without Maven
```

## Part of the Burp extension arsenal

| Extension | What it does |
|---|---|
| [AuthGuard](https://github.com/BegdeBekir/AuthGuard) | Autorize-style IDOR / broken access control detection |
| [JWT-Forge](https://github.com/BegdeBekir/JWT-Forge) | JWT editor, cracker and automatic JWT attack scanner |
| [OAuth-Auditor](https://github.com/BegdeBekir/OAuth-Auditor) | OAuth 2.0 / OIDC misconfiguration and redirect_uri bypass tester |
| [ForbiddenBreaker](https://github.com/BegdeBekir/ForbiddenBreaker) | 401 / 403 access-restriction bypass tester |
| [ReflectScope](https://github.com/BegdeBekir/ReflectScope) | Context-aware reflected input & XSS surface mapper |
| [TemplateTrap](https://github.com/BegdeBekir/TemplateTrap) | SSTI detection and template-engine fingerprinting |
| [SSRF-Hunter](https://github.com/BegdeBekir/SSRF-Hunter) | Out-of-band SSRF & open-redirect detection with Collaborator |
| [ParamPhantom](https://github.com/BegdeBekir/ParamPhantom) | Hidden parameter discovery & mass assignment |
| [HeaderHavoc](https://github.com/BegdeBekir/HeaderHavoc) | CORS misconfiguration & Host header injection scanner |
| [CachePoison-Probe](https://github.com/BegdeBekir/CachePoison-Probe) | Web cache poisoning & web cache deception |
| **RaceForge** (this one) | Race condition / TOCTOU tester (single-packet attack) |
| [GraphQL-Auditor](https://github.com/BegdeBekir/GraphQL-Auditor) | GraphQL security testing & schema explorer |
| [SecretSweep](https://github.com/BegdeBekir/SecretSweep) | Secrets, API keys & endpoint discovery in responses |
| [TakeoverWatch](https://github.com/BegdeBekir/TakeoverWatch) | Subdomain takeover detection (CNAME + fingerprints) |
| [UploadBreaker](https://github.com/BegdeBekir/UploadBreaker) | File upload restriction bypass & RCE confirmation |

## Legal disclaimer

This tool is intended **only for authorised security testing** — penetration tests, bug bounty programmes within their scope, CTFs and
your own applications. Sending attack traffic to systems you do not have explicit permission to test is illegal in most countries.
The author accepts no liability for misuse or damage caused by this software.

## License

[MIT](LICENSE) © Bekir Begde
