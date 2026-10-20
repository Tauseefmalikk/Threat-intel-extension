# SecurTee Threat Intel — Chrome Extension

[![Manifest V3](https://img.shields.io/badge/Chrome-Manifest_V3-4285F4?logo=googlechrome&logoColor=white)](https://developer.chrome.com/docs/extensions/mv3/intro/)
[![Security](https://img.shields.io/badge/Security-Threat_Intelligence-b91c1c?logo=shield&logoColor=white)](#core-features)
[![Platform](https://img.shields.io/badge/Platform-Chromium_|_Chrome_|_Edge_|_Brave-000000?logo=google-chrome&logoColor=white)](#how-to-install-and-run-on-google-chrome)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](#license)

> **SecurTee Threat Intel** is a lightweight, privacy-focused Chromium browser extension built with Manifest V3. It empowers SOC analysts, security researchers, and incident responders to perform instantaneous, multi-source reputation checks on **IP addresses**, **domains**, **URLs**, and **file hashes** directly inside Google Chrome.

---

## Table of Contents

- [What is This Project?](#what-is-this-project)
- [Why Does This Project Exist?](#why-does-this-project-exist)
- [Key Features](#key-features)
- [Supported Threat Intel Providers](#supported-threat-intel-providers)
- [How Risk Scoring Works](#how-risk-scoring-works)
- [How to Install and Run on Google Chrome](#how-to-install-and-run-on-google-chrome)
- [Obtaining Free API Keys](#obtaining-free-api-keys)
- [Usage Guide](#usage-guide)
  - [1. Quick Single Indicator Analysis](#1-quick-single-indicator-analysis)
  - [2. Right-Click Context Menu Lookup](#2-right-click-context-menu-lookup)
  - [3. Automated Page IOC Extractor & Bulk Analysis](#3-automated-page-ioc-extractor--bulk-analysis)
  - [4. Exporting Comprehensive CSV Reports](#4-exporting-comprehensive-csv-reports)
  - [5. Provider Toggle Bar](#5-provider-toggle-bar)
- [Project Structure](#project-structure)
- [Security, Privacy & Permissions](#security-privacy--permissions)
- [Troubleshooting & FAQ](#troubleshooting--faq)
- [Contributing](#contributing)
- [License](#license)

---

## What is This Project?

**SecurTee Threat Intel** is a cybersecurity investigation extension for Google Chrome. It connects directly with leading threat intelligence services—**VirusTotal**, **AlienVault OTX**, **AbuseIPDB**, and **NetworksDB**—to instantly aggregate, correlate, and score indicators of compromise (IOCs).

Instead of opening multiple browser tabs, navigating to four different security services, and copy-pasting the same IP or hash into each one, SecurTee queries them simultaneously and presents an aggregated, actionable risk assessment in a single, clean dashboard.

### Supported Indicator Types

| Indicator Type | Examples | Validated By |
| :--- | :--- | :--- |
| **IPv4 Address** | `8.8.8.8`, `198.51.100.1` | VirusTotal, AlienVault OTX, AbuseIPDB, NetworksDB |
| **Domain / Hostname** | `evil-tracker.com`, `phish-login.net` | VirusTotal, AlienVault OTX, NetworksDB |
| **URL** | `https://malicious-site.com/payload.bin` | VirusTotal, AlienVault OTX |
| **File Hash** | `d41d8cd98f00b204e9800998ecf8427e` (MD5)<br>`da39a3ee5e6b4b0d3255bfef95601890afd80709` (SHA-1)<br>`e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` (SHA-256) | VirusTotal, AlienVault OTX |

---

## Why Does This Project Exist?

Security Operations Center (SOC) analysts and incident responders triage dozens or hundreds of alerts every day. A significant portion of this workflow suffers from **"swivel-chair analysis"**:
1. Copy an IP or hash from a SIEM alert, email header, or ticket.
2. Open tab #1: Search VirusTotal.
3. Open tab #2: Search AbuseIPDB for ISP/abuse confidence.
4. Open tab #3: Search AlienVault OTX for community pulses and threat tags.
5. Open tab #4: Search NetworksDB for ASN/CIDR ownership.
6. Manually synthesize the findings into a report or ticket.

### The Solution: SecurTee Threat Intel

- **Instant Aggregation**: One-click lookup that queries all active APIs in parallel.
- **Unified Risk Scoring**: An automated heuristic scoring formula (0–100) combining detection ratios, abuse confidence, and pulse counts.
- **Context-Menu Lookup**: Select any text on any webpage, right-click, and triage immediately.
- **In-Page Scraping**: Automatically regex-extracts all IPs, domains, and hashes from open threat advisories, pastebins, or ticketing systems.
- **Background Bulk Queue**: Processes large indicator batches with a controlled worker concurrency queue, preventing rate-limit lockouts.
- **CSV Export**: Generates audit-ready forensic CSV reports ready to attach to incident cases.
- **Zero Intermediaries**: Your API keys and queries never pass through third-party servers; direct requests are dispatched straight from your browser to the provider APIs.

---

## Key Features

- **Manifest V3 Architecture**: Fully compliant with the latest Chrome extension standards using background service workers.
- **In-Memory Cache (10-minute TTL)**: Automatically caches scan results locally to preserve your daily API quotas.
- **Selective Provider Toggles**: Temporarily enable or disable specific providers (e.g., disable VirusTotal to conserve strict API limits) without deleting API credentials.
- **Smart Debounced UI**: Non-blocking bulk scanning UI with live progress indicators and batch state flushing.
- **Audit History**: Stores the last 50 scanned indicators with timestamped recall.
- **Direct Deep-Links**: One-click shortcuts to jump straight to official web reports for any flagged engine.

---

## Supported Threat Intel Providers

| Provider | Data Provided | Default Free Rate Limits |
| :--- | :--- | :--- |
| **[VirusTotal v3](https://www.virustotal.com/)** | Malicious engine detections, reputation, tags, country, analysis date | 4 requests / minute<br>500 requests / day |
| **[AlienVault OTX](https://otx.alienvault.com/)** | Threat pulses, community tags, threat adversary attribution | Generous free tier |
| **[AbuseIPDB v2](https://www.abuseipdb.com/)** | Abuse confidence score (%), total reports, ISP, usage type | 1,000 checks / day |
| **[NetworksDB.io](https://networksdb.io/)** | Organization name, network ASN, CIDR range, reverse DNS | Free API tier available |

---

## How Risk Scoring Works

SecurTee calculates an aggregate **Risk Score (0–100)** to give you an immediate high-level assessment:

$$\text{Risk Score} = \min(\text{VT Malicious} \times 10,\, 50) + \left(\frac{\text{AbuseIPDB Score}}{100} \times 30\right) + \min(\text{OTX Pulses} \times 5,\, 20)$$

| Contribution Source | Max Weight | Criteria |
| :--- | :--- | :--- |
| **VirusTotal** | Up to **50 points** | +10 points per malicious engine detection (capped at 50) |
| **AbuseIPDB** | Up to **30 points** | Scaled percentage based on the Abuse Confidence Score |
| **AlienVault OTX** | Up to **20 points** | +5 points per associated threat pulse (capped at 20) |

### Status Badges

- 🔴 **High Risk** (`Threat`): Calculated risk score > 20, or > 0 VT detections, or > 20% Abuse confidence, or > 2 OTX pulses.
- 🟡 **Partial Analysis** (`Unknown`): API keys missing, quota rate-limited, or incomplete indicator coverage.
- 🟢 **Low Risk** (`Safe`): Evaluated across active engines with zero detections or abuse flags.

---

## How to Install and Run on Google Chrome

Follow these step-by-step instructions to install SecurTee Threat Intel as an unpacked extension on any Chromium-based browser (Google Chrome, Microsoft Edge, Brave, Opera, Vivaldi).

### Step 1: Clone or Download This Repository

Clone via Git:
```bash
git clone https://github.com/your-username/threat-intel-extension.git
```
*Or download and extract the ZIP file to a folder on your computer.*

### Step 2: Locate the Extension Directory

Verify that you are pointing to the folder containing [`manifest.json`](file:///threat-intel-extension/manifest.json):
```
threat-intel-extension/
  ├── manifest.json
  ├── background.js
  ├── popup.html
  ├── popup.js
  ├── icon.png
  └── icon.svg
```
*(In this repository, this is located inside the `threat-intel-extension` directory).*

### Step 3: Open Chrome Extensions Page

1. Open **Google Chrome**.
2. In the address bar, type:
   ```text
   chrome://extensions
   ```
   and press <kbd>Enter</kbd>.
   *(Alternative: Click the **Three Dots Menu** `⋮` in Chrome → **Extensions** → **Manage Extensions**).*

### Step 4: Enable Developer Mode

In the top-right corner of the Extensions page, switch the **Developer mode** toggle to **ON**.

```
+-------------------------------------------------------------+
| Extensions                   [Search]    Developer mode [X] |
+-------------------------------------------------------------+
|  [Load unpacked]   [Pack extension]   [Update]              |
+-------------------------------------------------------------+
```

### Step 5: Load the Extension

1. Click the **Load unpacked** button in the top-left corner.
2. In the file picker dialog, navigate to and select the **`threat-intel-extension`** folder (the folder that directly contains `manifest.json`).
3. Click **Select Folder**.

### Step 6: Pin the Extension to Chrome Toolbar

1. In the Chrome top-right toolbar, click the **Puzzle icon** (`Extensions`).
2. Find **Threat Intel** (SecurTee) in the list.
3. Click the **Pin icon** (📌) next to it so the shield icon appears directly on your browser toolbar.

---

## Obtaining Free API Keys

The extension requires API keys to query third-party threat services. You can use any combination of keys—SecurTee functions even if you only configure one or two:

1. **VirusTotal**:
   - Register for a free account at [virustotal.com](https://www.virustotal.com/).
   - Click your username in the top right → **API key**.
2. **AlienVault OTX**:
   - Register for a free account at [otx.alienvault.com](https://otx.alienvault.com/).
   - Go to your profile settings to copy your **OTX Key**.
3. **AbuseIPDB**:
   - Create a free account at [abuseipdb.com](https://www.abuseipdb.com/).
   - Navigate to the **API** tab → **Create Key**.
4. **NetworksDB**:
   - Create a free API account at [networksdb.io](https://networksdb.io/).
   - Copy your API key from the dashboard.

### Adding Keys to SecurTee

1. Click the **SecurTee** icon in your Chrome toolbar.
2. Click the **Settings** tab.
3. Paste your respective API keys into the input fields.
4. Click **Save configuration**.

Your keys are securely saved to Chrome's local storage (`chrome.storage.local`) on your machine.

---

## Usage Guide

### 1. Quick Single Indicator Analysis
1. Open the SecurTee popup.
2. On the **Analysis** tab, enter an IP, domain, URL, or hash into the search box.
3. Click **Run analysis** (or press <kbd>Enter</kbd>).
4. Review the calculated risk score, detection bar, metadata (Type, Country, Last Seen, Category), and per-engine breakdown.
5. Click on any provider row to open the complete web report in a new tab.

### 2. Right-Click Context Menu Lookup
1. Highlight any IP, domain, or hash on any webpage.
2. Right-click the highlighted text.
3. Select **"Check '\<indicator\>' with Threat Intel"**.
4. SecurTee opens its popup and executes the analysis automatically.

### 3. Automated Page IOC Extractor & Bulk Analysis
1. Navigate to a security blog, pastebin, raw log, or advisory page.
2. Open the SecurTee popup and navigate to the **Bulk** tab.
3. Click **Extract from page** in the top-right of the input area.
   - SecurTee automatically scans the page body and populates the text area with all deduplicated IPs, domains, and hashes found.
4. *(Optional)* Add or paste additional indicators separated by commas or new lines.
5. Click **Start bulk analysis**.
6. The background service worker will execute the requests with rate-limiting protection. You can close the popup and reopen it at any time to monitor progress.

### 4. Exporting Comprehensive CSV Reports
Once bulk analysis finishes:
1. Click **Download CSV report**.
2. SecurTee generates an audit-ready file named `comprehensive_threat_report_<timestamp>.csv` including:
   - Indicator & Detected Type
   - Overall Risk Score & Reputation
   - VirusTotal Malicious Detections
   - AbuseIPDB Confidence Percentage & Total Reports
   - AlienVault OTX Pulses
   - ISP, ASN, Organization, CIDR block, and Country
   - Threat Tags and Direct Report Link

### 5. Provider Toggle Bar
At the top of the popup, toggle buttons allow you to quickly enable or disable individual providers (**VirusTotal**, **AlienVault**, **AbuseIPDB**, **NetworksDB**). This is useful when you want to conserve API quota on a specific provider during heavy bulk scans.

---

## Project Structure

```text
threat-intel-extension/
├── manifest.json       # Chrome Manifest V3 manifest, permissions, and host permissions
├── background.js       # Background service worker (API requests, caching, worker queue, context menus)
├── popup.html          # Extension popup UI structure and styled components
├── popup.js            # Frontend logic (DOM manipulation, scoring, page extraction, CSV generation)
├── icon.png            # Application toolbar icon (PNG format)
└── icon.svg            # Source vector graphics icon
```

### Architectural Highlights

- **`background.js` (Service Worker)**:
  - Listens for `checkReputation`, `startBulk`, `cancelBulk`, and `getBulkStatus` messages.
  - Controls an asynchronous queue with a concurrency limit of 3 workers and a 150ms delay between queries.
  - Implements an in-memory cache map (`resultCache`) with a 10-minute expiration.
  - Manages timeouts via `AbortController` (20-second threshold) and isolates network failures.
- **`popup.js` (Popup Client)**:
  - Dynamically binds UI elements and listens to `chrome.storage.onChanged` for real-time progress updates.
  - Uses `chrome.scripting.executeScript` to extract regex-matched IOC patterns directly from the active tab.
  - Generates client-side CSV blobs for instant downloads without external libraries.

---

## Security, Privacy & Permissions

SecurTee is designed according to **privacy-by-default** principles:

| Permission | Justification |
| :--- | :--- |
| `storage` | Stores your API keys, scan history, and bulk job state locally on your machine via `chrome.storage.local`. |
| `contextMenus` | Adds the right-click option to quickly scan selected text. |
| `activeTab` & `scripting` | Used solely when you click **"Extract from page"** to inspect page text for IOC regexes on demand. No content scripts run in the background. |
| `host_permissions` | Allows direct API calls from the background worker to `virustotal.com`, `otx.alienvault.com`, `abuseipdb.com`, and `networksdb.io`. |

> **Privacy Guarantee**: SecurTee contains no telemetry, analytics, tracking, or proxy backends. Queries travel directly from your machine to the official threat intelligence APIs.

---

## Troubleshooting & FAQ

### 1. Error: "Manifest file is missing or unreadable"
- **Cause**: You selected the parent repository folder instead of the folder directly containing `manifest.json`.
- **Fix**: When clicking **Load unpacked**, ensure you choose the `threat-intel-extension` directory.

### 2. Detections show "Rate limited"
- **Cause**: Free tier API limits (specifically VirusTotal's 4 requests/minute limit) were reached during rapid or bulk scanning.
- **Fix**: Wait 60 seconds before running new scans, or temporarily toggle off the rate-limited provider using the source toggle buttons.

### 3. Error: "Auth failed" or "No API keys configured"
- **Cause**: API key is either missing, contains leading/trailing spaces, or has expired.
- **Fix**: Go to the **Settings** tab in the extension, verify your keys, and re-save.

### 4. How do I clear my search history?
- Open the **History** tab in the extension and click **Clear all** in the upper-right corner.

---

## Contributing

Contributions, bug reports, and feature requests are welcome!

1. Fork the project repository.
2. Create your feature branch (`git checkout -b feature/NewFeature`).
3. Commit your changes (`git commit -m "Add NewFeature"`).
4. Push to the branch (`git push origin feature/NewFeature`).
5. Open a Pull Request.

---

## License

This project is open-source software licensed under the [MIT License](LICENSE).
