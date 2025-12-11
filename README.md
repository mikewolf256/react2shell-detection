# react2shell-detection

End-to-end helper toolkit to **hunt for Next.js / React Server Components (RSC) instances that are potentially vulnerable to the React2Shell / CVE‑2025‑55182 class of issues** across your CrowdStrike-managed fleet.

> **Important:** This project is **not** an official CrowdStrike tool. Always verify results against official vendor guidance and your own risk assessments.

---

## What this repo gives you

This repo is designed to be dropped into an existing Falcon environment and used as a **lightweight, repeatable hunt**:

1. **Python orchestrator** (`orchestrator/scan.py`)
   - Queries Falcon for matching hosts (via FQL filter).
   - Ensures the CloudFile detector script exists.
   - Opens a Real Time Response (RTR) session to each host.
   - Executes the detector script (Linux or Windows).
   - Polls for completion, parses the structured `RESULT|` line, and writes a CSV report.

2. **Linux detector** (`scripts/react2shell-detect-linux.sh`)
   - Pure bash (no `jq` dependency).
   - Walks common app/docker paths to find `package.json` that belong to:
     - `next`
     - `react-server-dom*` (React Server Components packages)
   - Extracts versions and flags anything in the **known vulnerable version ranges**.
   - Emits a single structured line:
     ```text
     RESULT|hostname=<host>|aid=<aid>|vuln_nextjs=<true/false>|vuln_rsc=<true/false>|nextjs_paths=<...>|rsc_paths=<...>
     ```

3. **Windows detector** (`scripts/react2shell-detect-windows.ps1`)
   - PowerShell equivalent of the Linux detector.
   - Walks common Windows app directories for `package.json`.
   - Evaluates the same vulnerable version ranges and emits the same `RESULT|` line.

The orchestrator doesn’t try to prove exploitability; it is a **version + presence based locator** so your IR/AppSec teams know where to focus hardening, log review, and patching.

---

## How the detection logic works

### 1. Next.js vulnerability ranges

The helper implements a conservative interpretation of the vendor advisory for React2Shell-style issues. In simplified terms:

- Vulnerable:
  - `14.3.0-canary.*`
  - All `15.x` **except explicitly patched builds**:
    - `15.0.5`, `15.1.9`, `15.2.6`, `15.3.6`, `15.4.8`, `15.5.7`
  - All `16.x` **except**:
    - `16.0.7`

Anything matching the above is flagged as `vuln_nextjs=true` and the corresponding `node_modules/next` directory is added to `nextjs_paths` (semicolon-separated when multiple matches exist).

### 2. React Server Components (react-server-dom*) ranges

Current public guidance around React RSC packages for React2Shell is roughly:

- Vulnerable:
  - `react-server-dom* 19.0.x` where `x < 1`
  - `react-server-dom* 19.1.x` where `x < 2`
  - `react-server-dom* 19.2.x` where `x < 1`

The detector checks the **major / minor / patch** via simple semver parsing and flags `vuln_rsc=true` when a package falls into one of those ranges, recording its path in `rsc_paths`.

> You can easily adjust these ranges in the scripts as vendor guidance evolves.

---

## Files and project structure

```text
react2shell-detection/
├─ README.md
├─ orchestrator/
│  ├─ scan.py
│  └─ requirements.txt
└─ scripts/
   ├─ react2shell-detect-linux.sh
   └─ react2shell-detect-windows.ps1
```

---

## Prerequisites

- Python 3.9+ on your operator workstation
- `pip install -r orchestrator/requirements.txt`
- Falcon RTR and API access with at least:
  - `real-time-response:read`
  - `real-time-response:write`
  - `hosts:read`
- CrowdStrike OAuth2 API client:
  - **Client ID** and **Client Secret** with the permissions above.

The orchestrator is written to run against any standard CrowdStrike cloud (e.g. `api.crowdstrike.com`, `api.us-2.crowdstrike.com`, gov variants, etc.) via configuration.

---

## Configuration

The orchestrator reads the following environment variables:

- `FALCON_CLIENT_ID` – your API Client ID
- `FALCON_CLIENT_SECRET` – your API Client Secret
- `FALCON_BASE_URL` – base API hostname (no protocol), for example:
  - `api.crowdstrike.com`
  - `api.us-2.crowdstrike.com`
  - `api.laggar.gcw.crowdstrike.com` (Gov cloud)

Example (Linux/macOS):

```bash
export FALCON_CLIENT_ID="xxxx"
export FALCON_CLIENT_SECRET="yyyy"
export FALCON_BASE_URL="api.crowdstrike.com"
```

On Windows (PowerShell):

```powershell
$env:FALCON_CLIENT_ID    = "xxxx"
$env:FALCON_CLIENT_SECRET = "yyyy"
$env:FALCON_BASE_URL      = "api.crowdstrike.com"
```

---

## Uploading the CloudFiles

You must upload the detector scripts as **RTR CloudFiles** in the Falcon console (Real Time Response → Scripts).

Suggested CloudFile names:

- `react2shell-detect-linux`
- `react2shell-detect-windows`

Make sure the CloudFile names you choose match what you pass via `--cloud-file` to `scan.py` (see below).

---

## Running the orchestrator

Install Python dependencies:

```bash
cd orchestrator
pip install -r requirements.txt
```

### Example 1 – scan Linux hosts

```bash
python scan.py \
  --filter 'platform_name:"Linux"' \
  --cloud-file react2shell-detect-linux \
  --out linux-react2shell-results.csv
```

### Example 2 – scan Windows hosts

```bash
python scan.py \
  --filter 'platform_name:"Windows"' \
  --cloud-file react2shell-detect-windows \
  --out windows-react2shell-results.csv
```

### Example 3 – add a tag constraint

You can pass any valid FQL filter that your tenant supports, e.g.:

```bash
python scan.py \
  --filter 'platform_name:"Linux"+tags:"prod"' \
  --cloud-file react2shell-detect-linux \
  --out prod-linux-react2shell.csv
```

---

## Understanding the CSV output

The orchestrator writes a CSV with these columns:

- `aid` – CrowdStrike agent ID of the host
- `hostname` – host name as reported by the script
- `status` – `ok` if the script returned a `RESULT|` line, otherwise `error`
- `error_code` / `error_message` – any Falcon API / RTR errors or local parsing errors
- `vuln_nextjs` – `true` / `false` based on version evaluation
- `vuln_rsc` – `true` / `false` based on RSC evaluation
- `nextjs_paths` – semicolon-separated node_modules/next locations where vulnerable versions were detected
- `rsc_paths` – semicolon-separated react-server-dom* locations where vulnerable versions were detected

High-level interpretation guidance:

- Hosts with `vuln_nextjs=true` and/or `vuln_rsc=true` are **candidates for deeper log review and patch verification**.
- Paths under Docker overlay directories (e.g. `/var/lib/docker/overlay2/...`) usually indicate images/containers. You may need to correlate these with:
  - Which containers are currently running.
  - Which images are still in use vs stale.
- Hosts with `status=error` should be triaged:
  - Frequent causes: RTR not enabled, sensor offline, network timeouts, or permissions issues.

---

## Timeouts and robustness

The orchestrator uses:

- A **request timeout** for each Falcon API call.
- A **maximum number of retries** per host for RTR session initialisation and command execution.
- A configurable **poll interval and max duration** for script completion.

These values are intentionally conservative and can be tuned via constants at the top of `scan.py` if you have a large estate or stricter SLAs.

---

## Windows vs Linux detection

The Linux and Windows detectors share the same semver + advisory logic but differ in filesystem traversal:

- Linux:
  - Searches a set of common paths for app and container content:
    - `/opt`, `/srv`, `/var/www`, `/var/www/html`, `/app`, `/apps`, `/home`, `/usr/local`, `/dockerimages`, `/var/lib/docker`
- Windows:
  - Searches:
    - `C:\inetpub`, `C:\srv`, `C:\apps`, `C:\app`, `C:\ProgramData\docker`, `C:\Users`

You can safely expand or reduce these roots for your environment.

---

## Extending the toolkit

Some ideas for extending this project:

- Add **running process checks** to correlate version findings with active Next.js servers.
- Push results into your **SIEM or SOAR** instead of flat CSV.
- Add additional frameworks or components if future React2Shell-class issues impact other stacks.

PRs and forks are welcome – treat this as a starting point you can adapt to your environment.
