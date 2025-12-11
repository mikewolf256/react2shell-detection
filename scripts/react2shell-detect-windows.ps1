# react2shell-detect-windows
#
# Lightweight Windows detector for Next.js / React Server Components (RSC)
# versions associated with the React2Shell (CVE-2025-55182) class of issues.
#
# Designed to be run via CrowdStrike RTR:
#   runscript -CloudFile="react2shell-detect-windows"
#
# It:
#   - Scans for vulnerable Next.js versions
#   - Scans for vulnerable react-server-dom* packages (RSC)
#   - Prints a single RESULT line that the Python orchestrator parses

param()

$ErrorActionPreference = "Stop"

function Get-HostNameSafe {
    try { hostname } catch { [Environment]::MachineName }
}

$HOSTNAME = Get-HostNameSafe
if (-not $HOSTNAME) { $HOSTNAME = "unknown" }

$AID = $env:FALCON_AID
if (-not $AID) { $AID = "unknown" }

$Script:VULN_NEXTJS = $false
$Script:VULN_RSC    = $false
$Script:NEXTJS_PATHS = ""
$Script:RSC_PATHS    = ""

function Append-Path {
    param(
        [string]$List,
        [string]$New
    )
    if ([string]::IsNullOrWhiteSpace($New)) { return $List }
    if ([string]::IsNullOrEmpty($List)) { return $New }
    $items = $List.Split(";") | Where-Object { $_ -ne "" }
    if ($items -contains $New) { return $List }
    return ($List + ";" + $New)
}

function Get-PkgVersion {
    param(
        [string]$FilePath
    )
    try {
        $line = Select-String -Path $FilePath -Pattern '"version"' -SimpleMatch -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $line) { return "" }
        $m = [regex]::Match($line.Line, '"version"\s*:\s*"([^"]+)"')
        if ($m.Success) { return $m.Groups[1].Value }
        return ""
    } catch {
        return ""
    }
}

function Parse-SemVer {
    param(
        [string]$Version
    )
    $core = $Version.Split("-")[0]
    $parts = $core.Split(".")
    $major = 0
    $minor = 0
    $patch = 0
    if ($parts.Count -ge 1) { [int]::TryParse($parts[0], [ref]$major) | Out-Null }
    if ($parts.Count -ge 2) { [int]::TryParse($parts[1], [ref]$minor) | Out-Null }
    if ($parts.Count -ge 3) { [int]::TryParse($parts[2], [ref]$patch) | Out-Null }
    return ,@($major, $minor, $patch)
}

function Test-VulnReactRSC {
    param(
        [string]$Version
    )
    $vals = Parse-SemVer -Version $Version
    $major = $vals[0]
    $minor = $vals[1]
    $patch = $vals[2]

    if ($major -ne 19) { return $false }
    switch ($minor) {
        0 { if ($patch -lt 1) { return $true } }
        1 { if ($patch -lt 2) { return $true } }
        2 { if ($patch -lt 1) { return $true } }
    }
    return $false
}

function Test-VulnNextJS {
    param(
        [string]$Version
    )

    if ($Version -like "14.3.0-canary*") { return $true }

    $core = $Version.Split("-")[0]
    $vals = Parse-SemVer -Version $core
    $major = $vals[0]
    $minor = $vals[1]
    $patch = $vals[2]

    if ($major -eq 15) {
        switch ($core) {
            "15.0.5" { return $false }
            "15.1.9" { return $false }
            "15.2.6" { return $false }
            "15.3.6" { return $false }
            "15.4.8" { return $false }
            "15.5.7" { return $false }
            default   { return $true }
        }
    } elseif ($major -eq 16) {
        switch ($core) {
            "16.0.7" { return $false }
            default   { return $true }
        }
    }

    return $false
}


$SEARCH_ROOTS = @(
    "C:\inetpub",
    "C:\srv",
    "C:\apps",
    "C:\app",
    "C:\ProgramData\docker",
    "C:\Users"
)

Write-Host "[*] React RSC detector starting on host $HOSTNAME (aid=$AID)"
Write-Host "[*] Searching for vulnerable Next.js and React RSC packages..."


foreach ($root in $SEARCH_ROOTS) {
    if (-not (Test-Path -Path $root)) { continue }

    Get-ChildItem -Path $root -Filter "package.json" -Recurse -ErrorAction SilentlyContinue | ForEach-Object {
        $pkg = $_.FullName
        try {
            $content = Get-Content -Path $pkg -Raw -ErrorAction SilentlyContinue
        } catch {
            return
        }

        if ($content -notmatch '"name"\s*:\s*"next"') {
            return
        }

        $ver = Get-PkgVersion -FilePath $pkg
        if (-not $ver) { return }

        if (Test-VulnNextJS -Version $ver) {
            $Script:VULN_NEXTJS = $true
            $pkgDir = Split-Path -Path $pkg -Parent
            $Script:NEXTJS_PATHS = Append-Path -List $Script:NEXTJS_PATHS -New $pkgDir
            Write-Host "[VULNERABLE] Next.js $ver at $pkgDir"
        }
    }
}


foreach ($root in $SEARCH_ROOTS) {
    if (-not (Test-Path -Path $root)) { continue }

    Get-ChildItem -Path $root -Filter "package.json" -Recurse -ErrorAction SilentlyContinue | ForEach-Object {
        $pkg = $_.FullName
        try {
            $content = Get-Content -Path $pkg -Raw -ErrorAction SilentlyContinue
        } catch {
            return
        }

        if ($content -notmatch '"name"\s*:\s*"react-server-dom') {
            return
        }

        $ver = Get-PkgVersion -FilePath $pkg
        if (-not $ver) { return }

        if (Test-VulnReactRSC -Version $ver) {
            $Script:VULN_RSC = $true
            $pkgDir = Split-Path -Path $pkg -Parent
            $Script:RSC_PATHS = Append-Path -List $Script:RSC_PATHS -New $pkgDir
            Write-Host "[VULNERABLE] React RSC $ver at $pkgDir"
        }
    }
}

Write-Host "[*] Scan complete on $HOSTNAME."

$vn = if ($Script:VULN_NEXTJS) { "true" } else { "false" }
$vr = if ($Script:VULN_RSC) { "true" } else { "false" }

$nextPaths = $Script:NEXTJS_PATHS
$rscPaths  = $Script:RSC_PATHS

Write-Host ("RESULT|hostname={0}|aid={1}|vuln_nextjs={2}|vuln_rsc={3}|nextjs_paths={4}|rsc_paths={5}" -f `
    $HOSTNAME, $AID, $vn, $vr, $nextPaths, $rscPaths)
