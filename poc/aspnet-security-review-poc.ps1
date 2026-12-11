# LAB-ONLY: web.config / ASP.NET configuration audit. Read-only. Run it
# against web.config files from YOUR OWN lab apps or test deployments.
#
# What it proves: the classic ASP.NET kill chain starts at configuration,
# not code. One pass over a config file surfaces the whole crown-jewel
# class: a committed machineKey (CVE-2020-0688's root cause), disabled
# ViewState MAC, permissive customErrors, live trace endpoints, debug
# compilation, and cleartext connection strings.
#
# Usage:
#   powershell -File aspnet-security-review-poc.ps1 -Path .\web.config
#   powershell -File aspnet-security-review-poc.ps1 -Mode sample
#
# Expected output shape:
#   [HIGH] machineKey committed in config -- treat as a leaked DB password
#   [MED]  customErrors mode=RemoteOnly -- internal attackers still get traces
#   SUMMARY: 7 findings (3 HIGH, 3 MED, 1 LOW)
#   (exit 1 when any HIGH present, so CI can gate on it)

param(
    [string]$Path,
    [string]$Mode = ""   # "sample" uses the built-in vulnerable fixture
)

$ErrorActionPreference = "Stop"

# Built-in fixture: the shape of a vendor deployment guide's sample config,
# which is exactly what too many farms actually run.
$sample = @"
<configuration>
  <system.web>
    <machineKey validation="SHA1" validationKey="A1B2C3D4E5F60718293A4B5C6D7E8F90A1B2C3D4E5F60718293A4B5C6D7E8F9011223344"
                decryption="AES" decryptionKey="0F1E2D3C4B5A69788796A5B4C3D2E1F00F1E2D3C4B5A6978" />
    <compilation debug="true" targetFramework="4.8" />
    <customErrors mode="RemoteOnly" />
    <trace enabled="true" localOnly="false" requestLimit="40" />
    <pages enableViewStateMac="true" viewStateEncryptionMode="Auto" />
    <sessionState cookieless="false" timeout="60" />
  </system.web>
  <connectionStrings>
    <add name="AppDb" connectionString="Server=sql01;Database=prod;User Id=sa;Password=Sup3rS3cret!" />
  </connectionStrings>
</configuration>
"@

if ($Mode -eq "sample") {
    $xml = [xml]$sample
} elseif ($Path) {
    if (-not (Test-Path $Path)) { Write-Error "config not found: $Path"; exit 2 }
    $xml = [xml](Get-Content $Path -Raw)
} else {
    Write-Host "usage: -Path <web.config> or -Mode sample"
    exit 2
}

$findings = New-Object System.Collections.ArrayList
function Add-Finding([string]$Severity, [string]$Message) {
    [void]$findings.Add(@{ Severity = $Severity; Message = $Message })
    Write-Host ("[{0}] {1}" -f $Severity, $Message)
}

# Element lookup by tag name, namespace-agnostic: lab configs and real
# web.config files differ in whether they declare the configuration xmlns,
# and the audit must read both.
function Get-El([string]$Tag) { return @($xml.GetElementsByTagName($Tag)) }

# machineKey present and literal in the file. This is the finding that
# outranks everything else: one leaked key forges ViewState and auth
# cookies for every server holding it, retroactively.
$mk = Get-El "machineKey" | Select-Object -First 1
if ($mk) {
    Add-Finding "HIGH" ("machineKey committed in config (validation={0}) -- treat as a leaked database password" -f $mk.validation)
    if ($mk.validation -eq "SHA1") {
        Add-Finding "MED" "validation=SHA1 -- legacy MAC algorithm; prefer SHA256+ on 4.5+"
    }
    # A hardcoded key is never "a default someone will rotate": keys copied
    # from vendor deployment guides ship in public repositories.
    if ($mk.validationKey -and $mk.validationKey.Length -lt 128) {
        Add-Finding "MED" ("validationKey shorter than 128 hex chars ({0})" -f $mk.validationKey.Length)
    }
} else {
    Write-Host "[OK] no machineKey element (per-server auto keys / DPAPI)"
}

# ViewState posture
$pages = Get-El "pages" | Select-Object -First 1
if ($pages) {
    if ($pages.GetAttribute("enableViewStateMac") -eq "false") {
        Add-Finding "HIGH" "enableViewStateMac=false -- every page is a deserialization endpoint"
    }
    if (@("Auto","Never") -contains $pages.GetAttribute("viewStateEncryptionMode")) {
        Add-Finding "MED" ("viewStateEncryptionMode={0} -- signed-but-readable ViewState discloses structure" -f $pages.GetAttribute("viewStateEncryptionMode"))
    }
}

# Diagnostics and error handling: RemoteOnly is correct on the internet
# perimeter and meaningless for the insider path -- grade accordingly.
$ce = Get-El "customErrors" | Select-Object -First 1
if ($ce -and $ce.mode -eq "Off") {
    Add-Finding "HIGH" "customErrors mode=Off -- stack traces and assembly versions to every client"
} elseif ($ce -and $ce.mode -eq "RemoteOnly") {
    Add-Finding "MED" "customErrors mode=RemoteOnly -- internal attackers still get traces"
}

$trace = Get-El "trace" | Select-Object -First 1
if ($trace -and $trace.enabled -eq "true") {
    if ($trace.localOnly -eq "false") {
        Add-Finding "HIGH" "trace.axd enabled remote -- headers, cookies, full request state"
    } else {
        Add-Finding "LOW" "trace enabled localOnly -- fine on the perimeter, useless assumption internally"
    }
}

$comp = Get-El "compilation" | Select-Object -First 1
if ($comp -and $comp.debug -eq "true") {
    Add-Finding "LOW" "compilation debug=true -- batch-compile timeouts and verbose errors in production"
}

# Cleartext connection strings: the second crown jewel, one XML away.
foreach ($conn in @(Get-El "add" | Where-Object { $_.connectionString })) {
    if ($conn.connectionString -match "(?i)password\s*=") {
        Add-Finding "HIGH" ("connection string carries a plaintext password (name={0})" -f $conn.name)
    }
}

$high = @($findings | Where-Object { $_.Severity -eq "HIGH" }).Count
$med  = @($findings | Where-Object { $_.Severity -eq "MED" }).Count
$low  = @($findings | Where-Object { $_.Severity -eq "LOW" }).Count
Write-Host ("SUMMARY: {0} findings ({1} HIGH, {2} MED, {3} LOW)" -f $findings.Count, $high, $med, $low)
if ($high -gt 0) { exit 1 }
exit 0
