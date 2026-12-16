# Starts the live web console on a Windows PC, in one command. Run it from anywhere:
#   .\scripts\start-console.ps1
# It finds the repo from its own location, frees port 8000 if an old console is still running, checks that the
# bot tunnel is open, and asks for the secrets at hidden prompts. Nothing is written to a file: the secrets live
# only in this process's environment. Open the tunnels first with .\scripts\lab\start-tunnels.ps1.
#   Hidden prompt 1: the bot's API_SECRET (at least 32 characters).
#   Hidden prompt 2: the read-only Splunk token for the Hunt page. Press Enter to skip it (Hunt then stays off).
#   Hidden prompt 3: the Splunk HEC token, so the console's audit entries are copied to index soc_audit. Press Enter to skip.
#     It needs the 18088 tunnel and the Splunk token from prompt 2 (forwarding is off without it).
#   Hidden prompts 4 and 5: the AbuseIPDB and VirusTotal keys for the IP reputation lookup. Press Enter to skip each
#   (the lookup then shows "No threat-intel API keys configured"). They are the same keys as in the bot's .env.
#   Hidden prompt 6: the read-only OpenCTI token (user soc-bot) for the Threat intel box on the Enrich page. Press Enter
#   to skip (the box then says OpenCTI is not configured). soc-cti is on the host-only network, so no tunnel is needed.
#   -Demo: also turns on the Demo page (see docs/demo-mode.md). It asks for Caldera's red API key at a hidden prompt (Enter to skip,
#   which leaves only the fixed-commands button) and uses the demo SSH key in your .ssh folder. Off by default.
#   -StartLab (with -Demo): also turns on the "Start the lab and run everything" button (the key must be installed on each VM).
param([switch]$Demo, [switch]$StartLab)
$ErrorActionPreference = "Stop"
$repo   = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$python = Join-Path $repo ".venv\Scripts\python.exe"
if (-not (Test-Path $python)) { throw "No virtual environment at $python. Create it as described in docs/live-lab.md." }
Set-Location $repo

# 1. Free port 8000 if an old console is still listening there.
Get-NetTCPConnection -LocalPort 8000 -State Listen -ErrorAction SilentlyContinue | ForEach-Object {
    Write-Host "Stopping the old console (process $($_.OwningProcess))."
    Stop-Process -Id $_.OwningProcess -Force
}

# 2. The bot tunnel must be open, or the console starts but shows Incidents offline.
if (-not (Test-NetConnection 127.0.0.1 -Port 18765 -InformationLevel Quiet -WarningAction SilentlyContinue)) {
    throw "Port 18765 is not open. Run .\scripts\lab\start-tunnels.ps1 and enter the soc-siem password in each window."
}

# 3. Secrets, typed at hidden prompts.
$secure = Read-Host "Bot API_SECRET (hidden)" -AsSecureString
$env:SOC_BOT_API_SECRET = [System.Net.NetworkCredential]::new("", $secure).Password
if ($env:SOC_BOT_API_SECRET.Length -lt 32) { throw "That is shorter than 32 characters; it is not the bot's API_SECRET." }

$tok = Read-Host "Splunk read-only token (hidden, Enter to skip)" -AsSecureString
$token = [System.Net.NetworkCredential]::new("", $tok).Password
if ($token) {
    if ($token.Length -lt 100) { throw "That is too short to be a Splunk token (about 500 characters)." }
    $env:SPLUNK_TOKEN = $token
    $env:SPLUNK_URL = "https://127.0.0.1:18089"
    $env:SPLUNK_VERIFY_TLS = "false"
}

$hec = Read-Host "Splunk HEC token (hidden, Enter to skip audit forwarding)" -AsSecureString
$hecToken = [System.Net.NetworkCredential]::new("", $hec).Password
if ($hecToken) {
    if (-not $env:SPLUNK_TOKEN) { throw "Audit forwarding needs the Splunk token from the previous prompt as well." }
    if (-not (Test-NetConnection 127.0.0.1 -Port 18088 -InformationLevel Quiet -WarningAction SilentlyContinue)) {
        throw "Port 18088 is not open. Run .\scripts\lab\start-tunnels.ps1 (it opens a third window for the HEC tunnel)."
    }
    $env:SPLUNK_HEC_TOKEN = $hecToken
    $env:SPLUNK_HEC_URL = "https://127.0.0.1:18088/services/collector/event"
}

foreach ($key in @(@("ABUSEIPDB_API_KEY", "AbuseIPDB API key"), @("VIRUSTOTAL_API_KEY", "VirusTotal API key"))) {
    $s = Read-Host "$($key[1]) (hidden, Enter to skip)" -AsSecureString
    $v = [System.Net.NetworkCredential]::new("", $s).Password
    if ($v) { Set-Item -Path "Env:$($key[0])" -Value $v }
}

$ct = Read-Host "OpenCTI read-only token (hidden, Enter to skip)" -AsSecureString
$ctToken = [System.Net.NetworkCredential]::new("", $ct).Password
if ($ctToken) {
    if ($ctToken.Length -lt 20) { throw "That is too short to be an OpenCTI token; it was not accepted." }
    $env:OPENCTI_TOKEN = $ctToken
    $env:OPENCTI_URL = "http://192.168.56.40:8080"
}

if ($Demo) {
    $demoKey = Join-Path $env:USERPROFILE ".ssh\soc_demo"
    if (-not (Test-Path $demoKey)) { throw "No demo SSH key at $demoKey. Create it as described in docs/demo-mode.md." }
    $env:SOC_WEB_DEMO = "true"
    $env:DEMO_SSH_KEY = $demoKey
    $cal = Read-Host "Caldera red API key (hidden, Enter to skip the Caldera button)" -AsSecureString
    $calKey = [System.Net.NetworkCredential]::new("", $cal).Password
    if ($calKey) {
        $env:DEMO_CALDERA_KEY = $calKey
        $env:DEMO_CALDERA_URL = "http://192.168.56.30:8888"
        if ($StartLab) { $env:DEMO_START_LAB = "true" }
    } elseif ($StartLab) {
        throw "-StartLab needs the Caldera key: the lab start-up leads into the Caldera attack."
    }
}

# 4. Settings for the live lab.
$env:SOC_BOT_API_URL = "http://127.0.0.1:18765"
$env:SOC_BOT_MOCK = "false"
$env:AI_BACKEND = "claude_code"
if (-not $env:AI_COMMAND) { $env:AI_COMMAND = "claude" }
$env:SOC_WEB_HOST = "127.0.0.1"
$env:SOC_WEB_PORT = "8000"
$env:SOC_WEB_SECURE_COOKIES = "false"      # plain HTTP on localhost
$env:SOC_WEB_SECRET_KEY = & $python -c "import secrets; print(secrets.token_hex(32))"

Write-Host "Console starting at http://127.0.0.1:8000 (Ctrl+C stops it)."
& $python -m soc_web
