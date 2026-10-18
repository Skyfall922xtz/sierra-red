# wsl-lab-netfix.ps1 — re-apply Windows<->Docker-lab routing after WSL restart
#
# What the Sierra Red lab needs (sandbox/docker-compose.yml, lab_net 172.30.0.0/24):
#   1. iptables ACCEPT in dockerd's netns: DOCKER-USER rejects inbound TCP by
#      default in Docker Desktop; our rule lets eth0 reach 172.30.0.0/24.
#   2. Windows route: 172.30.0.0/24 -> the WSL VM's eth0 IP (changes every boot).
#
# Run:  powershell -ExecutionPolicy Bypass -File wsl-lab-netfix.ps1
# The route add needs admin — the script self-elevates (UAC prompt).

$ErrorActionPreference = "Continue"
Write-Host "== Sierra Red lab netfix =="

# --- 1. iptables rule inside dockerd's network namespace ---
$dockerdPid = (wsl -d docker-desktop -- sh -c "pidof dockerd").Trim()
if (-not $dockerdPid) {
    Write-Warning "dockerd not running — start Docker Desktop first, then re-run."
} else {
    $rule = "nsenter -t $dockerdPid -n sh -c " +
            "'iptables -C DOCKER-USER -i eth0 -d 172.30.0.0/24 -j ACCEPT " +
            "2>/dev/null || iptables -I DOCKER-USER 1 -i eth0 -d 172.30.0.0/24 -j ACCEPT'"
    wsl -d docker-desktop -- sh -c $rule | Out-Null
    $check = wsl -d docker-desktop -- sh -c "nsenter -t $dockerdPid -n iptables -C DOCKER-USER -i eth0 -d 172.30.0.0/24 -j ACCEPT 2>&1 && echo RULE-OK"
    Write-Host "iptables: $check"
}

# --- 2. Windows route (elevated) ---
$wslIp = (wsl -d kali-linux -- hostname -I).Trim().Split(" ")[0]
if (-not $wslIp) {
    Write-Warning "could not read WSL eth0 IP — is the WSL VM up?"
    exit 1
}
Write-Host "WSL VM IP: $wslIp"
$existing = route print 172.30.0.0 2>$null | Select-String "172.30.0.0"
if ($existing) {
    Write-Host "route already present:"
    Write-Host $existing
} else {
    Write-Host "adding route 172.30.0.0/24 via $wslIp (approve the UAC prompt)..."
    Start-Process -FilePath "route.exe" `
        -ArgumentList "add 172.30.0.0 mask 255.255.255.0 $wslIp" `
        -Verb RunAs -Wait
}

# --- 3. verify ---
try {
    $r = Invoke-WebRequest -Uri "http://172.30.0.19/robots.txt" -TimeoutSec 6 -UseBasicParsing
    Write-Host "VERIFY: honeypot robots.txt reachable ($($r.StatusCode))" -ForegroundColor Green
} catch {
    Write-Warning "VERIFY failed: host still cannot reach 172.30.0.0/24. Check: (a) containers up? (b) UAC approved? (c) Docker Desktop running?"
}
