param(
  [string]$Targets = "scanme.nmap.org",         # e.g., "192.168.56.0/24" (only if authorized)
  [ValidateSet("fast","thorough","custom")]
  [string]$Profile = "fast",
  [string]$CustomArgs = ""                       # only used when -Profile custom
)

# Resolve script folder safely (works when run as a file *or* pasted)
if ($PSScriptRoot) {
  $scriptDir = $PSScriptRoot
} elseif ($MyInvocation.MyCommand.Path) {
  $scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
} else {
  $scriptDir = (Get-Location).Path
}

# Root is parent of /scripts
$root  = Split-Path -Parent $scriptDir
$scans = Join-Path $root "scans"
New-Item -ItemType Directory -Path $scans -Force | Out-Null

$timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
$outfile   = Join-Path $scans "scan-$timestamp.xml"

switch ($Profile) {
  "fast"     { $args = "-T4 --top-ports 200" }
  "thorough" { $args = "-sV -T3 -p- --version-intensity 7" }
  "custom"   { 
    if (-not $CustomArgs) { Write-Error "Provide -CustomArgs when using -Profile custom"; exit 2 }
    $args = $CustomArgs
  }
}

# Build argument string for nmap (quote the -oX path)
$argString = "$args --script vuln -oX `"$outfile`" $Targets"
Write-Host "[+] Running: nmap $argString"

# Use Start-Process so quoting is reliable; capture exit code
$p = Start-Process -FilePath "nmap" -ArgumentList $argString -NoNewWindow -PassThru
$p.WaitForExit()

if ($p.ExitCode -ne 0) {
  Write-Error "Nmap failed with exit code $($p.ExitCode)"
  exit $p.ExitCode
}

Write-Host "[+] Saved: $outfile"
