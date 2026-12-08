# One-time setup. Installs the Python packages and Cloudflare's tunnel program.
$ErrorActionPreference = "Stop"
$data = Join-Path $env:USERPROFILE ".notgta6"
New-Item -ItemType Directory -Force $data | Out-Null
py -3.10 -m venv (Join-Path $data "venv")
& (Join-Path $data "venv\Scripts\python.exe") -m pip install --quiet -r (Join-Path $PSScriptRoot "host\requirements.txt")
$exe = Join-Path $data "cloudflared.exe"
if (-not (Test-Path $exe)) {
    Invoke-WebRequest "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-windows-amd64.exe" -OutFile $exe -UseBasicParsing
}
$sig = Get-AuthenticodeSignature $exe
if ($sig.Status -ne "Valid" -or $sig.SignerCertificate.Subject -notmatch "Cloudflare") {
    Remove-Item $exe
    throw "cloudflared signature check failed."
}
"Setup done."
