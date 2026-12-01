param([Parameter(Mandatory=$true)][string]$Python,
      [Parameter(Mandatory=$true)][string]$Executable,
      [Parameter(Mandatory=$true)][string]$Output)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security
$vault = Join-Path $HOME '.pdf-ukep-release'
$sealed = Join-Path $vault 'ed25519-v1.dpapi'
$entropy = [Text.Encoding]::UTF8.GetBytes('pdf-ukep/release-key/v1')
$seed = [Security.Cryptography.ProtectedData]::Unprotect(
    [IO.File]::ReadAllBytes($sealed), $entropy,
    [Security.Cryptography.DataProtectionScope]::CurrentUser)
try {
    ([BitConverter]::ToString($seed).Replace('-','')) |
        & $Python (Join-Path $PSScriptRoot 'release_key.py') --exe $Executable --output $Output
    if ($LASTEXITCODE -ne 0) { throw 'Release signature generation failed.' }
} finally {
    [Array]::Clear($seed,0,$seed.Length)
}
