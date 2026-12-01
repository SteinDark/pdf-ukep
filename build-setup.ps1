param(
    [Parameter(Mandatory=$true)][string]$Compiler,
    [Parameter(Mandatory=$true)][string]$Executable,
    [Parameter(Mandatory=$true)][string]$OutputDirectory,
    [switch]$QA,
    [string]$TestVersion
)
$ErrorActionPreference='Stop'
$root=$PSScriptRoot
$version=[regex]::Match([IO.File]::ReadAllText((Join-Path $root 'updates.py')),'(?m)^VERSION = "([0-9]+\.[0-9]+)"').Groups[1].Value
if ($QA -and $TestVersion -match '^[0-9]+\.[0-9]+$') { $version=$TestVersion }
if (-not $version) { throw 'Missing build version' }
$exe=(Resolve-Path -LiteralPath $Executable).Path
$dest=(New-Item -ItemType Directory -Force -Path $OutputDirectory).FullName
$iss=Join-Path $root 'setup.iss'
$flags=@("/DAppVersion=$version","/DAppExe=$exe","/DSetupOutput=$dest")
if ($QA) { $flags += '/DQA=1' }
& $Compiler @flags $iss
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath (Join-Path $dest "PDF-UKep-Setup-$version.exe"))) {
    throw 'Inno Setup compilation failed'
}

