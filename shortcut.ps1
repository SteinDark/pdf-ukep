$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
[Console]::InputEncoding = [Text.UTF8Encoding]::new($false)
$data = [Console]::In.ReadToEnd() | ConvertFrom-Json
$exe = [IO.Path]::GetFullPath([string]$data.exe)
$dir = [IO.Path]::GetDirectoryName($exe)
$desktop = if ($data.desktop) { [string]$data.desktop } else {
    [Environment]::GetFolderPath([Environment+SpecialFolder]::DesktopDirectory)
}
if (-not $desktop -or -not [IO.Directory]::Exists($desktop)) { throw 'Desktop unavailable' }
$canonical = [IO.Path]::Combine($desktop, 'PDF-УКЭП.lnk')
$shell = New-Object -ComObject WScript.Shell
$owned = @()
$versionPattern = '^PDF-UKep-([0-9]+\.[0-9]+)\.exe$'
$newVersion = if ([IO.Path]::GetFileName($exe) -match $versionPattern) { [version]$Matches[1] }
foreach ($file in Get-ChildItem -LiteralPath $desktop -Filter '*.lnk' -File) {
    if ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
    try {
        $link = $shell.CreateShortcut($file.FullName)
        $t = [string]$link.TargetPath
        if ($t -and [IO.Path]::GetFileName($t) -match '^PDF-UKep(?:-[0-9]+\.[0-9]+)?\.exe$' -and
            [IO.Path]::GetDirectoryName($t) -ieq $dir) {
            $owned += $file.FullName
        }
    } catch { continue }
}
if ($owned.Count -eq 0) { $owned = @($canonical) }
foreach ($file in $owned) {
    $temp = [IO.Path]::Combine($desktop, '.pdf-ukep-' + [Guid]::NewGuid().ToString('N') + '.lnk')
    try {
        $replacement = $shell.CreateShortcut($temp)
        $replacement.TargetPath = $exe
        $replacement.WorkingDirectory = $dir
        $replacement.IconLocation = "$exe,0"
        $replacement.Description = 'Подписание и проверка PDF'
        $replacement.Save()
        $existing = Get-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
        if ($existing) {
            if ($existing.PSIsContainer -or ($existing.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                throw 'Shortcut name is occupied'
            }
            $prev = [string]$shell.CreateShortcut($file).TargetPath
            if (-not $prev -or [IO.Path]::GetDirectoryName($prev) -ine $dir -or
                [IO.Path]::GetFileName($prev) -notmatch '^PDF-UKep(?:-[0-9]+\.[0-9]+)?\.exe$') {
                throw 'Shortcut name is occupied'
            }
            if ($newVersion -and [IO.Path]::GetFileName($prev) -match $versionPattern -and
                [version]$Matches[1] -gt $newVersion) { continue }
            [IO.File]::Replace($temp, $file, [NullString]::Value)
        } else {
            [IO.File]::Move($temp, $file)
        }
    } finally {
        if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
    }
}

[Console]::WriteLine($desktop)
