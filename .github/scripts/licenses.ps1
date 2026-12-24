# Writes the licenses of the libraries that go inside silobox.exe to the file $Out.
param([Parameter(Mandatory)][string]$Out)
$ErrorActionPreference = 'Stop'
$target = 'x86_64-pc-windows-msvc'
$used = cargo tree -p silobox -e normal --target $target --prefix none --format '{p}' --locked |
    ForEach-Object { ($_ -split ' ')[0, 1] -join ' ' } | Sort-Object -Unique
$text = [Text.StringBuilder]::new("silobox.exe contains these libraries.`n")
$packages = (cargo metadata --format-version 1 --locked --filter-platform $target | ConvertFrom-Json).packages
foreach ($package in $packages | Where-Object { $_.source -and "$($_.name) v$($_.version)" -in $used }) {
    $folder = Split-Path $package.manifest_path
    $files = Get-ChildItem $folder -File | Where-Object Name -match '^(LICEN[SC]E|COPYING|NOTICE|UNLICENSE)'
    [void]$text.Append("`n$('=' * 80)`n$($package.name) $($package.version): $($package.license)`n$($package.repository)`n")
    if (-not $files) { "$($package.name): no license file, only '$($package.license)'" }
    foreach ($file in $files) { [void]$text.Append("`n--- $($file.Name)`n$(Get-Content $file -Raw)`n") }
}
[IO.File]::WriteAllText([IO.Path]::GetFullPath($Out, $pwd), $text)
