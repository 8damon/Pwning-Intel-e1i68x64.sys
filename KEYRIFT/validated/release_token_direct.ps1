$ErrorActionPreference = 'Stop'
$work = $PSScriptRoot
$ready = Join-Path $work 'keyrift-ready.txt'
$release = Join-Path $work 'keyrift-release.txt'
if (-not (Test-Path -LiteralPath $ready)) { throw 'Ready marker absent' }
if (Test-Path -LiteralPath $release) { throw 'Release marker already exists' }
[IO.File]::WriteAllText($release, "RELEASE|utc=$([DateTime]::UtcNow.ToString('o'))")
Write-Output "RELEASED|utc=$([DateTime]::UtcNow.ToString('o'))"
