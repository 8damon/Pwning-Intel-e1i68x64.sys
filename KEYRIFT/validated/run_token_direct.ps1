param([Parameter(Mandatory=$true)][string]$DevicePath, [switch]$AutoRelease)
$ErrorActionPreference = 'Stop'
$work = $PSScriptRoot
$exe = Join-Path $work 'e1i_token_direct.exe'
$stdout = Join-Path $work 'token-direct.stdout.txt'
$stderr = Join-Path $work 'token-direct.stderr.txt'
if (-not (Test-Path -LiteralPath $exe)) { throw 'Harness missing' }
if ((Test-Path -LiteralPath $stdout) -or (Test-Path -LiteralPath $stderr)) { throw 'Output path already exists' }
Write-Output "LAUNCH|user=$([Security.Principal.WindowsIdentity]::GetCurrent().Name)|utc=$([DateTime]::UtcNow.ToString('o'))"
$arguments = @($DevicePath)
if ($AutoRelease) { $arguments += '--auto-release' }
$process = Start-Process -FilePath $exe -ArgumentList $arguments -WorkingDirectory $work -NoNewWindow -PassThru -Wait -RedirectStandardOutput $stdout -RedirectStandardError $stderr
Write-Output "HARNESS_EXIT|code=$($process.ExitCode)|utc=$([DateTime]::UtcNow.ToString('o'))"
exit $process.ExitCode
