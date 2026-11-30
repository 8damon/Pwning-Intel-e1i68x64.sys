param([switch]$Hold)
$ErrorActionPreference = 'Stop'
$work = $PSScriptRoot
$exe = Join-Path $work 'e1i_token_direct.exe'
$stdout = Join-Path $work 'token-direct.stdout.txt'
$stderr = Join-Path $work 'token-direct.stderr.txt'
if (-not (Test-Path -LiteralPath $exe)) { throw 'Harness missing' }
if ((Test-Path -LiteralPath $stdout) -or (Test-Path -LiteralPath $stderr)) { throw 'Output path already exists' }
Write-Output "LAUNCH|user=$([Security.Principal.WindowsIdentity]::GetCurrent().Name)|utc=$([DateTime]::UtcNow.ToString('o'))"
$startArgs = @{
  FilePath = $exe
  WorkingDirectory = $work
  NoNewWindow = $true
  PassThru = $true
  Wait = $true
  RedirectStandardOutput = $stdout
  RedirectStandardError = $stderr
}
if ($Hold) { $startArgs.ArgumentList = @('--hold') }
$process = Start-Process @startArgs
Write-Output "HARNESS_EXIT|code=$($process.ExitCode)|utc=$([DateTime]::UtcNow.ToString('o'))"
exit $process.ExitCode
