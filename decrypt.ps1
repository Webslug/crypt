$ErrorActionPreference = 'Stop'
$Dir = Split-Path -Parent $MyInvocation.MyCommand.Definition

function Fail([string]$Message) {
    [Console]::Error.WriteLine($Message)
    if ($Host.Name -ne 'ConsoleHost') {
        Add-Type -AssemblyName PresentationFramework
        [void][System.Windows.MessageBox]::Show($Message, 'Crypt')
    }
    exit 1
}

if ($args.Count -ne 2) {
    [Console]::Error.WriteLine('Usage: decrypt.ps1 FILE KEYFILE')
    exit 2
}

$File = [string]$args[0]
$KeyFile = [string]$args[1]

if (-not (Test-Path -LiteralPath $File)) {
    Fail "file not found: $File"
}

$CryptPy = Join-Path $Dir 'crypt.py'
$saved = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
if (Get-Command py -ErrorAction SilentlyContinue) {
    $output = & py -3 $CryptPy decrypt $File $KeyFile 2>&1
} elseif (Get-Command python -ErrorAction SilentlyContinue) {
    $output = & python $CryptPy decrypt $File $KeyFile 2>&1
} else {
    $ErrorActionPreference = $saved
    Fail 'Python 3 not found'
}
$code = $LASTEXITCODE
$ErrorActionPreference = $saved

$text = ($output | Out-String).Trim()
if ($code -ne 0) {
    Fail $(if ($text) { $text } else { 'decrypt failed' })
}
if ($text) {
    Write-Output $text
}
