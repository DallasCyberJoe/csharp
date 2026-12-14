[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [string]$ListPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($ListPath)) {
    $ListPath = Read-Host 'Text list file'
}

if (-not (Test-Path -LiteralPath $ListPath -PathType Leaf)) {
    throw "List file not found: $ListPath"
}

$outputName = Read-Host 'CSV filename (default: output.csv)'
if ([string]::IsNullOrWhiteSpace($outputName)) {
    $outputName = 'output.csv'
}
if (-not $outputName.EndsWith('.csv', [StringComparison]::OrdinalIgnoreCase)) {
    $outputName += '.csv'
}

$projectDirectory = $PSScriptRoot
$projectPath = Join-Path $projectDirectory 'ConsoleApp1.csproj'
$outputPath = if ([IO.Path]::IsPathRooted($outputName)) {
    $outputName
} else {
    Join-Path (Get-Location) $outputName
}

function ConvertTo-CsvField([AllowNull()][object]$Value) {
    $text = if ($null -eq $Value) { '' } else { [string]$Value }
    return '"' + $text.Replace('"', '""') + '"'
}

function Get-RegexValue([string]$Text, [string]$Pattern) {
    $match = [regex]::Match($Text, $Pattern)
    if ($match.Success) {
        return $match.Groups[1].Value.Trim()
    }
    return ''
}

$header = 'Timestamp,Target,Port,Protocol,CertificateValidation,Subject,Issuer,SerialNumber,ThumbprintSHA256,NotAfterUTC,Status,Error'
if (-not (Test-Path -LiteralPath $outputPath) -or (Get-Item -LiteralPath $outputPath).Length -eq 0) {
    [IO.File]::WriteAllText($outputPath, $header + [Environment]::NewLine, [Text.UTF8Encoding]::new($false))
}

$targets = Get-Content -LiteralPath $ListPath
foreach ($target in $targets) {
    $target = $target.Trim()
    if ([string]::IsNullOrWhiteSpace($target) -or $target.StartsWith('#')) {
        continue
    }

    Write-Host "Scanning $target..."
    $captured = @(& dotnet run --project $projectPath -- $target 2>&1)
    $exitCode = $LASTEXITCODE
    $text = ($captured | Out-String)

    $targetValue = Get-RegexValue $text '(?m)^Target:\s*(.+)$'
    $portValue = Get-RegexValue $text '(?m)^Target:\s*[^\r\n]*:(\d+)\s*$'
    $protocol = Get-RegexValue $text '(?m)^\s*Protocol:\s*(.+)$'
    $validation = Get-RegexValue $text '(?m)^\s*Remote certificate validation:\s*(.+)$'
    $subject = Get-RegexValue $text '(?m)^\s*Subject:\s*(.+)$'
    $issuer = Get-RegexValue $text '(?m)^\s*Issuer:\s*(.+)$'
    $serial = Get-RegexValue $text '(?m)^\s*Serial number \(hex\):\s*(.+)$'
    $sha256 = Get-RegexValue $text '(?m)^\s*Thumbprint SHA-256:\s*(.+)$'
    $notAfter = Get-RegexValue $text '(?m)^\s*Not after \(UTC\):\s*(.+)$'

    if ($exitCode -eq 0 -and $text -match 'TLS HANDSHAKE') {
        $status = 'Success'
        $errorText = ''
    } else {
        $status = 'Failed'
        $errorText = (($captured | Out-String).Trim() -replace '[\r\n]+', ' ')
    }

    $row = @(
        (ConvertTo-CsvField ([DateTime]::UtcNow.ToString('O')))
        (ConvertTo-CsvField $(if ($targetValue) { $targetValue } else { $target }))
        (ConvertTo-CsvField $(if ($portValue) { $portValue } else { '443' }))
        (ConvertTo-CsvField $protocol)
        (ConvertTo-CsvField $validation)
        (ConvertTo-CsvField $subject)
        (ConvertTo-CsvField $issuer)
        (ConvertTo-CsvField $serial)
        (ConvertTo-CsvField $sha256)
        (ConvertTo-CsvField $notAfter)
        (ConvertTo-CsvField $status)
        (ConvertTo-CsvField $errorText)
    ) -join ','

    [IO.File]::AppendAllText($outputPath, $row + [Environment]::NewLine, [Text.UTF8Encoding]::new($false))
}

Write-Host "Output appended to $outputPath"
