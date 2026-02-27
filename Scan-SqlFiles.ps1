<#
.SYNOPSIS
    Scans SQL files in a folder for destructive or risky commands.

.DESCRIPTION
    Checks all .sql files for dangerous patterns like DROP, TRUNCATE, DELETE without WHERE,
    GRANT, REVOKE, etc. Outputs a color-coded report in the terminal.

.PARAMETER Path
    The folder to scan. Defaults to the current directory.

.PARAMETER Recurse
    If set, scans subfolders recursively.

.EXAMPLE
    .\Scan-SqlFiles.ps1
    .\Scan-SqlFiles.ps1 -Path "C:\migrations" -Recurse
#>

param(
    [string]$Path = ".",
    [switch]$Recurse
)

# ── Pattern Definitions ──────────────────────────────────────────────────────

$Patterns = @(
    # 🔴 HIGH severity — destructive / irreversible
    @{ Label = "DROP TABLE";        Regex = '(?i)\bDROP\s+TABLE\b';                Severity = "HIGH"   }
    @{ Label = "DROP DATABASE";     Regex = '(?i)\bDROP\s+DATABASE\b';             Severity = "HIGH"   }
    @{ Label = "DROP SCHEMA";       Regex = '(?i)\bDROP\s+SCHEMA\b';              Severity = "HIGH"   }
    @{ Label = "DROP INDEX";        Regex = '(?i)\bDROP\s+INDEX\b';               Severity = "MEDIUM" }
    @{ Label = "DROP VIEW";         Regex = '(?i)\bDROP\s+VIEW\b';                Severity = "MEDIUM" }
    @{ Label = "DROP PROCEDURE";    Regex = '(?i)\bDROP\s+PROC(EDURE)?\b';        Severity = "MEDIUM" }
    @{ Label = "DROP FUNCTION";     Regex = '(?i)\bDROP\s+FUNCTION\b';            Severity = "MEDIUM" }
    @{ Label = "DROP TRIGGER";      Regex = '(?i)\bDROP\s+TRIGGER\b';             Severity = "MEDIUM" }
    @{ Label = "TRUNCATE";          Regex = '(?i)\bTRUNCATE\s+TABLE\b';           Severity = "HIGH"   }
    @{ Label = "DELETE (no WHERE)"; Regex = '(?i)\bDELETE\s+FROM\s+\S+\s*;';      Severity = "HIGH"   }
    @{ Label = "ALTER TABLE DROP";  Regex = '(?i)\bALTER\s+TABLE\b.*\bDROP\b';    Severity = "HIGH"   }

    # 🟡 MEDIUM severity — permission / security related
    @{ Label = "GRANT";             Regex = '(?i)\bGRANT\b';                      Severity = "MEDIUM" }
    @{ Label = "REVOKE";            Regex = '(?i)\bREVOKE\b';                     Severity = "MEDIUM" }
    @{ Label = "CREATE USER";       Regex = '(?i)\bCREATE\s+USER\b';             Severity = "MEDIUM" }
    @{ Label = "ALTER USER";        Regex = '(?i)\bALTER\s+USER\b';              Severity = "MEDIUM" }
    @{ Label = "DROP USER";         Regex = '(?i)\bDROP\s+USER\b';               Severity = "HIGH"   }
    @{ Label = "CREATE LOGIN";      Regex = '(?i)\bCREATE\s+LOGIN\b';            Severity = "MEDIUM" }
    @{ Label = "DROP LOGIN";        Regex = '(?i)\bDROP\s+LOGIN\b';              Severity = "HIGH"   }

    # 🟡 MEDIUM severity — schema changes worth reviewing
    @{ Label = "ALTER TABLE";       Regex = '(?i)\bALTER\s+TABLE\b';             Severity = "LOW"    }
    @{ Label = "EXEC / EXECUTE";    Regex = '(?i)\bEXEC(UTE)?\s';                Severity = "LOW"    }
    @{ Label = "xp_cmdshell";       Regex = '(?i)\bxp_cmdshell\b';               Severity = "HIGH"   }
    @{ Label = "OPENROWSET";        Regex = '(?i)\bOPENROWSET\b';                Severity = "MEDIUM" }
    @{ Label = "BULK INSERT";       Regex = '(?i)\bBULK\s+INSERT\b';             Severity = "LOW"    }
)

# ── Helpers ───────────────────────────────────────────────────────────────────

function Get-SeverityIcon {
    param([string]$Severity)
    switch ($Severity) {
        "HIGH"   { return @{ Icon = "!!"; Color = "Red"    } }
        "MEDIUM" { return @{ Icon = "! "; Color = "Yellow" } }
        "LOW"    { return @{ Icon = "~ "; Color = "DarkYellow" } }
    }
}

function Write-Banner {
    $banner = @"

  ____   ___  _       ____
 / ___| / _ \| |     / ___|  ___ __ _ _ __
 \___ \| | | | |     \___ \ / __/ _`` | '_ \
  ___) | |_| | |___   ___) | (_| (_| | | | |
 |____/ \__\_\_____|_|____/ \___\__,_|_| |_|
           SQL File Safety Scanner

"@
    Write-Host $banner -ForegroundColor Cyan
}

function Strip-SqlComments {
    param([string]$Content)
    # Remove single-line comments
    $Content = $Content -replace '--[^\r\n]*', ''
    # Remove multi-line comments
    $Content = $Content -replace '/\*[\s\S]*?\*/', ''
    return $Content
}

# ── Main Logic ────────────────────────────────────────────────────────────────

Write-Banner

$resolvedPath = Resolve-Path $Path -ErrorAction SilentlyContinue
if (-not $resolvedPath) {
    Write-Host "  [ERROR] Path not found: $Path" -ForegroundColor Red
    exit 1
}

$searchParams = @{ Path = $resolvedPath; Filter = "*.sql" }
if ($Recurse) { $searchParams.Recurse = $true }

$sqlFiles = Get-ChildItem @searchParams -File | Sort-Object FullName

if ($sqlFiles.Count -eq 0) {
    Write-Host "  No .sql files found in: $resolvedPath" -ForegroundColor Yellow
    exit 0
}

Write-Host "  Scanning $($sqlFiles.Count) SQL file(s) in: $resolvedPath" -ForegroundColor Gray
if ($Recurse) { Write-Host "  (recursive mode)" -ForegroundColor Gray }
Write-Host ""
Write-Host ("  " + ("-" * 70)) -ForegroundColor DarkGray

# Counters
$totalFiles   = $sqlFiles.Count
$cleanFiles   = 0
$flaggedFiles = 0
$allFindings  = @()

foreach ($file in $sqlFiles) {
    $relativePath = $file.FullName.Replace("$resolvedPath\", "").Replace("$resolvedPath/", "")
    $rawContent   = Get-Content $file.FullName -Raw -ErrorAction SilentlyContinue

    if ([string]::IsNullOrWhiteSpace($rawContent)) {
        Write-Host "  [SKIP] $relativePath (empty)" -ForegroundColor DarkGray
        continue
    }

    # Strip comments so we don't flag commented-out code
    $content  = Strip-SqlComments $rawContent
    $findings = @()

    foreach ($pattern in $Patterns) {
        $matches = [regex]::Matches($content, $pattern.Regex)
        if ($matches.Count -gt 0) {
            $findings += @{
                Label    = $pattern.Label
                Severity = $pattern.Severity
                Count    = $matches.Count
            }
        }
    }

    if ($findings.Count -eq 0) {
        # ✅ Clean file
        Write-Host "  $([char]0x2714) " -ForegroundColor Green -NoNewline
        Write-Host "$relativePath" -ForegroundColor White
        $cleanFiles++
    }
    else {
        # Determine worst severity for the file header
        $worstSeverity = "LOW"
        foreach ($f in $findings) {
            if ($f.Severity -eq "HIGH")   { $worstSeverity = "HIGH"; break }
            if ($f.Severity -eq "MEDIUM") { $worstSeverity = "MEDIUM" }
        }

        $headerStyle = Get-SeverityIcon $worstSeverity
        Write-Host "  $([char]0x2718) " -ForegroundColor $headerStyle.Color -NoNewline
        Write-Host "$relativePath" -ForegroundColor White

        foreach ($finding in ($findings | Sort-Object { switch ($_.Severity) { "HIGH" { 0 } "MEDIUM" { 1 } "LOW" { 2 } } })) {
            $style = Get-SeverityIcon $finding.Severity
            $countStr = if ($finding.Count -gt 1) { " (x$($finding.Count))" } else { "" }
            Write-Host "      [$($style.Icon)] " -ForegroundColor $style.Color -NoNewline
            Write-Host "$($finding.Label)$countStr" -ForegroundColor $style.Color
        }

        $flaggedFiles++
        $allFindings += @{ File = $relativePath; Findings = $findings }
    }
}

# ── Summary ───────────────────────────────────────────────────────────────────

Write-Host ""
Write-Host ("  " + ("-" * 70)) -ForegroundColor DarkGray
Write-Host ""
Write-Host "  SUMMARY" -ForegroundColor Cyan
Write-Host "  Total files scanned : $totalFiles" -ForegroundColor White
Write-Host "  Clean               : " -ForegroundColor White -NoNewline
Write-Host "$cleanFiles" -ForegroundColor Green
Write-Host "  Flagged             : " -ForegroundColor White -NoNewline

if ($flaggedFiles -gt 0) {
    Write-Host "$flaggedFiles" -ForegroundColor Red
} else {
    Write-Host "$flaggedFiles" -ForegroundColor Green
}

# Count totals per severity
$highCount   = ($allFindings.Findings | Where-Object { $_.Severity -eq "HIGH" }   | Measure-Object).Count
$mediumCount = ($allFindings.Findings | Where-Object { $_.Severity -eq "MEDIUM" } | Measure-Object).Count
$lowCount    = ($allFindings.Findings | Where-Object { $_.Severity -eq "LOW" }    | Measure-Object).Count

if ($highCount -gt 0 -or $mediumCount -gt 0 -or $lowCount -gt 0) {
    Write-Host ""
    if ($highCount -gt 0)   { Write-Host "  [!!] HIGH   : $highCount finding(s)" -ForegroundColor Red }
    if ($mediumCount -gt 0) { Write-Host "  [! ] MEDIUM : $mediumCount finding(s)" -ForegroundColor Yellow }
    if ($lowCount -gt 0)    { Write-Host "  [~ ] LOW    : $lowCount finding(s)" -ForegroundColor DarkYellow }
}

Write-Host ""

# Exit code: non-zero if any HIGH severity found (useful for CI/CD)
if ($highCount -gt 0) { exit 2 }
if ($mediumCount -gt 0) { exit 1 }
exit 0
