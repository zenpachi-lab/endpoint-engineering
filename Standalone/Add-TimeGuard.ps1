# SPDX-FileCopyrightText: 2026 Tomasz Pietryka
# SPDX-License-Identifier: MIT
# Source: https://github.com/zenpachi-lab/endpoint-engineering

#Requires -Version 5.1

<#
.SYNOPSIS
    Adds TimeGuard to a detection and remediation script pair, so their heavy
    work runs at most once per interval however often Intune starts them.

.DESCRIPTION
    Writes a guarded copy of both scripts to another folder. The originals are
    never changed, and neither script is run.

    Each copy gets two blocks:
        TimeGuard  the functions, identical in every script that carries them
        Guard      reads the last run, skips or records this one

    The functions go straight after the param block, or before the first
    statement in a script without one. The guard follows them, so the whole
    script counts as the heavy work. In a script built from this repository's
    remediation template the guard goes just before '#region Detect' or
    '#region Repair' instead, after the script's own quick checks and inside
    its try block. The Placement property of the output says which was used.

    What the guarded scripts do:
        Detection    Skips with exit 0 while the last check is younger than
                     -IntervalDays, unless a remediation has started since:
                     the check Intune makes straight after a remediation
                     always runs.
        Remediation  Always runs and records when it started, unless
                     -RemediationIntervalDays is given. A skipped remediation
                     exits 1, because nothing was repaired.
    When TimeGuard's state cannot be read or written, the script runs and a
    warning says why.

    Both scripts are needed. With only the detection guarded, the check after
    a remediation would be skipped with exit 0, and Intune would report a
    device as fixed without anyone having looked. A detection-only package
    should not be guarded at all: a finding would be reported once, and then
    hidden by skips.

    Use it for checks that are heavy, such as a full disk scan. Guarding a
    quick check only delays finding the problem.

.PARAMETER DetectionPath
    The detection script.

.PARAMETER RemediationPath
    The remediation script of the same package.

.PARAMETER Name
    Name of the registry key the pair shares, one per package. Two packages
    with the same name would skip each other's work. Letters, digits, dot,
    underscore and hyphen.

.PARAMETER IntervalDays
    Minimum number of days between checks. An issue the remediation could not
    fix is not looked for again until this has passed, so keep it as short as
    the check allows.

.PARAMETER RemediationIntervalDays
    Minimum number of days between repairs. 0, the default, lets every repair
    run.

.PARAMETER OutputDirectory
    Folder for the guarded copies, which keep their file names. Created if it
    does not exist. Must not be the folder that holds the originals.

.PARAMETER Force
    Replace files that already exist in the output folder.

.EXAMPLE
    .\Add-TimeGuard.ps1 -DetectionPath .\detect.ps1 -RemediationPath .\remediate.ps1 -Name DiskScan -IntervalDays 14 -OutputDirectory .\Guarded

    Writes .\Guarded\detect.ps1 and .\Guarded\remediate.ps1. The disk is
    scanned at most every 14 days, and again after every remediation.

.EXAMPLE
    .\Add-TimeGuard.ps1 -DetectionPath .\detect.ps1 -RemediationPath .\remediate.ps1 -Name DiskScan -IntervalDays 14 -OutputDirectory .\Guarded -WhatIf

    Makes every check, and says what would be written without writing it.

.NOTES
    Author        : Tomasz Pietryka
    Version       : 1.0.0
    Last updated  : 2026-12-29

    PowerShell    : 5.1 or later. The guarded scripts run in Windows
                    PowerShell 5.1, as Intune runs them.
    Graph scopes  : None.
    Admin consent : Not applicable.
    Licensing     : None to run this script. Remediations themselves require
                    Windows Enterprise E3/E5, Windows Education A3/A5, or
                    Windows VDA per user, plus Intune.
    Modules       : None.
    Role required : None. The guarded scripts must run as SYSTEM (Run this
                    script using the logged-on credentials: No), because they
                    record their runs under HKEY_LOCAL_MACHINE.

    Exit codes    : 0 success.
                    1 nothing was written, or writing failed. The message says
                      why.

    Refuses       : A script that does not parse, is signed (the copy's
                    signature would be invalid; guard it first, then sign),
                    already has TimeGuard, or uses begin, process, end or
                    dynamicparam blocks.

    Limits        : A run counts from its start, even if the script then
                    fails. A failed detection is therefore not repeated until
                    the interval has passed, and neither is a check that found
                    an issue the remediation could not fix. Until then the
                    device exits 0 with 'Skipped by TimeGuard'. Delete the
                    package's key under
                    HKLM\SOFTWARE\EndpointEngineering\TimeGuard to force a
                    check.
#>

[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Low')]
[OutputType([pscustomobject])]
param (
    [Parameter(Mandatory)]
    [ValidateScript({
            if (Test-Path -LiteralPath $_ -PathType Leaf) { $true }
            else { throw "No file at '$_'." }
        })]
    [string]$DetectionPath,

    [Parameter(Mandatory)]
    [ValidateScript({
            if (Test-Path -LiteralPath $_ -PathType Leaf) { $true }
            else { throw "No file at '$_'. TimeGuard needs both scripts of the package." }
        })]
    [string]$RemediationPath,

    [Parameter(Mandatory)]
    [ValidatePattern('^[A-Za-z0-9._-]+$')]
    [string]$Name,

    [Parameter(Mandatory)]
    [ValidateRange(1, 3650)]
    [int]$IntervalDays,

    [Parameter()]
    [ValidateRange(0, 3650)]
    [int]$RemediationIntervalDays = 0,

    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string]$OutputDirectory,

    [Parameter()]
    [switch]$Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ExitSuccess = 0
$ExitFailure = 1

# The block below is what this script pastes: Get-TimeGuardRegion reads it back
# from this file, so it is held to the canonical copy like every other one.

#region TimeGuard 1.0.0 - canonical copy in Templates/Remediation/TimeGuard.ps1
# Paste this region unchanged into both scripts of a package. The rules it
# implements are described in Templates/Remediation/README.md.

function Get-TimeGuardValue {
    <#
        .SYNOPSIS
            Reads one TimeGuard timestamp. Returns $null when the key or the
            value does not exist.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param (
        [Parameter(Mandatory)]
        [ValidatePattern('^[A-Za-z0-9._-]+$')]
        [string]$Name,

        [Parameter(Mandatory)]
        [ValidateSet('LastDetection', 'LastRemediation')]
        [string]$ValueName,

        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$Root = 'SOFTWARE\EndpointEngineering\TimeGuard'
    )

    # The 64-bit view is opened explicitly so that a 32-bit and a 64-bit host
    # read the same key, rather than one of them landing in WOW6432Node.
    $baseKey = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
        [Microsoft.Win32.RegistryHive]::LocalMachine,
        [Microsoft.Win32.RegistryView]::Registry64)

    try {
        $key = $baseKey.OpenSubKey("$Root\$Name")
        if ($null -eq $key) {
            return $null
        }

        try {
            $value = $key.GetValue($ValueName)
            if ($null -eq $value) {
                return $null
            }

            return [string]$value
        }
        finally {
            $key.Dispose()
        }
    }
    finally {
        $baseKey.Dispose()
    }
}

function Set-TimeGuardValue {
    <#
        .SYNOPSIS
            Writes one TimeGuard timestamp, or removes it when Value is empty.
            Restoring a previous value is how a run that did no heavy work is
            taken back.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param (
        [Parameter(Mandatory)]
        [ValidatePattern('^[A-Za-z0-9._-]+$')]
        [string]$Name,

        [Parameter(Mandatory)]
        [ValidateSet('LastDetection', 'LastRemediation')]
        [string]$ValueName,

        [Parameter(Mandatory)]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$Value,

        [Parameter()]
        [ValidateNotNullOrEmpty()]
        [string]$Root = 'SOFTWARE\EndpointEngineering\TimeGuard'
    )

    $target = "HKLM\$Root\$Name\$ValueName"
    $action = if ($Value) { "Set to '$Value'" } else { 'Remove' }

    if (-not $PSCmdlet.ShouldProcess($target, $action)) {
        return
    }

    $baseKey = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
        [Microsoft.Win32.RegistryHive]::LocalMachine,
        [Microsoft.Win32.RegistryView]::Registry64)

    try {
        # CreateSubKey opens the key for writing, creating it if necessary.
        $key = $baseKey.CreateSubKey("$Root\$Name")
        if ($null -eq $key) {
            throw "Could not open or create 'HKLM\$Root\$Name'."
        }

        try {
            if ($Value) {
                $key.SetValue($ValueName, $Value, [Microsoft.Win32.RegistryValueKind]::String)
            }
            else {
                $key.DeleteValue($ValueName, $false)
            }
        }
        finally {
            $key.Dispose()
        }
    }
    finally {
        $baseKey.Dispose()
    }
}

function ConvertFrom-TimeGuardValue {
    <#
        .SYNOPSIS
            Parses a stored round-trip ('o') timestamp into UTC. Returns $null
            for anything else, including an empty value.
    #>
    [CmdletBinding()]
    [OutputType([datetime])]
    param (
        [Parameter(Mandatory)]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$Value
    )

    $parsed = [datetime]::MinValue
    $isValid = [datetime]::TryParseExact(
        $Value,
        'o',
        [cultureinfo]::InvariantCulture,
        [System.Globalization.DateTimeStyles]::RoundtripKind,
        [ref]$parsed)

    if (-not $isValid) {
        return $null
    }

    return $parsed.ToUniversalTime()
}

function Get-TimeGuardDecision {
    <#
        .SYNOPSIS
            Decides whether the heavy work runs now, and says why.

        .DESCRIPTION
            Reads no state, so every rule can be tested with any combination
            of times. Returns an object with Run (bool), Reason (string) and
            LastRunUtc (the parsed LastRun, or $null).

            The work runs when the guard is off, when no usable timestamp
            exists, when the stored time is in the future, when a remediation
            started after the last run, or when the interval has elapsed. It
            is skipped only when the last run is recent and nothing has
            happened since. A guard that cannot decide lets the work run: it
            limits how often the work happens and must never stop it.

        .PARAMETER Now
            The current time, normally [datetime]::UtcNow.

        .PARAMETER LastRun
            This script's stored timestamp, as read from the registry.

        .PARAMETER LastRemediation
            The remediation's stored timestamp. Detection passes it so that
            the check Intune makes straight after a remediation always runs;
            the remediation leaves it out.

        .PARAMETER IntervalDays
            Minimum number of days between runs. 0 turns the guard off.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param (
        [Parameter(Mandatory)]
        [datetime]$Now,

        [Parameter(Mandatory)]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$LastRun,

        [Parameter()]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$LastRemediation,

        [Parameter(Mandatory)]
        [ValidateRange(0, 3650)]
        [int]$IntervalDays
    )

    $format = 'yyyy-MM-dd HH:mm'
    $culture = [cultureinfo]::InvariantCulture
    $nowUtc = $Now.ToUniversalTime()
    $lastRunUtc = ConvertFrom-TimeGuardValue -Value $LastRun

    $decision = [pscustomobject]@{
        Run        = $true
        Reason     = ''
        LastRunUtc = $lastRunUtc
    }

    if ($IntervalDays -eq 0) {
        $decision.Reason = 'TimeGuard is off (interval 0 days).'
    }
    elseif ([string]::IsNullOrWhiteSpace($LastRun)) {
        $decision.Reason = 'No previous run is recorded.'
    }
    elseif ($null -eq $lastRunUtc) {
        $decision.Reason = "The recorded time '$LastRun' is not a valid timestamp."
    }
    elseif ($lastRunUtc -gt $nowUtc.AddMinutes(5)) {
        # Five minutes of tolerance absorbs a small clock correction without
        # treating it as a broken timestamp.
        $decision.Reason = "The recorded time $($lastRunUtc.ToString($format, $culture)) UTC is in the future; the clock was probably wrong when it was written."
    }
    else {
        $lastRemediationUtc = ConvertFrom-TimeGuardValue -Value $LastRemediation
        $dueUtc = $lastRunUtc.AddDays($IntervalDays)

        if ($null -ne $lastRemediationUtc -and $lastRemediationUtc -gt $lastRunUtc) {
            $decision.Reason = "A remediation started at $($lastRemediationUtc.ToString($format, $culture)) UTC, after the last run at $($lastRunUtc.ToString($format, $culture)) UTC. Running to verify it."
        }
        elseif ($nowUtc -lt $dueUtc) {
            $decision.Run = $false
            $decision.Reason = "Last run at $($lastRunUtc.ToString($format, $culture)) UTC. Next run due after $($dueUtc.ToString($format, $culture)) UTC."
        }
        else {
            $decision.Reason = "$IntervalDays days or more have passed since the last run at $($lastRunUtc.ToString($format, $culture)) UTC."
        }
    }

    return $decision
}

#endregion TimeGuard

function Get-TimeGuardRegion {
    # The lines of the TimeGuard region in a script file: this one.
    [CmdletBinding()]
    [OutputType([string[]])]
    param ([Parameter(Mandatory)] [string]$Path)

    $lines = @([IO.File]::ReadAllText($Path) -split '\r?\n')
    $first = -1
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($first -lt 0 -and $lines[$i] -cmatch '^#region TimeGuard\b') { $first = $i }
        elseif ($first -ge 0 -and $lines[$i] -cmatch '^#endregion TimeGuard\s*$') { return $lines[$first..$i] }
    }
    throw "The TimeGuard region is missing from '$Path'. Get a complete copy of this script."
}

function Read-ScriptFile {
    # A script's text, with what is needed to write it back byte for byte.
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param ([Parameter(Mandatory)] [string]$Path)

    $bytes = [IO.File]::ReadAllBytes($Path)
    $start = [BitConverter]::ToString($bytes, 0, [Math]::Min(3, $bytes.Length))

    # Without a BOM, Windows PowerShell reads a script in the ANSI code page.
    # Reading it the same way finds what would break on the device, and code
    # page 1252 returns every byte unchanged.
    $encoding = if ($start -eq 'EF-BB-BF') { New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $true }
    elseif ($start -like 'FF-FE*') { [Text.Encoding]::Unicode }
    elseif ($start -like 'FE-FF*') { [Text.Encoding]::BigEndianUnicode }
    else { [Text.Encoding]::GetEncoding(1252) }

    $skip = $encoding.GetPreamble().Length
    $file = [pscustomobject]@{
        Path     = $Path
        Text     = $encoding.GetString($bytes, $skip, $bytes.Length - $skip)
        Encoding = $encoding
    }

    if ([Convert]::ToBase64String((ConvertTo-ScriptByte -Text $file.Text -Encoding $encoding)) -ne [Convert]::ToBase64String($bytes)) {
        throw "'$Path' holds bytes that are not valid in its encoding ($($encoding.WebName)). Save it again as UTF-8."
    }
    $file
}

function ConvertTo-ScriptByte {
    # The bytes of a script file: the encoding's BOM, if it has one, and the text.
    [CmdletBinding()]
    [OutputType([byte[]])]
    param (
        [Parameter(Mandatory)] [AllowEmptyString()] [string]$Text,
        [Parameter(Mandatory)] [Text.Encoding]$Encoding
    )

    , [byte[]]($Encoding.GetPreamble() + $Encoding.GetBytes($Text))
}

function Get-GuardBlock {
    # The lines that call TimeGuard, for one of the two scripts.
    [CmdletBinding()]
    [OutputType([string[]])]
    param (
        [Parameter(Mandatory)] [ValidateSet('Detection', 'Remediation')] [string]$Role,
        [Parameter(Mandatory)] [string]$Name,
        [Parameter(Mandatory)] [int]$IntervalDays
    )

    $template = @'
#region Guard
# Added by Add-TimeGuard.ps1. TimeGuard is copyright 2026 Tomasz Pietryka, MIT License:
# https://github.com/zenpachi-lab/endpoint-engineering
# To force a run, delete HKLM\SOFTWARE\EndpointEngineering\TimeGuard\<Name>.
$timeGuardName = '<Name>'
$timeGuardIntervalDays = <IntervalDays>
$timeGuardNow = [datetime]::UtcNow
$timeGuardDecision = $null

try {
    $timeGuardState = @{
        LastRun = Get-TimeGuardValue -Name $timeGuardName -ValueName '<ValueName>'
        LastRemediation = Get-TimeGuardValue -Name $timeGuardName -ValueName 'LastRemediation'
    }
    $timeGuardDecision = Get-TimeGuardDecision -Now $timeGuardNow -IntervalDays $timeGuardIntervalDays @timeGuardState
    Write-Verbose "TimeGuard: $($timeGuardDecision.Reason)"
}
catch {
    Write-Warning "TimeGuard's state could not be read, so the script runs: $($_.Exception.Message)"
}

if ($null -ne $timeGuardDecision) {
    if (-not $timeGuardDecision.Run) {
        # <Why>
        Write-Output "Skipped by TimeGuard: last <Work> $($timeGuardDecision.LastRunUtc.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture)) UTC."
        exit <ExitCode>
    }

    # Recorded before the work starts, so a run that is stopped part-way is
    # not started again on every trigger.
    try {
        Set-TimeGuardValue -Name $timeGuardName -ValueName '<ValueName>' -Value $timeGuardNow.ToString('o', [cultureinfo]::InvariantCulture)
    }
    catch {
        Write-Warning "TimeGuard could not record this run: $($_.Exception.Message)"
    }
}
#endregion Guard
'@

    $value = if ($Role -eq 'Detection') {
        @{
            ValueName = 'LastDetection'
            Work      = 'full check'
            ExitCode  = '0'
            Why       = 'The line names no countdown: Intune reports a device again whenever it changes.'
        }
    }
    else {
        @{
            ValueName = 'LastRemediation'
            Work      = 'repair'
            ExitCode  = '1'
            Why       = 'Exit 1, not 0: nothing was repaired.'
        }
    }
    $value['Name'] = $Name
    $value['IntervalDays'] = [string]$IntervalDays

    $lines = @($template -split '\r?\n')
    if ($Role -eq 'Remediation') {
        # Only the detection has to know about a newer remediation.
        $lines = @($lines | Where-Object { $_ -notmatch '^\s*LastRemediation = ' })
    }
    foreach ($line in $lines) {
        foreach ($key in $value.Keys) { $line = $line.Replace("<$key>", $value[$key]) }
        $line
    }
}

function Find-GuardMarker {
    # The offset of the template's '#region Detect' or '#region Repair', or -1 when the script
    # has none where the guard would run exactly once: at the top level, or directly inside a
    # try block there. A marker inside a function, a loop or a condition does not count.
    [CmdletBinding()]
    [OutputType([int])]
    param (
        [Parameter(Mandatory)] [System.Management.Automation.Language.ScriptBlockAst]$SyntaxTree,
        [Parameter(Mandatory)] [System.Management.Automation.Language.Token[]]$Token,
        [Parameter(Mandatory)] [string]$Marker,
        [Parameter(Mandatory)] [int]$After
    )

    $found = @($Token | Where-Object { $_.Kind -eq 'Comment' -and $_.Text -match "^#region\s+$Marker\b" })
    if ($found.Count -ne 1) { return -1 }
    $offset = $found[0].Extent.StartOffset
    if ($offset -le $After) { return -1 }

    $around = { $_.Extent.StartOffset -lt $offset -and $_.Extent.EndOffset -gt $offset }
    $statement = @($SyntaxTree.EndBlock.Statements | Where-Object $around)
    if ($statement.Count -eq 0) { return $offset }
    if ($statement[0] -isnot [System.Management.Automation.Language.TryStatementAst]) { return -1 }

    $body = $statement[0].Body
    if (@($body | Where-Object $around).Count -eq 0) { return -1 }
    if (@($body.Statements | Where-Object $around).Count -gt 0) { return -1 }
    $offset
}

function Add-GuardToScript {
    # The guarded text of one script, and where the guard went.
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param (
        [Parameter(Mandatory)] [pscustomobject]$File,
        [Parameter(Mandatory)] [ValidateSet('Detection', 'Remediation')] [string]$Role,
        [Parameter(Mandatory)] [string]$Name,
        [Parameter(Mandatory)] [int]$IntervalDays,
        [Parameter(Mandatory)] [AllowEmptyString()] [string[]]$Region
    )

    $text = $File.Text
    $tokens = $null
    $parseErrors = $null
    $syntaxTree = [System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$tokens, [ref]$parseErrors)
    if ($parseErrors) {
        throw "'$($File.Path)' does not parse, line $($parseErrors[0].Extent.StartLineNumber): $($parseErrors[0].Message)"
    }
    if ($text -match '(?m)^\s*# SIG # Begin signature block') {
        throw "'$($File.Path)' is signed, and a guarded copy's signature would be invalid. Remove the signature block, guard the script, then sign the copy."
    }

    $functions = @($syntaxTree.FindAll({ param ($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true))
    $isGuarded = @($functions | Where-Object { $_.Name -match '^(Get|Set|ConvertFrom)-TimeGuard' }).Count -gt 0
    if ($isGuarded) { throw "'$($File.Path)' already has TimeGuard." }

    if ($syntaxTree.BeginBlock -or $syntaxTree.ProcessBlock -or $syntaxTree.DynamicParamBlock -or -not $syntaxTree.EndBlock.Unnamed) {
        throw "'$($File.Path)' uses begin, process, end or dynamicparam blocks, which leave no single place for the guard. Add TimeGuard by hand."
    }
    if ($syntaxTree.EndBlock.Statements.Count -eq 0) { throw "'$($File.Path)' has no statements to guard." }

    $newLine = if ($text.Contains("`r`n")) { "`r`n" } else { "`n" }
    $regionText = $Region -join $newLine
    $guard = @(Get-GuardBlock -Role $Role -Name $Name -IntervalDays $IntervalDays)

    $hasParameters = $null -ne $syntaxTree.ParamBlock
    $regionAt = if ($hasParameters) { $syntaxTree.ParamBlock.Extent.EndOffset } else { $syntaxTree.EndBlock.Statements[0].Extent.StartOffset }
    $marker = if ($Role -eq 'Detection') { 'Detect' } else { 'Repair' }
    $guardAt = Find-GuardMarker -SyntaxTree $syntaxTree -Token $tokens -Marker $marker -After $regionAt

    if ($guardAt -ge 0) {
        $placement = "Before #region $marker"
        # The guard takes the indentation of the marker's line.
        $lineStart = $text.LastIndexOf("`n", $guardAt) + 1
        $indent = [regex]::Match($text.Substring($lineStart, $guardAt - $lineStart), '^\s*').Value
        $guardText = (@($guard | ForEach-Object { if ($_) { $indent + $_ } else { '' } }) -join $newLine).TrimStart()
        $text = $text.Insert($guardAt, $guardText + $newLine + $newLine + $indent)
        $inserted = $regionText
    }
    else {
        $placement = 'Start of script'
        $inserted = $regionText + $newLine + $newLine + ($guard -join $newLine)
    }

    # Two blank lines before a function keep help at the top of the file the script's own.
    # Code on the line of the param block moves to a line of its own: straight after the last
    # inserted line, which is a comment, it would become part of that comment.
    $inserted = if ($hasParameters) {
        $sharesLine = $text.Substring($regionAt) -match '\A[^\S\r\n]*\S'
        $newLine + $newLine + $inserted + $(if ($sharesLine) { $newLine } else { '' })
    }
    elseif ($regionAt -eq 0) { $inserted + $newLine + $newLine }
    else { $newLine + $newLine + $inserted + $newLine + $newLine }
    $text = $text.Insert($regionAt, $inserted)

    $null = [System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$null, [ref]$parseErrors)
    if ($parseErrors) {
        throw "The guarded copy of '$($File.Path)' would not parse, line $($parseErrors[0].Extent.StartLineNumber): $($parseErrors[0].Message) Add TimeGuard by hand."
    }

    [pscustomobject]@{ Text = $text; Placement = $placement }
}

try {
    $region = @(Get-TimeGuardRegion -Path $PSCommandPath)
    $folder = $PSCmdlet.GetUnresolvedProviderPathFromPSPath($OutputDirectory)

    # Everything that can be refused is refused before anything is written: one guarded script
    # without the other is worse than none.
    $copies = @(foreach ($item in @(
                @{ Role = 'Detection'; Path = $DetectionPath; IntervalDays = $IntervalDays }
                @{ Role = 'Remediation'; Path = $RemediationPath; IntervalDays = $RemediationIntervalDays }
            )) {
            $source = (Get-Item -LiteralPath $item.Path -Force).FullName
            $file = Read-ScriptFile -Path $source
            $guarded = Add-GuardToScript -File $file -Role $item.Role -Name $Name -IntervalDays $item.IntervalDays -Region $region
            [pscustomobject]@{
                Role         = $item.Role
                Source       = $source
                Path         = Join-Path -Path $folder -ChildPath (Split-Path -Path $source -Leaf)
                IntervalDays = $item.IntervalDays
                Placement    = $guarded.Placement
                Bytes        = ConvertTo-ScriptByte -Text $guarded.Text -Encoding $file.Encoding
            }
        })

    if ($copies[0].Source -eq $copies[1].Source) {
        throw 'The detection and the remediation are the same file.'
    }
    if ($copies[0].Path -eq $copies[1].Path) {
        throw "Both scripts are named '$(Split-Path -Path $copies[0].Path -Leaf)', so one copy would replace the other. Rename one of them."
    }
    foreach ($copy in $copies) {
        if (@($copies.Source) -contains $copy.Path) {
            throw "'$($copy.Path)' is an original, which is never replaced. Choose another -OutputDirectory."
        }
        if ((Test-Path -LiteralPath $copy.Path) -and -not $Force) {
            throw "'$($copy.Path)' already exists. Use -Force to replace it."
        }
    }

    # One question for the pair, so that neither copy is written without the other.
    if ($PSCmdlet.ShouldProcess("$($copies[0].Path) and $($copies[1].Path)", 'Write guarded copies')) {
        if (-not (Test-Path -LiteralPath $folder -PathType Container)) {
            $null = New-Item -Path $folder -ItemType Directory -Force -ErrorAction Stop
        }
        foreach ($copy in $copies) { [IO.File]::WriteAllBytes($copy.Path, $copy.Bytes) }
        $copies | Select-Object -Property Role, Path, IntervalDays, Placement
    }
    exit $ExitSuccess
}
catch {
    Write-Error -Exception $_.Exception -Message ('Add-TimeGuard failed: {0}' -f $_.Exception.Message) -ErrorAction Continue
    exit $ExitFailure
}
