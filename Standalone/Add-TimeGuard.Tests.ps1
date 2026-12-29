# SPDX-FileCopyrightText: 2026 Tomasz Pietryka
# SPDX-License-Identifier: MIT
# Source: https://github.com/zenpachi-lab/endpoint-engineering

#Requires -Version 5.1
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

<#
.SYNOPSIS
    Pester tests for Add-TimeGuard.ps1.

.DESCRIPTION
    Two parts.

    Guarded copies: small script pairs written to TestDrive are guarded, and
    the copies compared with the originals: where the blocks went, that
    nothing else changed, the encoding, and every pair the script refuses.
    Runs anywhere.

    Behaviour: guarded pairs run in Windows PowerShell 5.1 with -File, as the
    Intune management extension runs them. One change is made to each copy
    first: TimeGuard's state is pointed at a key under HKEY_CURRENT_USER that
    the tests create and remove, so no administrator rights are needed and
    nothing a device relies on is touched. Windows only.

    That the TimeGuard region in Add-TimeGuard.ps1 matches the canonical copy
    is checked by Templates/Remediation/TimeGuard.Tests.ps1.

.EXAMPLE
    Invoke-Pester -Path .\Standalone\Add-TimeGuard.Tests.ps1 -Output Detailed

.NOTES
    PowerShell    : 5.1 or later, matching the script under test.
    Graph scopes  : None.
    Admin consent : Not applicable.
    Licensing     : None.
    Modules       : Pester 5.5.0 or later.
#>

BeforeDiscovery {
    $script:OnWindows = [System.Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT
}

BeforeAll {
    $script:ScriptPath = Join-Path -Path $PSScriptRoot -ChildPath 'Add-TimeGuard.ps1'
    $script:TemplateFolder = Join-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -ChildPath 'Templates/Remediation'

    function Write-TestPair {
        # A detection and a remediation script in a folder of their own.
        param (
            [string]$Detection = "Write-Output 'checked'`r`nexit 1`r`n",
            [string]$Remediation = "Write-Output 'repaired'`r`nexit 0`r`n",
            [System.Text.Encoding]$Encoding = (New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $false)
        )

        $folder = Join-Path -Path $TestDrive -ChildPath ([guid]::NewGuid().ToString('n'))
        $null = New-Item -Path $folder -ItemType Directory
        $pair = @{
            DetectionPath   = Join-Path -Path $folder -ChildPath 'detect.ps1'
            RemediationPath = Join-Path -Path $folder -ChildPath 'remediate.ps1'
            OutputDirectory = Join-Path -Path $folder -ChildPath 'Guarded'
        }
        [IO.File]::WriteAllText($pair.DetectionPath, $Detection, $Encoding)
        [IO.File]::WriteAllText($pair.RemediationPath, $Remediation, $Encoding)
        $pair
    }

    function Invoke-AddTimeGuard {
        # Runs the script in this process: its output, its error text and its exit code.
        param ([hashtable]$Pair, [hashtable]$Option = @{})

        $all = @{ Name = 'Test'; IntervalDays = 14 }
        foreach ($source in $Pair, $Option) { foreach ($key in $source.Keys) { $all[$key] = $source[$key] } }
        $records = @(& $script:ScriptPath @all 2>&1)
        [pscustomobject]@{
            ExitCode = $LASTEXITCODE
            Output   = @($records | Where-Object { $_ -isnot [System.Management.Automation.ErrorRecord] })
            Error    = (@($records | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] }) | ForEach-Object { $_.Exception.Message }) -join ' '
        }
    }

    function Get-OriginalPart {
        # A guarded copy without its two blocks and without blank lines, to compare with the original.
        param ([string]$Text)

        $Text = $Text -replace '(?ms)^#region TimeGuard\b.*?^#endregion TimeGuard', '' -replace '(?ms)^[ \t]*#region Guard\b.*?#endregion Guard', ''
        @($Text -split '\r?\n' | Where-Object { $_.Trim() }) -join "`n"
    }

    function Get-CodeLine {
        param ([string]$Text)
        @($Text -split '\r?\n' | Where-Object { $_.Trim() }) -join "`n"
    }
}

Describe 'Guarded copies' {

    It 'writes both copies, reports them, and leaves the originals alone' {
        $pair = Write-TestPair
        $before = [IO.File]::ReadAllText($pair.DetectionPath) + [IO.File]::ReadAllText($pair.RemediationPath)

        $run = Invoke-AddTimeGuard -Pair $pair -Option @{ RemediationIntervalDays = 7 }

        $run.ExitCode | Should -Be 0 -Because $run.Error
        $run.Output.Role | Should -Be @('Detection', 'Remediation')
        $run.Output.IntervalDays | Should -Be @(14, 7)
        foreach ($copy in $run.Output) { $copy.Path | Should -Exist }
        [IO.File]::ReadAllText($pair.DetectionPath) + [IO.File]::ReadAllText($pair.RemediationPath) | Should -BeExactly $before
    }

    It 'changes nothing but the two blocks: <Case>' -ForEach @(
        @{ Case = 'no param block'; Text = "# A comment`r`n`r`n`$x = 1`r`nif (`$x) { exit 1 }`r`nexit 0`r`n" }
        @{ Case = 'a param block'; Text = "[CmdletBinding()]`r`nparam (`r`n    [int]`$X = 1`r`n)`r`nif (`$X) { exit 1 }`r`nexit 0`r`n" }
        @{ Case = 'code on the line of the param block'; Text = "param () `$x = 1`r`nexit `$x`r`n" }
        @{ Case = 'a #Requires line and a using statement'; Text = "#Requires -Version 5.1`r`nusing namespace System.Text`r`n`$x = 1`r`nexit `$x" }
        @{ Case = 'LF line endings'; Text = "`$x = 1`nexit `$x`n" }
    ) {
        $pair = Write-TestPair -Detection $Text

        $run = Invoke-AddTimeGuard -Pair $pair

        $run.ExitCode | Should -Be 0 -Because $run.Error
        $run.Output[0].Placement | Should -Be 'Start of script'
        $guarded = [IO.File]::ReadAllText($run.Output[0].Path)
        $guarded -match '(?m)^#endregion TimeGuard\r?$' | Should -BeTrue
        $guarded -match '(?m)^#endregion Guard\r?$' | Should -BeTrue -Because 'code after it on the line would be part of the comment'
        # Splitting a line that held both the param block and code is the one change allowed.
        (Get-OriginalPart -Text $guarded) -replace '\s+', ' ' | Should -BeExactly ((Get-CodeLine -Text $Text) -replace '\s+', ' ')
        if (-not $Text.Contains("`r")) { $guarded | Should -Not -Match '\r' }
        else { $guarded | Should -Not -Match '(?<!\r)\n' }
    }

    It 'puts the guard inside the try block of a script made from the template' {
        $pair = @{
            DetectionPath   = Join-Path -Path $script:TemplateFolder -ChildPath 'Test-ExampleSetting.ps1'
            RemediationPath = Join-Path -Path $script:TemplateFolder -ChildPath 'Repair-ExampleSetting.ps1'
            OutputDirectory = Join-Path -Path $TestDrive -ChildPath 'Template'
        }

        $run = Invoke-AddTimeGuard -Pair $pair

        $run.ExitCode | Should -Be 0 -Because $run.Error
        $run.Output.Placement | Should -Be @('Before #region Detect', 'Before #region Repair')
        foreach ($copy in $run.Output) {
            $tree = [System.Management.Automation.Language.Parser]::ParseFile($copy.Path, [ref]$null, [ref]$null)
            # What the exit-code contract asks of a detection script: functions aside, the last
            # statement is the one try, and the guard is in it.
            $tries = @($tree.EndBlock.Statements | Where-Object { $_ -is [System.Management.Automation.Language.TryStatementAst] })
            $tries | Should -HaveCount 1
            $tries[0].Body.Extent.Text | Should -Match '(?m)^    #region Guard\r?$'
            $tree.EndBlock.Statements[-1].Extent.StartOffset | Should -Be $tries[0].Extent.StartOffset
        }
    }

    It 'ignores a marker where the guard might not run, or run more than once: <Case>' -ForEach @(
        @{ Case = 'in a function'; Text = "function Test-It {`n    #region Detect`n    1`n    #endregion`n}`nexit (Test-It)" }
        @{ Case = 'in a condition'; Text = "`$x = 1`nif (`$x) {`n    #region Detect`n    exit 1`n    #endregion`n}`nexit 0" }
        @{ Case = 'in a condition inside the try'; Text = "`$x = 1`ntry {`n    if (`$x) {`n        #region Detect`n        exit 1`n    }`n}`ncatch { exit 2 }" }
        @{ Case = 'in the catch'; Text = "`$x = 1`ntry { `$x = 2 }`ncatch {`n    #region Detect`n    exit 2`n}" }
        @{ Case = 'before the first statement'; Text = "#region Detect`n`$x = 1`nexit `$x" }
        @{ Case = 'more than once'; Text = "`$x = 1`n#region Detect`n`$x = 2`n#endregion`n#region Detect`nexit `$x" }
        @{ Case = 'in a string'; Text = "`$x = 1`n`$y = '`n#region Detect`n'`nexit `$x" }
    ) {
        $run = Invoke-AddTimeGuard -Pair (Write-TestPair -Detection $Text)

        $run.ExitCode | Should -Be 0 -Because $run.Error
        $run.Output[0].Placement | Should -Be 'Start of script'
    }

    It 'keeps the encoding and every original byte: <Case>' -ForEach @(
        @{ Case = 'UTF-8 without a BOM'; Encoding = (New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $false); Start = '' }
        @{ Case = 'UTF-8 with a BOM'; Encoding = (New-Object -TypeName System.Text.UTF8Encoding -ArgumentList $true); Start = 'EF-BB-BF' }
        @{ Case = 'UTF-16'; Encoding = [System.Text.Encoding]::Unicode; Start = 'FF-FE' }
    ) {
        # An accented letter, which this file may only hold as a number.
        $line = "Write-Output 'caf$([char]0xE9)'"
        $run = Invoke-AddTimeGuard -Pair (Write-TestPair -Detection "$line`r`nexit 1`r`n" -Encoding $Encoding)

        $run.ExitCode | Should -Be 0 -Because $run.Error
        $bytes = [IO.File]::ReadAllBytes($run.Output[0].Path)
        $length = $Encoding.GetPreamble().Length
        if ($length) { [BitConverter]::ToString($bytes, 0, $length) | Should -Be $Start }
        else { [BitConverter]::ToString($bytes, 0, 3) | Should -Not -Be 'EF-BB-BF' }
        $text = $Encoding.GetString($bytes, $length, $bytes.Length - $length)
        $text | Should -Match ([regex]::Escape($line))
        $text | Should -Not -Match ([string][char]0xFEFF)
    }

    It 'keeps the help of a script without a param block' -Skip:(-not $script:OnWindows) {
        $run = Invoke-AddTimeGuard -Pair (Write-TestPair -Detection "<#`r`n.SYNOPSIS`r`n    Finds the test issue.`r`n#>`r`n`$x = 1`r`nexit `$x`r`n")

        $run.ExitCode | Should -Be 0 -Because $run.Error
        (Get-Help -Name $run.Output[0].Path).Synopsis.Trim() | Should -Be 'Finds the test issue.'
    }

    It 'writes nothing under -WhatIf' {
        $pair = Write-TestPair

        $run = Invoke-AddTimeGuard -Pair $pair -Option @{ WhatIf = $true }

        $run.ExitCode | Should -Be 0 -Because $run.Error
        $pair.OutputDirectory | Should -Not -Exist
    }

    It 'replaces an existing copy only with -Force' {
        $pair = Write-TestPair
        $null = Invoke-AddTimeGuard -Pair $pair

        $second = Invoke-AddTimeGuard -Pair $pair
        $second.ExitCode | Should -Be 1
        $second.Error | Should -Match 'already exists\. Use -Force'

        $forced = Invoke-AddTimeGuard -Pair $pair -Option @{ Force = $true; IntervalDays = 3 }
        $forced.ExitCode | Should -Be 0 -Because $forced.Error
        [IO.File]::ReadAllText($forced.Output[0].Path) | Should -Match 'timeGuardIntervalDays = 3\b'
    }
}

Describe 'Refusals write nothing' {

    It 'refuses a remediation that <Case>, before the detection is written' -ForEach @(
        @{ Case = 'does not parse'; Text = 'if ('; Message = 'does not parse, line 1' }
        @{ Case = 'is signed'; Text = "exit 0`r`n# SIG # Begin signature block`r`n# SIG # End signature block"; Message = 'is signed' }
        @{ Case = 'has TimeGuard'; Text = "function Get-TimeGuardDecision { 1 }`r`nexit 0"; Message = 'already has TimeGuard' }
        @{ Case = 'uses a process block'; Text = "param ()`r`nprocess { exit 0 }"; Message = 'uses begin, process, end' }
        @{ Case = 'uses a named end block'; Text = "param ()`r`nend { exit 0 }"; Message = 'uses begin, process, end' }
        @{ Case = 'is only comments'; Text = '# Nothing here'; Message = 'no statements to guard' }
    ) {
        $pair = Write-TestPair -Remediation $Text

        $run = Invoke-AddTimeGuard -Pair $pair

        $run.ExitCode | Should -Be 1
        $run.Error | Should -Match $Message
        $run.Error | Should -Match 'remediate\.ps1'
        $pair.OutputDirectory | Should -Not -Exist
    }

    It 'refuses to guard its own output again' {
        $pair = Write-TestPair
        $first = Invoke-AddTimeGuard -Pair $pair

        $again = Invoke-AddTimeGuard -Pair @{
            DetectionPath   = $first.Output[0].Path
            RemediationPath = $first.Output[1].Path
            OutputDirectory = Join-Path -Path $pair.OutputDirectory -ChildPath 'Again'
        }

        $again.ExitCode | Should -Be 1
        $again.Error | Should -Match 'already has TimeGuard'
    }

    It 'refuses the folder of the originals, even with -Force' {
        $pair = Write-TestPair
        $pair.OutputDirectory = Split-Path -Path $pair.DetectionPath -Parent
        $before = [IO.File]::ReadAllText($pair.DetectionPath)

        $run = Invoke-AddTimeGuard -Pair $pair -Option @{ Force = $true }

        $run.ExitCode | Should -Be 1
        $run.Error | Should -Match 'is an original'
        [IO.File]::ReadAllText($pair.DetectionPath) | Should -BeExactly $before
    }

    It 'refuses one file given twice, and two files with one name' {
        $pair = Write-TestPair
        $same = $pair.Clone()
        $same.RemediationPath = $pair.DetectionPath
        (Invoke-AddTimeGuard -Pair $same).Error | Should -Match 'the same file'

        $other = Write-TestPair
        $renamed = Join-Path -Path (Split-Path -Path $other.RemediationPath -Parent) -ChildPath 'Repair'
        $null = New-Item -Path $renamed -ItemType Directory
        Copy-Item -LiteralPath $other.RemediationPath -Destination (Join-Path -Path $renamed -ChildPath 'detect.ps1')
        $pair.RemediationPath = Join-Path -Path $renamed -ChildPath 'detect.ps1'
        (Invoke-AddTimeGuard -Pair $pair).Error | Should -Match "Both scripts are named 'detect\.ps1'"
        $pair.OutputDirectory | Should -Not -Exist
    }

    It 'exits 1 with the reason when run with -File' {
        $pair = Write-TestPair -Detection 'if ('
        $executable = (Get-Process -Id $PID).Path
        $saved = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            $output = & $executable -NoProfile -NonInteractive -File $script:ScriptPath -DetectionPath $pair.DetectionPath `
                -RemediationPath $pair.RemediationPath -OutputDirectory $pair.OutputDirectory -Name Test -IntervalDays 14 2>&1 | Out-String
            $exitCode = $LASTEXITCODE
        }
        finally {
            $ErrorActionPreference = $saved
        }

        $exitCode | Should -Be 1
        $output | Should -Match 'Add-TimeGuard failed'
    }
}

Describe 'Behaviour of a guarded pair' -Skip:(-not $script:OnWindows) {

    BeforeAll {
        $script:TestParent = 'SOFTWARE\EndpointEngineeringTests'
        $script:TestRoot = "$script:TestParent\AddTimeGuard-" + [guid]::NewGuid().ToString('n')

        function Write-GuardedPair {
            # Guards a pair and points its state at the test key.
            param ([hashtable]$Pair, [hashtable]$Option = @{})

            $name = 'T' + [guid]::NewGuid().ToString('n')
            $run = Invoke-AddTimeGuard -Pair $Pair -Option ($Option + @{ Name = $name })
            if ($run.ExitCode -ne 0) { throw $run.Error }
            foreach ($copy in $run.Output) {
                $text = [IO.File]::ReadAllText($copy.Path)
                $redirected = $text.Replace('[Microsoft.Win32.RegistryHive]::LocalMachine', '[Microsoft.Win32.RegistryHive]::CurrentUser').Replace(
                    "`$Root = 'SOFTWARE\EndpointEngineering\TimeGuard'", "`$Root = '$script:TestRoot'")
                if ($redirected -match '::LocalMachine' -or -not $redirected.Contains($script:TestRoot)) { throw 'The state was not redirected.' }
                [IO.File]::WriteAllText($copy.Path, $redirected)
            }
            @{ Detection = $run.Output[0].Path; Remediation = $run.Output[1].Path; Key = "HKCU:\$script:TestRoot\$name" }
        }

        function Invoke-Guarded {
            # Runs a script as Intune does: its exit code and STDOUT lines.
            param ([string]$Path, [string[]]$ArgumentList = @())

            $executable = Join-Path -Path $env:SystemRoot -ChildPath 'System32\WindowsPowerShell\v1.0\powershell.exe'
            $output = @(& $executable -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $Path @ArgumentList)
            [pscustomobject]@{ ExitCode = $LASTEXITCODE; Output = $output }
        }

        function Write-RunAge {
            # Moves a recorded run into the past.
            param ([hashtable]$Guarded, [string]$ValueName, [double]$Days)
            Set-ItemProperty -LiteralPath $Guarded.Key -Name $ValueName -Value ([datetime]::UtcNow.AddDays(-$Days).ToString('o', [cultureinfo]::InvariantCulture))
        }

        $script:Today = '\d{4}-\d{2}-\d{2} UTC\.$'
    }

    AfterAll {
        $path = "HKCU:\$script:TestRoot"
        if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Recurse -Force }
        $parent = "HKCU:\$script:TestParent"
        if ((Test-Path -LiteralPath $parent) -and -not (Get-ChildItem -LiteralPath $parent)) { Remove-Item -LiteralPath $parent -Force }
    }

    It 'checks once, skips with exit 0, and checks again after a remediation and after the interval' {
        $guarded = Write-GuardedPair -Pair (Write-TestPair)

        $first = Invoke-Guarded -Path $guarded.Detection
        $first.ExitCode | Should -Be 1
        $first.Output | Should -Be @('checked')

        $skipped = Invoke-Guarded -Path $guarded.Detection
        $skipped.ExitCode | Should -Be 0
        $skipped.Output | Should -HaveCount 1
        $skipped.Output[0] | Should -Match "^Skipped by TimeGuard: last full check $script:Today"

        $repair = Invoke-Guarded -Path $guarded.Remediation
        $repair.ExitCode | Should -Be 0
        $repair.Output | Should -Be @('repaired')

        $verify = Invoke-Guarded -Path $guarded.Detection
        $verify.ExitCode | Should -Be 1
        $verify.Output | Should -Be @('checked')
        (Invoke-Guarded -Path $guarded.Detection).ExitCode | Should -Be 0

        Write-RunAge -Guarded $guarded -ValueName 'LastRemediation' -Days 20
        Write-RunAge -Guarded $guarded -ValueName 'LastDetection' -Days 13.9
        (Invoke-Guarded -Path $guarded.Detection).ExitCode | Should -Be 0
        Write-RunAge -Guarded $guarded -ValueName 'LastDetection' -Days 14.1
        (Invoke-Guarded -Path $guarded.Detection).ExitCode | Should -Be 1
    }

    It 'runs every remediation by default, and skips one with exit 1 when it has an interval' {
        $open = Write-GuardedPair -Pair (Write-TestPair)
        (Invoke-Guarded -Path $open.Remediation).ExitCode | Should -Be 0
        (Invoke-Guarded -Path $open.Remediation).Output | Should -Be @('repaired')

        $limited = Write-GuardedPair -Pair (Write-TestPair) -Option @{ RemediationIntervalDays = 7 }
        (Invoke-Guarded -Path $limited.Remediation).ExitCode | Should -Be 0
        $skipped = Invoke-Guarded -Path $limited.Remediation
        $skipped.ExitCode | Should -Be 1
        $skipped.Output | Should -HaveCount 1
        $skipped.Output[0] | Should -Match "^Skipped by TimeGuard: last repair $script:Today"
    }

    It 'runs the script, with a warning, when the state cannot be read' {
        $guarded = Write-GuardedPair -Pair (Write-TestPair)
        $text = [IO.File]::ReadAllText($guarded.Detection)
        $broken = $text.Replace('$key = $baseKey.OpenSubKey("$Root\$Name")', "throw 'No access.'")
        $broken | Should -Not -BeExactly $text
        [IO.File]::WriteAllText($guarded.Detection, $broken)

        foreach ($attempt in 1..2) {
            $run = Invoke-Guarded -Path $guarded.Detection
            $run.ExitCode | Should -Be 1
            $run.Output[-1] | Should -Be 'checked'
            $run.Output -join ' ' | Should -Match 'state could not be read, so the script runs: No access\.'
        }
    }

    It 'works in the template pair, under its strict mode and with its parameters' {
        $guarded = Write-GuardedPair -Pair @{
            DetectionPath   = Join-Path -Path $script:TemplateFolder -ChildPath 'Test-ExampleSetting.ps1'
            RemediationPath = Join-Path -Path $script:TemplateFolder -ChildPath 'Repair-ExampleSetting.ps1'
            OutputDirectory = Join-Path -Path $TestDrive -ChildPath 'TemplateRun'
        }
        $arguments = @('-RegistryPath', "HKCU:\$script:TestRoot\Setting", '-LogDirectory', (Join-Path -Path $TestDrive -ChildPath 'Logs'))

        (Invoke-Guarded -Path $guarded.Detection -ArgumentList $arguments).ExitCode | Should -Be 1
        (Invoke-Guarded -Path $guarded.Detection -ArgumentList $arguments).Output | Should -Match '^Skipped by TimeGuard:'

        # A rehearsal is not a repair, so it must not be recorded as one.
        (Invoke-Guarded -Path $guarded.Remediation -ArgumentList ($arguments + '-WhatIf')).ExitCode | Should -Be 0
        (Invoke-Guarded -Path $guarded.Detection -ArgumentList $arguments).Output | Should -Match '^Skipped by TimeGuard:'

        (Invoke-Guarded -Path $guarded.Remediation -ArgumentList $arguments).ExitCode | Should -Be 0
        $verified = Invoke-Guarded -Path $guarded.Detection -ArgumentList $arguments
        $verified.ExitCode | Should -Be 0
        $verified.Output | Should -Match '^Compliant:'
    }
}
