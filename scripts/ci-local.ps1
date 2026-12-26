<#
.SYNOPSIS
    Runs local and remote continuous integration checks for Discord Admin Suite.
.DESCRIPTION
    Single-source verification pipeline invoked locally (via `seldon ci run`) and
    in GitHub Actions (`.github/workflows/ci.yml` via `./scripts/ci-local.ps1 -CI`):
    0. Gate 0: Workflow single-source contract & least-privilege permissions (`contents: read`)
    1. Gate 1: GitHub Actions 40-char lowercase SHA pins, `persist-credentials: false`,
               `publicCleanRepos` agent/secret leak check, and PowerShell AST validation
    2. Gate 2: Frontend build (`svelte-check` + `vite build`), Vitest unit tests, and clean-tree check
    3. Gate 3: Playwright Chromium E2E suite and clean-tree check
    4. Gate 4: Rust `clippy -D warnings`, `cargo test`, and clean-tree check
.PARAMETER CI
    Enforces strict fail-closed contract for CI runners (auto-enabled when $env:GITHUB_ACTIONS is set):
    rejects partial flags, fails hard on missing tools, and emits GitHub Actions log groups.
.PARAMETER Gate0Only
    Executes Gate 0 workflow contract verification and exits. Forbidden under -CI.
.PARAMETER Gate1PinsOnly
    Executes Gate 1 GitHub Actions SHA-pin audit and exits. Forbidden under -CI.
.PARAMETER WorkflowsPath
    Optional override path to `.github/workflows` (for local testing). Forbidden under -CI.
.PARAMETER ActionsPath
    Optional override path to `.github/actions` (for local testing). Forbidden under -CI.
.EXAMPLE
    seldon ci run -d .
    pwsh ./scripts/ci-local.ps1 -CI
#>
[CmdletBinding()]
param(
    [switch]$CI,
    [switch]$Gate0Only,
    [switch]$Gate1PinsOnly,
    [string]$WorkflowsPath = "",
    [string]$ActionsPath = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RootDir = Split-Path -Parent $ScriptDir
$TotalTimer = [System.Diagnostics.Stopwatch]::StartNew()

$IsCI = $CI.IsPresent -or (-not [string]::IsNullOrWhiteSpace($env:GITHUB_ACTIONS))
if ($IsCI -and -not $CI) {
    $CI = [switch]::Present
}

function ConvertTo-GitHubWorkflowCommandValue {
    param([string]$Value)
    if ([string]::IsNullOrEmpty($Value)) {
        return ""
    }
    return $Value.Replace("%", "%25").Replace("`r", "%0D").Replace("`n", "%0A")
}

function Enter-CiGate {
    param([string]$Title)
    if ($CI) {
        $escapedTitle = ConvertTo-GitHubWorkflowCommandValue $Title
        Write-Host "::group::$escapedTitle"
    }
    Write-Host "`n$Title" -ForegroundColor Yellow
}

function Exit-CiGate {
    if ($CI) {
        Write-Host "::endgroup::"
    }
}

function Write-Pass {
    param(
        [string]$Message,
        [System.Diagnostics.Stopwatch]$Timer
    )
    if ($Timer) {
        $elapsed = [math]::Round($Timer.Elapsed.TotalSeconds, 2)
        Write-Host "  -> [OK] $Message (${elapsed}s)" -ForegroundColor Green
    } else {
        Write-Host "  -> [OK] $Message" -ForegroundColor Green
    }
}

function Write-Fail {
    param([string]$Message)
    if ($CI) {
        $escapedMessage = ConvertTo-GitHubWorkflowCommandValue $Message
        Write-Host "::error::$escapedMessage"
    }
    Write-Host "  -> [FAIL] $Message" -ForegroundColor Red
}

function Write-CiGateSummary {
    param([System.Collections.IDictionary]$Results)
    Write-Host "`nGate Summary:" -ForegroundColor Cyan
    foreach ($k in $Results.Keys) {
        $v = "$($Results[$k])".ToUpperInvariant()
        Write-Host "  [${k}: $v]"
    }
}

# Fail-closed guard for -CI mode: reject partial or override flags immediately.
if ($CI) {
    $rejectedFlags = @()
    if ($Gate0Only) { $rejectedFlags += "-Gate0Only" }
    if ($Gate1PinsOnly) { $rejectedFlags += "-Gate1PinsOnly" }
    if (-not [string]::IsNullOrWhiteSpace($WorkflowsPath)) { $rejectedFlags += "-WorkflowsPath" }
    if (-not [string]::IsNullOrWhiteSpace($ActionsPath)) { $rejectedFlags += "-ActionsPath" }
    if ($rejectedFlags.Count -gt 0) {
        $flagList = $rejectedFlags -join ", "
        [Console]::Error.WriteLine("ERROR: -CI mode is fail-closed and cannot be combined with partial or override flags ($flagList).")
        exit 1
    }

    $requiredTools = @(
        @{ Name = "git"; Hint = "Install Git and ensure 'git' is on PATH." },
        @{ Name = "node"; Hint = "Install Node.js 22+ and ensure 'node' is on PATH." },
        @{ Name = "npm"; Hint = "Install Node.js 22+ and ensure 'npm' is on PATH." },
        @{ Name = "npx"; Hint = "Install Node.js 22+ and ensure 'npx' is on PATH." },
        @{ Name = "cargo"; Hint = "Install Rust stable toolchain and ensure 'cargo' is on PATH." }
    )
    foreach ($tool in $requiredTools) {
        if (-not (Get-Command $tool.Name -ErrorAction SilentlyContinue)) {
            [Console]::Error.WriteLine("ERROR: -CI mode requires '$($tool.Name)' in PATH, but it was not found. $($tool.Hint)")
            exit 1
        }
    }
}

function Remove-YamlTrailingComment {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) {
        return ""
    }
    $inSingle = $false
    $inDouble = $false
    $escaped = $false
    for ($idx = 0; $idx -lt $Text.Length; $idx++) {
        $ch = $Text[$idx]
        if ($inDouble) {
            if ($escaped) {
                $escaped = $false
            } elseif ($ch -eq '\') {
                $escaped = $true
            } elseif ($ch -eq '"') {
                $inDouble = $false
            }
            continue
        }
        if ($inSingle) {
            if ($ch -eq "'") {
                if ($idx + 1 -lt $Text.Length -and $Text[$idx + 1] -eq "'") {
                    $idx++
                } else {
                    $inSingle = $false
                }
            }
            continue
        }
        if ($ch -eq '"') {
            $inDouble = $true
        } elseif ($ch -eq "'") {
            $inSingle = $true
        } elseif ($ch -eq '#') {
            if ($idx -eq 0 -or $Text[$idx - 1] -eq ' ' -or $Text[$idx - 1] -eq "`t") {
                return $Text.Substring(0, $idx).TrimEnd()
            }
        }
    }
    return $Text.TrimEnd()
}

function ConvertFrom-YamlScalar {
    param([string]$Value)
    $trimmed = $Value.Trim()
    if ($trimmed.Length -ge 2) {
        if ($trimmed.StartsWith('"') -and $trimmed.EndsWith('"')) {
            $inner = $trimmed.Substring(1, $trimmed.Length - 2)
            return ([regex]::Replace($inner, '\\(.)', '$1'))
        }
        if ($trimmed.StartsWith("'") -and $trimmed.EndsWith("'")) {
            $inner = $trimmed.Substring(1, $trimmed.Length - 2)
            return $inner.Replace("''", "'")
        }
    }
    return $trimmed
}

function Split-YamlMapping {
    param([string]$CleanText)
    $trimmed = $CleanText.Trim()
    if ([string]::IsNullOrEmpty($trimmed)) {
        return @{ IsMapping = $false; Key = ""; Value = "" }
    }

    if ($trimmed.StartsWith('"')) {
        $escaped = $false
        for ($idx = 1; $idx -lt $trimmed.Length; $idx++) {
            $ch = $trimmed[$idx]
            if ($escaped) {
                $escaped = $false
            } elseif ($ch -eq '\') {
                $escaped = $true
            } elseif ($ch -eq '"') {
                $after = $trimmed.Substring($idx + 1).TrimStart()
                if ($after.StartsWith(":") -and ($after.Length -eq 1 -or $after[1] -in @(' ', "`t", '{', '[', '"', "'"))) {
                    $key = ConvertFrom-YamlScalar $trimmed.Substring(0, $idx + 1)
                    $val = $after.Substring(1).Trim()
                    return @{ IsMapping = $true; Key = $key; Value = $val }
                }
                break
            }
        }
        return @{ IsMapping = $false; Key = ""; Value = "" }
    }

    if ($trimmed.StartsWith("'")) {
        for ($idx = 1; $idx -lt $trimmed.Length; $idx++) {
            if ($trimmed[$idx] -eq "'") {
                if ($idx + 1 -lt $trimmed.Length -and $trimmed[$idx + 1] -eq "'") {
                    $idx++
                    continue
                }
                $after = $trimmed.Substring($idx + 1).TrimStart()
                if ($after.StartsWith(":") -and ($after.Length -eq 1 -or $after[1] -in @(' ', "`t", '{', '[', '"', "'"))) {
                    $key = ConvertFrom-YamlScalar $trimmed.Substring(0, $idx + 1)
                    $val = $after.Substring(1).Trim()
                    return @{ IsMapping = $true; Key = $key; Value = $val }
                }
                break
            }
        }
        return @{ IsMapping = $false; Key = ""; Value = "" }
    }

    if ($trimmed -match '^([^:\{\[\s][^:]*?)\s*:(?:\s+(.*)|\s*)$') {
        $key = $matches[1].Trim()
        $val = if ($null -ne $matches[2]) { $matches[2].Trim() } else { "" }
        return @{ IsMapping = $true; Key = $key; Value = $val }
    }

    return @{ IsMapping = $false; Key = ""; Value = "" }
}

function Get-YamlUnquotedProjection {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) {
        return ""
    }
    $sb = [System.Text.StringBuilder]::new()
    $inSingle = $false
    $inDouble = $false
    $escaped = $false
    for ($idx = 0; $idx -lt $Text.Length; $idx++) {
        $ch = $Text[$idx]
        if ($inDouble) {
            if ($escaped) {
                $escaped = $false
            } elseif ($ch -eq '\') {
                $escaped = $true
            } elseif ($ch -eq '"') {
                $inDouble = $false
                [void]$sb.Append('__Q__')
            }
            continue
        }
        if ($inSingle) {
            if ($ch -eq "'") {
                if ($idx + 1 -lt $Text.Length -and $Text[$idx + 1] -eq "'") {
                    $idx++
                } else {
                    $inSingle = $false
                    [void]$sb.Append('__Q__')
                }
            }
            continue
        }
        if ($ch -eq '"') {
            $inDouble = $true
        } elseif ($ch -eq "'") {
            $inSingle = $true
        } else {
            [void]$sb.Append($ch)
        }
    }
    return $sb.ToString()
}

function Test-HasYamlAnchorAliasOrMerge {
    param([string]$CleanLine)
    $unquoted = (Get-YamlUnquotedProjection $CleanLine).Trim()
    if ([string]::IsNullOrEmpty($unquoted)) {
        return $false
    }
    if ($unquoted -match '(?:^|[\s,\{\[])<<\s*:') {
        return $true
    }
    if ($unquoted -match '(?:^|(?:^|\s)-\s*|:\s*|[\[\{,]\s*)[&*][A-Za-z0-9_-]*') {
        return $true
    }
    return $false
}

function Test-PermissionAssignment {
    param(
        [string]$Entry,
        [bool]$AllowContentsWrite = $false
    )
    $clean = Remove-YamlTrailingComment $Entry
    $kv = Split-YamlMapping $clean
    if ($kv.IsMapping) {
        $scope = $kv.Key.Trim()
        $access = ConvertFrom-YamlScalar $kv.Value
        if ($scope -match '^[A-Za-z0-9_-]+$' -and $access -match '^[A-Za-z0-9_-]+$') {
            $allowed = ($access -in @("read", "none")) -or ($AllowContentsWrite -and $scope -eq "contents" -and $access -eq "write")
            return @{
                Valid = $allowed
                HasContentsRead = ($scope -eq "contents" -and $access -eq "read")
            }
        }
    }
    return @{ Valid = $false; HasContentsRead = $false }
}

function Test-InlinePermissionsValue {
    param(
        [string]$RawValue,
        [bool]$AllowContentsWrite = $false
    )
    $clean = Remove-YamlTrailingComment $RawValue
    $scalar = ConvertFrom-YamlScalar $clean
    if ($scalar -eq "read-all") {
        return @{ Valid = $true; HasContentsRead = $true }
    }
    if ($scalar -eq "write-all") {
        return @{ Valid = $false; HasContentsRead = $false }
    }
    if ($clean -match '^\{\s*\}$') {
        return @{ Valid = $true; HasContentsRead = $false }
    }
    if ($clean -match '^\{(.+)\}$') {
        $hasContentsRead = $false
        foreach ($part in $matches[1].Split(",")) {
            $res = Test-PermissionAssignment -Entry $part -AllowContentsWrite $AllowContentsWrite
            if (-not $res.Valid) {
                return @{ Valid = $false; HasContentsRead = $false }
            }
            if ($res.HasContentsRead) {
                $hasContentsRead = $true
            }
        }
        return @{ Valid = $true; HasContentsRead = $hasContentsRead }
    }
    return @{ Valid = $false; HasContentsRead = $false }
}

function Test-Gate0Workflows {
    param(
        [string]$TargetWorkflowsDir,
        [string]$TargetActionsDir = ""
    )

    if (-not (Test-Path -Path $TargetWorkflowsDir -PathType Container)) {
        throw "Workflows directory not found: $TargetWorkflowsDir"
    }

    $CanonicalCiRuns = @(
        "./scripts/ci-local.ps1 -CI",
        "pwsh ./scripts/ci-local.ps1 -CI",
        "pwsh -File ./scripts/ci-local.ps1 -CI"
    )
    $CiExactStepAllowlist = @(
        "verify/Install Tauri Linux system dependencies",
        "verify/Install dependencies",
        "verify/Install Playwright Chromium"
    )
    $ReleaseExactStepAllowlist = @(
        "tag-guard/Validate release tag and manifest parity",
        "prepare-release/Resolve or create release",
        "build-tauri/Install Tauri Linux system dependencies",
        "build-tauri/Install frontend dependencies",
        "finalize-release/Download release assets and upload SHA256SUMS.txt"
    )
    $ReleaseWritePermJobs = @("prepare-release", "build-tauri", "finalize-release")

    $wfFiles = @(Get-ChildItem -Path $TargetWorkflowsDir -File | Where-Object { $_.Extension -in @(".yml", ".yaml") })
    if ($wfFiles.Count -eq 0) {
        throw "Gate 0 failed: no workflow files (*.yml, *.yaml) found in $TargetWorkflowsDir"
    }

    $violations = @()

    foreach ($wf in $wfFiles) {
        $lines = @(Get-Content -Path $wf.FullName)
        $inTopPermissions = $false
        $hasTopPermissions = $false
        $hasTopContentsRead = $false
        $inOn = $false
        $hasWorkflowDispatch = $false
        $hasWorkflowCall = $false
        $hasVerifyJob = $false

        $inJobs = $false
        $jobsIndent = 0
        $currentJob = ""
        $jobIndent = -1
        $jobPropIndent = -1
        $jobHasIf = $false
        $jobContinueOnError = $false
        $inJobPermissions = $false
        $jobPermissionsIndent = -1
        $inSteps = $false
        $stepsIndent = -1
        $inStepItem = $false
        $stepPropIndent = -1
        $expectStepFirstMapping = $false
        $currentStepName = ""
        $currentStepHasRun = $false
        $currentStepHasIf = $false
        $currentStepContinueOnError = $false
        $currentStepRunLines = @()
        $inRunBlock = $false
        $runBlockIndent = -1

        $jobHasSteps = $false
        $jobUsesReusableWorkflow = ""
        $jobRunsCanonicalCi = $false

        for ($i = 0; $i -le $lines.Count; $i++) {
            $rawLine = if ($i -lt $lines.Count) { $lines[$i] } else { "" }
            $trimmed = $rawLine.Trim()

            if ($i -lt $lines.Count -and $trimmed -eq "") {
                continue
            }

            $indent = $rawLine.Length - $rawLine.TrimStart().Length

            if ($inRunBlock) {
                if ($i -lt $lines.Count -and $indent -gt $runBlockIndent) {
                    $currentStepRunLines += $trimmed
                    continue
                } else {
                    $inRunBlock = $false
                }
            }

            if ($i -lt $lines.Count -and $trimmed.StartsWith("#")) {
                continue
            }

            $cleanLine = (Remove-YamlTrailingComment $trimmed).Trim()
            if ($i -lt $lines.Count -and $cleanLine -eq "") {
                continue
            }
            if ($i -lt $lines.Count -and (Test-HasYamlAnchorAliasOrMerge $cleanLine)) {
                $violations += "$($wf.Name) line $($i + 1): YAML anchors, aliases, and merge keys are not allowed ('$cleanLine')."
            }
            $parsedLine = Split-YamlMapping $cleanLine

            $shouldFlushStep = $false
            if ($inStepItem) {
                if ($i -eq $lines.Count) {
                    $shouldFlushStep = $true
                } elseif ($indent -le $jobIndent) {
                    $shouldFlushStep = $true
                } elseif ($indent -le $stepsIndent -and -not $cleanLine.StartsWith("-")) {
                    $shouldFlushStep = $true
                } elseif ($cleanLine.StartsWith("- ") -or $cleanLine -eq "-") {
                    if ($indent -le $stepPropIndent) {
                        $shouldFlushStep = $true
                    }
                }
            }

            if ($shouldFlushStep) {
                if ($currentStepHasRun) {
                    $runText = ($currentStepRunLines -join "`n").Trim()
                    $isCanonicalCi = $CanonicalCiRuns -contains $runText
                    $pairKey = "$currentJob/$currentStepName"
                    $isAllowlistedStep = (
                        ($wf.Name -eq "ci.yml" -and ($CiExactStepAllowlist -contains $pairKey)) -or
                        ($wf.Name -eq "release.yml" -and ($ReleaseExactStepAllowlist -contains $pairKey))
                    )

                    if ($isCanonicalCi) {
                        if ($currentStepContinueOnError) {
                            $violations += "$($wf.Name): job '$currentJob' canonical step '$currentStepName' must not set 'continue-on-error'."
                        } elseif ($currentStepHasIf) {
                            $violations += "$($wf.Name): job '$currentJob' canonical step '$currentStepName' must not set 'if:'."
                        } else {
                            $jobRunsCanonicalCi = $true
                        }
                    } elseif ($isAllowlistedStep) {
                        if ($runText -match '\$\{\{[\s\S]*?\}\}') {
                            $violations += "$($wf.Name): job '$currentJob' step '$currentStepName' contains unescaped expression in run script."
                        }
                    } else {
                        $violations += "$($wf.Name): job '$currentJob' step '$currentStepName' runs inline script ('$runText') instead of './scripts/ci-local.ps1 -CI'."
                    }
                }
                $inStepItem = $false
                $currentStepName = ""
                $currentStepHasRun = $false
                $currentStepHasIf = $false
                $currentStepContinueOnError = $false
                $currentStepRunLines = @()
            }

            if ($inJobPermissions -and ($i -eq $lines.Count -or $indent -le $jobPermissionsIndent)) {
                $inJobPermissions = $false
                $jobPermissionsIndent = -1
            }

            $isEndingJob = $false
            if ($currentJob -ne "") {
                if ($i -eq $lines.Count) {
                    $isEndingJob = $true
                } elseif ($indent -eq 0 -and $parsedLine.IsMapping) {
                    $isEndingJob = $true
                } elseif ($jobIndent -ne -1 -and $indent -le $jobIndent -and $indent -gt $jobsIndent) {
                    $isEndingJob = $true
                }
            }

            if ($isEndingJob) {
                if ($currentJob -in @("test-and-build", "verify")) {
                    $hasVerifyJob = $true
                    if ($jobHasIf) {
                        $violations += "$($wf.Name): verify job '$currentJob' must not set 'if:'."
                    }
                    if ($jobContinueOnError) {
                        $violations += "$($wf.Name): verify job '$currentJob' must not set 'continue-on-error'."
                    }
                    if ($jobHasSteps -and -not $jobRunsCanonicalCi) {
                        $violations += "$($wf.Name): verify job '$currentJob' defines steps but does not invoke './scripts/ci-local.ps1 -CI'."
                    } elseif (-not $jobHasSteps -and $jobUsesReusableWorkflow -ne "./.github/workflows/ci.yml") {
                        $violations += "$($wf.Name): verify job '$currentJob' must invoke './scripts/ci-local.ps1 -CI' or './.github/workflows/ci.yml'."
                    }
                }
                $inSteps = $false
                $stepsIndent = -1
                $inStepItem = $false
                $stepPropIndent = -1
                $expectStepFirstMapping = $false
            }

            if ($i -eq $lines.Count) {
                break
            }

            # Top-level sections
            if ($indent -eq 0 -and $parsedLine.IsMapping) {
                $sectionName = $parsedLine.Key
                $sectionRest = $parsedLine.Value
                $inTopPermissions = $false
                $inOn = ($sectionName -eq "on")

                if ($sectionName -eq "permissions") {
                    $hasTopPermissions = $true
                    if ($sectionRest -eq "") {
                        $inTopPermissions = $true
                    } else {
                        $inlineCheck = Test-InlinePermissionsValue -RawValue $sectionRest
                        if ($inlineCheck.Valid -and $inlineCheck.HasContentsRead) {
                            $hasTopContentsRead = $true
                        } elseif ($inlineCheck.Valid) {
                            $violations += "$($wf.Name): top-level permissions must grant 'contents: read', got '$sectionRest'."
                        } else {
                            $violations += "$($wf.Name): top-level permissions must be read-only ('contents: read'), got '$sectionRest'."
                        }
                    }
                }

                if ($sectionName -eq "jobs") {
                    if ($sectionRest -ne "") {
                        $violations += "$($wf.Name): 'jobs' must be a block mapping (inline/flow value '$sectionRest' is not allowed)."
                    }
                    $inJobs = $true
                    $jobsIndent = 0
                    $jobIndent = -1
                    $currentJob = ""
                    $jobPropIndent = -1
                    $jobHasIf = $false
                    $jobContinueOnError = $false
                    $inJobPermissions = $false
                    $jobPermissionsIndent = -1
                    $inSteps = $false
                    $expectStepFirstMapping = $false
                } else {
                    $inJobs = $false
                    $currentJob = ""
                    $jobPropIndent = -1
                    $jobHasIf = $false
                    $jobContinueOnError = $false
                    $inJobPermissions = $false
                    $jobPermissionsIndent = -1
                    $inSteps = $false
                    $expectStepFirstMapping = $false
                }
                continue
            }

            if ($inOn -and $indent -eq 2 -and $parsedLine.IsMapping) {
                if ($parsedLine.Key -eq "workflow_dispatch") {
                    $hasWorkflowDispatch = $true
                } elseif ($parsedLine.Key -eq "workflow_call") {
                    $hasWorkflowCall = $true
                }
                continue
            }

            if ($inTopPermissions -and $indent -gt 0) {
                $permCheck = Test-PermissionAssignment -Entry $cleanLine
                if (-not $permCheck.Valid) {
                    $violations += "$($wf.Name): top-level permissions must not grant write or non-read access ('$cleanLine')."
                } elseif ($permCheck.HasContentsRead) {
                    $hasTopContentsRead = $true
                }
                continue
            }

            if (-not $inJobs) {
                continue
            }

            if (($jobIndent -eq -1 -and $indent -gt $jobsIndent) -or ($jobIndent -ne -1 -and $indent -eq $jobIndent)) {
                if ($jobIndent -eq -1) {
                    $jobIndent = $indent
                }
                if ($cleanLine.StartsWith("-") -or -not $parsedLine.IsMapping) {
                    $violations += "$($wf.Name): 'jobs' entries must be block mappings, got '$cleanLine'."
                    $currentJob = ""
                    $jobPropIndent = -1
                    $jobHasIf = $false
                    $jobContinueOnError = $false
                    $inJobPermissions = $false
                    $jobPermissionsIndent = -1
                    $inSteps = $false
                    $stepsIndent = -1
                    $expectStepFirstMapping = $false
                    continue
                }
                $jobCandidate = $parsedLine.Key
                if ($parsedLine.Value -ne "") {
                    $violations += "$($wf.Name): job '$jobCandidate' must use a block mapping (inline/flow value '$($parsedLine.Value)' is not allowed)."
                }
                $currentJob = $jobCandidate
                $jobPropIndent = -1
                $jobHasIf = $false
                $jobContinueOnError = $false
                $inJobPermissions = $false
                $jobPermissionsIndent = -1
                $inSteps = $false
                $stepsIndent = -1
                $jobHasSteps = $false
                $jobUsesReusableWorkflow = ""
                $jobRunsCanonicalCi = $false
                $expectStepFirstMapping = $false
                continue
            }

            if (-not $currentJob) {
                continue
            }

            $allowJobContentsWrite = ($wf.Name -eq "release.yml") -and ($ReleaseWritePermJobs -contains $currentJob)

            if ($inJobPermissions -and $indent -gt $jobPermissionsIndent) {
                $jobPermCheck = Test-PermissionAssignment -Entry $cleanLine -AllowContentsWrite $allowJobContentsWrite
                if (-not $jobPermCheck.Valid) {
                    $violations += "$($wf.Name): job '$currentJob' permissions must not grant disallowed write access ('$cleanLine')."
                }
                continue
            }

            if ($inSteps -and $indent -le $stepsIndent -and -not $cleanLine.StartsWith("-")) {
                $inSteps = $false
            }

            if (-not $inSteps -and $indent -gt $jobIndent) {
                if ($jobPropIndent -eq -1) {
                    $jobPropIndent = $indent
                }
                if ($indent -eq $jobPropIndent -and $parsedLine.IsMapping) {
                    if ($parsedLine.Key -eq "if") {
                        $jobHasIf = $true
                    } elseif ($parsedLine.Key -eq "continue-on-error") {
                        $coeVal = (ConvertFrom-YamlScalar $parsedLine.Value).ToLowerInvariant()
                        if ($coeVal -ne "false") {
                            $jobContinueOnError = $true
                        }
                    }
                }
            }

            if (-not $inSteps -and $indent -gt $jobIndent -and $parsedLine.IsMapping -and $parsedLine.Key -eq "permissions") {
                $jobPermRest = $parsedLine.Value
                if ($jobPermRest -eq "") {
                    $inJobPermissions = $true
                    $jobPermissionsIndent = $indent
                } else {
                    $inlineJobCheck = Test-InlinePermissionsValue -RawValue $jobPermRest -AllowContentsWrite $allowJobContentsWrite
                    if (-not $inlineJobCheck.Valid) {
                        $violations += "$($wf.Name): job '$currentJob' permissions must be least-privilege, got '$jobPermRest'."
                    }
                }
                continue
            }

            if (-not $inSteps -and $indent -gt $jobIndent -and $parsedLine.IsMapping -and $parsedLine.Key -eq "uses") {
                $jobUsesReusableWorkflow = ConvertFrom-YamlScalar $parsedLine.Value
                continue
            }

            if ($indent -gt $jobIndent -and $parsedLine.IsMapping -and $parsedLine.Key -eq "steps") {
                if ($parsedLine.Value -ne "") {
                    $violations += "$($wf.Name): job '$currentJob' 'steps' must use a block sequence (inline/flow value '$($parsedLine.Value)' is not allowed)."
                }
                $inSteps = $true
                $stepsIndent = $indent
                $jobHasSteps = $true
                $expectStepFirstMapping = $false
                continue
            }

            if ($inSteps) {
                $propText = $cleanLine
                $isNewTopLevelStep = $false
                if (-not $inStepItem -and ($cleanLine.StartsWith("- ") -or $cleanLine -eq "-")) {
                    $inStepItem = $true
                    $isNewTopLevelStep = $true
                    $currentStepName = ""
                    $currentStepHasRun = $false
                    $currentStepHasIf = $false
                    $currentStepContinueOnError = $false
                    $currentStepRunLines = @()
                    $dashIdx = $rawLine.IndexOf("-")
                    $propText = $cleanLine.Substring(1).Trim()
                    $afterDash = $rawLine.Substring($dashIdx + 1)
                    $stepPropIndent = $dashIdx + 1 + ($afterDash.Length - $afterDash.TrimStart().Length)
                    $expectStepFirstMapping = ($cleanLine -eq "-")
                } elseif ($expectStepFirstMapping) {
                    $expectStepFirstMapping = $false
                    $isNewTopLevelStep = $true
                    $stepPropIndent = $indent
                }

                if ($inStepItem -and $propText -ne "") {
                    $stepKv = Split-YamlMapping $propText
                    if ($isNewTopLevelStep -and (-not $stepKv.IsMapping -or $propText.StartsWith("{") -or $propText.StartsWith("["))) {
                        $violations += "$($wf.Name): job '$currentJob' step must use block mapping syntax, got '$propText'."
                        continue
                    }
                    $isStepPropLine = $isNewTopLevelStep -or ($indent -eq $stepPropIndent)
                    if ($isStepPropLine -and $stepKv.IsMapping) {
                        $propKey = $stepKv.Key
                        $propVal = ConvertFrom-YamlScalar $stepKv.Value

                        if ($propKey -eq "name") {
                            $currentStepName = $propVal
                        } elseif ($propKey -eq "if") {
                            $currentStepHasIf = $true
                        } elseif ($propKey -eq "continue-on-error") {
                            if ($propVal.ToLowerInvariant() -ne "false") {
                                $currentStepContinueOnError = $true
                            }
                        } elseif ($propKey -eq "run") {
                            $currentStepHasRun = $true
                            if ($propVal -match '^[|>][+-]?\d*$' -or $propVal -eq "") {
                                $inRunBlock = $true
                                $runBlockIndent = $indent
                            } else {
                                $currentStepRunLines += $propVal
                            }
                        }
                    }
                }
            }
        }

        if (-not $hasTopPermissions -or -not $hasTopContentsRead) {
            $violations += "$($wf.Name): missing required top-level 'permissions: { contents: read }'."
        }
        if ($wf.Name -eq "ci.yml") {
            if (-not $hasWorkflowDispatch) {
                $violations += "$($wf.Name): missing required 'workflow_dispatch:' trigger."
            }
            if (-not $hasWorkflowCall) {
                $violations += "$($wf.Name): missing required 'workflow_call:' trigger."
            }
            if (-not $hasVerifyJob) {
                $violations += "$($wf.Name): missing required 'verify' job invoking './scripts/ci-local.ps1 -CI'."
            }
        }
        if ($wf.Name -eq "release.yml" -and -not $hasVerifyJob) {
            $violations += "$($wf.Name): missing required 'verify' job delegating to './.github/workflows/ci.yml'."
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($TargetActionsDir) -and (Test-Path -Path $TargetActionsDir -PathType Container)) {
        $actionFiles = @(Get-ChildItem -Path $TargetActionsDir -Recurse -File | Where-Object { $_.Extension -in @(".yml", ".yaml") })
        foreach ($actFile in $actionFiles) {
            $actLines = @(Get-Content -Path $actFile.FullName)
            for ($i = 0; $i -lt $actLines.Count; $i++) {
                $cleanLine = (Remove-YamlTrailingComment $actLines[$i]).Trim()
                if ($cleanLine -eq "" -or $cleanLine.StartsWith("#")) {
                    continue
                }
                if (Test-HasYamlAnchorAliasOrMerge $cleanLine) {
                    $violations += "$($actFile.Name) line $($i + 1): YAML anchors, aliases, and merge keys are not allowed ('$cleanLine')."
                }
            }
        }
    }

    if ($violations.Count -gt 0) {
        foreach ($v in $violations) {
            [Console]::Error.WriteLine("Gate 0 violation: $v")
        }
        throw "Gate 0 workflow single-source verification failed ($($violations.Count) violation(s))."
    }
}

function Split-YamlFlowItems {
    param([string]$InnerText)
    $items = @()
    $depthCurly = 0
    $depthSquare = 0
    $inSingle = $false
    $inDouble = $false
    $escaped = $false
    $start = 0

    for ($idx = 0; $idx -lt $InnerText.Length; $idx++) {
        $ch = $InnerText[$idx]
        if ($inDouble) {
            if ($escaped) {
                $escaped = $false
            } elseif ($ch -eq '\') {
                $escaped = $true
            } elseif ($ch -eq '"') {
                $inDouble = $false
            }
            continue
        }
        if ($inSingle) {
            if ($ch -eq "'") {
                if ($idx + 1 -lt $InnerText.Length -and $InnerText[$idx + 1] -eq "'") {
                    $idx++
                } else {
                    $inSingle = $false
                }
            }
            continue
        }
        if ($ch -eq '"') {
            $inDouble = $true
        } elseif ($ch -eq "'") {
            $inSingle = $true
        } elseif ($ch -eq '{') {
            $depthCurly++
        } elseif ($ch -eq '}') {
            if ($depthCurly -gt 0) { $depthCurly-- }
        } elseif ($ch -eq '[') {
            $depthSquare++
        } elseif ($ch -eq ']') {
            if ($depthSquare -gt 0) { $depthSquare-- }
        } elseif ($ch -eq ',' -and $depthCurly -eq 0 -and $depthSquare -eq 0) {
            $items += $InnerText.Substring($start, $idx - $start).Trim()
            $start = $idx + 1
        }
    }
    $tail = $InnerText.Substring($start).Trim()
    if ($tail -ne "") {
        $items += $tail
    }
    return $items
}

function Get-YamlUsesTargets {
    param([string]$Text)
    $targets = @()
    $trimmed = $Text.Trim()
    if ($trimmed -eq "") {
        return $targets
    }
    if ($trimmed.StartsWith("- ") -or $trimmed -eq "-") {
        $trimmed = $trimmed.Substring(1).Trim()
    }
    if ($trimmed -eq "") {
        return $targets
    }

    if ($trimmed.StartsWith("{") -and $trimmed.EndsWith("}")) {
        $inner = $trimmed.Substring(1, $trimmed.Length - 2)
        foreach ($entry in (Split-YamlFlowItems $inner)) {
            $targets += @(Get-YamlUsesTargets $entry)
        }
        return $targets
    }
    if ($trimmed.StartsWith("[") -and $trimmed.EndsWith("]")) {
        $inner = $trimmed.Substring(1, $trimmed.Length - 2)
        foreach ($elem in (Split-YamlFlowItems $inner)) {
            $targets += @(Get-YamlUsesTargets $elem)
        }
        return $targets
    }

    $kv = Split-YamlMapping $trimmed
    if ($kv.IsMapping) {
        if ($kv.Key -eq "uses") {
            $targets += (ConvertFrom-YamlScalar $kv.Value)
        } elseif ($kv.Value.StartsWith("{") -or $kv.Value.StartsWith("[")) {
            $targets += @(Get-YamlUsesTargets $kv.Value)
        }
    } elseif (($trimmed.StartsWith("{") -or $trimmed.StartsWith("[")) -and $trimmed -match '\buses\b') {
        $targets += $trimmed
    }
    return $targets
}

function Test-Gate1WorkflowPins {
    param(
        [string]$TargetWorkflowsDir,
        [string]$TargetActionsDir = ""
    )

    if (-not (Test-Path -Path $TargetWorkflowsDir -PathType Container)) {
        throw "Workflows directory not found: $TargetWorkflowsDir"
    }

    $workflowFiles = @(Get-ChildItem -Path $TargetWorkflowsDir -File | Where-Object { $_.Extension -in @(".yml", ".yaml") })
    if ($workflowFiles.Count -eq 0) {
        throw "Gate 1 Failed: No workflow files (*.yml, *.yaml) found in $TargetWorkflowsDir"
    }

    if (-not [string]::IsNullOrWhiteSpace($TargetActionsDir) -and (Test-Path -Path $TargetActionsDir -PathType Container)) {
        $actionFiles = @(Get-ChildItem -Path $TargetActionsDir -Recurse -File | Where-Object { $_.Extension -in @(".yml", ".yaml") })
        $workflowFiles += $actionFiles
    }

    $unpinnedFound = $false
    foreach ($wf in $workflowFiles) {
        $wfLines = @(Get-Content -Path $wf.FullName)
        $inCheckoutStep = $false
        $checkoutStepIndent = -1
        $checkoutHasPersistFalse = $false
        $checkoutLineNum = 0

        for ($i = 0; $i -le $wfLines.Count; $i++) {
            $rawLine = if ($i -lt $wfLines.Count) { $wfLines[$i] } else { "" }
            $indent = $rawLine.Length - $rawLine.TrimStart().Length
            $cleanLine = (Remove-YamlTrailingComment $rawLine).Trim()

            if ($inCheckoutStep) {
                $isStepEnd = ($i -eq $wfLines.Count) -or ($cleanLine -ne "" -and ($cleanLine.StartsWith("- ") -or $cleanLine -eq "-") -and $indent -le $checkoutStepIndent) -or ($cleanLine -ne "" -and $indent -lt $checkoutStepIndent)
                if ($isStepEnd) {
                    if (-not $checkoutHasPersistFalse) {
                        Write-Fail "actions/checkout in $($wf.Name) line $checkoutLineNum must set 'persist-credentials: false'."
                        $unpinnedFound = $true
                    }
                    $inCheckoutStep = $false
                } elseif ($cleanLine -ne "") {
                    $kvCheck = Split-YamlMapping $cleanLine
                    if ($kvCheck.IsMapping -and $kvCheck.Key -eq "persist-credentials") {
                        $valCheck = (ConvertFrom-YamlScalar $kvCheck.Value).ToLowerInvariant()
                        if ($valCheck -eq "false") {
                            $checkoutHasPersistFalse = $true
                        }
                    }
                }
            }

            if ($i -eq $wfLines.Count -or $cleanLine -eq "") {
                continue
            }

            $usesTargets = @(Get-YamlUsesTargets $cleanLine)
            foreach ($target in $usesTargets) {
                if ([string]::IsNullOrWhiteSpace($target)) {
                    Write-Fail "Empty 'uses' reference in $($wf.Name) line $($i + 1)"
                    $unpinnedFound = $true
                } elseif ($target -match '^\./') {
                    if ($target -match '\.\.|\\|@') {
                        Write-Fail "Invalid local workflow reference in $($wf.Name) line $($i + 1): $target"
                        $unpinnedFound = $true
                    }
                } elseif ($target -match '^docker://') {
                    if ($target -cnotmatch '@sha256:[0-9a-f]{64}$') {
                        Write-Fail "Unpinned docker action in $($wf.Name) line $($i + 1): $target"
                        $unpinnedFound = $true
                    }
                } else {
                    if ($target -cnotmatch '@[0-9a-f]{40}$') {
                        Write-Fail "Unpinned action in $($wf.Name) line $($i + 1): $target (must pin to 40-char lowercase commit SHA)"
                        $unpinnedFound = $true
                    }
                    if ($target -like "actions/checkout@*") {
                        $inCheckoutStep = $true
                        $checkoutStepIndent = $indent
                        $checkoutHasPersistFalse = $false
                        $checkoutLineNum = $i + 1
                    }
                }
            }
        }
    }
    if ($unpinnedFound) {
        throw "Gate 1 Failed: GitHub Actions commit SHA pin or checkout credential verification failed."
    }
}

if ($Gate0Only -and $Gate1PinsOnly) {
    [Console]::Error.WriteLine("ERROR: -Gate0Only and -Gate1PinsOnly cannot be combined.")
    exit 1
}

Write-Host "====================================================" -ForegroundColor Cyan
Write-Host " Discord Admin Suite Local CI Pipeline$(if ($CI) { ' [-CI Fail-Closed Mode]' } else { '' })" -ForegroundColor Cyan
Write-Host " Root: $RootDir" -ForegroundColor Gray
Write-Host "====================================================" -ForegroundColor Cyan

$GateResults = [ordered]@{
    "gate0_workflow_contract"       = "not-applicable"
    "gate1_pins_hygiene_pwsh"       = "not-applicable"
    "gate2_frontend_build_and_test" = "not-applicable"
    "gate3_browser_e2e"             = "not-applicable"
    "gate4_rust_core"               = "not-applicable"
}

Push-Location $RootDir
try {
    $EffectiveWorkflowsDir = if ($WorkflowsPath) { $WorkflowsPath } else { [System.IO.Path]::Combine($RootDir, ".github", "workflows") }
    $EffectiveActionsDir = if ($ActionsPath) {
        $ActionsPath
    } elseif ([string]::IsNullOrWhiteSpace($WorkflowsPath)) {
        [System.IO.Path]::Combine($RootDir, ".github", "actions")
    } else {
        ""
    }

    # -------------------------------------------------------------
    # Gate 0: Workflow Single-Source Contract & Least-Privilege
    # -------------------------------------------------------------
    if (-not $Gate1PinsOnly) {
        Enter-CiGate "[0/4] Gate 0: Verifying workflow single-source contract & permissions..."
        try {
            $StepTimer = [System.Diagnostics.Stopwatch]::StartNew()
            Test-Gate0Workflows -TargetWorkflowsDir $EffectiveWorkflowsDir -TargetActionsDir $EffectiveActionsDir
            $GateResults["gate0_workflow_contract"] = "pass"
            Write-Pass "All workflow jobs route through ci-local.ps1 -CI with least-privilege permissions." $StepTimer
        } catch {
            $GateResults["gate0_workflow_contract"] = "fail"
            throw
        } finally {
            Exit-CiGate
        }
    }

    if ($Gate0Only) {
        Write-CiGateSummary $GateResults
        exit 0
    }

    if ($Gate1PinsOnly) {
        Enter-CiGate "[1/4] Gate 1: Verifying action SHA pins..."
        try {
            $StepTimer = [System.Diagnostics.Stopwatch]::StartNew()
            Test-Gate1WorkflowPins -TargetWorkflowsDir $EffectiveWorkflowsDir -TargetActionsDir $EffectiveActionsDir
            $GateResults["gate1_pins_hygiene_pwsh"] = "pass"
            Write-Pass "Action SHA pin checks passed." $StepTimer
        } catch {
            $GateResults["gate1_pins_hygiene_pwsh"] = "fail"
            throw
        } finally {
            Exit-CiGate
        }
        Write-CiGateSummary $GateResults
        exit 0
    }

    foreach ($reqTool in @("git", "node", "npm", "npx", "cargo")) {
        if (-not (Get-Command $reqTool -ErrorAction SilentlyContinue)) {
            throw "'$reqTool' executable is required on PATH."
        }
    }

    # -------------------------------------------------------------
    # Gate 1: Action SHA Pins, publicCleanRepos Hygiene & PowerShell AST
    # -------------------------------------------------------------
    Enter-CiGate "[1/4] Gate 1: Verifying action SHA pins, publicCleanRepos hygiene & PowerShell AST..."
    try {
        $StepTimer = [System.Diagnostics.Stopwatch]::StartNew()

        Test-Gate1WorkflowPins -TargetWorkflowsDir $EffectiveWorkflowsDir -TargetActionsDir $EffectiveActionsDir

        $TrackedFiles = @(& git ls-files)
        if ($LASTEXITCODE -ne 0) {
            throw "Gate 1 Failed: 'git ls-files' exited with code $LASTEXITCODE."
        }
        $UntrackedFiles = @(& git ls-files --others --exclude-standard)
        if ($LASTEXITCODE -ne 0) {
            throw "Gate 1 Failed: 'git ls-files --others' exited with code $LASTEXITCODE."
        }

        $AgentFilePattern = '^(\.agents?/|\.gemini/|\.ai/|\.cursor/|\.claude/|scratch/|docs/learnings/|AGENTS\.md$|GEMINI\.md$|CLAUDE\.md$)'
        $AgentLeaks = @(($TrackedFiles + $UntrackedFiles) | Where-Object { $_ -match $AgentFilePattern })
        if ($AgentLeaks.Count -gt 0) {
            foreach ($leak in $AgentLeaks) {
                Write-Fail "Agent or scratch file detected in publicCleanRepos workspace: $leak"
            }
            throw "Gate 1 Failed: Agent or scratch files must not exist in this repository."
        }

        $SecretLeaks = @($TrackedFiles | Where-Object {
            ($_ -match '(^|/)\.env(\.|$)' -and $_ -notmatch '\.env\.example$') -or
            $_ -match '\.(pem|key)$' -or
            $_ -match 'private-key'
        })
        if ($SecretLeaks.Count -gt 0) {
            foreach ($leak in $SecretLeaks) {
                Write-Fail "Tracked secret-pattern file detected: $leak"
            }
            throw "Gate 1 Failed: Secret files must not be tracked in git."
        }

        $Ps1RelPaths = @(& git ls-files --cached --others --exclude-standard -- "*.ps1")
        if ($LASTEXITCODE -ne 0) {
            throw "Gate 1 Failed: 'git ls-files' for PowerShell scripts exited with code $LASTEXITCODE."
        }
        $Ps1Files = @(
            $Ps1RelPaths |
                Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
                ForEach-Object { [System.IO.Path]::Combine($RootDir, $_) } |
                Where-Object { Test-Path -Path $_ -PathType Leaf }
        )
        $ParseErrors = 0
        foreach ($psPath in $Ps1Files) {
            $tokens = $null
            $errors = $null
            [System.Management.Automation.Language.Parser]::ParseFile($psPath, [ref]$tokens, [ref]$errors) | Out-Null
            if ($errors.Count -gt 0) {
                Write-Fail "PowerShell AST parse error in ${psPath}: $($errors | Out-String)"
                $ParseErrors++
            }
        }
        if ($ParseErrors -gt 0) {
            throw "Gate 1 Failed: $ParseErrors PowerShell script(s) failed AST parse validation."
        }

        $GateResults["gate1_pins_hygiene_pwsh"] = "pass"
        Write-Pass "Action SHA pins, publicCleanRepos hygiene, and PowerShell AST checks passed." $StepTimer
    } catch {
        $GateResults["gate1_pins_hygiene_pwsh"] = "fail"
        throw
    } finally {
        Exit-CiGate
    }

    # -------------------------------------------------------------
    # Gate 2: Frontend Build (svelte-check + vite build) & Vitest
    # -------------------------------------------------------------
    Enter-CiGate "[2/4] Gate 2: Running frontend type-check, build, and Vitest unit suite..."
    try {
        $StepTimer = [System.Diagnostics.Stopwatch]::StartNew()
        $PreTestStatus = (& git status --porcelain | Out-String)

        & npm run build
        if ($LASTEXITCODE -ne 0) {
            Write-Fail "npm run build failed with exit code $LASTEXITCODE."
            throw "Gate 2 Failed: frontend type-check or build failed."
        }

        & npm test
        if ($LASTEXITCODE -ne 0) {
            Write-Fail "npm test failed with exit code $LASTEXITCODE."
            throw "Gate 2 Failed: frontend unit tests failed."
        }

        $PostTestStatus = (& git status --porcelain | Out-String)
        if ($PostTestStatus -ne $PreTestStatus) {
            Write-Fail "Working tree was mutated by frontend build/test."
            & git status --porcelain
            throw "Gate 2 Failed: frontend build/test mutated working tree."
        }
        if ($CI -and $PostTestStatus.Trim() -ne "") {
            Write-Fail "Working tree is dirty in CI after frontend build/test."
            & git status --porcelain
            throw "Gate 2 Failed: working tree must be clean in CI."
        }

        $GateResults["gate2_frontend_build_and_test"] = "pass"
        Write-Pass "Frontend build and Vitest suite passed with clean working tree." $StepTimer
    } catch {
        $GateResults["gate2_frontend_build_and_test"] = "fail"
        throw
    } finally {
        Exit-CiGate
    }

    # -------------------------------------------------------------
    # Gate 3: Playwright Chromium E2E Suite
    # -------------------------------------------------------------
    Enter-CiGate "[3/4] Gate 3: Running Playwright Chromium E2E suite..."
    try {
        $StepTimer = [System.Diagnostics.Stopwatch]::StartNew()
        $PreE2eStatus = (& git status --porcelain | Out-String)

        & npm run test:e2e
        if ($LASTEXITCODE -ne 0) {
            Write-Fail "npm run test:e2e failed with exit code $LASTEXITCODE."
            throw "Gate 3 Failed: Playwright E2E suite failed."
        }

        $PostE2eStatus = (& git status --porcelain | Out-String)
        if ($PostE2eStatus -ne $PreE2eStatus) {
            Write-Fail "Working tree was mutated by Playwright E2E suite."
            & git status --porcelain
            throw "Gate 3 Failed: Playwright E2E suite mutated working tree."
        }

        $GateResults["gate3_browser_e2e"] = "pass"
        Write-Pass "Playwright Chromium E2E suite passed with clean working tree." $StepTimer
    } catch {
        $GateResults["gate3_browser_e2e"] = "fail"
        throw
    } finally {
        Exit-CiGate
    }

    # -------------------------------------------------------------
    # Gate 4: Rust Clippy (-D warnings) & Cargo Test
    # -------------------------------------------------------------
    Enter-CiGate "[4/4] Gate 4: Running Rust clippy (-D warnings) and cargo test..."
    try {
        $StepTimer = [System.Diagnostics.Stopwatch]::StartNew()
        $PreRustStatus = (& git status --porcelain | Out-String)

        & npm run lint:backend
        if ($LASTEXITCODE -ne 0) {
            Write-Fail "npm run lint:backend failed with exit code $LASTEXITCODE."
            throw "Gate 4 Failed: Rust clippy lints failed."
        }

        & npm run test:backend
        if ($LASTEXITCODE -ne 0) {
            Write-Fail "npm run test:backend failed with exit code $LASTEXITCODE."
            throw "Gate 4 Failed: Rust cargo test failed."
        }

        $PostRustStatus = (& git status --porcelain | Out-String)
        if ($PostRustStatus -ne $PreRustStatus) {
            Write-Fail "Working tree was mutated by Rust clippy/test."
            & git status --porcelain
            throw "Gate 4 Failed: Rust clippy/test mutated working tree."
        }

        $GateResults["gate4_rust_core"] = "pass"
        Write-Pass "Rust clippy and cargo test passed with clean working tree." $StepTimer
    } catch {
        $GateResults["gate4_rust_core"] = "fail"
        throw
    } finally {
        Exit-CiGate
    }

    Write-CiGateSummary $GateResults

    $TotalElapsed = [math]::Round($TotalTimer.Elapsed.TotalSeconds, 2)
    Write-Host "`n====================================================" -ForegroundColor Green
    Write-Host " All Local CI Verification Checks PASSED (${TotalElapsed}s)" -ForegroundColor Green
    Write-Host "====================================================" -ForegroundColor Green
} catch {
    Write-CiGateSummary $GateResults
    Write-Host "`n====================================================" -ForegroundColor Red
    Write-Host " Local CI Verification FAILED: $_" -ForegroundColor Red
    Write-Host "====================================================" -ForegroundColor Red
    exit 1
} finally {
    Pop-Location
}
