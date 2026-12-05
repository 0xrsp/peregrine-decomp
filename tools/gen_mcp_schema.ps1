# Generates skills/peregrine/references/tools.json from `peregrine-cli.exe mcp` (initialize + tools/list).
# Works identically on Windows PowerShell 5.1 and PowerShell 7+.
# Usage:
#   powershell -File tools/gen_mcp_schema.ps1
#   powershell -File tools/gen_mcp_schema.ps1 -Cli path\to\peregrine-cli.exe
#   powershell -File tools/gen_mcp_schema.ps1 -Check
param(
    [string]$Cli = "",
    [string]$Out = "",
    [switch]$Check
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

if (-not $Out) {
    $Out = Join-Path $RepoRoot "skills\peregrine\references\tools.json"
}

if (-not $Cli) {
    $candidates = @(
        (Join-Path $RepoRoot "build\sb-release\peregrine-cli.exe"),
        (Join-Path $RepoRoot "build\sb-debug\peregrine-cli.exe")
    )
    # When running inside a git worktree without its own build/, fall back to the main repo's build/.
    $commonDir = (& git -C $RepoRoot rev-parse --git-common-dir 2>$null)
    if ($LASTEXITCODE -eq 0 -and $commonDir) {
        $resolvedCommon = if ([IO.Path]::IsPathRooted($commonDir)) { $commonDir } else { Join-Path $RepoRoot $commonDir }
        $mainRoot = Split-Path -Parent (Resolve-Path $resolvedCommon).Path
        $candidates += @(
            (Join-Path $mainRoot "build\sb-release\peregrine-cli.exe"),
            (Join-Path $mainRoot "build\sb-debug\peregrine-cli.exe")
        )
    }
    foreach ($c in $candidates) {
        if (Test-Path $c) { $Cli = $c; break }
    }
}

if (-not $Cli -or -not (Test-Path $Cli)) {
    throw "peregrine-cli.exe not found. Build the project first or pass -Cli <path>."
}

function Escape-JsonString([string]$s) {
    $sb = New-Object System.Text.StringBuilder ($s.Length + 2)
    [void]$sb.Append('"')
    foreach ($ch in $s.ToCharArray()) {
        switch ([int]$ch) {
            34 { [void]$sb.Append('\"') }
            92 { [void]$sb.Append('\\') }
            8  { [void]$sb.Append('\b') }
            12 { [void]$sb.Append('\f') }
            10 { [void]$sb.Append('\n') }
            13 { [void]$sb.Append('\r') }
            9  { [void]$sb.Append('\t') }
            default {
                if ([int]$ch -lt 32) {
                    [void]$sb.Append(('\u{0:x4}' -f [int]$ch))
                } else {
                    [void]$sb.Append($ch)
                }
            }
        }
    }
    [void]$sb.Append('"')
    return $sb.ToString()
}

function Format-JsonValue($val, [int]$indent, [System.Text.StringBuilder]$sb) {
    if ($null -eq $val) {
        [void]$sb.Append('null')
    } elseif ($val -is [bool]) {
        [void]$sb.Append($(if ($val) { 'true' } else { 'false' }))
    } elseif ($val -is [string]) {
        [void]$sb.Append((Escape-JsonString $val))
    } elseif ($val -is [int] -or $val -is [long] -or $val -is [double] -or $val -is [decimal]) {
        [void]$sb.Append(([string]::Format([System.Globalization.CultureInfo]::InvariantCulture, '{0}', $val)))
    } elseif ($val -is [System.Collections.IDictionary]) {
        if ($val.Count -eq 0) { [void]$sb.Append('{}'); return }
        [void]$sb.Append("{`n")
        $pad = ' ' * ($indent + 2)
        $i = 0
        foreach ($k in $val.Keys) {
            if ($i -gt 0) { [void]$sb.Append(",`n") }
            [void]$sb.Append($pad)
            [void]$sb.Append((Escape-JsonString ([string]$k)))
            [void]$sb.Append(': ')
            Format-JsonValue $val[$k] ($indent + 2) $sb
            $i++
        }
        [void]$sb.Append("`n" + (' ' * $indent) + '}')
    } elseif ($val -is [System.Collections.IEnumerable]) {
        $items = @($val)
        if ($items.Count -eq 0) { [void]$sb.Append('[]'); return }
        $allScalar = $true
        foreach ($it in $items) {
            if (-not ($it -is [string] -or $it -is [int] -or $it -is [long] -or $it -is [bool])) {
                $allScalar = $false; break
            }
        }
        if ($allScalar -and $items.Count -le 6) {
            [void]$sb.Append('[')
            for ($i = 0; $i -lt $items.Count; $i++) {
                if ($i -gt 0) { [void]$sb.Append(', ') }
                Format-JsonValue $items[$i] 0 $sb
            }
            [void]$sb.Append(']')
            return
        }
        [void]$sb.Append("[`n")
        $pad = ' ' * ($indent + 2)
        for ($i = 0; $i -lt $items.Count; $i++) {
            if ($i -gt 0) { [void]$sb.Append(",`n") }
            [void]$sb.Append($pad)
            Format-JsonValue $items[$i] ($indent + 2) $sb
        }
        [void]$sb.Append("`n" + (' ' * $indent) + ']')
    } else {
        $props = @($val.PSObject.Properties | Where-Object { $_.MemberType -eq 'NoteProperty' })
        if ($props.Count -eq 0) { [void]$sb.Append('{}'); return }
        [void]$sb.Append("{`n")
        $pad = ' ' * ($indent + 2)
        for ($i = 0; $i -lt $props.Count; $i++) {
            if ($i -gt 0) { [void]$sb.Append(",`n") }
            [void]$sb.Append($pad)
            [void]$sb.Append((Escape-JsonString $props[$i].Name))
            [void]$sb.Append(': ')
            Format-JsonValue $props[$i].Value ($indent + 2) $sb
        }
        [void]$sb.Append("`n" + (' ' * $indent) + '}')
    }
}

$initReq = '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","clientInfo":{"name":"gen_mcp_schema","version":"1.0"},"capabilities":{}}}'
$listReq = '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'
$inputText = "$initReq`n$listReq`n"

$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = (Resolve-Path $Cli).Path
$psi.Arguments = "mcp"
$psi.UseShellExecute = $false
$psi.RedirectStandardInput = $true
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $true
$psi.StandardOutputEncoding = [System.Text.UTF8Encoding]::new($false)
$psi.StandardErrorEncoding = [System.Text.UTF8Encoding]::new($false)

$proc = [System.Diagnostics.Process]::Start($psi)
$inBytes = [System.Text.UTF8Encoding]::new($false).GetBytes($inputText)
$proc.StandardInput.BaseStream.Write($inBytes, 0, $inBytes.Length)
$proc.StandardInput.BaseStream.Flush()
$proc.StandardInput.Close()
$stdout = $proc.StandardOutput.ReadToEnd()
$stderr = $proc.StandardError.ReadToEnd()
$proc.WaitForExit()

if ($proc.ExitCode -ne 0) {
    throw "peregrine-cli.exe mcp failed (exit $($proc.ExitCode)): $stderr"
}

$lines = $stdout -split "`r?`n" | Where-Object { $_.Trim().Length -gt 0 }
if ($lines.Count -lt 2) {
    throw "Expected 2 JSON-RPC replies from peregrine-cli.exe mcp, got $($lines.Count)."
}

$initResp = ($lines[0] | ConvertFrom-Json).result
$listResp = ($lines[1] | ConvertFrom-Json).result

$sortedTools = @($listResp.tools | Sort-Object -Property name)

$doc = [ordered]@{
    protocolVersion = $initResp.protocolVersion
    serverInfo      = $initResp.serverInfo
    instructions    = $initResp.instructions
    toolCount       = $sortedTools.Count
    tools           = $sortedTools
}

$sb = New-Object System.Text.StringBuilder 262144
Format-JsonValue $doc 0 $sb
[void]$sb.Append("`n")
$json = $sb.ToString()

$utf8NoBom = [System.Text.UTF8Encoding]::new($false)
if ($Check) {
    if (-not (Test-Path $Out)) {
        throw "Schema file missing: $Out"
    }
    $existing = ([IO.File]::ReadAllText($Out, $utf8NoBom)) -replace "`r`n", "`n"
    if ($existing -ne $json) {
        throw "Schema out of date: $Out (run tools/gen_mcp_schema.ps1 to regenerate)"
    }
    Write-Host "OK: $Out matches peregrine-cli ($($sortedTools.Count) tools)."
    exit 0
}

$parent = Split-Path -Parent $Out
if (-not (Test-Path $parent)) {
    [IO.Directory]::CreateDirectory($parent) | Out-Null
}
[IO.File]::WriteAllText($Out, $json, $utf8NoBom)
Write-Host "Wrote $Out ($($sortedTools.Count) tools)."
