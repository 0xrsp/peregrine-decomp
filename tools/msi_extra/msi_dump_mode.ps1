# Copy of tools/managed_fixtures_b/msi_dump.ps1 with -Mode (32 opens a patch package .msp).
# Dumps an MSI / MSM database as text through the Windows Installer automation API (read-only OpenDatabase), the
# ground truth for the MSI fixtures (msiinfo-style): summary information, every table with its columns and rows
# (binary columns as "<stream N bytes>"), and the _Streams list. Rows are sorted for a stable diff.
param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Out, [int]$Mode = 0)
$ErrorActionPreference = "Stop"

# COM late binding; arguments are unwrapped from PSObject (pipeline values), which COM rejects as a type mismatch.
function Unwrap([object[]]$a) { return , @($a | ForEach-Object { if ($_ -is [psobject]) { $_.psobject.BaseObject } else { $_ } }) }
function Call($obj, [string]$name, [object[]]$a = @()) { $obj.GetType().InvokeMember($name, "InvokeMethod", $null, $obj, (Unwrap $a)) }
function Get($obj, [string]$name, [object[]]$a = @()) { $obj.GetType().InvokeMember($name, "GetProperty", $null, $obj, (Unwrap $a)) }

$inst = New-Object -ComObject WindowsInstaller.Installer
$db = Call $inst "OpenDatabase" @($Path, $Mode)   # 0 = read-only, 32 = read-only patch package

function Query([string]$sql) {
    $view = Call $db "OpenView" @($sql)
    [void](Call $view "Execute")
    $names = Get $view "ColumnInfo" @(0)
    $types = Get $view "ColumnInfo" @(1)
    $n = Get $names "FieldCount"
    $cols = @(1..$n | ForEach-Object { Get $names "StringData" @($_) })
    $tys = @(1..$n | ForEach-Object { Get $types "StringData" @($_) })
    $rows = New-Object System.Collections.Generic.List[string]
    while ($true) {
        $rec = Call $view "Fetch"
        if ($null -eq $rec) { break }
        $f = @()
        for ($i = 1; $i -le $n; $i++) {
            if ($tys[$i - 1] -like "v*") { $f += "<stream $(Get $rec "DataSize" @([int]$i)) bytes>" }
            elseif (Get $rec "IsNull" @($i)) { $f += "" }
            else { $f += ((Get $rec "StringData" @($i)) -replace "`r`n|`n|`r", "\n" -replace "`t", "\t") }
        }
        $rows.Add($f -join "`t")
    }
    [void](Call $view "Close")
    return @{ cols = $cols; types = $tys; rows = @($rows | Sort-Object) }
}

$lines = New-Object System.Collections.Generic.List[string]
$lines.Add("# MSI database dump (Windows Installer API, read-only): $(Split-Path $Path -Leaf)")
$si = Get $db "SummaryInformation" @(0)
$pidNames = @{ 1 = "Codepage"; 2 = "Title"; 3 = "Subject"; 4 = "Author"; 5 = "Keywords"; 6 = "Comments"; 7 = "Template";
    8 = "LastSavedBy"; 9 = "RevisionNumber"; 11 = "LastPrinted"; 12 = "CreateTime"; 13 = "LastSaveTime"; 14 = "PageCount";
    15 = "WordCount"; 16 = "CharacterCount"; 18 = "AppName"; 19 = "Security" }
$lines.Add("[summary]`tpid`tname`tvalue")
foreach ($p in ($pidNames.Keys | Sort-Object)) {
    $v = Get $si "Property" @([int]$p)
    if ($null -ne $v -and "$v" -ne "") {
        if ($v -is [datetime]) { $v = $v.ToString("yyyy-MM-dd HH:mm:ss") }   # FILETIME, local time
        $lines.Add("$p`t$($pidNames[$p])`t$v")
    }
}
$tables = (Query "SELECT ``Name`` FROM ``_Tables``").rows
foreach ($t in $tables) {
    $q = Query "SELECT * FROM ``$t``"
    $lines.Add("[table $t]`t$($q.cols -join "`t")")
    $lines.Add("#types`t$($q.types -join "`t")")
    foreach ($r in $q.rows) { $lines.Add($r) }
}
$s = Query "SELECT ``Name``, ``Data`` FROM ``_Streams``"
$lines.Add("[streams]`tname`tsize")
foreach ($r in $s.rows) { $lines.Add($r) }
[IO.File]::WriteAllText($Out, (($lines -join "`n") + "`n"), (New-Object Text.UTF8Encoding $false))
[void][Runtime.InteropServices.Marshal]::ReleaseComObject($db)
