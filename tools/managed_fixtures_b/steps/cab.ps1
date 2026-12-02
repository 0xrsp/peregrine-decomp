# Standalone cabinets via makecab (MS-CAB: MSZIP, LZX 15..21, Quantum, stored, several folders in one cabinet).
# Dot-sourced by tools/gen_managed_fixtures_b.ps1.

function New-PgTextFile([string]$Path, [int]$Lines) {
    $words = @("alpha", "bravo", "charlie", "delta", "echo")
    $sb = New-Object Text.StringBuilder
    for ($i = 0; $i -lt $Lines; $i++) {
        [void]$sb.AppendFormat("{0:D6} peregrine cab fixture line, value {1}, word {2}`n", $i, (($i * 2654435761L) % 1000003), $words[$i % 5])
    }
    [IO.File]::WriteAllText($Path, $sb.ToString(), (New-Object Text.UTF8Encoding $false))
}

# Deterministic incompressible bytes (LCG): exercises LZX uncompressed blocks and MSZIP stored blocks.
function New-PgNoiseFile([string]$Path, [int]$Bytes) {
    $b = New-Object byte[] $Bytes
    [uint64]$s = 2654435769
    for ($i = 0; $i -lt $Bytes; $i++) {
        $s = ($s * 1664525 + 1013904223) % 4294967296
        $b[$i] = [byte](($s -shr 24) -band 0xFF)
    }
    [IO.File]::WriteAllBytes($Path, $b)
}

function Gen-Cab {
    $k = "cab"; $w = Reset-Kind $k
    $bin = Get-NativeBins
    $in = Join-Path $w "in"
    New-Item -ItemType Directory -Force $in | Out-Null
    New-PgTextFile (Join-Path $in "text.txt") 2600        # ~150 KB: several 32 KB CFDATA blocks
    New-PgNoiseFile (Join-Path $in "noise.bin") 40000     # incompressible
    Copy-Item (Join-Path $bin "payload64.exe") (Join-Path $in "app.exe")
    Copy-Item (Join-Path $Files "readme.txt") (Join-Path $in "readme.txt")
    $members = @(@("text.txt", "docs\text.txt"), @("noise.bin", "data\noise.bin"), @("app.exe", "app.exe"), @("readme.txt", "readme.txt"))
    $variants = @(
        @{ name = "cab_mszip"; folders = @(, @("MSZIP", "")) },
        @{ name = "cab_lzx15"; folders = @(, @("LZX", "15")) },
        @{ name = "cab_lzx21"; folders = @(, @("LZX", "21")) },
        @{ name = "cab_quantum"; folders = @(, @("QUANTUM", "")) },
        @{ name = "cab_stored"; folders = @(, @("NONE", "")) },
        @{ name = "cab_folders"; folders = @(@("MSZIP", ""), @("LZX", "18"), @("NONE", "")) })
    $osv = [Environment]::OSVersion.Version
    foreach ($v in $variants) {
        $n = $v.name
        if ($v.folders[0][0] -eq "QUANTUM") {
            # Current makecab rejects it ("Invalid Compression Type: QUANTUM"); the plan only flags Quantum anyway.
            $probe = Join-Path $w "quantum_probe.ddf"
            Write-Text $probe @(".Set CabinetNameTemplate=q.cab", ".Set DiskDirectoryTemplate=$w", ".Set CompressionType=QUANTUM", "`"$(Join-Path $in 'readme.txt')`"")
            if ((Run makecab.exe @("/F", $probe) -Cwd $w -AllowFail) -ne 0) { Add-Gap $k $n "makecab" "this makecab rejects CompressionType=QUANTUM (no Quantum encoder in current Windows)"; continue }
        }
        try {
            $ddf = @(".OPTION EXPLICIT", ".Set CabinetNameTemplate=$n.cab", ".Set DiskDirectoryTemplate=$w",
                     ".Set Cabinet=on", ".Set MaxDiskSize=0", ".Set UniqueFiles=on",
                     ".Set InfFileName=$(Join-Path $w "$n.inf")", ".Set RptFileName=$(Join-Path $w "$n.rpt")",
                     ".Set SourceDir=$in")
            $desc = @()
            $nf = $v.folders.Count
            for ($f = 0; $f -lt $nf; $f++) {
                $c = $v.folders[$f]
                if ($f -gt 0) { $ddf += ".New Folder" }
                if ($c[0] -eq "NONE") { $ddf += ".Set Compress=off" } else { $ddf += @(".Set Compress=on", ".Set CompressionType=$($c[0])") }
                if ($c[1]) { $ddf += ".Set CompressionMemory=$($c[1])" }
                $desc += "$($c[0])$(if ($c[1]) { ':' + $c[1] })"
                for ($m = 0; $m -lt $members.Count; $m++) {
                    # One folder: every member; several folders: members dealt round-robin.
                    if ($nf -eq 1 -or ($m % $nf) -eq $f) { $ddf += "`"$($members[$m][0])`" `"$($members[$m][1])`"" }
                }
            }
            $ddfPath = Join-Path $w "$n.ddf"
            Write-Text $ddfPath $ddf
            Run makecab.exe @("/F", $ddfPath) -Cwd $w | Out-Null
            $cab = Join-Path $w "$n.cab"
            Copy-Sanitized $ddfPath (Join-Path $Fix "$k\$n.ddf")
            Write-CabListing $cab (Join-Path $Fix "$k\$n.cab.txt")
            Publish $k $cab "$n.cab" "makecab (Windows $($osv.Major).$($osv.Minor).$($osv.Build))" "$n.ddf, $n.cab.txt" "folders: $($desc -join ', ')"
        } catch { Add-Gap $k $n "makecab" "$_" }
    }
}
