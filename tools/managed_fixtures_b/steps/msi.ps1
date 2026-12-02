# MSI / merge module via WiX 5 (docs/MANAGED.md 3.11). Dot-sourced by tools/gen_managed_fixtures_b.ps1.

function Gen-Msi {
    $k = "msi"; $w = Reset-Kind $k
    $bin = Get-NativeBins
    $wx = Join-Path $Src "wix"
    foreach ($f in "Product.wxs", "Module.wxs", "ca.vbs", "ca.js", "inline.vbs", "inline.js") { Add-Truth $k (Join-Path $wx $f) | Out-Null }
    $dump = Join-Path $Src "msi_dump.ps1"
    $tool = "WiX $(Get-ToolVersion @() @('wix', '--version'))"
    $msm = Join-Path $w "PgModule.msm"
    $big = Join-Path $w "manual.txt"
    New-PgTextFile $big 2600
    try {
        Tc @() @("wix", "build", (Join-Path $wx "Module.wxs"), "-arch", "x64", "-d", "CaDll64=$(Join-Path $bin 'cadll64.dll')", "-o", $msm) | Out-Null
        Run powershell.exe @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $dump, "-Path", $msm, "-Out", (Join-Path $Fix "$k\PgModule.tables.txt")) | Out-Null
        Publish $k $msm "PgModule.msm" $tool "Module.wxs, PgModule.tables.txt" "merge module (also merged into every msi_*.msi)"
    } catch { Add-Gap $k "PgModule.msm" $tool "$_"; return }
    # WiX CompressionLevel: mszip = MSZIP, high = LZX (21-bit window), none = stored.
    $variants = @(
        @{ name = "msi_mszip"; embed = "yes"; level = "mszip" },
        @{ name = "msi_lzx"; embed = "yes"; level = "high" },
        @{ name = "msi_stored"; embed = "yes"; level = "none" },
        @{ name = "msi_external"; embed = "no"; level = "mszip" })
    foreach ($v in $variants) {
        $n = $v.name
        try {
            $od = Join-Path $w $n; $cc = Join-Path $w "$n.cabs"
            $msi = Join-Path $od "$n.msi"
            $a = @("wix", "build", (Join-Path $wx "Product.wxs"), "-arch", "x64", "-sw1163",
                   "-d", "CaDll64=$(Join-Path $bin 'cadll64.dll')", "-d", "Payload64=$(Join-Path $bin 'payload64.exe')",
                   "-d", "FilesDir=$Files", "-d", "ScriptDir=$wx", "-d", "MergeModule=$msm", "-d", "BigText=$big",
                   "-d", "EmbedCab=$($v.embed)", "-d", "Level=$($v.level)", "-cc", $cc, "-o", $msi)
            Tc @() $a | Out-Null
            Run powershell.exe @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $dump, "-Path", $msi, "-Out", (Join-Path $Fix "$k\$n.tables.txt")) | Out-Null
            $cab = if ($v.embed -eq "yes") { @(Get-ChildItem -File $cc -Filter *.cab)[0].FullName } else { Join-Path $od "cab1.cab" }
            Write-CabListing $cab (Join-Path $Fix "$k\$n.cab.txt")
            $truth = "Product.wxs, $n.tables.txt, $n.cab.txt"
            if ($v.embed -eq "yes") {
                # The embedded cabinet is not published separately (same bytes as the stream; cab/ has standalone ones).
                Publish $k $msi "$n.msi" $tool $truth "embedded stream cab1.cab, WiX CompressionLevel=$($v.level)"
            } else {
                Publish $k $msi "$n/$n.msi" $tool $truth "external cabinet $n/cab1.cab (Media table)"
                Publish $k (Join-Path $od "cab1.cab") "$n/cab1.cab" $tool "$n.cab.txt" "external cabinet of $n.msi"
            }
        } catch { Add-Gap $k $n $tool "$_" }
    }
}

# 'expand -D' member order (in-box Windows tool) plus size / sha256 of what 'expand -F:*' extracts.
function Write-CabListing([string]$Cab, [string]$Out) {
    $x = Join-Path $Work ("cabx_" + [IO.Path]::GetFileNameWithoutExtension($Cab) + "_" + (Get-Random))
    New-Item -ItemType Directory -Force $x | Out-Null
    $lst = Join-Path $Work ("cabx_list_" + (Get-Random) + ".txt")
    Run expand.exe @("-D", $Cab) -OutFile $lst | Out-Null
    $names = @(Get-Content $lst | Where-Object { $_ -match "\.cab: (.+)$" } | ForEach-Object { $Matches[1] })
    Run expand.exe @("-F:*", $Cab, $x) | Out-Null
    # 'expand -D' prints leaf names only while '-F:*' recreates the stored folders: match extracted files by leaf.
    $files = New-Object System.Collections.ArrayList
    foreach ($f in (Get-ChildItem -Recurse -File -LiteralPath $x)) { [void]$files.Add($f) }
    $l = @("# cabinet members in 'expand -D' order; stored path (as 'expand -F:*' recreates it), size, sha256",
           "# member_count`t$($names.Count)", "[cab]`tname`tsize`tsha256")
    foreach ($nm in $names) {
        $hit = $null
        foreach ($f in $files) { if ($f.Name -eq $nm) { $hit = $f; break } }
        if ($hit) {
            [void]$files.Remove($hit)
            $rel = $hit.FullName.Substring($x.Length).TrimStart("\")
            $l += "$rel`t$($hit.Length)`t$(Get-Sha256 $hit.FullName)"
        } else { $l += "$nm`t-`t-" }
    }
    Write-Text $Out $l
}
