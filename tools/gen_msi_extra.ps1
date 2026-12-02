# Extra Windows Installer fixtures for the MSI reader (docs/MANAGED.md 3.11, tests/test_msi_extra.cpp): a transform
# (.mst) generated with the in-box Windows Installer automation API from two copies of msi_lzx.msi (one edited), and
# optionally a patch (.msp) built with WiX 5 from two versions of a tiny product (run through tools/toolchains.ps1).
# Nothing is installed. Output: tests/fixtures/managed/msi_mg/ (small, committed) + *.truth.txt.
#   powershell -NoProfile -ExecutionPolicy Bypass -File tools\gen_msi_extra.ps1 [-Work <scratch dir>]
param([string]$Work = (Join-Path $env:TEMP "pg_msi_extra"))
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Out = Join-Path $Root "tests\fixtures\managed\msi_mg"
New-Item -ItemType Directory -Force $Out, $Work | Out-Null

function Unwrap([object[]]$a) { return , @($a | ForEach-Object { if ($_ -is [psobject]) { $_.psobject.BaseObject } else { $_ } }) }
function Call($obj, [string]$name, [object[]]$a = @()) { $obj.GetType().InvokeMember($name, "InvokeMethod", $null, $obj, (Unwrap $a)) }
function Get($obj, [string]$name, [object[]]$a = @()) { $obj.GetType().InvokeMember($name, "GetProperty", $null, $obj, (Unwrap $a)) }
function Exec($db, [string]$sql) { $v = Call $db "OpenView" @($sql); [void](Call $v "Execute"); [void](Call $v "Close") }

# ---- transform ----
$base = Join-Path $Root "tests\fixtures\managed\msi\msi_lzx.msi"
$a = Join-Path $Work "base.msi"; $b = Join-Path $Work "changed.msi"
Copy-Item $base $a -Force; Copy-Item $base $b -Force
$inst = New-Object -ComObject WindowsInstaller.Installer
$db = Call $inst "OpenDatabase" @($b, 1)          # msiOpenDatabaseModeTransact
Exec $db "UPDATE ``Property`` SET ``Value`` = 'Peregrine MSI fixture (transformed)' WHERE ``Property`` = 'ProductName'"
Exec $db "INSERT INTO ``Property`` (``Property``, ``Value``) VALUES ('PG_TRANSFORM_MARKER', 'PG_MST_MARKER_5d2a')"
Exec $db "DELETE FROM ``Property`` WHERE ``Property`` = 'ARPCOMMENTS'"
Exec $db "UPDATE ``CustomAction`` SET ``Target`` = '--changed-by-transform' WHERE ``Action`` = 'CaBinaryExe'"
[void](Call $db "Commit")
$ref = Call $inst "OpenDatabase" @($a, 0)
$mst = Join-Path $Out "msi_lzx_change.mst"
[void](Call $db "GenerateTransform" @($ref, $mst))
[void](Call $db "CreateTransformSummaryInfo" @($ref, $mst, 0, 0))
[void][Runtime.InteropServices.Marshal]::ReleaseComObject($db)
[void][Runtime.InteropServices.Marshal]::ReleaseComObject($ref)
$truth = @("# msi_lzx_change.mst: transform of msi_lzx.msi (Windows Installer GenerateTransform)",
    "changed`tProperty`tProductName`tPeregrine MSI fixture (transformed)",
    "inserted`tProperty`tPG_TRANSFORM_MARKER`tPG_MST_MARKER_5d2a",
    "deleted`tProperty`tARPCOMMENTS",
    "changed`tCustomAction`tCaBinaryExe`tTarget=--changed-by-transform")
[IO.File]::WriteAllText((Join-Path $Out "msi_lzx_change.mst.truth.txt"), (($truth -join "`n") + "`n"), (New-Object Text.UTF8Encoding $false))
Write-Host "wrote $mst ($((Get-Item $mst).Length) bytes)"

# ---- patch (WiX 5 from the main checkout's toolchains) ----
$tc = "K:\source\peregrine-decomp\tools\toolchains.ps1"
$src = Join-Path $PSScriptRoot "msi_extra"
[IO.File]::WriteAllText((Join-Path $Work "a1.txt"), "version one`r`n")
[IO.File]::WriteAllText((Join-Path $Work "a2.txt"), "version two, patched PG_MSP_PAYLOAD_MARKER_41c7`r`n")
foreach ($v in @(@{ n = "v1"; ver = "1.0.0.0"; f = "a1.txt" }, @{ n = "v2"; ver = "1.0.1.0"; f = "a2.txt" })) {
    & powershell -NoProfile -ExecutionPolicy Bypass -File $tc wix build (Join-Path $src "PatchProduct.wxs") -arch x64 `
        -d "Ver=$($v.ver)" -d "Src=$(Join-Path $Work $v.f)" -o (Join-Path $Work "$($v.n)\product.msi")
    if ($LASTEXITCODE) { throw "wix build $($v.n) failed" }
}
$msp = Join-Path $Out "pg_patch.msp"
& powershell -NoProfile -ExecutionPolicy Bypass -File $tc wix build (Join-Path $src "Patch.wxs") `
    -d "V1=$(Join-Path $Work 'v1\product.wixpdb')" -d "V2=$(Join-Path $Work 'v2\product.wixpdb')" -o $msp
if ($LASTEXITCODE) { throw "wix build patch failed" }
Remove-Item -ErrorAction SilentlyContinue (Join-Path $Out "pg_patch.wixpdb")
Copy-Item (Join-Path $src "Patch.wxs") (Join-Path $Out "Patch.wxs") -Force
Copy-Item (Join-Path $src "PatchProduct.wxs") (Join-Path $Out "PatchProduct.wxs") -Force
# Truth: the patch's own tables and streams through the Windows Installer API (patch package = 32 + read-only).
& powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $src "msi_dump_mode.ps1") -Path $msp -Mode 32 `
    -Out (Join-Path $Out "pg_patch.tables.txt")
if ($LASTEXITCODE) { throw "patch dump failed" }
Write-Host "wrote $msp ($((Get-Item $msp).Length) bytes)"

# ---- IExpress package (in-box iexpress.exe: wextract stub + RCDATA "CABINET") ----
$ie = Join-Path $Work "iexpress"
New-Item -ItemType Directory -Force $ie | Out-Null
[IO.File]::WriteAllText((Join-Path $ie "readme.txt"), "PG_IEXPRESS_MARKER_77b0`r`n")
[IO.File]::WriteAllText((Join-Path $ie "setup.cmd"), "@echo off`r`ntype readme.txt`r`n")
$iexe = Join-Path $Out "pg_iexpress.exe"
$sed = @"
[Version]
Class=IEXPRESS
SEDVersion=3
[Options]
PackagePurpose=InstallApp
ShowInstallProgramWindow=0
HideExtractAnimation=1
UseLongFileName=1
InsideCompressed=0
CAB_FixedSize=0
CAB_ResvCodeSigning=0
RebootMode=N
InstallPrompt=%InstallPrompt%
DisplayLicense=%DisplayLicense%
FinishMessage=%FinishMessage%
TargetName=%TargetName%
FriendlyName=%FriendlyName%
AppLaunched=%AppLaunched%
PostInstallCmd=%PostInstallCmd%
AdminQuietInstCmd=%AdminQuietInstCmd%
UserQuietInstCmd=%UserQuietInstCmd%
SourceFiles=SourceFiles
[Strings]
InstallPrompt=
DisplayLicense=
FinishMessage=
TargetName=$iexe
FriendlyName=Peregrine IExpress fixture
AppLaunched=cmd /c setup.cmd
PostInstallCmd=<None>
AdminQuietInstCmd=
UserQuietInstCmd=
FILE0="readme.txt"
FILE1="setup.cmd"
[SourceFiles]
SourceFiles0=$ie\
[SourceFiles0]
%FILE0%=
%FILE1%=
"@
$sedPath = Join-Path $ie "pg.sed"
[IO.File]::WriteAllText($sedPath, $sed)
$p = Start-Process -FilePath "$env:WINDIR\System32\iexpress.exe" -ArgumentList @("/N", "/Q", $sedPath) -Wait -PassThru -WindowStyle Hidden
if (!(Test-Path $iexe)) { throw "iexpress failed ($($p.ExitCode))" }
Write-Host "wrote $iexe ($((Get-Item $iexe).Length) bytes)"
