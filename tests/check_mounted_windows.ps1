param([string]$Binary)
$ErrorActionPreference = "Stop"
$area = Join-Path $env:RUNNER_TEMP "shieldbot-volume"
$mount = Join-Path $area "mounted"
New-Item -ItemType Directory -Path $mount -Force | Out-Null
$image = Join-Path $area "scan.vhd"
@"
create vdisk file="$image" maximum=80 type=expandable
select vdisk file="$image"
attach vdisk
create partition primary
format fs=ntfs quick label=ShieldBotTest
assign mount="$mount"
"@ | Set-Content -Encoding Ascii "$area/create.txt"
diskpart /s "$area/create.txt"
try {
    if (!(Get-Item $mount).Attributes.HasFlag([IO.FileAttributes]::ReparsePoint)) { throw "Missing volume mount" }
    [IO.File]::WriteAllText("$mount/fixture.txt", "ShieldBot mounted volume fixture")
    python tests/check_mounted_windows.py $Binary "$mount/fixture.txt"
    if ($LASTEXITCODE) { throw "Mounted volume verification failed" }
} finally {
    @"
select vdisk file="$image"
detach vdisk
"@ | Set-Content -Encoding Ascii "$area/detach.txt"
    diskpart /s "$area/detach.txt"
}
