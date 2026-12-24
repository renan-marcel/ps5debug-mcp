$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

$SdkRef = (Get-Content "docker/sdk.ref" -Raw).Trim()
New-Item -ItemType Directory -Force -Path ".cache", "out" | Out-Null

$LocalSdk = "C:\Dev\PS5_PayloadSDK"
if (Test-Path "$LocalSdk\.git") {
    Write-Host "Archiving local PS5_PayloadSDK at $SdkRef..."
    git -C $LocalSdk archive --format=tar -o "$Root\.cache\sdk.tar" $SdkRef
} else {
    Write-Host "Cloning PS5_PayloadSDK at $SdkRef..."
    $Tmp = Join-Path $env:TEMP "ps5-sdk-tmp"
    if (Test-Path $Tmp) { Remove-Item -Recurse -Force $Tmp }
    git init -q $Tmp
    git -C $Tmp fetch -q --depth 1 https://github.com/renan-marcel/PS5_PayloadSDK.git $SdkRef
    git -C $Tmp archive --format=tar -o "$Root\.cache\sdk.tar" $SdkRef
    Remove-Item -Recurse -Force $Tmp
}

Write-Host "Building and testing ps5debugd.elf inside Docker..."
docker build --progress=plain --target out --output type=local,dest=out -f docker/Dockerfile .
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$elf = Get-Item "out\ps5debugd.elf"
Write-Host ("Built {0} ({1:N0} bytes)" -f $elf.FullName, $elf.Length)
