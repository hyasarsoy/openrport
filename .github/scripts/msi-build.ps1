param (
    [int]$major = -1,
    [int]$minor = -1,
    [int]$patch = -1,
    [switch]$SignMsi = $false,
    [string]$msiFileName = "rport-client.msi"
)
if ($major -lt 0 -or $minor -lt 0 -or $patch -lt 0) {
    if ($env:GITHUB_REF_TYPE -eq 'tag') {
        # Without an explicit version the tag name decides.
        $versionParts = $env:GITHUB_REF_NAME -replace '^[^\d]+','' -split '\.'
        if ($versionParts.Length -ne 3 -or -not ($versionParts[0] -as [int] -is [int]) -or -not ($versionParts[1] -as [int] -is [int]) -or -not ($versionParts[2] -as [int] -is [int])) {
            throw "Version information could not be parsed from GITHUB_REF_NAME: $env:GITHUB_REF_NAME"
        }
        $major = [int]$versionParts[0]
        $minor = [int]$versionParts[1]
        $patch = [int]$versionParts[2]
    } else {
        # Test builds from a branch or a pull request have no version of their own.
        $major = 0; $minor = 0; $patch = 1
    }
}

Write-Output "Making $msiFileName ver $major.$minor.$patch"
Write-Output "--------------------------------------"
$ErrorActionPreference = 'Stop'
Get-ChildItem env:
$PSVersionTable

Write-Output "[*] Installing goversioninfo"
go install github.com/josephspurrier/goversioninfo/cmd/goversioninfo@latest
$ENV:PATH="$ENV:PATH;$($env:home)\go\bin"
# See ./cmd/rpport/versioninfo.json.md

Write-Output "[*] Installing WIX"
choco install wixtoolset

Write-Output "[*] Versioning the build"
# Read the template
$versionInfo = (Get-Content -Raw opt/resource/versioninfo.json | ConvertFrom-Json)
# Set values
$versionInfo.FixedFileInfo.FileVersion.Major = $major
$versionInfo.FixedFileInfo.FileVersion.Minor = $minor
$versionInfo.FixedFileInfo.FileVersion.Patch = $patch
$versionInfo.FixedFileInfo.ProductVersion.Major = $major
$versionInfo.FixedFileInfo.ProductVersion.Minor = $minor
$versionInfo.FixedFileInfo.ProductVersion.Patch = $patch
$versionInfo.StringFileInfo.FileVersion = "$major.$minor.$patch"
$versionInfo.StringFileInfo.ProductVersion = "$major.$minor.$patch"
Write-Output $versionInfo|convertTo-Json
# Write the file used for the build process
$versionInfo|ConvertTo-Json|Out-File -Path cmd/rport/versioninfo.json
# Convert the versioninfo.json to resource.syso
Set-Location ./cmd/rport
goversioninfo.exe
Set-Location ../../

Write-Output "[*] Building rport.exe for windows"
go build -ldflags "-s -w -X github.com/openrport/openrport/share.BuildVersion=$major.$minor.$patch" -o rport.exe ./cmd/rport
Get-ChildItem -File *.exe
.\rport.exe --version

# The runner image sets WIX to the installed toolset, whatever its version is.
$wixBin = if ($env:WIX) { Join-Path $env:WIX 'bin' } else { 'C:\Program Files (x86)\WiX Toolset v3.14\bin' }
if (-not (Test-Path (Join-Path $wixBin 'candle.exe'))) {
    throw "WiX toolset not found in $wixBin"
}

Write-Output "[*] Creating wixobj's"
& (Join-Path $wixBin 'candle.exe') -dPlatform=x64 -ext WixUtilExtension opt/resource/*.wxs
Start-Sleep 2

Write-Output "[*] Creating MSI"
& (Join-Path $wixBin 'light.exe') `
  -loc opt/resource/Product_en-us.wxl `
  -ext WixUtilExtension -ext WixUIExtension -sval `
  -out $msiFileName LicenseAgreementDlg_HK.wixobj WixUI_HK.wixobj Product.wixobj

if ($SignMsi)
{
    Write-Output "Signing the MSI..."
    Write-Output "------------------"

    Start-Sleep 2
    Get-ChildItem -File *.msi

    Write-Output "[*] Decode the base64 encoded pfx from the env variable and store it into a file"
    if (!$env:CS_PFX)
    {
        Write-Error "CS_PFX env is null or empty, signing cannot continue"
    }
    $binary = [Convert]::FromBase64String($env:CS_PFX)
    # "-Encoding Byte" is replaced by "-AsByteStream" 
    Set-Content -Path cs.pfx -Value $binary -AsByteStream
    Get-ChildItem -File *.pfx

    Write-Output "[*] Validate the certificate has been decoded correctly"
    $PfxData=Get-PfxData -FilePath ".\cs.pfx"
    $SigningCert=$PfxData.EndEntityCertificates[0]
    Write-Output "    $SigningCert"

    Write-Output "[*] Signing the generated MSI"
    & 'C:\Program Files (x86)\Windows Kits\10\bin\10.0.22621.0\x86\signtool.exe' sign /f cs.pfx /tr http://timestamp.digicert.com /td SHA256 /fd SHA256 /a $msiFileName

    Write-Output "[*] Check signature of the generated MSI"
    & 'C:\Program Files (x86)\Windows Kits\10\bin\10.0.22621.0\x86\signtool.exe' verify /v /pa $msiFileName

    Start-Sleep 2

    Write-Output "[*] Displaying MSI summary"
    Install-Module MSI -Force
    Get-MSISummaryInfo $msiFileName
    Get-AuthenticodeSignature $msiFileName|Format-List
}