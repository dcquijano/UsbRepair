<#
.SYNOPSIS
    Publishes UsbRepair as a self-contained single-file win-x64 executable (PublishTrimmed=false),
    builds the Windows MSI installer via WiX SDK, and optionally code-signs both the .exe and .msi.
.EXAMPLE
    .\scripts\publish-and-sign.ps1
.EXAMPLE
    .\scripts\publish-and-sign.ps1 -CertThumbprint "ABCDEF1234..." -TimestampUrl "http://timestamp.digicert.com"
#>
[CmdletBinding()]
param(
    [string]$Configuration = 'Release',
    [string]$Runtime = 'win-x64',
    [string]$Version = '',
    [string]$OutputDir = '',
    [switch]$SkipInstaller,
    [string]$CertThumbprint = '',
    [string]$PfxPath = '',
    [string]$PfxPassword = '',
    [string]$TimestampUrl = 'http://timestamp.digicert.com'
)

$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\publish\win-x64'))
}
$projectPath = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\src\UsbRepair.App\UsbRepair.App.csproj'))
$installerPath = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\installer\UsbRepair.Installer\UsbRepair.Installer.wixproj'))
$versionArgs = @()
if (-not [string]::IsNullOrWhiteSpace($Version)) {
    $cleanVer = $Version.Trim().TrimStart('v')
    $versionArgs = @(
        "-p:Version=$cleanVer",
        "-p:AssemblyVersion=$cleanVer.0",
        "-p:FileVersion=$cleanVer.0"
    )
}

function Invoke-CodeSign([string]$filePath, [string]$signtoolPath) {
    $signArgs = @('sign', '/fd', 'SHA256', '/tr', $TimestampUrl, '/td', 'SHA256')
    if (-not [string]::IsNullOrWhiteSpace($CertThumbprint)) {
        $signArgs += @('/sha1', $CertThumbprint)
    }
    elseif (-not [string]::IsNullOrWhiteSpace($PfxPath)) {
        if (-not [string]::IsNullOrWhiteSpace($PfxPassword)) {
            $securePwd = ConvertTo-SecureString -String $PfxPassword -AsPlainText -Force
            $imported = Import-PfxCertificate -FilePath $PfxPath -CertStoreLocation 'Cert:\CurrentUser\My' -Password $securePwd
            try {
                $signArgs += @('/sha1', $imported.Thumbprint)
                Write-Host "Signing $filePath using temporary certificate store entry..."
                & $signtoolPath @signArgs $filePath
                if ($LASTEXITCODE -ne 0) {
                    throw "signtool failed for '$filePath' with exit code $LASTEXITCODE."
                }
            }
            finally {
                Remove-Item -Path "Cert:\CurrentUser\My\$($imported.Thumbprint)" -Force -ErrorAction SilentlyContinue
            }

            & $signtoolPath verify /pa /v $filePath
            if ($LASTEXITCODE -ne 0) {
                throw "Signature verification failed for '$filePath'."
            }
            return
        }

        $signArgs += @('/f', $PfxPath)
    }

    $signArgs += $filePath

    Write-Host "Signing $filePath..."
    & $signtoolPath @signArgs
    if ($LASTEXITCODE -ne 0) {
        throw "signtool failed for '$filePath' with exit code $LASTEXITCODE."
    }

    & $signtoolPath verify /pa /v $filePath
    if ($LASTEXITCODE -ne 0) {
        throw "Signature verification failed for '$filePath'."
    }
}

$shouldSign = (-not [string]::IsNullOrWhiteSpace($CertThumbprint)) -or (-not [string]::IsNullOrWhiteSpace($PfxPath))
$signtool = $null

if ($shouldSign) {
    $signtool = Get-Command signtool.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source
    if (-not $signtool) {
        $sdkRoot = "${env:ProgramFiles(x86)}\Windows Kits\10\bin"
        if (Test-Path $sdkRoot) {
            $signtool = Get-ChildItem $sdkRoot -Recurse -Filter signtool.exe -ErrorAction SilentlyContinue |
                Where-Object { $_.FullName -match '\\x64\\' } |
                Sort-Object FullName -Descending |
                Select-Object -First 1 -ExpandProperty FullName
        }
    }

    if (-not $signtool) {
        throw "signtool.exe not found. Install the Windows 10/11 SDK Signing Tools."
    }
}

Write-Host "Publishing $projectPath ($Configuration, $Runtime, single-file, self-contained, untrimmed)..."
dotnet publish $projectPath `
    -c $Configuration `
    -r $Runtime `
    --self-contained true `
    -p:PublishSingleFile=true `
    -p:PublishTrimmed=false `
    @versionArgs `
    -o $OutputDir

if ($LASTEXITCODE -ne 0) {
    throw "dotnet publish failed with exit code $LASTEXITCODE."
}

$exePath = Join-Path $OutputDir 'UsbRepair.exe'
if (-not (Test-Path $exePath)) {
    throw "Expected published binary not found at '$exePath'."
}

Write-Host "Published: $exePath ($([math]::Round((Get-Item $exePath).Length / 1MB, 2)) MB)"

# Sign the executable BEFORE embedding it inside the MSI so the installed binary is signed too!
if ($shouldSign) {
    Invoke-CodeSign -filePath $exePath -signtoolPath $signtool
}

if (-not $SkipInstaller) {
    Write-Host "Building MSI installer ($installerPath)..."
    dotnet build $installerPath `
        -c $Configuration `
        -p:SkipAppPublish=true `
        -p:PublishedAppDir="$OutputDir" `
        @versionArgs

    if ($LASTEXITCODE -ne 0) {
        throw "MSI installer build failed with exit code $LASTEXITCODE."
    }

    $msiBinDir = Join-Path $PSScriptRoot "..\installer\UsbRepair.Installer\bin"
    $expectedMsiFilter = if (-not [string]::IsNullOrWhiteSpace($Version)) {
        "UsbRepair-$($Version.Trim().TrimStart('v'))-win-x64.msi"
    } else {
        '*.msi'
    }

    $msiSource = Get-ChildItem $msiBinDir -Recurse -Filter $expectedMsiFilter -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First 1

    if (-not $msiSource) {
        throw "Expected .msi output was not found after WiX build."
    }

    $msiDest = Join-Path $OutputDir $msiSource.Name
    Copy-Item -Path $msiSource.FullName -Destination $msiDest -Force
    Write-Host "Installer: $msiDest ($([math]::Round((Get-Item $msiDest).Length / 1MB, 2)) MB)"

    if ($shouldSign) {
        Invoke-CodeSign -filePath $msiDest -signtoolPath $signtool
    }
}

# Generate SHA256SUMS.txt for release artifacts
$checksumTargets = @($exePath)
if (-not $SkipInstaller -and $msiDest -and (Test-Path $msiDest)) {
    $checksumTargets = @($msiDest, $exePath)
}

$sumsLines = foreach ($artifact in $checksumTargets) {
    $hash = (Get-FileHash -Path $artifact -Algorithm SHA256).Hash.ToLowerInvariant()
    "$hash  $(Split-Path -Leaf $artifact)"
}
$sumsPath = Join-Path $OutputDir 'SHA256SUMS.txt'
Set-Content -Path $sumsPath -Value $sumsLines -Encoding ASCII
Write-Host "Checksums: $sumsPath"

if (-not $shouldSign) {
    Write-Warning "Outputs are unsigned. Unsigned admin tools/installers trigger SmartScreen/AV warnings. Pass -CertThumbprint or -PfxPath to sign."
}
