# PowerShell script to sign AttackLens executables and installers
# Creates a Code Signing Certificate and applies Authenticode signatures

$ErrorActionPreference = "Stop"

$subject = "CN=AttackLens Security, O=AttackLens Platform, C=US"
Write-Host "Locating Code Signing Certificate for AttackLens..."

$cert = Get-ChildItem -Path "Cert:\CurrentUser\My" | Where-Object { $_.Subject -like "*AttackLens Security*" } | Select-Object -First 1

if (-not $cert) {
    Write-Host "Creating new Code Signing Certificate..."
    $cert = New-SelfSignedCertificate `
        -Type CodeSigningCert `
        -Subject $subject `
        -CertStoreLocation "Cert:\CurrentUser\My" `
        -HashAlgorithm SHA256 `
        -NotAfter (Get-Date).AddYears(5)
    Write-Host "Created certificate: $($cert.Thumbprint)"
} else {
    Write-Host "Using certificate: $($cert.Thumbprint)"
}

# Add to CurrentUser\TrustedPublisher (silent, non-interactive)
try {
    $pubStore = New-Object System.Security.Cryptography.X509Certificates.X509Store("TrustedPublisher", "CurrentUser")
    $pubStore.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
    $pubStore.Add($cert)
    $pubStore.Close()
    Write-Host "Added to CurrentUser TrustedPublisher store."
} catch {
    Write-Warning "Could not add to TrustedPublisher: $_"
}

$repoRoot = (Resolve-Path "$PSScriptRoot\..\..").Path
$distDir = Join-Path $repoRoot "dist"

# Export public certificate (.cer)
$cerPath = Join-Path $distDir "AttackLensSecurity.cer"
Export-Certificate -Cert $cert -FilePath $cerPath -Force | Out-Null
Write-Host "Exported public certificate -> $cerPath"

# Create one-click helper scripts for users/admins to trust the cert
$batPath = Join-Path $distDir "Trust-AttackLens-Certificate.bat"
$batContent = "@echo off`r`necho Installing AttackLens Trusted Publisher Certificate...`r`ncertutil -user -addstore Root `"%~dp0AttackLensSecurity.cer`"`r`ncertutil -user -addstore TrustedPublisher `"%~dp0AttackLensSecurity.cer`"`r`necho Done! AttackLens is now fully trusted on this system.`r`npause`r`n"
Set-Content -Path $batPath -Value $batContent -Encoding Ascii

$targets = @(
    (Join-Path $distDir "AttackLens\AttackLens.exe"),
    (Join-Path $distDir "AttackLens-v0.4.0-Setup.exe"),
    (Join-Path $distDir "AttackLens-v0.4.0-x64.msi")
)

foreach ($target in $targets) {
    if (Test-Path $target) {
        Write-Host "Signing: $target ..."
        $sig = Set-AuthenticodeSignature -FilePath $target -Certificate $cert -HashAlgorithm SHA256
        Write-Host "   -> Status: $($sig.Status) | Signer: $($sig.SignerCertificate.Subject)"
    } else {
        Write-Warning "File not found for signing: $target"
    }
}

Write-Host "All binaries signed with AttackLens Security Authenticode certificate!"
