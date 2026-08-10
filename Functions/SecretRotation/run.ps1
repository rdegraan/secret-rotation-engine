<#
.SYNOPSIS
    Event Grid–triggered secret rotation engine.

.DESCRIPTION
    Fired by a Key Vault 'Microsoft.KeyVault.SecretNearExpiry' event (~30 days before a
    secret expires). Reads the secret's tags to decide what to do:

      secretType=appRegistration + rotationMode=auto
          -> mint a new client secret on the app registration (Microsoft Graph), store it as
             a new Key Vault version with a fresh expiry, and copy the tags forward. The old
             app credential is left to expire naturally, giving runtime consumers ~30 days of
             overlap to pick up the new version.

      secretType=apiKey  OR  rotationMode=notify-only
          -> raise a notification to the owning team; we cannot mint third-party keys.

    Authentication to Azure and Graph is established in profile.ps1 via the managed identity.

.NOTES
    Trigger binding: eventGridEvent (see function.json).
    Author:          Roland de Graan
#>

param($eventGridEvent, $TriggerMetadata)

$ErrorActionPreference = 'Stop'

# --- Helpers --------------------------------------------------------------- #

function Send-RotationNotification {
    <#
        Notifies the owning team that a secret needs manual attention (an API key near expiry,
        or a rotation failure). Channel is intentionally implementation-agnostic —
        wire the chosen channel in the marked block below. Until then the structured message
        is emitted to Application Insights so nothing is lost.
    #>
    param(
        [Parameter(Mandatory)] [string]$Subject,
        [Parameter(Mandatory)] [string]$Message,
        [string]$OwnerTeam = 'unassigned'
    )

    Write-Warning "NOTIFY [$OwnerTeam] $Subject :: $Message"

    # --- Plug in the chosen channel here ----------------------------------- #
    # Example options: Teams webhook, email integration, incident system API, etc.
    # This POC intentionally logs notifications only.
}

# --- Parse the event ------------------------------------------------------- #

$vaultName  = $eventGridEvent.data.VaultName
$secretName = $eventGridEvent.data.ObjectName
$objectType = $eventGridEvent.data.ObjectType

if ($objectType -ne 'Secret') {
    Write-Host "Ignoring non-secret event for object type '$objectType'." -ForegroundColor Yellow
    return
}

Write-Host "Near-expiry event for secret '$secretName' in vault '$vaultName'." -ForegroundColor Cyan

# --- Read the secret's routing tags ---------------------------------------- #

$secret = Get-AzKeyVaultSecret -VaultName $vaultName -Name $secretName -ErrorAction Stop
$tags   = if ($secret.Tags) { $secret.Tags } else { @{} }

$secretType   = $tags['secretType']
$rotationMode = $tags['rotationMode']
$appObjectId  = $tags['appObjectId']
$ownerTeam    = if ($tags['ownerTeam']) { $tags['ownerTeam'] } else { 'unassigned' }

# Fail-safe: untagged secrets are not ours to touch.
if (-not $secretType) {
    Write-Host "Secret '$secretName' has no secretType tag — not onboarded, skipping." -ForegroundColor Yellow
    return
}

# --- Notify path (API keys, or anything explicitly notify-only) ------------ #

if ($secretType -eq 'apiKey' -or $rotationMode -eq 'notify-only') {
    Send-RotationNotification `
        -OwnerTeam $ownerTeam `
        -Subject "API key nearing expiry: $secretName" `
        -Message "Secret '$secretName' in vault '$vaultName' is within its near-expiry window and must be rotated manually. Re-run Onboard-SecretForRotation.ps1 with the new value once rotated."
    Write-Host "Raised manual-rotation notification for '$secretName'." -ForegroundColor Green
    return
}

# --- Auto-rotate path (app-registration secrets) --------------------------- #

if ($secretType -ne 'appRegistration') {
    Write-Host "Unknown secretType '$secretType' for '$secretName' — skipping." -ForegroundColor Yellow
    return
}

if (-not $appObjectId) {
    Send-RotationNotification -OwnerTeam $ownerTeam `
        -Subject "Cannot rotate $secretName" `
        -Message "secretType=appRegistration but the appObjectId tag is missing; cannot locate the app registration."
    Write-Warning "Secret '$secretName' missing appObjectId tag — cannot rotate."
    return
}

$validityMonths = if ($env:NEW_SECRET_VALIDITY_MONTHS) { [int]$env:NEW_SECRET_VALIDITY_MONTHS } else { 12 }
$newExpiry      = (Get-Date).ToUniversalTime().AddMonths($validityMonths)

try {
    $app = Get-MgApplication -ApplicationId $appObjectId -ErrorAction Stop
}
catch {
    Send-RotationNotification -OwnerTeam $ownerTeam `
        -Subject "Cannot rotate $secretName" `
        -Message "Failed to read app registration '$appObjectId': $_"
    throw
}

# Idempotency guard: Event Grid delivers at-least-once. If the app already has a credential
# valid well beyond the near-expiry window, a previous run already rotated — exit quietly.
$freshThreshold = (Get-Date).ToUniversalTime().AddMonths($validityMonths).AddDays(-15)
$alreadyRotated = $app.PasswordCredentials | Where-Object { $_.EndDateTime -gt $freshThreshold }
if ($alreadyRotated) {
    Write-Host "App '$($app.DisplayName)' already has a fresh credential — treating as duplicate delivery, skipping." -ForegroundColor Yellow
    return
}

# 1. Mint a new client secret on the app registration.
$passwordParams = @{
    ApplicationId      = $appObjectId
    PasswordCredential = @{
        DisplayName = "auto-rotated $(Get-Date -Format 'yyyy-MM-dd') for $secretName"
        EndDateTime = $newExpiry
    }
}
$newCredential = Add-MgApplicationPassword @passwordParams
Write-Host "Minted new secret (keyId $($newCredential.KeyId)) on '$($app.DisplayName)', expires $($newExpiry.ToString('yyyy-MM-dd'))." -ForegroundColor Cyan

# 2. Store it as a new Key Vault version — same vault, expiry aligned so SecretNearExpiry
#    re-arms, tags carried forward so the next rotation still routes correctly.
$secretValue = ConvertTo-SecureString -String $newCredential.SecretText -AsPlainText -Force
$setParams = @{
    VaultName   = $vaultName
    Name        = $secretName
    SecretValue = $secretValue
    Expires     = $newExpiry
    Tag         = $tags
    ErrorAction = 'Stop'
}
Set-AzKeyVaultSecret @setParams | Out-Null
Write-Host "Stored new version of '$secretName' in '$vaultName'." -ForegroundColor Green

# 3. Old credential is intentionally NOT removed here — it expires on its own, giving
#    consumers that read from Key Vault at runtime ~30 days to pick up the new version.
Write-Host "Rotation complete for '$secretName'. Old credential left to expire for overlap." -ForegroundColor Green
