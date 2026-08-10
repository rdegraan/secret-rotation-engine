# Runs once per worker on cold start. Authenticate to Azure and Microsoft Graph with the
# Function's system-assigned managed identity so run.ps1 never handles a credential.

$ErrorActionPreference = 'Stop'

if ($env:MSI_SECRET) {
    Disable-AzContextAutosave -Scope Process | Out-Null
    Connect-AzAccount -Identity | Out-Null
    Connect-MgGraph -Identity -NoWelcome | Out-Null
}
