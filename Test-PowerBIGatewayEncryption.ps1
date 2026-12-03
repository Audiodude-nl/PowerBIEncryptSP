#
#  Offline test for PowerBIGatewayEncryption.ps1 and create_update_Datasource_using_SP_noDLL.ps1
#  Needs NO gateway, NO PowerBI account, NO Azure: it generates its own RSA key pair
#  (playing the role of the gateway), mocks all PowerBI / Azure cmdlets, and decrypts
#  what would have been sent to the API.
#
#  Run with PowerShell 7:   pwsh -NoProfile -File ./Test-PowerBIGatewayEncryption.ps1
#
#  If PowerBIEncryptSP.dll is next to this file, it also checks that the DLL output is
#  decrypted by the same decryptor (i.e. both produce the same format).
#

$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
. (Join-Path $here 'PowerBIGatewayEncryption.ps1')

$script:failures = 0
function Check([bool]$condition, [string]$name) {
    if ($condition) { Write-Host "  PASS  $name" -ForegroundColor Green }
    else            { Write-Host "  FAIL  $name" -ForegroundColor Red; $script:failures++ }
}

#
# Decryptor = what the gateway does with the "credentials" string (written from the C# Decrypt code)
#
function Unprotect-PbiGatewayCredential([string]$Blob, [System.Security.Cryptography.RSA]$PrivateKey) {
    $keyBytes = $PrivateKey.KeySize / 8
    if ($keyBytes -eq 128) {
        $raw = [Convert]::FromBase64String($Blob)
        $ms = New-Object System.IO.MemoryStream
        for ($i = 0; $i -lt $raw.Length; $i += 128) {
            $seg = New-Object byte[] 128
            [Array]::Copy($raw, $i, $seg, 0, 128)
            $dec = $PrivateKey.Decrypt($seg, [System.Security.Cryptography.RSAEncryptionPadding]::OaepSHA1)
            $ms.Write($dec, 0, $dec.Length)
        }
        return [Text.Encoding]::UTF8.GetString($ms.ToArray())
    }

    $split   = 4 * [Math]::Ceiling($keyBytes / 3)                  # base64 length of the RSA block
    $encKeys = [Convert]::FromBase64String($Blob.Substring(0, $split))
    $payload = [Convert]::FromBase64String($Blob.Substring($split))

    $keys = $PrivateKey.Decrypt($encKeys, [System.Security.Cryptography.RSAEncryptionPadding]::OaepSHA256)
    if ($keys.Length -ne 98 -or $keys[0] -ne 0 -or $keys[1] -ne 1) { throw "Bad key blob layout" }
    $keyEnc = $keys[2..33]; $keyMac = $keys[34..97]

    if ($payload[0] -ne 0 -or $payload[1] -ne 0) { throw "Bad algorithm header" }
    $tag = $payload[2..33]; $iv = [byte[]]$payload[34..49]; $ct = [byte[]]$payload[50..($payload.Length - 1)]

    $hmac = New-Object System.Security.Cryptography.HMACSHA256 (, [byte[]]$keyMac)
    $expected = $hmac.ComputeHash((Join-Bytes ([byte[]](0, 0)) $iv $ct))
    if ([Convert]::ToBase64String($expected) -ne [Convert]::ToBase64String([byte[]]$tag)) { throw "HMAC mismatch" }

    $aes = [System.Security.Cryptography.Aes]::Create()
    $aes.Key = [byte[]]$keyEnc; $aes.IV = $iv
    $aes.Mode = 'CBC'; $aes.Padding = 'PKCS7'
    $plain = $aes.CreateDecryptor().TransformFinalBlock($ct, 0, $ct.Length)
    return [Text.Encoding]::UTF8.GetString($plain)
}

function New-FakeGateway([int]$Bits) {
    $rsa = [System.Security.Cryptography.RSA]::Create($Bits)
    $p = $rsa.ExportParameters($false)
    [pscustomobject]@{
        Rsa      = $rsa
        Exponent = [Convert]::ToBase64String($p.Exponent)
        Modulus  = [Convert]::ToBase64String($p.Modulus)
    }
}

$tenant = '11111111-2222-3333-4444-555555555555'
$client = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'
$secret = 'S3cr3t~"quotes"\backslash&<>' + ('x' * 150)

function Test-CredentialJson([string]$json, [string]$label) {
    $obj = $json | ConvertFrom-Json
    $map = @{}; foreach ($kv in $obj.credentialData) { $map[$kv.name] = $kv.value }
    Check ($map.tenantId -eq $tenant -and $map.servicePrincipalClientId -eq $client -and
           $map.servicePrincipalSecret -eq $secret -and $obj.credentialData.Count -eq 3) $label
}

# ---------------------------------------------------------------------------------------
Write-Host "`n[1] Encrypt with PowerShell functions, decrypt as the gateway would"
foreach ($bits in 1024, 2048, 4096) {
    $gw  = New-FakeGateway $bits
    $enc = New-PbiServicePrincipalCredential -TenantId $tenant -ClientId $client -ClientSecret $secret `
                                             -Exponent $gw.Exponent -Modulus $gw.Modulus
    try   { Test-CredentialJson (Unprotect-PbiGatewayCredential $enc $gw.Rsa) "RSA-$bits round trip" }
    catch { Check $false "RSA-$bits round trip ($_)" }
}

# ---------------------------------------------------------------------------------------
Write-Host "`n[2] Same JSON as the DLL builds"
$json = [ordered]@{ credentialData = @(
            [ordered]@{ name = 'tenantId'; value = 't' }
            [ordered]@{ name = 'servicePrincipalClientId'; value = 'c' }
            [ordered]@{ name = 'servicePrincipalSecret'; value = 's' }) } | ConvertTo-Json -Depth 5 -Compress
Check ($json -eq '{"credentialData":[{"name":"tenantId","value":"t"},{"name":"servicePrincipalClientId","value":"c"},{"name":"servicePrincipalSecret","value":"s"}]}') "credential JSON shape"

# ---------------------------------------------------------------------------------------
$dll = Join-Path $here 'PowerBIEncryptSP.dll'
if (Test-Path $dll) {
    Write-Host "`n[3] Original DLL output is decrypted by the same decryptor (same format)"
    try {
        Add-Type -Path $dll
        foreach ($bits in 1024, 2048) {
            $gw = New-FakeGateway $bits
            $k  = [PowerBIEncryptSP.Models.GatewayPublicKey]::new($gw.Exponent, $gw.Modulus)
            $e  = [PowerBIEncryptSP.Extensions.AsymmetricKeyEncryptor]::new($k)
            $c  = [PowerBIEncryptSP.Models.Credentials.ServicePrincipalCredentials]::new($tenant, $client, $secret)
            $d  = [PowerBIEncryptSP.Models.CredentialDetails]::new($c, [PowerBIEncryptSP.Models.PrivacyLevel]::Organizational,
                                                                [PowerBIEncryptSP.Models.EncryptedConnection]::Encrypted, $e)
            Test-CredentialJson (Unprotect-PbiGatewayCredential $d.Credentials $gw.Rsa) "DLL RSA-$bits decrypts identically"
        }
    } catch { Write-Host "  SKIP  could not load/use DLL: $_" -ForegroundColor Yellow }
}

# ---------------------------------------------------------------------------------------
Write-Host "`n[4] Full script with mocked PowerBI / Azure cmdlets"
$script:gwFake   = New-FakeGateway 2048
$script:dsExists = $true
$script:calls    = [System.Collections.Generic.List[object]]::new()

function global:Get-Module { [pscustomobject]@{ Name = 'MicrosoftPowerBIMgmt' } }
function global:Install-Module { }
function global:Import-Module { }
function global:Connect-PowerBIServiceAccount { }
function global:Get-PowerBIAccessToken { 'Bearer FAKE' }
function global:Get-AzADApplication { [pscustomobject]@{ AppId = $client } }
function global:Get-AzKeyVaultSecret { $secret }
function global:Invoke-PowerBIRestMethod([string]$Url, [string]$Method) {
    if ($Url -like '*/gateways') {
        return (@{ value = @(@{ id = 'GW-1'; name = 'mygateway' }, @{ id = 'GW-2'; name = 'other' }) } | ConvertTo-Json -Depth 5)
    }
    return (@{ id = 'GW-1'; publicKey = @{ exponent = $script:gwFake.Exponent; modulus = $script:gwFake.Modulus } } | ConvertTo-Json -Depth 5)
}
function global:Invoke-RestMethod($Headers, [string]$Method, [string]$Uri, $Body) {
    $script:calls.Add([pscustomobject]@{ Method = $Method; Uri = $Uri; Body = $Body; Headers = $Headers })
    if ($Method -eq 'GET') {
        if ($script:dsExists) { return [pscustomobject]@{ value = @([pscustomobject]@{ id = 'DS-9'; datasourceName = 'myds' }) } }
        return [pscustomobject]@{ value = @() }
    }
    return [pscustomobject]@{ ok = $true }
}

. (Join-Path $here 'create_update_Datasource_using_SP_noDLL.ps1') *> $null

# update
updateDataSourceCredentials -dataSourceName 'myds' -gatewayName 'mygateway' -ApplicationName 'app' `
                            -tennantId $tenant -keyVaultName 'kv' *> $null
$patch = $script:calls | Where-Object Method -eq 'PATCH' | Select-Object -First 1
Check ($null -ne $patch) "update: PATCH sent"
Check ($patch.Uri -eq 'https://api.powerbi.com/v2.0/myorg/me/gatewayClusters/GW-1/datasources/DS-9/credentials') "update: correct URL"
Check ($patch.Headers.Authorization -eq 'Bearer FAKE') "update: auth header"
$b = ($patch.Body | ConvertFrom-Json).credentialDetails.'GW-1'
Check ($b.CredentialType -eq 'ServicePrincipal' -and $b.encryptionAlgorithm -eq 'RSA-OAEP' -and $b.skipTestConnection -eq $false) "update: body fields"
try { Test-CredentialJson (Unprotect-PbiGatewayCredential $b.credentials $script:gwFake.Rsa) "update: credentials decrypt with gateway key" }
catch { Check $false "update: credentials decrypt ($_)" }

# create
$script:calls.Clear(); $script:dsExists = $false
$null = createDataSourceCredentials -server 'srv.sql.azuresynapse.net' -database 'db' -dataSourceName 'newds' `
                                    -gatewayName 'mygateway' -ApplicationName 'app' -tennantId $tenant -keyVaultName 'kv' 6> $null
$post = $script:calls | Where-Object Method -eq 'POST' | Select-Object -First 1
Check ($null -ne $post) "create: POST sent"
Check ($post.Uri -eq 'https://api.powerbi.com/v2.0/myorg/me/gatewayClusters/GW-1/datasources') "create: correct URL"
$pb = $post.Body | ConvertFrom-Json
Check ($pb.datasourceName -eq 'newds' -and $pb.datasourceType -eq 'Sql' -and
       $pb.connectionDetails -eq '{"server":"srv.sql.azuresynapse.net","database":"db"}') "create: body fields"
try { Test-CredentialJson (Unprotect-PbiGatewayCredential $pb.credentialDetails.'GW-1'.credentials $script:gwFake.Rsa) "create: credentials decrypt with gateway key" }
catch { Check $false "create: credentials decrypt ($_)" }

# ---------------------------------------------------------------------------------------
Write-Host ""
if ($script:failures -eq 0) { Write-Host "ALL TESTS PASSED" -ForegroundColor Green; exit 0 }
Write-Host "$($script:failures) TEST(S) FAILED" -ForegroundColor Red; exit 1
