#
#  Pure PowerShell replacement for PowerBIEncryptSP.dll
#  Encrypts datasource credentials with the on-premises gateway public key.
#  No Add-Type / C# needed. Works in Windows PowerShell 5.1 and PowerShell 7+.
#
#  Usage (replaces the 4 lines that use [PowerBIEncryptSP.*] types):
#     . .\PowerBIGatewayEncryption.ps1
#     $encrypted = New-PbiServicePrincipalCredential -TenantId $tennantId -ClientId $ServicePrincipalId `
#                      -ClientSecret $ClientSecret -Exponent $gatewayExponent -Modulus $gatewayModulus
#     ... "credentials" = $encrypted ...
#

function Join-Bytes {
    # Concatenate byte arrays into a single [byte[]]
    $ms = New-Object System.IO.MemoryStream
    foreach ($a in $args) { $ms.Write([byte[]]$a, 0, $a.Length) }
    return , $ms.ToArray()
}

function New-RsaPublicKey {
    param([byte[]]$Modulus, [byte[]]$Exponent, [switch]$ForOaepSha256)

    $params = New-Object System.Security.Cryptography.RSAParameters
    $params.Modulus  = $Modulus
    $params.Exponent = $Exponent

    if (-not $ForOaepSha256) {
        # OAEP-SHA1 (legacy 1024-bit gateway keys) works with RSACryptoServiceProvider
        $rsa = New-Object System.Security.Cryptography.RSACryptoServiceProvider
    }
    elseif ($PSVersionTable.PSEdition -eq 'Desktop') {
        # Windows PowerShell 5.1 / .NET Framework: RSA.Create() returns RSACryptoServiceProvider,
        # which does NOT support OAEP-SHA256. RSACng does.
        $rsa = New-Object System.Security.Cryptography.RSACng
    }
    else {
        $rsa = [System.Security.Cryptography.RSA]::Create()
    }
    $rsa.ImportParameters($params)
    return $rsa
}

function Protect-PbiGatewayCredential {
    <#
      Equivalent of AsymmetricKeyEncryptor.EncodeCredentials(credentialJson)
      Exponent / Modulus are the base64 strings from GET /gateways/{id} -> publicKey
    #>
    param(
        [Parameter(Mandatory)][string]$CredentialJson,
        [Parameter(Mandatory)][string]$Exponent,
        [Parameter(Mandatory)][string]$Modulus
    )

    $plain       = [System.Text.Encoding]::UTF8.GetBytes($CredentialJson)
    $modBytes    = [Convert]::FromBase64String($Modulus)
    $expBytes    = [Convert]::FromBase64String($Exponent)

    if ($modBytes.Length -eq 128) {
        # ---- 1024-bit key: RSA-OAEP(SHA1) in 85-byte segments, 128-byte outputs concatenated ----
        $rsa = New-RsaPublicKey -Modulus $modBytes -Exponent $expBytes
        try {
            $out = New-Object System.IO.MemoryStream
            for ($i = 0; $i -lt $plain.Length; $i += 85) {
                $len = [Math]::Min(85, $plain.Length - $i)
                $segment = New-Object byte[] $len
                [Array]::Copy($plain, $i, $segment, 0, $len)
                $enc = $rsa.Encrypt($segment, $true)      # $true = OAEP (SHA1)
                $out.Write($enc, 0, $enc.Length)
            }
            return [Convert]::ToBase64String($out.ToArray())
        }
        finally { $rsa.Dispose() }
    }

    # ---- 2048+ bit key: hybrid scheme ----
    $rng    = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $keyEnc = New-Object byte[] 32     # AES-256 key
    $keyMac = New-Object byte[] 64     # HMAC key
    $rng.GetBytes($keyEnc)
    $rng.GetBytes($keyMac)
    $rng.Dispose()

    # AES-256-CBC-PKCS7 with random IV
    $aes = [System.Security.Cryptography.Aes]::Create()
    $aes.KeySize = 256
    $aes.Mode    = [System.Security.Cryptography.CipherMode]::CBC
    $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
    $aes.Key     = $keyEnc
    $aes.GenerateIV()
    $iv = $aes.IV
    $encryptor  = $aes.CreateEncryptor()
    $cipherText = $encryptor.TransformFinalBlock($plain, 0, $plain.Length)
    $encryptor.Dispose(); $aes.Dispose()

    # Algorithm header: [AeCipher.Aes256CbcPkcs7 = 0, AeMac.HMACSHA256 = 0]
    $algorithmChoices = [byte[]](0, 0)

    # tag = HMACSHA256(keyMac, header || iv || ciphertext)
    $hmac = New-Object System.Security.Cryptography.HMACSHA256 (, $keyMac)
    $tag  = $hmac.ComputeHash((Join-Bytes $algorithmChoices $iv $cipherText))
    $hmac.Dispose()

    # payload = header || tag || iv || ciphertext
    $payload = Join-Bytes $algorithmChoices $tag $iv $cipherText

    # keys blob = [KeyLength32 = 0, KeyLength64 = 1] || keyEnc || keyMac, encrypted with RSA-OAEP-SHA256
    $keys = Join-Bytes ([byte[]](0, 1)) $keyEnc $keyMac
    $rsa  = New-RsaPublicKey -Modulus $modBytes -Exponent $expBytes -ForOaepSha256
    try {
        $encryptedKeys = $rsa.Encrypt($keys, [System.Security.Cryptography.RSAEncryptionPadding]::OaepSHA256)
    }
    finally { $rsa.Dispose() }

    # Two base64 strings simply concatenated (same as the SDK)
    return [Convert]::ToBase64String($encryptedKeys) + [Convert]::ToBase64String($payload)
}

function New-PbiServicePrincipalCredential {
    <#
      Builds the same JSON the DLL builds for ServicePrincipalCredentials and encrypts it.
      Returns the string to put in "credentials".
    #>
    param(
        [Parameter(Mandatory)][string]$TenantId,
        [Parameter(Mandatory)][string]$ClientId,
        [Parameter(Mandatory)][string]$ClientSecret,
        [Parameter(Mandatory)][string]$Exponent,
        [Parameter(Mandatory)][string]$Modulus
    )

    $credentialJson = [ordered]@{
        credentialData = @(
            [ordered]@{ name = 'tenantId';                 value = $TenantId }
            [ordered]@{ name = 'servicePrincipalClientId'; value = $ClientId }
            [ordered]@{ name = 'servicePrincipalSecret';   value = $ClientSecret }
        )
    } | ConvertTo-Json -Depth 5 -Compress

    return Protect-PbiGatewayCredential -CredentialJson $credentialJson -Exponent $Exponent -Modulus $Modulus
}
