# Requires the Windows WebClient service and a normally trusted HTTPS endpoint.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][uri]$Url,
    [System.Management.Automation.PSCredential]$Credential,
    [string]$ReportPath = '.\webdav-windows.json'
)

$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'Run on Windows with the native WebClient service.' }
if ($Url.Scheme -ne 'https' -or $Url.UserInfo -or $Url.Query -or $Url.Fragment -or
    $Url.AbsolutePath -notmatch '^/dav/[A-Za-z0-9_.-]+/$') {
    throw 'Url must be an HTTPS share root: https://host[:port]/dav/share/.'
}
$service = Get-Service WebClient -ErrorAction Stop
if ($service.Status -ne 'Running') { throw 'Start WebClient before running this test. The test does not change service or registry settings.' }
if (-not $Credential) { $Credential = Get-Credential -UserName 'oidc' -Message 'Enter the temporary WebDAV credential from the account page.' }
if (-not $Credential) { throw 'A temporary WebDAV credential is required.' }

$letter = 90..68 | ForEach-Object { [string][char]$_ } | Where-Object {
    -not (Get-PSDrive -Name $_ -ErrorAction SilentlyContinue)
} | Select-Object -First 1
if (-not $letter) { throw 'No unused drive letter is available.' }
$authority = $Url.DnsSafeHost + '@SSL'
if (-not $Url.IsDefaultPort) { $authority += '@' + $Url.Port }
$unc = '\\' + $authority + '\DavWWWRoot' + $Url.AbsolutePath.Replace('/', '\').TrimEnd('\')
$folderName = 'gamja-webdav-test-' + [guid]::NewGuid().ToString('N')
$folder = $letter + ':\' + $folderName
$mapped = $false
$created = $false
$checks = [ordered]@{}
$client = $null
$handler = $null
$sha = [System.Security.Cryptography.SHA256]::Create()
function Get-Hash([byte[]]$Bytes) {
    return ([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace('-', '').ToLowerInvariant()
}
try {
    Add-Type -AssemblyName System.Net.Http
    $handler = New-Object System.Net.Http.HttpClientHandler
    $handler.Credentials = $Credential.GetNetworkCredential()
    $handler.PreAuthenticate = $true
    # Default certificate and hostname validation stays enabled.
    $client = New-Object System.Net.Http.HttpClient($handler)
    $client.Timeout = [TimeSpan]::FromSeconds(30)
    $probe = $client.GetAsync($Url).GetAwaiter().GetResult()
    try { $probe.EnsureSuccessStatusCode() | Out-Null } finally { $probe.Dispose() }
    $checks.https_certificate_verified = $true
    New-PSDrive -Name $letter -PSProvider FileSystem -Root $unc -Credential $Credential -Persist -Scope Script | Out-Null
    $mapped = $true
    $checks.native_webclient_mapped = $true
    [System.IO.Directory]::CreateDirectory($folder) | Out-Null
    $created = $true
    $bytes = New-Object byte[] (192 * 1024 + 37)
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    $first = Join-Path $folder ('report-' + [char]0x2713 + '.bin')
    $renamed = Join-Path $folder 'renamed.bin'
    [System.IO.File]::WriteAllBytes($first, $bytes)
    $expected = Get-Hash $bytes
    if ((Get-Hash ([System.IO.File]::ReadAllBytes($first))) -ne $expected) { throw 'Mounted read hash mismatch.' }
    [System.IO.File]::Move($first, $renamed)
    $remoteUrl = [uri]::new($Url, $folderName + '/renamed.bin')
    $remote = $client.GetByteArrayAsync($remoteUrl).GetAwaiter().GetResult()
    if ((Get-Hash $remote) -ne $expected) { throw 'Server read hash mismatch.' }
    $checks.write_read_rename_server_sha256 = $true
    [System.IO.File]::Delete($renamed)
    [System.IO.Directory]::Delete($folder)
    $created = $false
    $missing = $client.GetAsync($remoteUrl).GetAwaiter().GetResult()
    try {
        if ([int]$missing.StatusCode -ne 404) { throw 'Deleted file remains visible on the server.' }
    } finally { $missing.Dispose() }
    $checks.delete = $true
    Remove-PSDrive -Name $letter -Force
    $mapped = $false
    $checks.unmapped = $true
    $parameters = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\WebClient\Parameters'
    $result = [ordered]@{
        client = 'Windows WebClient'; os = [Environment]::OSVersion.VersionString
        powershell = $PSVersionTable.PSVersion.ToString(); transport = 'https'
        authentication = 'OIDC-derived expiring credential'; checks = $checks
        file_bytes = $bytes.Length; file_sha256 = $expected
        file_size_limit_in_bytes = $parameters.FileSizeLimitInBytes
        completed_at = [DateTime]::UtcNow.ToString('o')
    }
    $result | ConvertTo-Json -Depth 5 | Set-Content -Encoding UTF8 -Path $ReportPath
    $result | ConvertTo-Json -Depth 5
} finally {
    try {
        if ($created -and $mapped -and [System.IO.Directory]::Exists($folder)) {
            [System.IO.Directory]::Delete($folder, $true)
        }
    } finally {
        if ($mapped) { Remove-PSDrive -Name $letter -Force }
        if ($client) { $client.Dispose() }
        if ($handler) { $handler.Dispose() }
        $sha.Dispose()
    }
}
