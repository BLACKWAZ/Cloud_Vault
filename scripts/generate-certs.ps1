$ErrorActionPreference = 'Stop'

$RootDir = Split-Path -Parent $PSScriptRoot
$CertsDir = Join-Path $RootDir 'certs'
New-Item -ItemType Directory -Path $CertsDir -Force | Out-Null

$OpenSslCandidates = @(
    (Get-Command openssl -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -ErrorAction SilentlyContinue),
    'C:\Program Files\Git\mingw64\bin\openssl.exe',
    'C:\Program Files\Git\usr\bin\openssl.exe'
) | Where-Object { $_ -and (Test-Path $_) }

$OpenSsl = $OpenSslCandidates | Select-Object -First 1
if (-not $OpenSsl) {
    throw 'OpenSSL executable not found. Install OpenSSL or Git for Windows.'
}

$ConfigPath = Join-Path $CertsDir 'openssl-san.cnf'
@"
[req]
default_bits = 2048
prompt = no
default_md = sha256
x509_extensions = v3_req
distinguished_name = dn

[dn]
C = GB
O = CloudVault Local Dev
CN = localhost

[v3_req]
subjectAltName = @alt_names

[alt_names]
DNS.1 = localhost
IP.1 = 127.0.0.1
"@ | Set-Content -Path $ConfigPath -Encoding ASCII

$KeyPath = Join-Path $CertsDir 'server.key'
$CertPath = Join-Path $CertsDir 'server.crt'

& $OpenSsl req -x509 -nodes -days 365 -newkey rsa:2048 `
    -keyout $KeyPath -out $CertPath -config $ConfigPath

Write-Output "Generated TLS certificate: $CertPath"
Write-Output "Generated TLS private key: $KeyPath"
