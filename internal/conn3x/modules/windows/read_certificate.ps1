param($A)
# Copyright (c) The Conn3x Authors
# SPDX-License-Identifier: MPL-2.0
$r = @{ in_store = $false; has_key = $false; file_exists = $false; file_sha256 = ''; thumbprint = [string]$A.thumbprint }
# An import has no recorded thumbprint, so it takes the file's own.
# X509Certificate2's file constructor only reads a DER or PEM file, but given
# a PKCS#12 one it can persist its key, so never a .pfx or .p12, whatever Go asks.
if ($A.from_file -and -not $r.thumbprint -and [string]$A.path -notmatch '\.(pfx|p12)$' -and (Test-Path -LiteralPath $A.path -PathType Leaf)) {
  $r.thumbprint = ([Security.Cryptography.X509Certificates.X509Certificate2]::new([string]$A.path)).Thumbprint
}
if ($r.thumbprint) {
  $at = 'Cert:\' + $A.location + '\' + $A.store + '\' + $r.thumbprint
  if (Test-Path -LiteralPath $at) {
    $r.in_store = $true
    $r.has_key = [bool](Get-Item -LiteralPath $at).HasPrivateKey
  }
}
if (Test-Path -LiteralPath $A.path -PathType Leaf) {
  $r.file_exists = $true
  $r.file_sha256 = (Get-FileHash -LiteralPath $A.path -Algorithm SHA256).Hash.ToLowerInvariant()
}
$r
