#requires -Version 7.2
# Offline only. Never initialize another key to sign for an existing installation.
[CmdletBinding(DefaultParameterSetName='Sign')]
param(
 [Parameter(Mandatory,ParameterSetName='Init')][switch]$Initialize,
 [Parameter(Mandatory,ParameterSetName='Sign')][string]$Archive,
 [Parameter(Mandatory,ParameterSetName='Sign')][string]$Build,
 [Parameter(Mandatory,ParameterSetName='Verify')][string]$Verify,
 [Parameter(Mandatory,ParameterSetName='Sign')]
 [Parameter(Mandatory,ParameterSetName='Init')][string]$KeyFile
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$src=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../client/src/release_update/publisher.rs'))
$utf8=[Text.UTF8Encoding]::new($false)
function Write-RiverNewBytes([string]$Path,[byte[]]$Bytes) {
 $file=[IO.File]::Open($Path,'CreateNew','Write','None')
 try { $file.Write($Bytes); $file.Flush($true) } finally { $file.Dispose() }
}
function Get-RiverMessage([string]$Tag,[string]$FileName,[long]$Size,[string]$Digest) {
 return "River update v1`n$Tag`n$FileName`n$Size`n$Digest`n"
}
# Refuse to sign a different build, a missing payload or an ambiguous archive.
function Confirm-RiverDistribution([IO.Stream]$InputFile,[string]$Root,[string]$BuildDir) {
 $list=@('runtime/mihomo.exe','runtime/resources/ASN.mmdb','runtime/resources/Country.mmdb',
  'runtime/resources/geoip.dat','runtime/resources/geosite.dat','licenses/Rust-and-fonts.txt',
  'licenses/Mihomo-GPL-3.0.txt','licenses/V2Fly-domain-list-MIT.txt','licenses/DB-IP-CC-BY-4.0.txt',
  'source/mihomo-1.19.35.zip','README.txt','SHA256SUMS.txt','River.exe')
 $buildHashes=Get-Content -LiteralPath (Join-Path $BuildDir 'artifacts.json') -Raw | ConvertFrom-Json -AsHashtable
 if ($buildHashes.Count -ne 6) {throw 'Wrong build manifest'}
 $zip=[IO.Compression.ZipArchive]::new($InputFile,[IO.Compression.ZipArchiveMode]::Read,$true)
 try {
  if ($zip.Entries.Count -ne $list.Count) {throw 'Wrong release layout'}
  $hashes=@{}
  $total=0L
  foreach($name in $list) {
   $entry=$zip.GetEntry("$Root/$name")
   if(!$entry -or $entry.Length -lt 1 -or $entry.Length -gt 160MB) {throw "Invalid entry $name"}
   $total+=$entry.Length
   if($total -gt 512MB) {throw 'Release too large'}
   $part=$entry.Open()
   try {
    if ($name -ceq 'SHA256SUMS.txt') {
     if ($entry.Length -gt 4096) {throw 'Manifest too large'}
     $reader=[IO.StreamReader]::new($part,[Text.Encoding]::ASCII,$false)
     try { $lines=$reader.ReadToEnd().TrimEnd().Replace([string][char]13,'').Split([char]10) } finally { $reader.Dispose() }
    } else {
     $hashes[$name]=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($part)).ToLowerInvariant()
     if (($name -ceq 'River.exe' -or $name.StartsWith('runtime/')) -and $buildHashes[$name] -cne $hashes[$name]) {
       throw "Build mismatch $name"
     }
    }
   } finally { $part.Dispose() }
  }
  if($lines.Count -ne $hashes.Count) {throw 'Wrong checksum count'}
  foreach ($n in $hashes.Keys) {
   if ($lines -cnotcontains ($hashes[$n]+'  '+$n)) {throw "Manifest mismatch $n"}
  }
 } finally { $zip.Dispose(); $InputFile.Position=0 }
}
$sha=[Security.Cryptography.HashAlgorithmName]::SHA256
$fmt=[Security.Cryptography.DSASignatureFormat]::IeeeP1363FixedFieldConcatenation
$ec=[Security.Cryptography.ECDsaCng]::new(256)
$private=$null
try {
 if($PSCmdlet.ParameterSetName -ne 'Verify'){
  $keyPath=[IO.Path]::GetFullPath($KeyFile)
  $tree=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
  if ($keyPath.StartsWith($tree+'\',[StringComparison]::OrdinalIgnoreCase)) {throw 'Keep the DPAPI key outside the source tree.'}
 }
 if($Initialize){
  if([IO.File]::Exists($src)){throw 'Public key exists. Rotation requires a separate release plan.'}
  $private=$ec.ExportPkcs8PrivateKey()
  $sealed=[Security.Cryptography.ProtectedData]::Protect($private,$null,[Security.Cryptography.DataProtectionScope]::CurrentUser)
  $pub=[Convert]::ToBase64String($ec.Key.Export([Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob))
  $msg=Get-RiverMessage 'diagnostic' 'not-a-release' 123 ('0'*64)
  $kat=[Convert]::ToBase64String($ec.SignData($utf8.GetBytes($msg),$sha,$fmt))
  $rust="// Public key and a signature over an intentionally invalid release tag.`npub(super) const PUBLIC: &str = `"$pub`";`n#[cfg(not(feature = `"preview`"))]`npub(super) const PROBE: &str = `"$kat`";`n"
  Write-RiverNewBytes $keyPath $sealed
  Write-RiverNewBytes $src ($utf8.GetBytes($rust))
  'Initialized a local publisher key. Keep the DPAPI file private.'
  return
 }
 $pubText=[IO.File]::ReadAllText($src)
 if($pubText -cnotmatch 'const PUBLIC: &str = "([A-Za-z0-9+/=]+)";'){throw 'No publisher public key'}
 $pinned=$Matches[1]
 $fingerprint=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Convert]::FromBase64String($pinned))).ToLowerInvariant()
 "Publisher SHA256 $fingerprint"
 if($PSCmdlet.ParameterSetName -eq 'Sign'){
  $private=[Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($keyPath),$null,[Security.Cryptography.DataProtectionScope]::CurrentUser)
  $consumed=0
  $ec.ImportPkcs8PrivateKey($private,[ref]$consumed)
  if ($consumed -ne $private.Length -or [Convert]::ToBase64String($ec.Key.Export([Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)) -cne $pinned){throw 'The key does not match this build.'}
 } else {
  $Archive=$Verify
  $publicKey=[Security.Cryptography.CngKey]::Import([Convert]::FromBase64String($pinned),[Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)
  $ec.Dispose()
  $ec=[Security.Cryptography.ECDsaCng]::new($publicKey)
  $publicKey.Dispose()
 }
 $asset=Get-Item -LiteralPath $Archive
 if ($asset.Name -cnotmatch '^River-((?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*))-Full\.([1-9][0-9]*)-Windows-x64\.zip$'){throw 'Unexpected archive name.'}
 $tag="river-v$($Matches[1])-full.$($Matches[2])"
 foreach($part in ($Matches[1].Split('.') + @($Matches[2]))) { [void][uint32]::Parse($part) }
 $stream=[IO.File]::Open($asset.FullName,'Open','Read','Read')
 try {
  if($stream.Length -lt 1 -or $stream.Length -gt 256MB) {throw 'Archive size is invalid'}
  if($PSCmdlet.ParameterSetName -eq 'Sign'){
   Confirm-RiverDistribution $stream $asset.BaseName $Build
  }
  $digest=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream)).ToLowerInvariant()
  $msg=Get-RiverMessage $tag $asset.Name $stream.Length $digest
  $sigPath=$asset.FullName+'.sig'
  if($PSCmdlet.ParameterSetName -eq 'Sign'){
   $sig=$ec.SignData($utf8.GetBytes($msg),$sha,$fmt)
   Write-RiverNewBytes $sigPath $sig
  }
  $sig=[IO.File]::ReadAllBytes($sigPath)
  if($sig.Length -ne 64 -or -not $ec.VerifyData($utf8.GetBytes($msg),$sig,$sha,$fmt)){throw 'Signature mismatch'}
  "Verified $tag SHA256 $digest"
 } finally { $stream.Dispose() }
} finally {
 if($null -ne $private){[Array]::Clear($private,0,$private.Length)}
 $ec.Dispose()
}
