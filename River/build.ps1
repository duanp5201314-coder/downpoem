param(
 [Parameter(Mandatory)][ValidateSet('check','client','service')][string]$Action,
 [Parameter(Mandatory)][ValidatePattern('^[a-z0-9]{1,25}$')][string]$Tag,
 [string]$Runtime=(Join-Path $PSScriptRoot 'runtime'),
 [ValidateNotNullOrEmpty()][string]$TargetDir=(Join-Path $PSScriptRoot 'target'))
$ErrorActionPreference='Stop'
if(([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Ordinary user required'}
# Keep native linker inputs short without moving the user's source or changing Windows.
$env:CARGO_TARGET_DIR=[IO.Path]::GetFullPath($TargetDir, $PSScriptRoot)
if($env:CARGO_TARGET_DIR.Length -ge 135){
    Write-Warning 'Long Cargo paths may cause LNK1104. Use -TargetDir with a shorter trusted local build directory.'
}
$dir=Join-Path $PSScriptRoot ('builds/'+$Tag)
if(Test-Path -LiteralPath $dir){throw 'Choose a fresh build label'}
[IO.Directory]::CreateDirectory($dir) | Out-Null
$src=Join-Path $PSScriptRoot 'client'
$env:CARGO_BUILD_TARGET='x86_64-pc-windows-msvc'
$env:CARGO_NET_OFFLINE='true'
$env:CARGO_BUILD_JOBS='4'
# Preserve spaces in Chinese or relocated source paths. Unit Separator is
# Cargo's argument delimiter for CARGO_ENCODED_RUSTFLAGS.
$env:RUSTFLAGS=$null
$env:CARGO_ENCODED_RUSTFLAGS=@(
  ("--remap-path-prefix=" + $env:USERPROFILE + "=."),
  ("--remap-path-prefix=" + $PSScriptRoot + "=River017"),
  '-C',
  'target-feature=+crt-static',
  '-C',
  'control-flow-guard=yes'
) -join [char]31
$env:RIVER_SCM_PAYLOAD=$null
$env:RIVER_SCM_DIGEST=$null
$env:RIVER_TEST_INSTALLED_SERVICE=$null
$env:RIVER_BUILD_SOURCE=$null
$cargo=Join-Path $env:USERPROFILE '.cargo\bin\cargo.exe'
$cache=Join-Path $env:CARGO_TARGET_DIR ($env:CARGO_BUILD_TARGET+'/release')
function Invoke-RiverBuildStep {
 param([string]$Kind,[string]$Binary)
 $log=Join-Path $dir ($Kind+'.log')
 $arguments=@('build','--release','--offline','--locked','--bin',$Binary)
 if($Kind -eq 'check'){$arguments=@('check','--release','--offline','--locked','--bins','--tests')}
 if($Kind -ne 'check' -and ($Binary -notmatch '^(river|river-tun)$')){throw 'Invalid release target'}
 & $cargo '+stable-x86_64-pc-windows-msvc' @arguments *> $log
 $status=$LASTEXITCODE
 Select-String -LiteralPath $log -Pattern '^error|^warning:|^ *-->|^ *Finished' | Select-Object -First 18 | ForEach-Object { $_.Line }
 if($status -ne 0){throw ('Action failed '+$Kind)}
}
$files=Get-ChildItem -File -Recurse -LiteralPath (Join-Path $src 'src') -Filter '*.rs'
if(($files | Where-Object {$_.Name -eq 'detached_mrs.rs'}) -or (Select-String -LiteralPath $files.FullName -SimpleMatch 'detached_mrs')){throw 'Disallowed module'}
$sourceHash=@($files|ForEach-Object {[pscustomobject]@{file=$_.FullName.Substring($src.Length+1);sha256=(Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant()}})
$sourceHash|ConvertTo-Json|Set-Content -LiteralPath "$dir/source.json" -Encoding utf8
$projectHash=@('Cargo.toml','Cargo.lock','build.rs','river.manifest'|ForEach-Object {
 [pscustomobject]@{file=$_;sha256=(Get-FileHash -LiteralPath (Join-Path $src $_) -Algorithm SHA256).Hash.ToLowerInvariant()}
})
$projectHash|ConvertTo-Json|Set-Content -LiteralPath "$dir/project.json" -Encoding utf8
$env:RIVER_BUILD_SOURCE=$Tag+'-'+(Get-FileHash -LiteralPath "$dir/source.json").Hash+'-'+(Get-FileHash -LiteralPath "$dir/project.json").Hash
Push-Location -LiteralPath $src
try {
 if($Action -eq 'check'){ Invoke-RiverBuildStep 'check' ''; return }
 if($Action -eq 'service'){
    Invoke-RiverBuildStep 'service' 'river-tun'
    [IO.File]::Copy((Join-Path $cache 'river-tun.exe'),(Join-Path $dir 'RiverTun.exe'),$false)
    return
 }
 Invoke-RiverBuildStep 'check' ''
 Invoke-RiverBuildStep 'desktop' 'river'
 [IO.File]::Copy((Join-Path $cache 'river.exe'),(Join-Path $dir 'River.exe'),$false)
 $pins=@{
  'runtime/mihomo.exe'='ab30f18dbe4daa7923ce119287e6493c190a63eb18ca12ecbc00ab2549ae7a89'
  'runtime/resources/ASN.mmdb'='e8cede591d160c88646a255db7f25da9088bbc9fcf8a3301425e375da07f462b'
  'runtime/resources/Country.mmdb'='c03dce77031b24ae3fe1aa1c2206cedf8cbbbd0b563002f6e83f71d72a8584aa'
  'runtime/resources/geoip.dat'='51f2d65dc6427334235b09e1477963c087241d25f0c16bbf9da744d1f4b51013'
  'runtime/resources/geosite.dat'='346e6ea9fe56ad1d72d5b1b9a91cd849fdfae705c09c4c2619e283d53e7fbf4d'
 }
 [IO.Directory]::CreateDirectory((Join-Path $dir 'runtime/resources'))|Out-Null
 $artifacts=[ordered]@{}
 foreach($asset in @('River.exe','runtime/mihomo.exe','runtime/resources/ASN.mmdb','runtime/resources/Country.mmdb','runtime/resources/geoip.dat','runtime/resources/geosite.dat')){
    if($asset -ne 'River.exe'){[IO.File]::Copy((Join-Path $Runtime $asset.Substring(8)),(Join-Path $dir $asset),$false)}
    $artifacts[$asset]=(Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $dir $asset)).Hash.ToLowerInvariant()
    if($asset -ne 'River.exe' -and $artifacts[$asset] -ne $pins[$asset]){throw 'Unrecognized runtime file'}
 }
 foreach($f in ($sourceHash+$projectHash)){
   if((Get-FileHash -LiteralPath (Join-Path $src $f.file)).Hash -ne $f.sha256){throw 'Source changed during the build'}
 }
 $artifacts|ConvertTo-Json|Set-Content -LiteralPath (Join-Path $dir 'artifacts.json') -Encoding utf8
 'Portable candidate staged '+$Tag
} finally {
 Pop-Location
 $env:RIVER_SCM_PAYLOAD=$null
 $env:RIVER_SCM_DIGEST=$null
 $env:RIVER_BUILD_SOURCE=$null
}
