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
# Include the locally adapted glyph backend and its manifest in the build identity.
$vendored=@(Get-ChildItem -File -Recurse -Force -LiteralPath (Join-Path $src 'vendor') |
 Sort-Object -Property FullName | ForEach-Object {
 if($_.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked dependency file'}
 $_.FullName.Substring($src.Length+1)
})
if($vendored -notcontains 'vendor\ab_glyph\Cargo.toml'){throw 'Missing font backend'}
$manifest=@('Cargo.toml','Cargo.lock','build.rs','river.manifest')+$vendored
$projectHash=@($manifest|ForEach-Object {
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
  'runtime/mihomo.exe'='c71bde2f994cdaf7b59d540f129cca6979a17d3c6041152809a7ae0b75bcf478'
  'runtime/resources/ASN.mmdb'='c9d3c3f57a9dc394e754094f5ff8d596857066efd4a5a862afe817bc97b98f66'
  'runtime/resources/Country.mmdb'='83d74f5ddede7aa8a842e4025318f5428e06db969593a9210b92c80b17c09c1d'
  'runtime/resources/geoip.dat'='0c4d0fa776ca4b35daa40b49ab5d8dde48295c488a51643575936a94d6b56d63'
  'runtime/resources/geosite.dat'='8013bf08212e9cef6ce714457f6cf8b3608a026f4b5b2bd16b0722ce091d2268'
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
