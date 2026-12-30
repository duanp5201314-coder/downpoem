# Requires PowerShell 7 on Windows. Reads synthetic outputs only.
param(
    [Parameter(Mandatory)][ValidatePattern('^[a-zA-Z0-9_-]+$')][string]$SecurityOutput,
    [Parameter(Mandatory)][ValidatePattern('^[a-zA-Z0-9_-]+$')][string]$RegressionOutput
)
$ErrorActionPreference='Stop'
$id=[Security.Principal.WindowsIdentity]::GetCurrent()
if(([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){
    throw 'Only ordinary user checks are allowed'
}
$root=Split-Path -Parent $PSScriptRoot
$security=Join-Path $root $SecurityOutput
$regression=Join-Path $root $RegressionOutput
$report=Get-Content -LiteralPath (Join-Path $security 'security.json') -Raw -Encoding utf8 | ConvertFrom-Json
$baseline=Get-Content -LiteralPath (Join-Path $regression 'checks.json') -Raw -Encoding utf8 | ConvertFrom-Json
if($report.sha256 -ne $baseline.app -or $report.live -or $report.service_contacted -or $report.core_launched){
    throw 'Mismatched or non-isolated QA output'
}
$subjects=@($id.User.Value, 'S-1-5-18', 'S-1-5-32-544')
$data=Join-Path $security 'empty-environment\TEMP\River-storage-check'
function Confirm-RiverPrivateItem {
    param([string]$Path,[bool]$Directory)
    $item=Get-Item -LiteralPath $Path -Force
    if($item.PSIsContainer -ne $Directory -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){
        throw 'Unexpected fixture kind'
    }
    $acl=Get-Acl -LiteralPath $item.FullName
    $rules=$acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])
    if(-not $acl.AreAccessRulesProtected -or $rules.Count -ne 3){throw 'DACL protection missing'}
    $expected=if($Directory){3}else{0}
    $seen=@()
    foreach($rule in $rules){
        if($rule.IsInherited -or $rule.AccessControlType -ne 'Allow' -or
            ($rule.FileSystemRights -ne [Security.AccessControl.FileSystemRights]::FullControl) -or
            [int]$rule.InheritanceFlags -ne $expected -or [int]$rule.PropagationFlags -ne 0 -or
            $rule.IdentityReference.Value -notin $subjects -or $rule.IdentityReference.Value -in $seen){
            throw 'Unexpected ACE in private item'
        }
        $seen+=$rule.IdentityReference.Value
    }
}
Confirm-RiverPrivateItem $data $true
Confirm-RiverPrivateItem (Join-Path $data 'core') $true
Confirm-RiverPrivateItem (Join-Path $data 'synthetic.dat') $false
Confirm-RiverPrivateItem (Join-Path $data 'library-017.dat') $false
Confirm-RiverPrivateItem (Join-Path $data 'library-017.dat.next') $false
Confirm-RiverPrivateItem (Join-Path $security 'empty-environment\LOCALAPPDATA\RiverMihomo') $true
foreach($n in 0..2){
    Confirm-RiverPrivateItem (Join-Path $regression "搬移与故障\归档\valid$n.riverbak") $false
}
foreach($case in 'yaml','merge','disabled','linked'){
    $dir=Join-Path $security "$case\empty-environment\LOCALAPPDATA\RiverMihomo"
    $acl=Get-Acl -LiteralPath $dir
    if($acl.AreAccessRulesProtected){throw 'Legacy fixture ACL unexpectedly changed'}
}
$summary=[ordered]@{app=$report.sha256;private_folders=3;private_files=6;legacy_folders_untouched=4;
    new_object_trustees=@('CurrentUser','LocalSystem','Administrators');synthetic=$true}
$file=Join-Path $security 'acl.json'
if(Test-Path -LiteralPath $file){throw 'Use a fresh security output'}
[IO.File]::WriteAllText($file,($summary | ConvertTo-Json), [Text.UTF8Encoding]::new($false))
'PASS 3 protected folders, 6 protected files, 4 existing fixture folders unchanged'
