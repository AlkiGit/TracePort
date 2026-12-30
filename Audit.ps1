param([int]$Collector,[switch]$WithMeter)
$ErrorActionPreference='Stop'
$me=[Security.Principal.WindowsIdentity]::GetCurrent()
if(!$Collector){$Collector=(Get-NetTCPConnection -State Listen -LocalAddress 127.0.0.1 -LocalPort 18743 | Select-Object -First 1).OwningProcess}
if(!$Collector){throw 'Start TracePort first.'}
if(-not ([Security.Principal.WindowsPrincipal]$me).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){
 $extra=if($WithMeter){' -WithMeter'}else{''}
 Start-Process -FilePath "$PSHOME\powershell.exe" -Verb RunAs -WindowStyle Hidden -ArgumentList "-NoProfile -File ""$PSCommandPath"" -Collector $Collector$extra"
 exit
}
$owner=Get-Process -Id $Collector
if($WithMeter -and !(Get-Process TraceMeter -ErrorAction SilentlyContinue)){
 Start-Process -FilePath (Join-Path $PSScriptRoot 'meter\TraceMeter.exe') -ArgumentList "$Collector" -WindowStyle Hidden
}
$dir=Join-Path $env:LOCALAPPDATA TracePort
$roots=@([Environment]::GetFolderPath('MyDocuments'),[Environment]::GetFolderPath('DesktopDirectory'))
$sid=$me.User
$pol="$env:SystemRoot\System32\auditpol.exe"
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class PolicyReader {
 [DllImport("advapi32.dll", SetLastError=true)] static extern bool AuditQuerySystemPolicy(ref Guid id, uint count, out IntPtr p);
 [DllImport("advapi32.dll")] static extern void AuditFree(IntPtr p);
 public static int Flags(Guid id) {
   IntPtr p;
   if(!AuditQuerySystemPolicy(ref id,1,out p)) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
   try{return Marshal.ReadInt32(p,16);}finally{AuditFree(p);}
 }
}
'@
$rules=@()
$changes=@()
$rule=[Security.AccessControl.FileSystemAuditRule]::new($sid,[Security.AccessControl.FileSystemRights]65543,'ObjectInherit','InheritOnly','Success')
function Write-TraceRecord($item){
 if($stream.Position -gt 8388608){$stream.SetLength(0);$stream.Position=0}
 $bytes=[Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $item -Compress)+[char]10)
 $stream.Write($bytes,0,$bytes.Length)
 $stream.Flush()
}
$mutex=[Threading.Mutex]::new($false,'Local\TracePortAudit')
if(!$mutex.WaitOne(0)){exit}
$stream=[IO.FileStream]::new((Join-Path $dir ("audit-"+[guid]::NewGuid()+".jsonl")),'CreateNew','Write','ReadWrite, Delete')
try{
 Write-TraceRecord @{status='setup'}
 $last=(Get-WinEvent -LogName Security -MaxEvents 1).RecordId
 foreach($root in $roots){
  if(!$root -or ((Get-Item -LiteralPath $root).Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Invalid audit root'}
  $acl=Get-Acl -LiteralPath $root -Audit
  $existing=@($acl.GetAuditRules($true,$false,[Security.Principal.SecurityIdentifier]) | Where-Object {$_.IdentityReference -eq $sid -and $_.InheritanceFlags -eq $rule.InheritanceFlags -and $_.PropagationFlags -eq $rule.PropagationFlags -and ($_.AuditFlags -band 1)})
  if($existing.Count){throw 'Existing user audit rule requires review'}
  $acl.AddAuditRule($rule)
  [IO.Directory]::SetAccessControl($root,$acl)
  $rules+=$root
 }
 foreach($code in '921D','9228'){
  $guid="{0CCE$code-69AE-11D9-BED3-505054503030}"
  if(!([PolicyReader]::Flags([guid]$guid) -band 1)){
   & $pol /set "/subcategory:$guid" /success:enable | Out-Null
   if($LASTEXITCODE -ne 0){throw 'Audit policy update failed'}
   $changes+=$guid
  }
 }
 while(!$owner.HasExited -and !(Test-Path -LiteralPath (Join-Path $dir "stop-$Collector"))){
  $query="*[System[(EventID=4663 or EventID=4673 or EventID=4674) and EventRecordID > $last and band(Keywords,9007199254740992)]]"
  $reader=[Diagnostics.Eventing.Reader.EventLogReader]::new([Diagnostics.Eventing.Reader.EventLogQuery]::new('Security','LogName',$query))
  try{
   while($null -ne ($e=$reader.ReadEvent())){
    try{
     $last=$e.RecordId
     $fields=@{}
     foreach($node in ([xml]$e.ToXml()).Event.EventData.Data){$fields[$node.Name]=$node.InnerText}
     if($fields.SubjectUserSid -ne $sid.Value){continue}
     $file=[string]$fields.ObjectName
     if($e.Id -eq 4663){
      if($fields.ObjectType -ne 'File' -or !($file.StartsWith($roots[0]+'\','OrdinalIgnoreCase') -or $file.StartsWith($roots[1]+'\','OrdinalIgnoreCase'))){continue}
     }else{$file=''}
     Write-TraceRecord @{id=$e.Id;rid=$last;ts=([DateTimeOffset]$e.TimeCreated).ToUnixTimeMilliseconds();pid=$fields.ProcessId;exe=$fields.ProcessName;file=$file;mask=$fields.AccessMask;priv=$fields.PrivilegeList}
    }finally{$e.Dispose()}
   }
  }finally{$reader.Dispose()}
  Write-TraceRecord @{status='live'}
  Start-Sleep -Seconds 2
 }
}catch{Write-TraceRecord @{status='error';message=$_.Exception.Message;line=$_.InvocationInfo.ScriptLineNumber}}
finally{
 $bad=$false
 foreach($root in $rules){
  try{$acl=Get-Acl -LiteralPath $root -Audit
   $acl.RemoveAuditRuleSpecific($rule)
   [IO.Directory]::SetAccessControl($root,$acl)
  }catch{$bad=$true}
 }
 foreach($guid in $changes){
  & $pol /set "/subcategory:$guid" /success:disable | Out-Null
  if($LASTEXITCODE -ne 0){$bad=$true}
 }
 if($bad){Write-TraceRecord @{status='restore_error'}}else{Write-TraceRecord @{status='ended'}}
 $stream.Dispose()
 $mutex.ReleaseMutex()
}
