param([switch]$Server,[string]$LocalTrustSource=(Join-Path $PSScriptRoot 'local_trust.cs'))
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
[Console]::InputEncoding=[Text.UTF8Encoding]::new($false)
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
function Invoke-Request([string]$InputJson) {
$stage='context'
$store=$null
try {
    $req=$InputJson | ConvertFrom-Json
    if($req.operation -eq 'probe'){
        $null=New-Object -ComObject CAdESCOM.CadesSignedData
        $null=New-Object -ComObject CAdESCOM.CPSigner
        $null=New-Object -ComObject CAdESCOM.Store
        [Console]::WriteLine('{"ok":true}')
        return 0
    }
    if($req.operation -eq 'list'){
        $store=[Security.Cryptography.X509Certificates.X509Store]::new('My','CurrentUser')
        $store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)
        $now=Get-Date
        $items=@(foreach($cert in $store.Certificates){
            if($cert.PublicKey.Oid.Value -in '1.2.643.7.1.1.1.1','1.2.643.7.1.1.1.2' -and $cert.HasPrivateKey -and
               $cert.NotBefore -le $now -and $cert.NotAfter -ge $now){
                [pscustomobject]@{subject=$cert.GetNameInfo(0,$false);issuer=$cert.GetNameInfo(0,$true);
                    until=$cert.NotAfter.ToString('dd.MM.yyyy');thumb=$cert.Thumbprint;
                    serial=$cert.SerialNumber;valid_from=$cert.NotBefore.ToString('dd.MM.yyyy')}
            }
        })
        [Console]::WriteLine((ConvertTo-Json -InputObject @{ok=$true;items=$items} -Depth 4 -Compress))
        return 0
    }
    if($req.operation -in 'match','describe'){
        Add-Type -AssemblyName System.Security
        $content=[Security.Cryptography.Pkcs.ContentInfo]::new([Convert]::FromBase64String([string]$req.data))
        $ver=[Security.Cryptography.Pkcs.SignedCms]::new($content,$true)
        $ver.Decode([Convert]::FromBase64String([string]$req.cms))
        try{$ver.CheckSignature($true);$matched=$ver.SignerInfos.Count -gt 0}catch{$matched=$false}
        $items=@()
        if($matched -and $req.operation -eq 'describe'){
            $items=@(foreach($entry in $ver.SignerInfos){
                $c=$entry.Certificate
                if($c){
                    $ts=@($entry.UnsignedAttributes|Where-Object {$_.Oid.Value -eq '1.2.840.113549.1.9.16.2.14'}).Count -gt 0
                    [pscustomobject]@{name=$c.GetNameInfo(0,$false);thumb=$c.Thumbprint;serial=$c.SerialNumber;
                        valid_from=$c.NotBefore.ToString('dd.MM.yyyy');valid_to=$c.NotAfter.ToString('dd.MM.yyyy');has_timestamp=$ts}
                }
            })
        }
        [Console]::WriteLine((ConvertTo-Json -InputObject @{ok=$true;matched=$matched;items=$items} -Depth 4 -Compress))
        return 0
    }
    if($req.operation -eq 'verify'){
        if(!$req.cms -or !$req.data){throw 'Invalid request'}
        $stage='signature'
        Add-Type -AssemblyName System.Security
        $content=[Security.Cryptography.Pkcs.ContentInfo]::new([Convert]::FromBase64String([string]$req.data))
        $ver=[Security.Cryptography.Pkcs.SignedCms]::new($content,$true)
        $ver.Decode([Convert]::FromBase64String([string]$req.cms))
        $sigWatch=[Diagnostics.Stopwatch]::StartNew()
        $ver.CheckSignature($true)
        $sigWatch.Stop()
        if($ver.SignerInfos.Count -lt 1){throw 'No signer'}
        $items=@(foreach($entry in $ver.SignerInfos){
            $c=$entry.Certificate
            if(!$c){throw 'No certificate'}
            [pscustomobject]@{subject=$c.Subject;thumb=$c.Thumbprint}
        })
        $stage='trust'
        $trusted=$true
        $trustCode=$null
        $trustWatch=[Diagnostics.Stopwatch]::StartNew()
        $trustRoute='local'
        $useWindows=$false
        $localFailure=$false
        try {
            if (-not ('PdfUkepLocalTrust' -as [type])) {
                Add-Type -Path $LocalTrustSource
            }
            foreach ($entry in $ver.SignerInfos) {
                if ($entry.CounterSignerInfos.Count -ne 0) {$useWindows=$true}
                $verdict=[PdfUkepLocalTrust]::Evaluate($entry.Certificate,$ver.Certificates)
                if ($verdict -eq 'fallback') {$useWindows=$true; continue}
                if ($verdict -ne 'local') {
                    $trusted=$false;$trustCode=$verdict;$trustRoute='local_rejected'
                    break
                }
            }
        } catch {
            # An unavailable helper is not a trust decision; preserve the original check.
            $localFailure=$true
            $useWindows=$true
        }
        if ($trusted -and $useWindows) {
            $trustRoute=if($localFailure){'windows_only'}else{'local_then_windows'}
            try{$ver.CheckSignature($false)}catch{
                $trusted=$false;$ex=$_.Exception
                while($ex.InnerException){$ex=$ex.InnerException}
                $trustCode='{0:X8}' -f $ex.HResult
            }
        }
        $trustWatch.Stop()
        [Console]::WriteLine((ConvertTo-Json -InputObject @{ok=$true;trusted=$trusted;items=$items;code=$trustCode;signature_ms=$sigWatch.ElapsedMilliseconds;trust_ms=$trustWatch.ElapsedMilliseconds;trust_route=$trustRoute} -Depth 4 -Compress))
        return 0
    }

    throw 'Invalid request'
} catch {
    $err=$_.Exception
    while($err.InnerException){$err=$err.InnerException}
    [Console]::WriteLine((ConvertTo-Json -InputObject @{ok=$false;stage=$stage;code=('{0:X8}' -f $err.HResult)} -Compress))
    return 1
} finally {
    if($store){try{$store.Close()}catch{}}
}}
if ($Server) {
    while ($null -ne ($line = [Console]::In.ReadLine())) {
        $null = Invoke-Request $line
        [Console]::Out.Flush()
    }
    exit 0
}
exit (Invoke-Request ([Console]::In.ReadToEnd()))
