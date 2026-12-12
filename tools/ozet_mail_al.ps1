<#
 Gunluk ozet mailini uretir ve ./mailler klasorune koyar (.eml + .html + .xlsx). Mail GONDERMEZ.
 Proje klasorunun kokunden calistirin:

   powershell -ExecutionPolicy Bypass -File tools\ozet_mail_al.ps1
   ... -Out D:\baska\klasor     # varsayilan: .\mailler

 Konteynerde calistirmak icin imaji yeniden build etmek gerekmez; script konteynere gecici kopyalanir.
#>
param([string]$Out = '.\mailler')
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$compose = Join-Path $root 'deploy\docker-compose.yml'
$tmp = '/tmp/mailler'

docker compose -f $compose cp (Join-Path $PSScriptRoot 'export_daily_digest.py') orchestrator:/srv/tools/export_daily_digest.py
if ($LASTEXITCODE) { throw 'Script konteynere kopyalanamadi (stackguard calisiyor mu?).' }
docker compose -f $compose exec -T orchestrator sh -c "rm -rf $tmp && python tools/export_daily_digest.py --out $tmp"
if ($LASTEXITCODE) { throw 'Ozet uretilemedi.' }

if (Test-Path $Out) { Remove-Item -Recurse -Force $Out }
docker compose -f $compose cp "orchestrator:$tmp" $Out
if ($LASTEXITCODE) { throw 'Dosyalar konteynerden kopyalanamadi.' }
docker compose -f $compose exec -T orchestrator rm -rf $tmp
Write-Host "Hazir: $((Resolve-Path $Out).Path)"
Get-ChildItem $Out | ForEach-Object { Write-Host "  $($_.Name)" }
