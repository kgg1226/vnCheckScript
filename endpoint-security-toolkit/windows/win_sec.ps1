<#
======================================================================
 Windows 보안 점검·조치 통합 스크립트  (PC 정보 + 탐지 + 자동 조치 + 결과)
  - 한 번 실행으로: PC 정보 수집 → 보안 점검(탐지) → (동의 시) 저위험 항목 자동 조치
                    → 조치한 항목·내용 출력
  - 기준 : 주요정보통신기반시설 기술적 취약점 분석·평가(Windows) + KISA PC 점검
  - 대상 : Windows 10 / 11 (Home/Pro) / Server 2016+  (PowerShell 5.1 호환)
  - 실행 : 관리자 권한  /  보안점검조치_실행.bat 더블클릭 → 메뉴에서 번호 선택
  - 설정 : 같은 폴더의 config.txt 한 곳에서만 (시트 URL·기준값·실행 모드). 이 .ps1 은 편집 금지
  - OS 자동 판별 : 제품(10/11/Server)·버전(22H2 등)·빌드·에디션·LTSC·도메인 가입 여부를 읽어
                   지원 종료(EOL) 판정과 항목별 적용 범위(Home/Server/도메인)를 자동 조정
  - 권고 : UAC·디스크 암호화는 사용/데이터 영향이 있어 '권고'로만 표기(자동 조치 안 함)
  - 자동 적용 제외(권고/직접/담당자) : UAC, 디스크 암호화, 공유 삭제, 메신저, 무선랜,
                                      관리자 계정·그룹, RDP, 백신, Windows Update
======================================================================
#>
param(
  [switch]$Force,            # -Force : 메뉴·이메일 질문 없이 완전 무인 실행(점검 + 자동 조치)
  [switch]$CheckOnly,        # -CheckOnly : 점검만 하고 조치는 안 함
  [switch]$Restore,          # -Restore : 가장 최근 조치를 되돌림(백업 폴더의 restore.ps1 실행)
  [string]$OwnerEmail,       # 이 PC 사용자의 회사 이메일(자산 식별). 미지정 시 1회 질문/캐시
  [string]$SheetUrl,         # (선택) Google Apps Script 웹앱 URL — 결과를 구글 시트로 전송
  [string]$SheetToken,       # (선택) 시트 전송 공유 토큰(스크립트와 동일해야 기록됨)
  [string]$ConfigPath        # (선택) 설정 파일 경로. 기본: 같은 폴더의 config.txt
)

#====================== 기본 기준값 (config.txt 값이 있으면 그 값이 우선) ======================
$PolicyMaxPwAge  = 90
$PolicyMinPwLen  = 8        # 사내 기준 12자면 config.txt 에 MIN_PW_LEN=12
$PolicyMinPwAge  = 1
$PolicyLockout   = 10       # 더 엄격히 하려면 config.txt 에 LOCKOUT_THRESHOLD=5
$PolicyScreenSaverSec = 600 # 화면 보호기 대기 시간(초). 10분=600
$LockoutDuration = 30
$LockoutWindow   = 30
$EolWarnDays     = 90       # OS 지원 종료까지 남은 일수가 이 값 이하이면 '권고'
$RunMode         = 'ask'    # ask=메뉴 표시 / auto=점검+자동조치 / check=점검만
$BannerCaption   = "보안 공지"
$BannerText      = "본 PC는 회사 자산이며 무단 사용을 금합니다."
$TOOL_VERSION    = '1.1'          # 도구 버전 (Win·Mac 공통, 릴리스마다 갱신)
$TOOL_BUILD      = '2026-12-17'   # 빌드 일자
#==============================================================================================

try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}
$ErrorActionPreference = 'Continue'
$script:PASS=0; $script:FAIL=0; $script:REC=0; $script:INFO=0
$script:applied=0; $script:failed=0
$script:items=@(); $script:fixlog=@(); $script:primaryIP=''; $script:primaryMAC=''; $script:reChanged=0
$script:undo=@()   # 원복 스크립트(restore.ps1) 줄 — 조치할 때마다 '되돌리는 명령'을 쌓음

#=== 설정 파일 읽기: config.txt (신규) → sheet_config.txt (v1.0 호환). 명령줄 인자가 항상 우선 ===
$cfgDir = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
$cfgFiles = if ($ConfigPath) { @($ConfigPath) } else { @((Join-Path $cfgDir 'config.txt'), (Join-Path $cfgDir 'sheet_config.txt')) }
$cfg = @{}
foreach ($cf in $cfgFiles) {
  if (-not (Test-Path -LiteralPath $cf)) { continue }
  foreach ($line in (Get-Content -LiteralPath $cf -Encoding UTF8 -ErrorAction SilentlyContinue)) {
    if ($line -match '^\s*([A-Z_]+)\s*=\s*(.*?)\s*$' -and $matches[2] -ne '' -and -not $cfg.ContainsKey($matches[1])) { $cfg[$matches[1]] = $matches[2] }
  }
}
function CfgInt { param($key,$cur,$min,$max)
  if ($cfg.ContainsKey($key)) { $n=0; if ([int]::TryParse($cfg[$key],[ref]$n) -and $n -ge $min -and $n -le $max) { return $n }
    Write-Host "  [설정 무시] $key=$($cfg[$key]) (허용 범위 $min~$max)" -ForegroundColor DarkYellow }
  return $cur
}
if (-not $SheetUrl   -and $cfg.SHEET_URL)   { $SheetUrl   = $cfg.SHEET_URL }
if (-not $SheetToken -and $cfg.SHEET_TOKEN) { $SheetToken = $cfg.SHEET_TOKEN }
if (-not $OwnerEmail -and $cfg.OWNER_EMAIL) { $OwnerEmail = $cfg.OWNER_EMAIL }
if ($cfg.RUN_MODE -and $cfg.RUN_MODE -match '^(ask|auto|check)$') { $RunMode = $cfg.RUN_MODE.ToLower() }
$PolicyMinPwLen       = CfgInt 'MIN_PW_LEN'        $PolicyMinPwLen 8 14
$PolicyMinPwAge       = CfgInt 'MIN_PW_AGE'        $PolicyMinPwAge 1 30
$PolicyMaxPwAge       = CfgInt 'MAX_PW_AGE'        $PolicyMaxPwAge 1 999
$PolicyLockout        = CfgInt 'LOCKOUT_THRESHOLD' $PolicyLockout 1 10
$LockoutDuration      = CfgInt 'LOCKOUT_DURATION'  $LockoutDuration 1 99999
$LockoutWindow        = CfgInt 'LOCKOUT_WINDOW'    $LockoutWindow 1 99999
$PolicyScreenSaverSec = CfgInt 'SCREENSAVER_SEC'   $PolicyScreenSaverSec 60 900
$EolWarnDays          = CfgInt 'EOL_WARN_DAYS'     $EolWarnDays 0 365
# --- 스크립트 빌더(builder/)가 환경에 맞춰 넣는 값: 항목 제외·자동 조치 제외·예상 환경 ---
function CfgList { param($key) if ($cfg.ContainsKey($key)) { @($cfg[$key] -split '[,;\s]+' | Where-Object { $_ } | ForEach-Object { $_.ToUpper() }) } else { @() } }
$script:skipSet  = CfgList 'SKIP_ITEMS'     # 점검 자체를 하지 않을 항목 ID
$script:noFixSet = CfgList 'NO_FIX_ITEMS'   # 점검은 하되 자동 조치는 하지 않을 항목 ID
$ProfileName   = "$($cfg.PROFILE_NAME)"
$ExpectProduct = "$($cfg.EXPECT_PRODUCT)"; $ExpectVersion = "$($cfg.EXPECT_VERSION)"; $ExpectEdition = "$($cfg.EXPECT_EDITION)"
function Fix-Allowed { param($id,$label)
  if ($script:skipSet -contains $id -or $script:noFixSet -contains $id) { Log "  [안내] $label ($id): 담당자 설정에 따라 자동 조치 제외"; return $false }
  return $true
}

#=== OS 버전 자동 판별 + 수명주기(지원 종료일) 표 ===
# 출처: Microsoft Learn — Lifecycle FAQ / Windows 10·11 release information (기준일 2026-12).
#  * 날짜는 Microsoft 공지에 따라 바뀔 수 있음. 표에 없는 더 새로운 빌드는 '미등록(신규 추정)'으로 처리.
#  * HP = Home/Pro 계열, EE = Enterprise/Education 계열, LTSC/IoT = 장기 서비스 채널
$WinLifecycle = @(
  # Build  Product        Version      HP            EE            LTSC          IoT
  @(19044,'Windows 10',   '21H2',     '2023-06-13','2024-06-11','2027-01-12','2032-01-13'),
  @(19045,'Windows 10',   '22H2',     '2025-10-14','2025-10-14','',          ''),
  @(17763,'Windows 10',   '1809',     '2020-11-10','2021-05-11','2029-01-09','2029-01-09'),
  @(14393,'Windows 10',   '1607',     '2018-04-10','2019-04-09','2026-10-13','2026-10-13'),
  @(22000,'Windows 11',   '21H2',     '2023-10-10','2024-10-08','',          ''),
  @(22621,'Windows 11',   '22H2',     '2024-10-08','2025-10-14','',          ''),
  @(22631,'Windows 11',   '23H2',     '2025-11-11','2026-11-10','',          ''),
  @(26100,'Windows 11',   '24H2',     '2026-10-13','2027-10-12','2029-10-09','2034-10-10'),
  @(26200,'Windows 11',   '25H2',     '2027-10-12','2028-10-10','',          '')
)
# Windows Server(연장 지원 종료일). Server 2025 날짜는 [불확실] — 적용 전 Microsoft Learn에서 재확인
$SrvLifecycle = @{ 14393=@('Windows Server 2016','2027-01-12'); 17763=@('Windows Server 2019','2029-01-09'); 20348=@('Windows Server 2022','2031-10-14'); 26100=@('Windows Server 2025','2034-10-10') }

function Get-OsProfile {
  $o  = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
  $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
  $b = 0; [int]::TryParse("$($cv.CurrentBuild)",[ref]$b) | Out-Null
  if ($b -eq 0 -and $o) { [int]::TryParse("$($o.BuildNumber)",[ref]$b) | Out-Null }
  $ed = "$($cv.EditionID)"
  $pt = if ($o -and $o.ProductType) { [int]$o.ProductType } else { 1 }
  $p = [ordered]@{
    build=$b; ubr="$($cv.UBR)"; version="$(if($cv.DisplayVersion){$cv.DisplayVersion}else{$cv.ReleaseId})"
    editionId=$ed; caption="$($o.Caption)"; productType=$pt
    isServer=($pt -ne 1); isHome=($ed -match 'Core' -or "$($o.Caption)" -match 'Home')
    isLTSC=($ed -match 'EnterpriseS|LTSC' -or "$($o.Caption)" -match 'LTSC|LTSB'); isIoT=($ed -match 'IoT')
    channel=''; product=''; eolDate=''; daysLeft=$null; status='미등록'; esu=''
    psVersion="$($PSVersionTable.PSVersion)"; supportedByTool=$true
  }
  if ($p.isServer) {
    $p.channel='Server'
    if ($SrvLifecycle.ContainsKey($b)) { $p.product=$SrvLifecycle[$b][0]; $p.eolDate=$SrvLifecycle[$b][1] } else { $p.product="Windows Server (build $b)" }
  } else {
    $p.product = if ($b -ge 22000) {'Windows 11'} elseif ($b -ge 10240) {'Windows 10'} else {"Windows (build $b)"}
    $p.channel = if ($p.isLTSC -and $p.isIoT) {'IoT'} elseif ($p.isLTSC) {'LTSC'} elseif ($ed -match 'Enterprise|Education') {'EE'} else {'HP'}
    $row = $WinLifecycle | Where-Object { $_[0] -eq $b } | Select-Object -First 1
    if ($row) {
      $p.eolDate = switch ($p.channel) { 'HP' {$row[3]} 'EE' {$row[4]} 'LTSC' {$row[5]} 'IoT' {$row[6]} }
      if (-not $p.version) { $p.version = $row[2] }
    } elseif ($b -ge 10240 -and $b -lt 19045 -and -not $p.isLTSC) { $p.eolDate='2023-06-13'   # 21H2 이전 Windows 10 GA 채널은 모두 종료
    } elseif ($b -lt 10240) { $p.eolDate='2023-01-10' }                                       # Windows 7/8.1 등
  }
  if ($p.eolDate) {
    $p.daysLeft = [int][math]::Floor(([datetime]::ParseExact($p.eolDate,'yyyy-MM-dd',$null) - (Get-Date).Date).TotalDays)
    $p.status = if ($p.daysLeft -lt 0) {'지원 종료'} elseif ($p.daysLeft -le $EolWarnDays) {'종료 임박'} else {'지원 중'}
  } elseif ($b -gt 26200 -or ($p.isServer -and $b -gt 26100)) { $p.status='미등록(신규 추정)' }
  # Windows 10 지원 종료 후 ESU(확장 보안 업데이트) 라이선스 감지(최선 노력 — 미감지가 '미가입'을 뜻하지는 않음)
  if ($p.product -eq 'Windows 10' -and $p.status -eq '지원 종료') {
    try { $e = @(Get-CimInstance SoftwareLicensingProduct -Filter "LicenseStatus=1" -ErrorAction Stop | Where-Object { $_.Name -match 'ESU' })
          if ($e.Count -gt 0) { $p.esu = ($e | Select-Object -First 1).Name } } catch {}
  }
  if ($b -lt 10240 -or $PSVersionTable.PSVersion -lt [version]'5.1') { $p.supportedByTool = $false }
  [pscustomobject]$p
}
$OsP = Get-OsProfile

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { Write-Host "관리자 권한이 필요합니다. '보안점검조치_실행.bat'으로 실행하세요." -ForegroundColor Red; exit 1 }

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host " Windows 보안 점검 및 조치   v$TOOL_VERSION  (빌드 $TOOL_BUILD)" -ForegroundColor Cyan
Write-Host ("  감지된 OS : {0} {1} (build {2}.{3}) / {4}{5}" -f $OsP.product,$OsP.version,$OsP.build,$OsP.ubr,$OsP.editionId,$(if($OsP.isServer){' [서버]'}else{''}))
Write-Host ("  지원 상태 : {0}{1}" -f $OsP.status,$(if($OsP.eolDate){" (종료일 $($OsP.eolDate))"}else{''})) -ForegroundColor $(if($OsP.status -eq '지원 종료'){'Red'}elseif($OsP.status -eq '종료 임박'){'Yellow'}else{'Gray'})
Write-Host "============================================================" -ForegroundColor Cyan

#=== 실행 모드 결정: 명령줄 > config.txt(RUN_MODE) > 메뉴 ===
$interactive = [Environment]::UserInteractive -and -not [Console]::IsInputRedirected
if (-not ($CheckOnly -or $Restore -or $Force)) {
  if ($RunMode -eq 'check') { $CheckOnly = $true }
  elseif ($RunMode -eq 'auto' -or -not $interactive) { }   # 기본 동작(점검 + 자동 조치)
  else {
    Write-Host ""
    Write-Host "  [1] 점검 + 저위험 항목 자동 조치  (권장, Enter)" -ForegroundColor Green
    Write-Host "  [2] 점검만 하기  (설정 변경 없음)"
    Write-Host "  [3] 지난 조치 되돌리기(원복)"
    Write-Host "  [Q] 종료"
    $sel = (Read-Host "번호를 입력하세요").Trim()
    switch -regex ($sel) {
      '^(|1)$' { }
      '^2$'    { $CheckOnly = $true }
      '^3$'    { $Restore = $true }
      default  { Write-Host "종료합니다."; exit 0 }
    }
  }
}
if (-not $OsP.supportedByTool -and -not $CheckOnly -and -not $Restore) {
  Write-Host "※ 이 OS/PowerShell($($OsP.psVersion))은 도구 지원 범위(Windows 10+, PowerShell 5.1+) 밖입니다. 안전을 위해 '점검만' 수행합니다." -ForegroundColor Yellow
  $CheckOnly = $true
}

$ts     = Get-Date -Format 'yyyyMMdd_HHmmss'
$hostnm = $env:COMPUTERNAME
$arch   = $env:PROCESSOR_ARCHITECTURE
$base = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
try { $wt = Join-Path $base '.__wtest'; [IO.File]::WriteAllText($wt,'x'); Remove-Item $wt -Force -ErrorAction SilentlyContinue }
catch { $base = [Environment]::GetFolderPath('Desktop') }

#=== 원복 모드: 가장 최근 백업 폴더의 restore.ps1 실행 ===
if ($Restore) {
  $cands = @()
  foreach ($d in @($base, [Environment]::GetFolderPath('Desktop')) | Select-Object -Unique) {
    $cands += @(Get-ChildItem -LiteralPath $d -Directory -Filter 'WinSec_백업_*' -ErrorAction SilentlyContinue | Where-Object { Test-Path (Join-Path $_.FullName 'restore.ps1') })
  }
  $last = $cands | Sort-Object LastWriteTime -Descending | Select-Object -First 1
  if (-not $last) { Write-Host "되돌릴 백업(restore.ps1)을 찾지 못했습니다. (v1.0 백업은 폴더의 .reg 파일을 더블클릭해 복원)" -ForegroundColor Yellow; exit 1 }
  Write-Host "최근 백업: $($last.FullName)" -ForegroundColor Cyan
  if (-not $Force -and $interactive) { if ((Read-Host "이 시점으로 되돌릴까요? (Y/N)").Trim() -notmatch '^[Yy]') { Write-Host "취소했습니다."; exit 0 } }
  & (Join-Path $last.FullName 'restore.ps1')
  Write-Host "원복 완료. PC를 재부팅하면 모든 설정이 반영됩니다." -ForegroundColor Green
  exit 0
}
$report    = Join-Path $base "WinSec_${hostnm}_${ts}.txt"
$backupDir = Join-Path $base "WinSec_백업_${hostnm}_${ts}"
$jsonPath  = Join-Path $base "WinSec_${hostnm}_${ts}.json"
if (Test-Path $report) { Remove-Item $report -Force -ErrorAction SilentlyContinue }

function Out-R { param([string]$t = "") Write-Host $t; Add-Content -Path $report -Value $t -Encoding UTF8 }
function Log   { param([string]$t = "") Out-R $t; if ($t -match '^\s+\[(적용|유지|실패|안내)\]\s*(.+)$') { $script:fixlog += [pscustomobject]@{ status=$matches[1]; text=($matches[2]).Trim() } } }
function HR { Out-R "----------------------------------------------------------------------" }
function Section { param($t) Out-R ""; Out-R "==================== $t ===================="; Out-R "" }
function Get-SecVal { param($lines,$key)
  $m = $lines | Select-String "^\s*$key\s*=" | Select-Object -First 1
  if ($m) { ($m.Line -split '=',2)[1].Trim() } else { $null }
}
function RegVal { param($path,$name) (Get-ItemProperty -Path $path -Name $name -ErrorAction SilentlyContinue).$name }
function Shown($v) { if ($null -ne $v -and "$v" -ne "") { "$v" } else { "미설정" } }

function Set-RegValue {
  param($path,$name,$type,$value,$desc)
  try {
    if (-not (Test-Path $path)) { New-Item -Path $path -Force | Out-Null }
    $cur = (Get-ItemProperty -Path $path -Name $name -ErrorAction SilentlyContinue).$name
    if ("$cur" -eq "$value") { Log "  [유지] $desc (이미 $value)"; return }
    if ($null -ne $cur) { Add-Undo ("New-ItemProperty -Path '{0}' -Name '{1}' -PropertyType {2} -Value '{3}' -Force | Out-Null" -f $path,$name,$type,("$cur" -replace "'","''")) }
    else { Add-Undo ("Remove-ItemProperty -Path '{0}' -Name '{1}' -ErrorAction SilentlyContinue" -f $path,$name) }
    New-ItemProperty -Path $path -Name $name -PropertyType $type -Value $value -Force | Out-Null
    $new = (Get-ItemProperty -Path $path -Name $name -ErrorAction SilentlyContinue).$name
    if ("$new" -eq "$value") { Log "  [적용] $desc : '$(if($null -ne $cur){$cur}else{'없음'})' -> '$value'"; $script:applied++ }
    else { Log "  [실패] $desc (적용 후 값=$new)"; $script:failed++ }
  } catch { Log "  [실패] $desc : $($_.Exception.Message)"; $script:failed++ }
}

function Add-Undo { param([string]$cmd) $script:undo += $cmd }
function Write-RestoreScript {
  # 조치 역순으로 되돌림. UTF-8 BOM 으로 저장(한글 포함 시 CP949 환경 파싱 오류 방지)
  $lines = @('# WinSec 원복 스크립트 — 관리자 PowerShell에서 실행하거나, 보안점검조치_실행.bat 메뉴 [3] 사용',
             "# 생성: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') / 호스트 $hostnm / 도구 v$TOOL_VERSION",
             '$ErrorActionPreference = ''Continue''',
             '$here = Split-Path -Parent $MyInvocation.MyCommand.Path')
  $rev = @($script:undo); [array]::Reverse($rev)
  foreach ($u in $rev) { $lines += ("try {{ {0} }} catch {{ Write-Host ('  [원복 실패] ' + '{1}' + ' : ' + `$_.Exception.Message) }}" -f $u, ($u -replace "'","''")) }
  $lines += 'Write-Host "  원복 명령 ' + $rev.Count + '건 실행 완료"'
  try { [IO.File]::WriteAllLines((Join-Path $backupDir 'restore.ps1'), [string[]]$lines, (New-Object System.Text.UTF8Encoding $true)); Log "  - 원복 스크립트: restore.ps1 ($($rev.Count)건)" }
  catch { Log "  - 원복 스크립트 저장 실패: $($_.Exception.Message)" }
}

function Reassess {
  param($id,$newResult,$newEvidence)
  $it = $script:items | Where-Object { $_.id -eq $id } | Select-Object -First 1
  if (-not $it) { return }
  $oldResult = $it.result
  $oldEv = ($it.evidence -join '; ')
  if ($oldResult -ne $newResult) {
    switch ($oldResult) { "양호" { $script:PASS-- } "취약" { $script:FAIL-- } "권고" { $script:REC-- } default { $script:INFO-- } }
    switch ($newResult) { "양호" { $script:PASS++ } "취약" { $script:FAIL++ } "권고" { $script:REC++ } default { $script:INFO++ } }
    Out-R ("  [{0}] {1}" -f $id,$it.title)
    Out-R ("      조치 전 : {0}  |  {1}" -f $oldResult,$oldEv)
    Out-R ("      조치 후 : {0}  |  {1}" -f $newResult,$newEvidence)
    $it.result = $newResult
    if ($newEvidence) { $it.evidence = "[조치 전] $oldEv  ->  [조치 후] $newEvidence" }
    $script:reChanged++
  }
}

function Emit {
  param($id,$title,$result,$evidence,$basis,$fix)
  if ($script:skipSet -contains $id) { return }
  if ($script:noFixSet -contains $id -and $fix) { $fix = @(@($fix) | ForEach-Object { $_ -replace '^자동 조치 ▶[^.]*\.\s*','자동 조치 제외(담당자 설정) ▶ 직접 또는 담당자 처리. ' }) }
  Out-R "######################################################################"
  Out-R "[ID]     : $id"
  Out-R "[항목]   : $title"
  Out-R "[Result] : $result"
  if ($evidence) { $ev=@($evidence); Out-R "[근거]   : $($ev[0])"; if ($ev.Count -gt 1) { $ev[1..($ev.Count-1)] | ForEach-Object { Out-R "           $_" } } }
  if ($basis)    { Out-R "[기준]   : $basis" }
  if ($fix)      { $fx=@($fix); Out-R "[조치]   : $($fx[0])";       if ($fx.Count -gt 1) { $fx[1..($fx.Count-1)] | ForEach-Object { Out-R "           $_" } } }
  $evj = if ($evidence) { (@($evidence) -join ' / ') } else { '' }
  $fxj = if ($fix)      { (@($fix) -join ' / ') } else { '' }
  $script:items += [pscustomobject]@{ id=$id; title=$title; result=$result; evidence=$evj; basis="$basis"; action=$fxj }
  switch ($result) {
    "양호" { $script:PASS++ }
    "취약" { $script:FAIL++ }
    "권고" { $script:REC++ }
    default { $script:INFO++ }
  }
  HR
}

function Save-Result {
  $pcObj = [ordered]@{
    hostname="$hostnm"; user="$env:USERNAME"
    manufacturer="$($cs.Manufacturer)"; model="$($cs.Model)"; serial="$($bios.SerialNumber)"
    cpu="$($cpu.Name)"; ramGB=$ramGB; diskGB=$diskGB; freeGB=$freeGB
    os="$($os.Caption)"; edition="$editionName"; build="$bld"; arch="$arch"
    domain=$(if($cs.PartOfDomain){"$($cs.Domain)"}else{"$($cs.Workgroup)"})
    lastBoot=$(if($os.LastBootUpTime){$os.LastBootUpTime.ToString('s')}else{''})
    installDate=$(if($os.InstallDate){$os.InstallDate.ToString('yyyy-MM-dd')}else{''})
    mfgDate="$mfgDate"
    ip="$script:primaryIP"; mac="$script:primaryMAC"
    osSupport="$($OsP.status)"; osEolDate="$($OsP.eolDate)"
  }
  $osObj = [ordered]@{
    family='Windows'; product="$($OsP.product)"; version="$($OsP.version)"; build="$($OsP.build).$($OsP.ubr)"
    edition="$($OsP.editionId)"; channel="$($OsP.channel)"; isServer=[bool]$OsP.isServer
    domainJoined=[bool]$cs.PartOfDomain; supportStatus="$($OsP.status)"; eolDate="$($OsP.eolDate)"
    daysLeft=$OsP.daysLeft; esu="$($OsP.esu)"; psVersion="$($OsP.psVersion)"
  }
  $profObj = [ordered]@{
    name="$ProfileName"; expectProduct="$ExpectProduct"; expectVersion="$ExpectVersion"; expectEdition="$ExpectEdition"
    match=($script:profileDiff.Count -eq 0); diff=@($script:profileDiff)
    skipItems=@($script:skipSet); noFixItems=@($script:noFixSet)
  }
  $obj = [ordered]@{
    schema='winsec/1'; toolVersion="$TOOL_VERSION"; toolBuild="$TOOL_BUILD"; collectedAt=(Get-Date -Format 's'); ownerEmail="$OwnerEmail"; token="$SheetToken"
    pc=$pcObj; osProfile=$osObj; buildProfile=$profObj
    summary=[ordered]@{ pass=$script:PASS; vuln=$script:FAIL; rec=$script:REC; info=$script:INFO; applied=$script:applied; failed=$script:failed }
    items=@($script:items); remediation=@($script:fixlog)
  }
  $json = $obj | ConvertTo-Json -Depth 6
  try { $json | Out-File -FilePath $jsonPath -Encoding UTF8; Out-R " JSON 결과 : $jsonPath" } catch { Out-R " JSON 저장 실패 : $($_.Exception.Message)" }
  if ($SheetUrl) {
    try {
      $resp = Invoke-RestMethod -Uri $SheetUrl -Method Post -Body $json -ContentType 'application/json; charset=utf-8' -TimeoutSec 25
      if ("$resp" -match '"ok"\s*:\s*true' -or $resp.ok -eq $true) { Out-R " Google Sheet 전송 : 완료" }
      else { Out-R " Google Sheet 전송 실패 — 웹앱을 '모든 사용자' 접근으로 (재)배포했는지 확인하세요. JSON은 로컬에 저장됨" }
    } catch { Out-R " Google Sheet 전송 실패 : $($_.Exception.Message)" }
  }
}

$os    = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
$cv    = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
$disp  = $cv.DisplayVersion; if (-not $disp) { $disp = $cv.ReleaseId }
$bld   = "$($cv.CurrentBuild).$($cv.UBR)"
$isHome = ($cv.EditionID -match 'Core') -or ($os.Caption -match 'Home')
$editionName = if ($OsP.isLTSC) {'Enterprise LTSC'} elseif ($OsP.isServer) {'Server'} elseif ($cv.EditionID -match 'Enterprise' -or $os.Caption -match 'Enterprise') {'Enterprise'} elseif ($cv.EditionID -match 'Education') {'Education'} elseif ($cv.EditionID -match 'Pro' -or $os.Caption -match 'Pro') {'Pro'} elseif ($isHome) {'Home'} else {'기타'}

# 담당자(사용 PC 소유자) 이메일 — 자산 식별용 (1회 질문 후 owner.txt에 캐시)
$ownerFile = Join-Path $base 'owner.txt'
if (-not $OwnerEmail -and (Test-Path $ownerFile)) { try { $OwnerEmail = ((Get-Content $ownerFile -TotalCount 1)[0]).Trim() } catch {} }
if (-not $OwnerEmail -and -not $Force) {
  $OwnerEmail = (Read-Host "이 PC 사용자의 회사 이메일을 입력하세요 (예: you@example.com / 모르면 그냥 Enter)").Trim()
  if ($OwnerEmail) { try { Set-Content -Path $ownerFile -Value $OwnerEmail -Encoding UTF8 } catch {} }
}

# --- 빌더에서 지정한 예상 환경과 실제 환경 비교(불일치 시 경고만, 실행은 계속) ---
$script:profileDiff = @()
if ($ExpectProduct -and $OsP.product -ne $ExpectProduct) { $script:profileDiff += "제품 예상 '$ExpectProduct' ≠ 실제 '$($OsP.product)'" }
if ($ExpectVersion -and $OsP.version -ne $ExpectVersion) { $script:profileDiff += "버전 예상 '$ExpectVersion' ≠ 실제 '$($OsP.version)'" }
if ($ExpectEdition) {
  $edOk = if ($ExpectEdition -eq 'LTSC') { $editionName -match 'LTSC' } else { $editionName -eq $ExpectEdition }
  if (-not $edOk) { $script:profileDiff += "에디션 예상 '$ExpectEdition' ≠ 실제 '$editionName'" }
}
Out-R "======================================================================"
Out-R " Windows 보안 점검·조치 결과 (주정통 기술적 취약점 가이드 기준)"
Out-R " 호스트  : $hostnm   /   사용자 : $env:USERNAME"
Out-R " 점검시각: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
Out-R " 도구버전: v$TOOL_VERSION  (빌드 $TOOL_BUILD)"
Out-R " Windows : $($os.Caption) ($disp, build $bld) [$arch] / 에디션 $editionName"
Out-R (" OS 판별 : {0} {1} / 채널 {2} / 지원 상태 {3}{4}" -f $OsP.product,$OsP.version,$OsP.channel,$OsP.status,$(if($OsP.eolDate){" (종료일 $($OsP.eolDate), 남은 $($OsP.daysLeft)일)"}else{''}))
if ($ProfileName -or $ExpectProduct) { Out-R " 프로필  : $(if($ProfileName){$ProfileName}else{'(이름 없음)'}) / 예상 환경 $ExpectProduct $ExpectVersion $ExpectEdition → $(if($script:profileDiff.Count -eq 0){'일치'}else{'불일치: ' + ($script:profileDiff -join '; ') + ' — 이 PC용 패키지인지 확인'})" }
if ($script:skipSet.Count -gt 0)  { Out-R " 점검 제외 : $($script:skipSet -join ', ')" }
if ($script:noFixSet.Count -gt 0) { Out-R " 자동 조치 제외 : $($script:noFixSet -join ', ')" }
Out-R " 설정    : $(if(Test-Path (Join-Path $cfgDir 'config.txt')){'config.txt'}elseif(Test-Path (Join-Path $cfgDir 'sheet_config.txt')){'sheet_config.txt(v1.0 호환)'}else{'기본값'}) / 최소길이 ${PolicyMinPwLen}자 · 잠금 ${PolicyLockout}회 · 화면보호기 ${PolicyScreenSaverSec}초 / 모드 $(if($CheckOnly){'점검만'}else{'점검+자동조치'})"
Out-R "======================================================================"

#====================================================================== 0. PC 정보(자산)
Section "0. PC 정보 (자산)"
$cs   = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
$bios = Get-CimInstance Win32_BIOS -ErrorAction SilentlyContinue
$cpu  = Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue | Select-Object -First 1
$sd   = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$env:SystemDrive'" -ErrorAction SilentlyContinue
$ramGB  = if ($cs.TotalPhysicalMemory) { [math]::Round($cs.TotalPhysicalMemory/1GB,1) } else { '?' }
$diskGB = if ($sd.Size) { [math]::Round($sd.Size/1GB,1) } else { '?' }
$freeGB = if ($sd.FreeSpace) { [math]::Round($sd.FreeSpace/1GB,1) } else { '?' }
$mfgDate = if ($bios.ReleaseDate) { $bios.ReleaseDate.ToString('yyyy-MM-dd') } else { '' }
Out-R ("  컴퓨터 이름   : {0}" -f $hostnm)
Out-R ("  제조사/모델   : {0} / {1}" -f $cs.Manufacturer, $cs.Model)
Out-R ("  시리얼 번호   : {0}" -f $bios.SerialNumber)
Out-R ("  CPU           : {0}" -f $cpu.Name)
Out-R ("  메모리(RAM)   : {0} GB" -f $ramGB)
Out-R ("  시스템 디스크 : {0} {1} GB (여유 {2} GB)" -f $env:SystemDrive, $diskGB, $freeGB)
Out-R ("  운영체제      : {0} ({1}, build {2}) [{3}] / {4}" -f $os.Caption, $disp, $bld, $arch, $editionName)
Out-R ("  도메인/그룹   : {0}" -f $(if($cs.PartOfDomain){"도메인 $($cs.Domain)"}else{"워크그룹 $($cs.Workgroup)"}))
Out-R ("  현재 사용자   : {0}" -f $env:USERNAME)
Out-R ("  마지막 부팅   : {0}" -f $(if($os.LastBootUpTime){$os.LastBootUpTime.ToString('yyyy-MM-dd HH:mm')}else{'?'}))
Out-R ("  OS 설치일     : {0}" -f $(if($os.InstallDate){$os.InstallDate.ToString('yyyy-MM-dd')}else{'?'}))
Out-R ("  제조일(BIOS)  : {0}" -f $(if($mfgDate){$mfgDate}else{'확인 불가'}))
$nics = Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "IPEnabled=True" -ErrorAction SilentlyContinue
foreach ($nc in @($nics)) {
  $ipv4 = @($nc.IPAddress | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' })
  if ($ipv4.Count -gt 0) {
    if (-not $script:primaryIP) { $script:primaryIP = "$($ipv4[0])"; $script:primaryMAC = "$($nc.MACAddress)" }
    Out-R ("  네트워크      : {0}" -f $nc.Description); Out-R ("                  IP {0} / MAC {1}" -f ($ipv4 -join ', '), $nc.MACAddress)
  }
}
HR
# --- OS 프로필에 따른 적용 범위 자동 조정 ---
$script:isDomain = [bool]$cs.PartOfDomain
Out-R "[OS별 적용 범위 — 자동 판별]"
if ($OsP.isServer) { Out-R "  · 서버 OS 감지 : 서비스(IIS·FTP·라우팅 등)는 업무용일 수 있어 자동 중지하지 않고 '담당자 문의'로 전환" }
if ($script:isDomain) { Out-R "  · 도메인 가입 PC : 계정 정책(암호·잠금)은 도메인 GPO가 우선하므로 로컬 조치를 생략하고 '담당자 문의'로 전환" }
if ($OsP.isHome) { Out-R "  · Home 에디션 : 그룹 정책 편집기·BitLocker 관리 도구가 없어 해당 항목 안내를 Home 기준으로 표시" }
if ($OsP.isLTSC) { Out-R "  · LTSC/IoT 채널 : 기능 업데이트 대신 LTSC 수명주기로 지원 종료를 판정" }
if (-not $OsP.supportedByTool) { Out-R "  · 도구 지원 범위 밖(Windows 10 미만 또는 PowerShell 5.1 미만) : 점검만 수행, 일부 항목은 '정보'" }
if (-not ($OsP.isServer -or $script:isDomain -or $OsP.isHome -or $OsP.isLTSC) -and $OsP.supportedByTool) { Out-R "  · 일반 클라이언트(Pro/Enterprise) : 전체 항목 표준 기준 적용" }
HR

Out-R "[안내]  ※ 잘 모르겠으면 정보보호 담당자에게 문의하세요"
Out-R " 이 도구는 ① PC 정보 수집 → ② 보안 점검(탐지) → ③ 동의 시 저위험 항목 자동 조치"
Out-R " → ④ 조치한 항목·내용 출력 순으로 동작합니다."
Out-R " 각 항목 [조치] 줄 표시:"
Out-R "  · '자동 조치 ▶' : 이 도구가 곧바로 처리합니다 (아래 '조치 결과'에 적용 내역)."
Out-R "  · '직접 조치 ▶' : Windows '설정' 앱에서 적힌 순서(→)대로 바꿉니다."
Out-R "  · '권고 ▶'      : 사용/데이터 영향이 있어 자동 적용하지 않는 권고 항목입니다."
Out-R "  · '담당자 문의 ▶': 판단이 필요해 정보보호 담당자가 처리합니다."
Out-R "----------------------------------------------------------------------"
# 로컬 보안 정책 1회 추출(읽기 전용; secedit는 Home에서도 사용 가능)
$sec = $null
if ($admin) {
  try { $cfg = Join-Path $env:TEMP "secpol_$ts.cfg"; secedit /export /cfg $cfg /quiet 2>$null | Out-Null
        if (Test-Path $cfg) { $sec = Get-Content $cfg; Remove-Item $cfg -Force -ErrorAction SilentlyContinue } } catch {}
}

#====================================================================== 1. 계정 관리
Section "1. 계정 관리"

# PC-01 패스워드 최대 사용기간
$maxAge = if ($sec) { [int](Get-SecVal $sec 'MaximumPasswordAge') } else { $null }
if ($null -ne $maxAge) {
  $R = if ($maxAge -gt 0 -and $maxAge -le $PolicyMaxPwAge) {"양호"} else {"권고"}
  $ev = "최대 사용기간 = $(if($maxAge -le 0){"$maxAge (만료 안 함)"}else{"${maxAge}일"})"
} else { $R="정보"; $ev="secedit 읽기 실패(관리자 필요)" }
Emit "PC-01" "패스워드 최대 사용기간" $R $ev "강제 만료는 정책 사안이라 자동 적용하지 않음 (최신 가이드는 주기적 강제 만료 비권장 / ISMS-P 심사 기준에 따라 결정)" '권고 ▶ 패스워드 만료 주기는 사용 마찰이 있어 자동 적용하지 않습니다. 적용하려면 정보보호 담당자가 GPO/수동으로 (예: net accounts /maxpwage:90).'

# PC-02 패스워드 최소 길이 (길이만 — 복잡성과 분리)
$minLen = if ($sec) { [int](Get-SecVal $sec 'MinimumPasswordLength') } else { $null }
if ($null -ne $minLen) { $R = if ($minLen -ge $PolicyMinPwLen) {"양호"} else {"취약"}; $ev="최소 암호 길이 = ${minLen}자 (기준 ${PolicyMinPwLen}자)" }
else { $R="정보"; $ev="secedit 읽기 실패(관리자 필요)" }
Emit "PC-02" "패스워드 최소 길이" $R $ev "${PolicyMinPwLen}자 이상이면 양호 (config.txt MIN_PW_LEN 으로 조정 — 길이와 복잡성은 별도 항목)" '자동 조치 ▶ 이 도구가 자동으로 처리합니다 (아래 조치 결과 참고).  (직접: net accounts /minpwlen:8 — 사내 기준 12자면 minpwlen:12)'

# ADD-05 패스워드 복잡성
$cplx = if ($sec) { Get-SecVal $sec 'PasswordComplexity' } else { $null }
if ($null -ne $cplx) { $R = if ($cplx -eq '1') {"양호"} else {"취약"}; $ev="PasswordComplexity = $cplx (1=사용,0=미사용)" }
else { $R="정보"; $ev="secedit 읽기 실패(관리자 필요)" }
$fixCplx = if ($isHome) { '자동 조치 ▶ 이 도구가 자동으로 처리합니다 (아래 조치 결과 참고).  [Home 에디션은 화면(그룹 정책)에서 켤 수 없어 자동 조치 도구 또는 담당자 적용이 필요합니다]' } else { '자동 조치 ▶ 이 도구가 자동으로 처리합니다 (아래 조치 결과 참고).  [Pro/Enterprise는 직접도 가능: secpol.msc → 암호 정책 → 암호는 복잡성을 만족해야 함 → 사용]' }
Emit "ADD-05" "패스워드 복잡성 설정" $R $ev "암호에 대/소문자·숫자·기호를 섞도록 강제하는 설정. 사용(1)이면 양호 (12자 이상 긴 정책이면 예외 검토 가능)" $fixCplx

# ADD-06 패스워드 최소 사용기간
$minAge = if ($sec) { [int](Get-SecVal $sec 'MinimumPasswordAge') } else { $null }
if ($null -ne $minAge) { $R = if ($minAge -ge $PolicyMinPwAge) {"양호"} else {"취약"}; $ev="최소 사용기간 = ${minAge}일" }
else { $R="정보"; $ev="secedit 읽기 실패(관리자 필요)" }
Emit "ADD-06" "패스워드 최소 사용기간" $R $ev "암호를 바꾼 뒤 최소 며칠은 다시 못 바꾸게 막는 설정(옛 암호로 즉시 되돌리기 차단). 1일 이상이면 양호. ※ 매일 바꾸라는 뜻이 아닙니다" '자동 조치 ▶ 이 도구가 자동으로 처리합니다 (아래 조치 결과 참고).  (직접: net accounts /minpwage:1)'

# ADD-07 계정 잠금 임계값
$lockout = if ($sec) { Get-SecVal $sec 'LockoutBadCount' } else { $null }
if ($null -ne $lockout) { $lc=[int]$lockout; $R = if ($lc -ge 1 -and $lc -le $PolicyLockout) {"양호"} else {"취약"}; $ev="잠금 임계값 = ${lc}회 (0=잠금 안 함)" }
else { $R="정보"; $ev="secedit 읽기 실패(관리자 필요)" }
Emit "ADD-07" "계정 잠금 임계값" $R $ev "암호를 정해진 횟수 틀리면 계정을 잠그는 설정. 1~10회면 양호 (주정통 권장 5회 이하·Windows 11 기본 10회). 0=무제한은 취약" '자동 조치 ▶ 이 도구가 자동으로 처리합니다 (아래 조치 결과 참고).  (직접: net accounts /lockoutthreshold:10 /lockoutduration:30 /lockoutwindow:30)'

# ADD-08 해독 가능한 암호화로 암호 저장 해제
$clear = if ($sec) { Get-SecVal $sec 'ClearTextPassword' } else { $null }
if ($null -ne $clear) { $R = if ($clear -eq '0') {"양호"} else {"취약"}; $ev="ClearTextPassword(가역 암호화 저장) = $clear (0=해제)" }
else { $R="정보"; $ev="secedit 읽기 실패(관리자 필요)" }
Emit "ADD-08" "해독 가능한 암호화로 암호 저장 해제" $R $ev "해제(0)면 양호" '담당자 문의 ▶ 보통 기본값(해제)이라 조치 불필요. 만약 취약으로 나오면 정보보호 담당자에게 알리세요 (드문 경우)'

# ADD-03 Guest 계정 비활성화
try {
  $guest = Get-LocalUser -ErrorAction Stop | Where-Object { $_.SID.Value -like '*-501' } | Select-Object -First 1
  if ($guest -and -not $guest.Enabled) { $R="양호" } elseif ($guest) { $R="취약" } else { $R="정보" }
  $ev = if($guest){"Guest($($guest.Name)) 사용함=$($guest.Enabled)"}else{'Guest 계정 미확인'}
} catch { $R="정보"; $ev="Get-LocalUser 실패" }
Emit "ADD-03" "Guest 계정 비활성화" $R $ev "비활성화면 양호" '자동 조치 ▶ 이 도구가 자동으로 처리합니다 (아래 조치 결과 참고).  (직접: net user guest /active:no)'

# ADD-09 Administrator 기본 계정 (이름 변경 / 비활성)  ※ Home 대응
try {
  $adm = Get-LocalUser -ErrorAction Stop | Where-Object { $_.SID.Value -like '*-500' } | Select-Object -First 1
  if (-not $adm) { $R="정보"; $ev="기본 관리자 계정 미확인" }
  elseif (-not $adm.Enabled) { $R="양호"; $ev="기본 관리자($($adm.Name)) 비활성 상태 (위험 낮음)" }
  elseif ($adm.Name -ieq 'Administrator') { $R="취약"; $ev="기본 관리자 계정이 'Administrator'(활성)" }
  else { $R="양호"; $ev="기본 관리자 계정 이름 변경됨($($adm.Name))" }
} catch { $R="정보"; $ev="Get-LocalUser 실패" }
$fixAdm = if ($isHome) { '담당자 문의 ▶ [Home] 보통 기본 관리자 계정이 꺼져 있어 조치 불필요. 켜져 있으면(취약) 정보보호 담당자에게 알리세요 — 비활성/이름변경은 담당자가 처리' } else { '담당자 문의 ▶ [Pro/Enterprise] 기본 관리자 계정 비활성/이름변경은 정보보호 담당자가 판단해 처리' }
Emit "ADD-09" "Administrator 기본 계정 이름 변경/비활성" $R $ev "기본 관리자 계정이 비활성이거나 이름이 변경되어 있으면 양호 (Home은 기본 비활성이면 충족)" $fixAdm

# ADD-10 관리자 그룹 최소 인원
try {
  $admins = @(Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | ForEach-Object { $_.Name })
  $ev = "Administrators 구성원 ($($admins.Count)명) → $($admins -join ', ')"
} catch { $ev = "Get-LocalGroupMember 실패 → net localgroup Administrators 확인" }
Emit "ADD-10" "관리자 그룹 최소 인원" "정보" $ev "관리자 권한 계정이 업무상 필요한 최소 인원이면 양호" '담당자 문의 ▶ 관리자 권한 계정 목록을 정보보호 담당자와 검토해 불필요한 계정을 일반 사용자로 변경'

#====================================================================== 2. 서비스 관리
Section "2. 서비스 관리"

# PC-03 공유 폴더 제거
try {
  $shares = @(Get-SmbShare -ErrorAction Stop | Where-Object { $_.Name -notmatch '\$$' })
  $R = if ($shares.Count -gt 0) {"취약"} else {"양호"}
  if ($shares.Count -gt 0) { $ev=@("기본 공유 외 공유 →"); $shares | ForEach-Object { $ev += "  - $($_.Name)  ($($_.Path))" } }
  else { $ev = "관리 기본 공유(C$, ADMIN$, IPC$) 외 공유 없음" }
} catch { $R="정보"; $ev="Get-SmbShare 실패 → net share 확인" }
Emit "PC-03" "공유 폴더 제거" $R $ev "업무에 불필요한 공유가 없으면 양호" '담당자 문의 ▶ 업무용 공유일 수 있어 자동 삭제하지 않습니다. 위 공유 목록을 정보보호 담당자와 확인 후 불필요한 것만 제거'

# PC-04 불필요한 서비스 제거 (서비스별 상태 + 위험 사유 근거)
$riskyList = @(
  @('TlntSvr','Telnet','평문 통신으로 자격증명·세션 노출'),
  @('RemoteRegistry','Remote Registry','원격에서 레지스트리 접근·변조 가능'),
  @('SNMP','SNMP Service','community string 등 시스템 정보 노출'),
  @('SharedAccess','ICS(인터넷 연결 공유)','비인가 네트워크 브리징·우회 경로'),
  @('RemoteAccess','라우팅 및 원격 액세스','불필요한 원격 접속·라우팅 경로'),
  @('simptcp','Simple TCP/IP Services','echo/chargen 등 DoS 악용·불필요'),
  @('FTPSVC','Microsoft FTP Service','평문 전송으로 자격증명 노출'),
  @('W3SVC','IIS(World Wide Web)','불필요 시 웹 공격면 증가')
)
$onSvc=@(); $onSvcName=@(); $svcDetail=@()
foreach ($r in $riskyList) {
  $svc = Get-Service -Name $r[0] -ErrorAction SilentlyContinue
  if ($svc) { $st="$($svc.Status)"; $svcDetail += "$($r[1]) [$st] — $($r[2])"; if ($st -eq 'Running') { $onSvc += $r[1]; $onSvcName += $r[0] } }
}
$R = if ($onSvc.Count -gt 0) {"취약"} else {"양호"}
if ($svcDetail.Count -gt 0) { $ev=@("점검 대상 서비스 상태 →"); $svcDetail | ForEach-Object { $ev += "  - $_" } }
else { $ev = "점검 대상 위험 서비스가 설치되어 있지 않음" }
if ($onSvc.Count -gt 0) { $ev += "▶ 실행 중(취약): $($onSvc -join ', ')" }
if ($onSvcName.Count -gt 0 -and $OsP.isServer) {
  $fixPC04 = "담당자 문의 ▶ [서버] 실행 중인 서비스가 업무용일 수 있어 자동 중지하지 않습니다. 담당자가 필요 여부를 확인 후 중지"
} elseif ($onSvcName.Count -gt 0) {
  $fixPC04 = @("자동 조치 ▶ 이 도구가 아래 서비스를 자동 중지·해제합니다.  직접 하려면 관리자 PowerShell에 한 줄씩:")
  foreach ($n in $onSvcName) { $fixPC04 += "  Stop-Service $n -Force ; Set-Service $n -StartupType Disabled" }
} else { $fixPC04 = "조치 불필요 (실행 중인 위험 서비스 없음)" }
Emit "PC-04" "불필요한 서비스 제거" $R $ev "업무에 불필요한 위 서비스가 모두 중지(Stopped)면 양호. 실행 중이면 취약" $fixPC04

# ADD-04 SMBv1 비활성화
try {
  $smb1 = (Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol
  $R = if (-not $smb1) {"양호"} else {"취약"}; $ev="EnableSMB1Protocol = $smb1"
} catch { $R="정보"; $ev="Get-SmbServerConfiguration 실패(관리자 필요)" }
Emit "ADD-04" "SMBv1 비활성화" $R $ev "비활성(False)이면 양호 (랜섬웨어 EternalBlue 경로 차단)" '자동 조치 ▶ 이 도구가 자동으로 처리합니다 (아래 조치 결과 참고).  (직접: 관리자 PowerShell에 Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force)'

# ADD-11 원격 데스크톱(RDP) 사용 제한  ※ Home 대응
$rdp = RegVal 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
if ($rdp -eq 1 -or $null -eq $rdp) { $R="양호" } else { $R="정보" }
$ev = "fDenyTSConnections = $(Shown $rdp) (1=RDP 차단, 0=허용)"
$fixRdp = if ($isHome) { '담당자 문의 ▶ [Home] 원격 데스크톱 수신을 지원하지 않아 보통 자동 차단(양호). 별도 조치 불필요' } else { '담당자 문의 ▶ [Pro/Enterprise] 원격 데스크톱 사용 여부를 정보보호 담당자와 확인 후 처리' }
Emit "ADD-11" "원격 데스크톱(RDP) 사용 제한" $R $ev "RDP 미사용(차단)이면 양호. 사용 시 NLA·접속 계정 제한 등 보완통제 필요(정보)" $fixRdp

#====================================================================== 3. 패치 관리
Section "3. 패치 관리"

# PC-06 최신 보안 패치
$lastHF = $null
try {
  $safeHF = foreach ($h in (Get-HotFix -ErrorAction SilentlyContinue)) { $d=$null; try { $d=[datetime]$h.InstalledOn } catch {}; if ($d) { [pscustomobject]@{ HotFixID=$h.HotFixID; When=$d } } }
  $lastHF = $safeHF | Sort-Object When -Descending | Select-Object -First 1
} catch {}
Write-Host "  (Windows Update 미적용 항목 확인 중... 최대 90초)"
$pr = $null
try {
  $job = Start-Job -ScriptBlock {
    try { $s = New-Object -ComObject Microsoft.Update.Session
      $sr = $s.CreateUpdateSearcher().Search("IsInstalled=0 and Type='Software' and IsHidden=0")
      $list = @($sr.Updates | ForEach-Object {
        [pscustomobject]@{ Title=$_.Title; Cats=((@($_.Categories | ForEach-Object { $_.Name })) -join '|'); Auto=[bool]$_.AutoSelectOnWebSites }
      })
      [pscustomobject]@{ ok=$true; items=$list }
    } catch { [pscustomobject]@{ ok=$false } } }
  if (Wait-Job $job -Timeout 90) { $pr = Receive-Job $job }
  Stop-Job $job -ErrorAction SilentlyContinue; Remove-Job $job -Force -ErrorAction SilentlyContinue
} catch {}
if ($pr -and $pr.ok) {
  $all = @($pr.items)
  # 동적 필터: Windows Update 창에서 직접 설치할 대상만 '미적용'으로 집계
  #  Definition Updates(Defender 시그니처) + 자동선택 아닌 항목(단계적 배포·선택적)은 자동 처리/대상 외 → 제외
  $isAuto = { param($u) ($u.Cats -notmatch 'Definition Updates|정의 업데이트') -and $u.Auto }
  $actionable = @($all | Where-Object { (& $isAuto $_) })
  $excluded   = @($all | Where-Object { -not (& $isAuto $_) })
  $R = if ($actionable.Count -eq 0) {"양호"} else {"취약"}
  $ev = @("설치 대상 미적용 패치 = $($actionable.Count) 건 (Windows Update 창에서 설치 가능)")
  if ($actionable.Count -gt 0) { $actionable | Select-Object -First 8 | ForEach-Object { $ev += "  - $($_.Title)" } }
  if ($excluded.Count -gt 0) {
    $ev += "  · 자동 처리/대상 외 $($excluded.Count)건 제외(Defender 시그니처·단계적 배포 등):"
    $excluded | Select-Object -First 5 | ForEach-Object { $ev += "      · $($_.Title)" }
  }
  if ($lastHF) { $ev += "최근 적용 패치: $($lastHF.HotFixID) ($($lastHF.When.ToString('yyyy-MM-dd')))" }
} else { $R="정보"; $ev="Windows Update 스캔 실패/생략 (네트워크·WSUS 확인)" }
Emit "PC-06" "HOT FIX 등 최신 보안 패치 적용" $R $ev "Windows Update 창에서 설치 가능한 보안 패치가 없으면 양호 (Defender 시그니처·단계적 배포 항목은 자동 처리되어 집계 제외)" '직접 조치 ▶ 설정 앱 열기 → Windows Update → 업데이트 확인 → 다운로드·설치 → PC 재시작'

# PC-07 최신 버전(빌드)
# PC-07 OS 버전 지원 상태 (수명주기 표 기반 자동 판정)
$ev = @("$($OsP.product) $($OsP.version) / 빌드 $bld / 채널 $($OsP.channel) ($($OsP.editionId))")
switch ($OsP.status) {
  '지원 중'   { $R="양호"; $ev += "지원 종료일 $($OsP.eolDate) (남은 $($OsP.daysLeft)일)" }
  '종료 임박' { $R="권고"; $ev += "지원 종료일 $($OsP.eolDate) — $($OsP.daysLeft)일 남음 (기준 ${EolWarnDays}일 이내)" }
  '지원 종료' { if ($OsP.esu) { $R="권고"; $ev += "지원 종료일 $($OsP.eolDate) 경과 — ESU 라이선스 감지($($OsP.esu)): ESU 기간 내 보안 업데이트 수신" }
                else { $R="취약"; $ev += "지원 종료일 $($OsP.eolDate) 경과 ($(-$OsP.daysLeft)일) — 보안 업데이트 미제공" } }
  default     { $R="정보"; $ev += "수명주기 표 미등록 빌드 ($($OsP.status)) — Microsoft Learn에서 지원 종료일 직접 확인" }
}
$fixPC07 = if ($R -eq '양호') { '조치 불필요 (지원 기간 내 버전)' }
  elseif ($OsP.channel -in 'LTSC','IoT' -or $OsP.isServer) { '담당자 문의 ▶ LTSC/서버는 인플레이스 업그레이드 계획이 필요합니다. 정보보호 담당자와 교체·업그레이드 일정 수립' }
  elseif ($OsP.product -eq 'Windows 10') { '직접 조치 ▶ 설정 → Windows Update → Windows 11로 업그레이드 (하드웨어 미지원 PC는 교체 또는 ESU 가입을 담당자와 협의)' }
  else { '직접 조치 ▶ 설정 앱 → Windows Update → 최신 기능 업데이트(예: 25H2) 다운로드·설치 → 재시작' }
Emit "PC-07" "OS 버전 지원 상태(EOL)" $R $ev "현재 버전·빌드가 Microsoft 수명주기상 지원 기간 내면 양호, 종료 ${EolWarnDays}일 이내면 권고, 종료 후면 취약 (Windows 10/11은 서비스팩 대신 기능 업데이트 단위로 판정)" $fixPC07

# PC-08 / PC-09 백신
$avList = @(); try { $avList = @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop) } catch {}
$mp = $null; try { $mp = Get-MpComputerStatus -ErrorAction Stop } catch {}
$thirdParty = @($avList | Where-Object { $_.displayName -notmatch 'Windows Defender|Microsoft Defender' })
if ($thirdParty.Count -gt 0) { $R="정보"; $ev="타사 백신 감지 → $((@($thirdParty.displayName)) -join ', ') (업데이트 상태는 해당 제품에서 확인)" }
elseif ($mp) { $R = if ($mp.AntivirusEnabled -and $mp.AntivirusSignatureAge -le 7) {"양호"} else {"취약"}; $ev="Defender 사용=$($mp.AntivirusEnabled) / 시그니처 경과일=$($mp.AntivirusSignatureAge)일 (최근갱신 $($mp.AntivirusSignatureLastUpdated))" }
else { $R="취약"; $ev="백신 제품 확인 실패" }
Emit "PC-08" "백신 설치 및 업데이트" $R $ev "백신 설치 + 시그니처 최신(7일 이내)이면 양호" '직접 조치 ▶ 시작 → Windows 보안 → 바이러스 및 위협 방지 → 백신 켜기·정의 업데이트 (타사 백신을 쓰면 그 제품에서)'

if ($thirdParty.Count -gt 0) { $R="정보"; $ev="타사 백신 → 실시간 감시 여부 해당 제품에서 확인" }
elseif ($mp) { $R = if ($mp.RealTimeProtectionEnabled) {"양호"} else {"취약"}; $ev="Defender 실시간 보호 = $($mp.RealTimeProtectionEnabled)" }
else { $R="취약"; $ev="실시간 감시 상태 확인 실패" }
Emit "PC-09" "백신 실시간 감시" $R $ev "실시간 감시가 켜져 있으면 양호" '직접 조치 ▶ 시작 → Windows 보안 → 바이러스 및 위협 방지 → 설정 관리 → 실시간 보호 켜기'

#====================================================================== 4. 로그 관리
Section "4. 로그 관리"

# ADD-12 감사 정책 설정
$ap = auditpol /get /category:* 2>$null
if ($ap) {
  $noA = @($ap | Select-String -Pattern "No Auditing|감사 안 함").Count
  $setN = @($ap | Select-String -Pattern "Success|Failure|성공|실패").Count
  $ev = @("감사 설정된 하위 범주 ${setN}개 / 감사 안 함 ${noA}개","핵심 권장: 계정 로그온·계정 관리·로그온/로그오프·정책 변경·권한 사용")
} else { $ev="auditpol 조회 실패(관리자 필요)" }
Emit "ADD-12" "감사 정책 설정" "정보" $ev "주요 이벤트(로그온·계정관리·정책변경 등) 감사가 설정되어 있으면 양호" '자동 조치 ▶ 이 도구가 핵심 감사 항목을 켭니다.  (직접: auditpol /set /category:* /success:enable /failure:enable — 로그가 많으면 핵심 범주만)'

#====================================================================== 5. 보안 관리
Section "5. 보안 관리"

# PC-10 OS 방화벽 (타사 방화벽/보안 제품 감지 포함)
$script:tpFwName = $null; $script:tpSecName = $null
try {
  $fw = @(Get-NetFirewallProfile -ErrorAction Stop); $offp = @($fw | Where-Object { -not $_.Enabled })
  $ev = @("Windows 방화벽 프로필 →"); $fw | ForEach-Object { $ev += "  - $($_.Name): $(if($_.Enabled){'켜짐'}else{'꺼짐'})" }
  if ($fw.Count -gt 0 -and $offp.Count -eq 0) {
    $R = "양호"
  } else {
    $fwp=@(); $avp=@()
    try { $fwp = @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName FirewallProduct -ErrorAction Stop) } catch {}
    try { $avp = @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop) } catch {}
    $tpFw = $fwp | Where-Object { $_.displayName -and $_.displayName -notmatch 'Windows' } | Select-Object -First 1
    $tpAv = $avp | Where-Object { $_.displayName -and $_.displayName -notmatch 'Windows Defender|Microsoft Defender' } | Select-Object -First 1
    if ($tpFw) { $script:tpFwName = $tpFw.displayName }
    if ($tpAv) { $script:tpSecName = $tpAv.displayName }
    $fwOn = $false
    if ($tpFw) { try { $fwOn = (((([int]$tpFw.productState) -shr 8) -band 0xFF) -ge 16) } catch {} }
    if ($tpFw -and $fwOn) {
      $R = "양호"; $ev += "  → Windows 방화벽 일부 꺼짐이나 타사 방화벽($($tpFw.displayName))이 보호 중"
    } elseif ($script:tpSecName) {
      $R = "정보"; $ev += "  → Windows 방화벽 꺼짐. 타사 보안 제품($($script:tpSecName))이 방화벽을 관리할 수 있음 — 제품 정책 확인 권장(거짓 취약 방지)"
    } else {
      $R = "취약"; $ev += "  → 방화벽 보호 없음 (타사 방화벽/보안 제품 미확인)"
    }
  }
} catch { $R="정보"; $ev="Get-NetFirewallProfile 실패 → netsh advfirewall show allprofiles" }
Emit "PC-10" "OS 침입차단(방화벽) 활성화" $R $ev "모든 프로필이 켜져 있거나, 타사 방화벽/보안 제품(예: V3·OfficeKeeper)이 보호 중이면 양호" '자동 조치 ▶ Windows 방화벽을 켭니다(타사 제품이 관리 중이면 생략).  (직접: netsh advfirewall set allprofiles state on)'

# PC-11 화면 보호기
$dk='HKCU:\Control Panel\Desktop'
$ssA=RegVal $dk 'ScreenSaveActive'; $ssT=RegVal $dk 'ScreenSaveTimeOut'; $ssS=RegVal $dk 'ScreenSaverIsSecure'
$toInt=0; if ($ssT) { [int]::TryParse("$ssT",[ref]$toInt) | Out-Null }
$R = if ($ssA -eq '1' -and $toInt -gt 0 -and $toInt -le $PolicyScreenSaverSec -and $ssS -eq '1') {"양호"} else {"취약"}
$ev = "사용=$(Shown $ssA) / 대기(초)=$(Shown $ssT) / 다시 시작 시 암호=$(Shown $ssS) (현재 사용자 기준)"
Emit "PC-11" "화면 보호기 설정(대기시간/암호)" $R $ev "화면 보호기 사용 + 대기 ${PolicyScreenSaverSec}초 이하 + 암호 보호면 양호" '자동 조치 ▶ 이 도구가 자동으로 처리합니다 (아래 조치 결과 참고).  (직접: 설정 → 개인 설정 → 잠금 화면 → 화면 보호기: 보호기 지정 + 대기 10분 이하 + "다시 시작할 때 로그온 화면 표시")'

# PC-12 이동식 미디어 자동실행 방지
$nd = RegVal 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun'
$R = if ($nd -eq 255) {"양호"} else {"취약"}
$ev = "NoDriveTypeAutoRun = $(if($null -ne $nd){ '{0} (0x{0:X})' -f $nd }else{'미설정'})"
Emit "PC-12" "이동식 미디어 자동실행 방지" $R $ev "255(0xFF, 모든 드라이브 자동실행 차단)이면 양호" '자동 조치 ▶ 이 도구가 자동으로 처리합니다 (아래 조치 결과 참고).  (직접: reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" /v NoDriveTypeAutoRun /t REG_DWORD /d 255 /f)'

# PC-13 비인가 무선랜
$wifi = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceDescription -match 'Wireless|Wi-Fi|802\.11|WLAN' })
if ($wifi.Count -eq 0) { $R="양호"; $ev="무선랜 어댑터 없음 (해당 없음)" }
else { $R="정보"; $ev=@("무선 어댑터 →"); $wifi | ForEach-Object { $ev += "  - $($_.Name) [$($_.Status)] $($_.InterfaceDescription)" } }
Emit "PC-13" "비인가 무선랜 사용 제한" $R $ev "무선랜 미사용 또는 인가된 AP에만 연결되어 있으면 양호" '직접 조치 ▶ 무선을 안 쓰면 설정 → 네트워크 및 인터넷에서 Wi-Fi 끄기. 쓰면 인가된 사내 Wi-Fi에만 연결'

# PC-05 상용 메신저 사용 금지
$uk = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
$apps = @(Get-ItemProperty $uk -ErrorAction SilentlyContinue | Select-Object -ExpandProperty DisplayName -ErrorAction SilentlyContinue)
$msg = @($apps | Where-Object { $_ -match '카카오|Kakao|NateOn|네이트온|Line|라인|Telegram|Discord|Messenger' })
$ev = if($msg.Count -gt 0){"설치 감지 → $($msg -join ', ')"}else{'알려진 상용 메신저 미감지 (전체 목록 직접 검토)'}
Emit "PC-05" "상용 메신저 사용 금지" "정보" $ev "사내 정책상 금지된 메신저가 없으면 양호" '직접 조치 ▶ 설정 → 앱 → 설치된 앱 에서 사내 금지 메신저를 찾아 제거(삭제)'

# ADD-01 디스크 암호화 (BitLocker / 장치 암호화)  ※ Home 대응
try {
  $blv = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop
  $R = if ($blv.ProtectionStatus -eq 'On') {"양호"} else {"권고"}
  $ev = "$($env:SystemDrive) 보호상태=$($blv.ProtectionStatus) / 암호화=$($blv.EncryptionPercentage)%"
} catch { $R="정보"; $ev="암호화 상태 확인 실패 (에디션·TPM 확인)" }
$fixEnc = '권고 ▶ 디스크 암호화는 복구 키를 잃으면 데이터가 잠길 수 있어, 보안 권고로 둡니다(자동 적용 안 함). 필요 시 정보보호 담당자가 정책·복구 키 관리와 함께 처리.' 
Emit "ADD-01" "디스크 암호화(BitLocker/장치 암호화)" $R $ev "시스템 드라이브가 암호화(보호=On)되어 있으면 양호 (분실·도난 1순위)" $fixEnc

# ADD-02 UAC
$lua = RegVal 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA'
$R = if ($lua -eq 1) {"양호"} else {"권고"}
Emit "ADD-02" "UAC(사용자 계정 컨트롤) 활성화" $R "EnableLUA = $(Shown $lua)" "EnableLUA = 1 이면 양호" '권고 ▶ UAC를 켜면 권한 요청(동의) 창 동작이 바뀌어 사용에 영향을 줄 수 있어, 보안 권고로 둡니다(자동 적용 안 함). 필요 시 정보보호 담당자가 처리.'

# ADD-13 마지막 로그온 사용자 이름 표시 안 함
$dl = RegVal 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'DontDisplayLastUserName'
$R = if ($dl -eq 1) {"양호"} else {"권고"}
Emit "ADD-13" "마지막 로그온 사용자 이름 표시 안 함" $R "DontDisplayLastUserName = $(Shown $dl)" "1이면 양호(단, 매 로그인 사용자명 직접 입력 필요)" '권고 ▶ 로그인마다 사용자명 입력이 생겨 자동 적용하지 않습니다. 필요 시 정보보호 담당자가 정책/수동으로.'

# ADD-14 익명 SID/이름 열거 제한
$ra = RegVal 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RestrictAnonymous'
$ras = RegVal 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RestrictAnonymousSAM'
$R = if ($ra -eq 1 -and $ras -eq 1) {"양호"} else {"취약"}
Emit "ADD-14" "익명 SID/이름 열거 제한" $R "RestrictAnonymous=$(Shown $ra) / RestrictAnonymousSAM=$(Shown $ras)" "둘 다 1이면 양호 (익명 계정/공유 열거 차단)" '자동 조치 ▶ 이 도구가 자동으로 처리합니다 (아래 조치 결과 참고).  (직접: reg add "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v RestrictAnonymous /t REG_DWORD /d 1 /f ; 같은 경로에 RestrictAnonymousSAM 도 1)'

# ADD-15 로그온하지 않고 시스템 종료 허용 해제
$sw = RegVal 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'ShutdownWithoutLogon'
$R = if ($sw -eq 0) {"양호"} else {"취약"}
Emit "ADD-15" "로그온하지 않고 시스템 종료 허용 해제" $R "ShutdownWithoutLogon = $(Shown $sw) (0=해제)" "0이면 양호 (로그온 화면에서 종료 불가)" '자동 조치 ▶ 이 도구가 자동으로 처리합니다 (아래 조치 결과 참고).  (직접: reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v ShutdownWithoutLogon /t REG_DWORD /d 0 /f)'

# ADD-16 로그온 경고 메시지(배너) 설정
$ln = RegVal 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'LegalNoticeText'
$R = if ($ln) {"양호"} else {"권고"}
Emit "ADD-16" "로그온 경고 메시지(배너) 설정" $R "LegalNoticeText = $(if($ln){'설정됨'}else{'미설정'})" "로그온 경고 문구가 설정되어 있으면 양호" '권고 ▶ 로그인마다 확인 클릭이 추가되어 자동 적용하지 않습니다. ISMS-P 고지 목적이면 정보보호 담당자가 정책으로 적용.'

# ADD-17 자동 로그온 해제
$aal = RegVal 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'AutoAdminLogon'
$R = if ($aal -eq '1') {"취약"} else {"양호"}
Emit "ADD-17" "자동 로그온 해제" $R "AutoAdminLogon = $(if($null -ne $aal){$aal}else{'미설정(해제)'})" "자동 로그온이 해제(0/미설정)면 양호" '자동 조치 ▶ 이 도구가 자동으로 처리합니다 (아래 조치 결과 참고).  (직접: reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AutoAdminLogon /t REG_SZ /d "0" /f)'


#--- 점검(탐지) 요약 ---
Out-R ""
Out-R "======================================================================"
Out-R " 점검(탐지) 요약 :  양호 $($script:PASS)  /  취약 $($script:FAIL)  /  권고 $($script:REC)  /  정보 $($script:INFO)"
Out-R "======================================================================"

#--- 조치 (기본: 묻지 않고 자동 조치 / -CheckOnly 면 점검만) ---
if ($CheckOnly) {
  Out-R ""
  Out-R "※ 점검만 수행(-CheckOnly). 조치는 건너뜁니다."
  Out-R " 결과 파일 : $report"
  Save-Result
  Write-Host ""
  Write-Host "점검만 완료(조치 안 함). 결과 파일: $report" -ForegroundColor Cyan
  exit 0
}
Write-Host ""
Write-Host "이어서 저위험 항목을 자동으로 조치합니다. (UAC·디스크 암호화 등 '권고'·업무 영향 항목 제외)" -ForegroundColor Yellow
Write-Host "변경 전 현재 설정은 다음 위치에 백업됩니다: $backupDir" -ForegroundColor Yellow
New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
Section "조치 결과 (자동 적용 내역)"
# ---- 백업 ----
Log ""
Log "[백업] 현재 설정 저장 중..."
try { secedit /export /cfg (Join-Path $backupDir 'secpol_backup.cfg') /areas SECURITYPOLICY /quiet | Out-Null; Log "  - 계정 정책: secpol_backup.cfg" } catch { Log "  - 계정 정책 백업 실패: $($_.Exception.Message)" }
try { & auditpol /backup "/file:$(Join-Path $backupDir 'audit_backup.csv')" *> $null; if (Test-Path (Join-Path $backupDir 'audit_backup.csv')) { Log "  - 감사 정책: audit_backup.csv" } } catch {}
$bkKeys = @(
  'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System',
  'HKLM\SYSTEM\CurrentControlSet\Control\Lsa',
  'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon',
  'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer',
  'HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server',
  'HKCU\Control Panel\Desktop'
)
foreach ($k in $bkKeys) {
  $safe = ($k -replace '[\\:\s]','_')
  try { & reg export "$k" (Join-Path $backupDir "$safe.reg") /y *> $null; Log "  - 레지스트리: $safe.reg" } catch {}
}
Log "  ※ 원복: 실행 메뉴 [3] 또는 -Restore → 이 폴더의 restore.ps1 이 조치를 역순으로 되돌립니다."
Log "          (새로 생성된 레지스트리 값 삭제·서비스 시작 유형·방화벽·감사 정책 포함. .reg 파일은 보조 백업)"

#====================================================================== 1. 계정 정책
Log ""
Log "[1] 계정 정책"
if ($script:isDomain) {
  Log "  [안내] 도메인 가입 PC — 암호·잠금 정책은 도메인 GPO가 적용되므로 로컬 조치를 생략합니다(담당자가 GPO로 관리)"
} else {
Add-Undo 'secedit /configure /db (Join-Path $env:TEMP ''winsec_restore.sdb'') /cfg (Join-Path $here ''secpol_backup.cfg'') /areas SECURITYPOLICY /quiet | Out-Null'
if (Fix-Allowed 'PC-02' '패스워드 최소 길이') { try {
  & net accounts "/minpwlen:$PolicyMinPwLen" | Out-Null
  Log "  [적용] 패스워드 최소 길이 ${PolicyMinPwLen}자"; $script:applied++
} catch { Log "  [실패] 패스워드 최소 길이: $($_.Exception.Message)"; $script:failed++ } }
if (Fix-Allowed 'ADD-06' '패스워드 최소 사용기간') { try {
  & net accounts "/minpwage:$PolicyMinPwAge" | Out-Null
  Log "  [적용] 패스워드 최소 사용기간 ${PolicyMinPwAge}일 (만료 주기는 자동 미적용 — 권고)"; $script:applied++
} catch { Log "  [실패] 패스워드 최소 사용기간: $($_.Exception.Message)"; $script:failed++ } }
if (Fix-Allowed 'ADD-07' '계정 잠금 임계값') { try {
  & net accounts "/lockoutthreshold:$PolicyLockout" "/lockoutwindow:$LockoutWindow" "/lockoutduration:$LockoutDuration" | Out-Null
  Log "  [적용] 계정 잠금 임계값 ${PolicyLockout}회 / 지속 ${LockoutDuration}분 / 초기화 ${LockoutWindow}분"
  $script:applied++
} catch { Log "  [실패] 계정 잠금: $($_.Exception.Message)"; $script:failed++ } }

# 패스워드 복잡성 (secedit) — net accounts로는 설정 불가
if (Fix-Allowed 'ADD-05' '패스워드 복잡성') { try {
  $cfg = Join-Path $env:TEMP "secfix_$ts.cfg"; $sdb = Join-Path $env:TEMP "secfix_$ts.sdb"
  secedit /export /cfg $cfg /areas SECURITYPOLICY /quiet | Out-Null
  if (Test-Path $cfg) {
    $lines = Get-Content $cfg -Encoding Unicode
    $now = ($lines | Select-String '^\s*PasswordComplexity\s*=' | Select-Object -First 1)
    if ($now -and $now.Line -match '=\s*1\s*$') { Log "  [유지] 패스워드 복잡성 (이미 사용)" }
    else {
      $out=@(); $done=$false
      foreach ($l in $lines) { if ($l -match '^\s*PasswordComplexity\s*=') { $out += 'PasswordComplexity = 1'; $done=$true } else { $out += $l } }
      if (-not $done) { $tmp=@(); foreach ($l in $out) { $tmp += $l; if ($l -match '^\[System Access\]') { $tmp += 'PasswordComplexity = 1' } }; $out=$tmp }
      $out | Set-Content $cfg -Encoding Unicode
      secedit /configure /db $sdb /cfg $cfg /areas SECURITYPOLICY /quiet | Out-Null
      Log "  [적용] 패스워드 복잡성 사용 (사용자 다음 암호 변경부터 적용)"; $script:applied++
    }
    Remove-Item $cfg,$sdb -Force -ErrorAction SilentlyContinue
  } else { Log "  [실패] 패스워드 복잡성: secedit export 실패"; $script:failed++ }
} catch { Log "  [실패] 패스워드 복잡성: $($_.Exception.Message)"; $script:failed++ } }
}

# Guest 비활성화
if (Fix-Allowed 'ADD-03' 'Guest 계정 비활성화') { try {
  $g = Get-LocalUser -ErrorAction Stop | Where-Object { $_.SID.Value -like '*-501' } | Select-Object -First 1
  if ($g -and $g.Enabled) { Disable-LocalUser -SID $g.SID -ErrorAction Stop; Add-Undo "Enable-LocalUser -SID '$($g.SID.Value)'"; Log "  [적용] Guest 계정 비활성화"; $script:applied++ }
  elseif ($g) { Log "  [유지] Guest 계정 (이미 비활성)" }
} catch { Log "  [실패] Guest 비활성화: $($_.Exception.Message)"; $script:failed++ } }

#====================================================================== 2. 불필요한 서비스
Log ""
Log "[2] 불필요한 서비스 중지·사용 안 함"
$svcList = @(
  @('TlntSvr','Telnet'), @('RemoteRegistry','Remote Registry'), @('SNMP','SNMP'),
  @('SharedAccess','ICS(인터넷 연결 공유)'), @('RemoteAccess','라우팅 및 원격 액세스'),
  @('simptcp','Simple TCP/IP'), @('FTPSVC','FTP'), @('W3SVC','IIS(웹)')
)
$fixSvc = Fix-Allowed 'PC-04' '불필요한 서비스 중지'
foreach ($s in $svcList) {
  if ($OsP.isServer -or -not $fixSvc) { break }
  try {
    $svc = Get-Service -Name $s[0] -ErrorAction SilentlyContinue
    if (-not $svc) { continue }
    $startType = (Get-CimInstance Win32_Service -Filter "Name='$($s[0])'" -ErrorAction SilentlyContinue).StartMode
    if ($svc.Status -ne 'Running' -and $startType -eq 'Disabled') { Log "  [유지] $($s[1]) (이미 중지·사용 안 함)"; continue }
    $prevMode = switch ("$startType") { 'Auto' {'Automatic'} 'Manual' {'Manual'} 'Disabled' {'Disabled'} default {'Manual'} }
    Add-Undo ("Set-Service -Name '{0}' -StartupType {1}{2}" -f $s[0],$prevMode,$(if($svc.Status -eq 'Running'){"; Start-Service -Name '$($s[0])'"}else{''}))
    if ($svc.Status -eq 'Running') { Stop-Service -Name $s[0] -Force -ErrorAction SilentlyContinue }
    Set-Service -Name $s[0] -StartupType Disabled -ErrorAction Stop
    Log "  [적용] $($s[1]) 중지 + 사용 안 함"; $script:applied++
  } catch { Log "  [실패] $($s[1]): $($_.Exception.Message)"; $script:failed++ }
}
if ($OsP.isServer) { Log "  [안내] 서버 OS — 업무 서비스 보호를 위해 서비스 자동 중지를 생략했습니다(PC-04 담당자 문의)" }
Log "  ※ SSDP Discovery / UPnP Device Host 는 무선 디스플레이·캐스팅 사용을 위해 끄지 않았습니다."

# SMBv1 비활성화
if (Fix-Allowed 'ADD-04' 'SMBv1 비활성화') { try {
  $smb1 = (Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol
  if ($smb1) { Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force -ErrorAction Stop; Add-Undo 'Set-SmbServerConfiguration -EnableSMB1Protocol $true -Force'; Log "  [적용] SMBv1 비활성화"; $script:applied++ }
  else { Log "  [유지] SMBv1 (이미 비활성)" }
} catch { Log "  [실패] SMBv1: $($_.Exception.Message)"; $script:failed++ } }

# 방화벽 모든 프로필 켜기 (타사 방화벽/보안 제품이 관리하면 건너뜀)
if (-not (Fix-Allowed 'PC-10' '방화벽 켜기')) { }
elseif ($script:tpFwName -or $script:tpSecName) {
  Log "  [유지] 방화벽: 타사 제품($(if($script:tpFwName){$script:tpFwName}else{$script:tpSecName}))이 관리 중 — Windows 방화벽 조치 생략(켜도 제품이 다시 끔)"
} else {
  try {
    $offNow = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue | Where-Object { -not $_.Enabled } | ForEach-Object { $_.Name })
    if ($offNow.Count -eq 0) { Log "  [유지] 방화벽 (모든 프로필 이미 켜짐)" }
    else {
      Add-Undo ("Set-NetFirewallProfile -Name {0} -Enabled False" -f ($offNow -join ','))
      & netsh advfirewall set allprofiles state on | Out-Null
      Log "  [적용] 방화벽 켜기 ($($offNow -join ', ') 프로필)"; $script:applied++
    }
  } catch { Log "  [실패] 방화벽: $($_.Exception.Message)"; $script:failed++ }
}

#====================================================================== 3. 감사 정책
Log ""
Log "[3] 감사 정책 (핵심 범주 성공·실패 기록)"
if ((Test-Path (Join-Path $backupDir 'audit_backup.csv')) -and -not ($script:skipSet -contains 'ADD-12' -or $script:noFixSet -contains 'ADD-12')) { Add-Undo 'auditpol /restore "/file:$(Join-Path $here ''audit_backup.csv'')" | Out-Null' }
$auditCats = @(
  @('{69979850-797A-11D9-BED3-505054503030}','계정 로그온'),
  @('{6997984E-797A-11D9-BED3-505054503030}','계정 관리'),
  @('{69979849-797A-11D9-BED3-505054503030}','로그온/로그오프'),
  @('{6997984D-797A-11D9-BED3-505054503030}','정책 변경'),
  @('{69979848-797A-11D9-BED3-505054503030}','시스템')
)
$fixAudit = Fix-Allowed 'ADD-12' '감사 정책'
foreach ($c in $auditCats) {
  if (-not $fixAudit) { break }
  try { & auditpol /set "/category:$($c[0])" /success:enable /failure:enable *> $null
        if ($LASTEXITCODE -eq 0) { Log "  [적용] 감사: $($c[1])"; $script:applied++ } else { Log "  [실패] 감사: $($c[1]) (코드 $LASTEXITCODE)"; $script:failed++ } }
  catch { Log "  [실패] 감사: $($c[1]) : $($_.Exception.Message)"; $script:failed++ }
}

#====================================================================== 4. 보안 옵션(레지스트리)
Log ""
Log "[4] 보안 옵션"
$P_SYS = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$P_LSA = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
$P_WL  = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
$P_EXP = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
if (Fix-Allowed 'ADD-14' '익명 열거 제한') {
  Set-RegValue $P_LSA 'RestrictAnonymous'      'DWord'  1   '익명 열거 제한(RestrictAnonymous)'
  Set-RegValue $P_LSA 'RestrictAnonymousSAM'   'DWord'  1   '익명 SAM 열거 제한(RestrictAnonymousSAM)' }
if (Fix-Allowed 'ADD-15' '미로그온 시스템 종료 해제') { Set-RegValue $P_SYS 'ShutdownWithoutLogon' 'DWord' 0 '로그온하지 않고 시스템 종료 허용 해제' }
if (Fix-Allowed 'ADD-17' '자동 로그온 해제')         { Set-RegValue $P_WL  'AutoAdminLogon' 'String' "0" '자동 로그온 해제' }
if (Fix-Allowed 'PC-12' '이동식 미디어 자동실행 차단') { Set-RegValue $P_EXP 'NoDriveTypeAutoRun' 'DWord' 255 '이동식 미디어 자동실행 차단' }

#====================================================================== 5. 화면 보호기
Log ""
Log "[5] 화면 보호기 (대기 시간 + 잠금)"
$P_DESK = 'HKCU:\Control Panel\Desktop'
if (Fix-Allowed 'PC-11' '화면 보호기') {
Set-RegValue $P_DESK 'ScreenSaveActive'    'String' "1"                     '화면 보호기 사용'
Set-RegValue $P_DESK 'ScreenSaveTimeOut'   'String' "$PolicyScreenSaverSec" "화면 보호기 대기 시간(${PolicyScreenSaverSec}초)"
Set-RegValue $P_DESK 'ScreenSaverIsSecure' 'String' "1"                     '다시 시작 시 암호 요구'
$curScr = (Get-ItemProperty -Path $P_DESK -Name 'SCRNSAVE.EXE' -ErrorAction SilentlyContinue).'SCRNSAVE.EXE'
if ([string]::IsNullOrWhiteSpace($curScr)) {
  $defScr = Join-Path $env:windir 'System32\scrnsave.scr'
  if (Test-Path $defScr) { Set-RegValue $P_DESK 'SCRNSAVE.EXE' 'String' $defScr '기본 화면 보호기 지정(빈 화면 — 잠금 동작용)' }
  else { Log "  [유지] 화면 보호기 실행파일 (기본 보호기 없음 — 사용자가 보호기를 지정해야 잠금 동작)" }
} else { Log "  [유지] 화면 보호기 실행파일 (이미 지정됨)" }
}

Log ""
Log "[원복]"
Write-RestoreScript

#====================================================================== 조치 후 재점검
Section "조치 전후 비교 (자동 재점검 — 최종 상태 반영)"
Log "[재점검] 조치한 항목을 다시 읽어 조치 전 -> 조치 후로 비교합니다. (최종 판정은 조치 후 기준)"
Log "         (패스워드 복잡성 등 일부 정책은 사용자의 다음 로그인부터 완전 적용)"
$dk = 'HKCU:\Control Panel\Desktop'
try {
  $cfgR = Join-Path $env:TEMP "secre_$ts.cfg"
  secedit /export /cfg $cfgR /areas SECURITYPOLICY /quiet | Out-Null
  if (Test-Path $cfgR) {
    $secR = Get-Content $cfgR
    $v = Get-SecVal $secR 'MinimumPasswordLength'; if ($null -ne $v -and [int]$v -ge $PolicyMinPwLen) { Reassess 'PC-02' '양호' "최소 길이 ${v}자(조치 후)" }
    $v = Get-SecVal $secR 'PasswordComplexity';    if ($v -eq '1') { Reassess 'ADD-05' '양호' "복잡성 사용(조치 후)" }
    $v = Get-SecVal $secR 'MinimumPasswordAge';    if ($null -ne $v -and [int]$v -ge 1) { Reassess 'ADD-06' '양호' "최소 사용기간 ${v}일(조치 후)" }
    $v = Get-SecVal $secR 'LockoutBadCount';       if ($null -ne $v -and [int]$v -ge 1 -and [int]$v -le $PolicyLockout) { Reassess 'ADD-07' '양호' "잠금 임계값 ${v}회(조치 후)" }
    Remove-Item $cfgR -Force -ErrorAction SilentlyContinue
  }
} catch {}
try { $g=Get-LocalUser -ErrorAction Stop | Where-Object { $_.SID.Value -like '*-501' } | Select-Object -First 1; if ($g -and -not $g.Enabled) { Reassess 'ADD-03' '양호' "Guest 비활성(조치 후)" } } catch {}
try { if (-not (Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol) { Reassess 'ADD-04' '양호' "SMBv1 비활성(조치 후)" } } catch {}
try { $run=@(); foreach ($svc in $svcList) { $sv=Get-Service -Name $svc[0] -ErrorAction SilentlyContinue; if ($sv -and $sv.Status -eq 'Running') { $run += $svc[1] } }; if ($run.Count -eq 0) { Reassess 'PC-04' '양호' "위험 서비스 모두 중지(조치 후)" } } catch {}
if (-not ($script:tpFwName -or $script:tpSecName)) {
  try { $fwR=@(Get-NetFirewallProfile -ErrorAction Stop); if ((@($fwR | Where-Object { -not $_.Enabled })).Count -eq 0) { Reassess 'PC-10' '양호' "모든 프로필 켜짐(조치 후)" } } catch {}
}
$a=RegVal $dk 'ScreenSaveActive'; $t=RegVal $dk 'ScreenSaveTimeOut'; $sec2=RegVal $dk 'ScreenSaverIsSecure'
$ti=0; if ($t) { [int]::TryParse("$t",[ref]$ti) | Out-Null }
if ($a -eq '1' -and $ti -gt 0 -and $ti -le $PolicyScreenSaverSec -and $sec2 -eq '1') { Reassess 'PC-11' '양호' "사용/대기 ${t}초/암호 요구(조치 후)" }
else { Out-R ("  [PC-11] 화면 보호기: 레지스트리 반영 미확인 (사용={0}/대기={1}/암호={2}) — 관리자 본인 계정으로 실행했는지 확인" -f (Shown $a),(Shown $t),(Shown $sec2)) }
$v=RegVal 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun'; if ($v -eq 255) { Reassess 'PC-12' '양호' "자동실행 차단(조치 후)" }
$ra=RegVal 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RestrictAnonymous'; $ras=RegVal 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RestrictAnonymousSAM'; if ($ra -eq 1 -and $ras -eq 1) { Reassess 'ADD-14' '양호' "익명 열거 제한(조치 후)" }
$sw=RegVal 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'ShutdownWithoutLogon'; if ($sw -eq 0) { Reassess 'ADD-15' '양호' "미로그온 종료 해제(조치 후)" }
$aal=RegVal 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'AutoAdminLogon'; if ($null -eq $aal -or "$aal" -eq '0') { Reassess 'ADD-17' '양호' "자동 로그온 해제(조치 후)" }

if ($script:reChanged -eq 0) { Log "  변경 항목 없음 (이미 양호였거나 재부팅 후 반영)" }
Out-R ""
Out-R "위에 '조치 전 -> 조치 후'로 표시된 항목이 이번에 조치된 것입니다. 아래 최종 요약은 조치 후 기준입니다."


#--- 자동 조치하지 않은 항목 ---
Out-R ""
Out-R "[자동 조치하지 않은 항목] (권고 / 직접 / 담당자 판단)"
Out-R "  · 권고  ─ 사용자 계정 컨트롤 UAC(ADD-02) : 켜면 권한 요청 창 동작이 바뀌어 사용 영향 — 권고로 둠"
Out-R "  · 권고  ─ 디스크 암호화(ADD-01)         : 복구 키를 잃으면 데이터 잠김 — 권고로 둠"
Out-R "  · 권고  ─ 패스워드 만료 주기(PC-01)     : 강제 만료는 사용 마찰 — 정책 결정(ISMS-P 기준 시 GPO)"
Out-R "  · 권고  ─ 마지막 사용자 숨김·로그온 배너(ADD-13·16) : 매 로그인 입력/클릭 추가 — 권고로 둠"
Out-R "  · 직접  ─ 보안 패치/버전(PC-06·07)      : 설정 > Windows Update 에서 설치"
Out-R "  · 직접  ─ 백신(PC-08·09)                : Windows 보안 > 바이러스 및 위협 방지"
Out-R "  · 직접  ─ 상용 메신저(PC-05)            : 설정 > 앱 에서 제거"
Out-R "  · 담당자─ 공유 폴더(PC-03)·관리자 계정/그룹(ADD-09·10)·원격 데스크톱(ADD-11)·무선랜(PC-13)"

#--- 최종 요약 ---
Out-R ""
Out-R "======================================================================"
Out-R " 점검 :  양호 $($script:PASS) / 취약 $($script:FAIL) / 권고 $($script:REC) / 정보 $($script:INFO)"
Out-R " 조치 :  적용 $($script:applied) / 실패 $($script:failed)"
Out-R " 결과 파일 : $report"
Out-R " 백업 위치 : $backupDir"
Out-R "======================================================================"
Out-R " ▶ 다음 단계"
Out-R "   1) PC를 재부팅하세요 (레지스트리·정책 일부는 재부팅 후 적용)."
Out-R "   2) 이 도구를 다시 실행하면 조치 결과가 '양호'로 바뀌었는지 확인할 수 있습니다."
Out-R "   3) 문제가 생기면 실행 메뉴 [3] '지난 조치 되돌리기'(또는 -Restore)로 원복하세요."
if ($OsP.status -in '지원 종료','종료 임박') { Out-R "   4) OS 지원 종료($($OsP.eolDate)) 대응: PC-07 조치 안내에 따라 업그레이드/교체 계획을 담당자와 수립하세요." }
Save-Result
Write-Host ""
Write-Host "완료. 점검 양호 $($script:PASS)/취약 $($script:FAIL)/권고 $($script:REC) · 조치 적용 $($script:applied)/실패 $($script:failed)" -ForegroundColor Green
Write-Host "결과 파일: $report"
