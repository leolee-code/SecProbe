<#
.SYNOPSIS
    EnvDoctor 降级采集脚本（只读）。

.DESCRIPTION
    当 EnvDoctor 主程序（未签名）在客户机器上被拦截无法运行时，用这个脚本作为备用手段，
    只使用系统自带的命令和 cmdlet 盘点：系统概况、安全中心登记的产品、已安装软件、
    服务与驱动（含非微软驱动文件的签名者和公司名）、文件过滤驱动、网络与代理、
    根证书、注入入口（AppInit_DLLs / AppCertDlls / IFEO）、系统策略（Defender / AppLocker / UAC），
    以及可选的指定进程模块清单。

    严格只读：不修改任何系统设置、注册表、服务、文件，不联网，不下载任何东西。
    唯一的写入是脚本自己的输出目录（含 netsh wfp show state 生成的 XML）。

    兼容 Windows 7 自带的 PowerShell 2.0，也兼容 Windows 10/11 的 5.1。
    需要较新 cmdlet 的采集项会先判断 cmdlet 是否存在，不存在则跳过并记录。
    建议以管理员身份运行，否则 fltmc、netsh wfp show state、Defender 排除项等会缺数据。
    在 64 位系统上请使用 64 位的 PowerShell（不要用 SysWOW64 下的 32 位版本），
    否则 System32 路径会被重定向，注册表 64 位视图也可能读不全。

.PARAMETER OutDir
    输出的父目录，默认当前目录。脚本会在其中创建 envdoctor-fallback-计算机名-yyyyMMdd-HHmmss 目录。

.PARAMETER ProcessName
    可选，可多个。给出时额外列出这些进程加载的模块及其签名者和公司名。
    进程名可以带或不带 .exe。用 -File 启动时多个名称可以写成逗号分隔，例如 -ProcessName a.exe,b.exe。

.PARAMETER AllDrivers
    可选开关。默认只对公司名不含 Microsoft 的驱动和服务文件做签名检查（速度快）；
    加上此开关后对所有文件都做签名检查（较慢）。

.EXAMPLE
    .\collect.ps1
    在当前目录生成结果。

.EXAMPLE
    .\collect.ps1 -OutDir C:\Temp -ProcessName foo.exe,bar.exe
    输出到 C:\Temp，并列出 foo.exe 和 bar.exe 加载的模块。

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File collect.ps1 -OutDir C:\Temp
    执行策略受限（Restricted / AllSigned）时的启动方式。该方式只对本次进程生效，不会修改系统的执行策略。
#>
param(
    [string]$OutDir = '',
    [string[]]$ProcessName,
    [switch]$AllDrivers
)

# 非终止错误不刷屏；需要捕获的调用都显式写了 -ErrorAction Stop
$ErrorActionPreference = 'SilentlyContinue'

$script:StartTime = Get-Date
$script:AllDrivers = [bool]$AllDrivers
$script:Inv = [Globalization.CultureInfo]::InvariantCulture
$script:Summary = New-Object System.Collections.ArrayList
$script:ErrorDetails = New-Object System.Collections.ArrayList
$script:FileCache = @{}
$script:ItemNote = ''
$script:ItemStatus = ''

# ---------------------------------------------------------------
# 基础检测
# ---------------------------------------------------------------
function Test-IsAdmin {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $pr = New-Object Security.Principal.WindowsPrincipal($id)
        return $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

$script:IsAdmin = Test-IsAdmin
$script:Is64Proc = ([IntPtr]::Size -eq 8)
$script:Is64OS = ($script:Is64Proc -or (Test-Path 'Env:\PROCESSOR_ARCHITEW6432'))

# ---------------------------------------------------------------
# 输出目录
# ---------------------------------------------------------------
$curDir = (Get-Location).ProviderPath
if ([string]::IsNullOrEmpty($OutDir)) {
    $OutDir = $curDir
} elseif (-not [IO.Path]::IsPathRooted($OutDir)) {
    $OutDir = Join-Path $curDir $OutDir
}
$script:OutPath = Join-Path $OutDir ('envdoctor-fallback-' + $env:COMPUTERNAME + '-' + $script:StartTime.ToString('yyyyMMdd-HHmmss'))
try {
    New-Item -ItemType Directory -Path $script:OutPath -Force -ErrorAction Stop | Out-Null
} catch {
    Write-Host ('[错误] 无法创建输出目录 ' + $script:OutPath + ' : ' + $_.Exception.Message) -ForegroundColor Red
    exit 2
}

Write-Host '=== EnvDoctor 降级采集（只读）==='
Write-Host ('输出目录: ' + $script:OutPath)
Write-Host ('PowerShell 版本: ' + $PSVersionTable.PSVersion.ToString())
if ($script:IsAdmin) {
    Write-Host '当前权限: 管理员（已提升）' -ForegroundColor Green
} else {
    Write-Host '[提示] 当前不是管理员（未提升）。fltmc、netsh wfp show state、Defender 排除项等需要管理员权限的项会缺数据，' -ForegroundColor Yellow
    Write-Host '       建议以管理员身份重新运行。' -ForegroundColor Yellow
}
if ($script:Is64OS -and -not $script:Is64Proc) {
    Write-Host '[提示] 当前是 32 位 PowerShell 运行在 64 位系统上，System32 路径会被重定向，部分结果可能不完整。' -ForegroundColor Yellow
    Write-Host '       建议改用 C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe（64 位）。' -ForegroundColor Yellow
}

# ---------------------------------------------------------------
# 通用辅助函数
# ---------------------------------------------------------------

# 构造一行结果对象（PowerShell 2.0 没有 [pscustomobject]，也没有 [ordered]）
# 用法：New-Row '列名1' 值1 '列名2' 值2 ...
function New-Row {
    $o = New-Object PSObject
    for ($i = 0; $i -lt $args.Count; $i += 2) {
        Add-Member -InputObject $o -MemberType NoteProperty -Name ([string]$args[$i]) -Value $args[($i + 1)]
    }
    return $o
}

# 记录当前采集项的提示信息，可同时改写该项的状态
function Add-Note {
    param([string]$Text, [string]$Status = '')
    if ($script:ItemNote -ne '') { $script:ItemNote += '; ' }
    $script:ItemNote += $Text
    if ($Status -ne '') { $script:ItemStatus = $Status }
}

# 写 UTF-8（带 BOM）文本文件
function Save-Text {
    param([string]$Name, $Lines)
    $path = Join-Path $script:OutPath $Name
    $arr = @()
    if ($null -ne $Lines) { $arr = @($Lines) }
    if ($arr.Count -eq 0) { $arr = @('（无输出）') }
    $arr | ForEach-Object { [string]$_ } | Out-File -FilePath $path -Encoding UTF8
}

# 写 CSV（UTF-8 带 BOM）
function Save-Csv {
    param([string]$Name, $Objects)
    $path = Join-Path $script:OutPath $Name
    $arr = @()
    if ($null -ne $Objects) { $arr = @($Objects | Where-Object { $null -ne $_ }) }
    if ($arr.Count -eq 0) {
        Save-Text $Name @('（无数据）')
        return
    }
    $arr | Export-Csv -Path $path -NoTypeInformation -Encoding UTF8
}

function Join-Arr {
    param($A)
    if ($null -eq $A) { return '' }
    return (@($A) -join '; ')
}

# 从证书主题里取 CN（没有则取 O，再没有返回原文）
function Get-CN {
    param([string]$Subject)
    if ([string]::IsNullOrEmpty($Subject)) { return '' }
    if ($Subject -match 'CN=("([^"]+)"|([^,]+))') {
        if ($Matches[2]) { return $Matches[2] }
        return $Matches[3].Trim()
    }
    if ($Subject -match 'O=("([^"]+)"|([^,]+))') {
        if ($Matches[2]) { return $Matches[2] }
        return $Matches[3].Trim()
    }
    return $Subject
}

# 把服务/驱动的 ImagePath 还原成普通路径
# 处理：引号和命令行参数、环境变量、\??\ 前缀、\SystemRoot\ 前缀、System32\ 开头的相对路径
function Resolve-ImagePath {
    param([string]$Raw)
    if ([string]::IsNullOrEmpty($Raw)) { return '' }
    $p = [Environment]::ExpandEnvironmentVariables($Raw.Trim())
    if ($p.StartsWith('"')) {
        $end = $p.IndexOf('"', 1)
        if ($end -gt 0) {
            $p = $p.Substring(1, $end - 1)
        } else {
            $p = $p.Trim('"')
        }
    } else {
        if ($p -match '^(.+?\.(?:exe|sys|dll))(?:\s|$)') { $p = $Matches[1] }
    }
    $cmp = [StringComparison]::OrdinalIgnoreCase
    if ($p.StartsWith('\??\', $cmp)) {
        $p = $p.Substring(4)
    } elseif ($p.StartsWith('\SystemRoot\', $cmp)) {
        $p = $env:SystemRoot + '\' + $p.Substring(12)
    } elseif ($p.StartsWith('System32\', $cmp)) {
        $p = $env:SystemRoot + '\' + $p
    }
    return $p
}

# 取文件的版本信息（公司名等）和可选的 Authenticode 签名，带缓存
# 注意：PowerShell 2.0 / Windows 7 上 Get-AuthenticodeSignature 不查编录（catalog）签名，
#       微软自家的系统文件可能显示 NotSigned，这是正常现象。
function Get-FileMeta {
    param([string]$Path, [bool]$CheckSig)
    $key = $Path.ToLower()
    $m = $script:FileCache[$key]
    if ($null -eq $m) {
        $m = @{ Exists = $false; Company = ''; Product = ''; Description = ''; Version = ''; SigDone = $false; SigStatus = ''; Signer = '' }
        if ((-not [string]::IsNullOrEmpty($Path)) -and (Test-Path -LiteralPath $Path -PathType Leaf)) {
            $m.Exists = $true
            try {
                $vi = [Diagnostics.FileVersionInfo]::GetVersionInfo($Path)
                $m.Company = [string]$vi.CompanyName
                $m.Product = [string]$vi.ProductName
                $m.Description = [string]$vi.FileDescription
                $m.Version = [string]$vi.FileVersion
            } catch {
            }
        }
        $script:FileCache[$key] = $m
    }
    if ($CheckSig -and $m.Exists -and (-not $m.SigDone)) {
        $m.SigDone = $true
        try {
            $sig = Get-AuthenticodeSignature -FilePath $Path -ErrorAction Stop
            $m.SigStatus = [string]$sig.Status
            if ($null -ne $sig.SignerCertificate) {
                $m.Signer = Get-CN ([string]$sig.SignerCertificate.Subject)
            }
        } catch {
            $m.SigStatus = '错误: ' + $_.Exception.Message
        }
    }
    return $m
}

# 运行系统命令，返回 @{ Found; ExitCode; Lines }
function Invoke-Native {
    param([string]$Exe, [string[]]$ArgList)
    $result = @{ Found = $true; ExitCode = 0; Lines = @() }
    $cmd = Get-Command $Exe -ErrorAction SilentlyContinue
    if ($null -eq $cmd) {
        $result.Found = $false
        $result.ExitCode = -1
        return $result
    }
    $global:LASTEXITCODE = 0
    $lines = @(& $Exe @ArgList 2>&1 | ForEach-Object { $_.ToString() })
    $result.Lines = $lines
    $result.ExitCode = $global:LASTEXITCODE
    return $result
}

# 把命令结果写入文件，并按需标注"需要管理员权限"
function Save-NativeResult {
    param([string]$File, [string]$Exe, [string[]]$ArgList, $R, [bool]$NeedAdmin)
    if (-not $R.Found) {
        Save-Text $File @('命令不存在: ' + $Exe + '（本系统不提供）')
        Add-Note ('命令不存在: ' + $Exe) '失败'
        return
    }
    $cmdText = $Exe + ' ' + ($ArgList -join ' ')
    $hdr = @(('# 命令: ' + $cmdText), ('# 返回码: ' + $R.ExitCode), '')
    $needMsg = ''
    $joined = ($R.Lines -join ' ')
    if ($NeedAdmin -and (-not $script:IsAdmin)) {
        if (($R.ExitCode -ne 0) -or ($joined -match '(?i)denied|拒绝|提升|elevat|管理员|administrator')) {
            $needMsg = '需要管理员权限：当前不是管理员，命令未能成功执行（返回码 ' + $R.ExitCode + '）'
            Add-Note $needMsg '需管理员'
        }
    } elseif ($R.ExitCode -ne 0) {
        Add-Note ('命令返回码 ' + $R.ExitCode) '部分失败'
    }
    $out = $hdr
    if ($needMsg -ne '') { $out = $out + @($needMsg) }
    $out = $out + @($R.Lines)
    Save-Text $File $out
}

function Save-NativeItem {
    param([string]$File, [string]$Exe, [string[]]$ArgList, [bool]$NeedAdmin)
    $r = Invoke-Native $Exe $ArgList
    Save-NativeResult $File $Exe $ArgList $r $NeedAdmin
}

# 用 reg.exe 读指定注册表视图（64 / 32；空串表示不指定，用于 32 位系统）
function Get-RegQuery {
    param([string]$Key, [string]$View, [bool]$Recurse)
    $a = @('query', $Key)
    if ($Recurse) { $a += '/s' }
    if ($View -ne '') { $a += ('/reg:' + $View) }
    return (Invoke-Native 'reg' $a)
}

# 解析 reg query 的输出为 Key/Name/Type/Data 行
function Read-RegValues {
    param($Lines)
    $out = @()
    $cur = ''
    foreach ($ln in @($Lines)) {
        if ($ln -match '^HKEY_') {
            $cur = $ln.Trim()
            continue
        }
        if ($ln -match '^\s+(\S+)\s+(REG_[A-Z_]+)\s*(.*)$') {
            $nm = $Matches[1]
            $ty = $Matches[2]
            $da = $Matches[3].Trim()
            $out += New-Row 'Key' $cur 'Name' $nm 'Type' $ty 'Data' $da
        }
    }
    return $out
}

# 把对象的所有属性按 名称 = 值 写入列表
function Add-PropLines {
    param($List, $Obj, [string]$Title)
    [void]$List.Add($Title)
    foreach ($pr in $Obj.PSObject.Properties) {
        $val = $null
        try { $val = $pr.Value } catch { $val = '(读取失败)' }
        if ($val -is [array]) { $val = (@($val) -join '; ') }
        [void]$List.Add('  ' + $pr.Name + ' = ' + $val)
    }
}

# 把一个注册表项下的所有值写入列表
function Add-RegDump {
    param($List, [string]$Key)
    [void]$List.Add('[' + $Key + ']')
    if (-not (Test-Path -LiteralPath $Key)) {
        [void]$List.Add('  （项不存在）')
        return
    }
    try {
        $p = Get-ItemProperty -LiteralPath $Key -ErrorAction Stop
        $skip = @('PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider')
        $n = 0
        foreach ($pr in $p.PSObject.Properties) {
            if ($skip -contains $pr.Name) { continue }
            $val = $pr.Value
            if ($val -is [array]) { $val = (@($val) -join ',') }
            [void]$List.Add('  ' + $pr.Name + ' = ' + $val)
            $n++
        }
        if ($n -eq 0) { [void]$List.Add('  （项存在，但没有值）') }
        $subs = @(Get-ChildItem -LiteralPath $Key -ErrorAction SilentlyContinue)
        if ($subs.Count -gt 0) {
            [void]$List.Add('  子项数量: ' + $subs.Count)
        }
    } catch {
        if ($script:IsAdmin) {
            [void]$List.Add('  读取失败: ' + $_.Exception.Message)
        } else {
            [void]$List.Add('  需要管理员权限（读取被拒绝）: ' + $_.Exception.Message)
            Add-Note ('需要管理员权限: ' + $Key) '需管理员'
        }
    }
}

# minifilter 高度分类（微软公布的区间，常用部分）
function Get-AltitudeClass {
    param([string]$Alt)
    $n = 0.0
    try { $n = [double]$Alt } catch { return '' }
    $t = @(
        @(320000, 329999, '杀毒'),
        @(140000, 149999, '加密'),
        @(360000, 389999, '行为监控'),
        @(260000, 269999, '内容筛选'),
        @(280000, 289999, '持续备份'),
        @(180000, 189999, '分层存储'),
        @(160000, 169999, '压缩'),
        @(130000, 139999, '虚拟化'),
        @(80000, 89999, '安全增强'),
        @(40000, 49999, '底层')
    )
    foreach ($r in $t) {
        if (($n -ge $r[0]) -and ($n -lt ($r[1] + 1))) { return $r[2] }
    }
    return '其他'
}

# 读证书库
function Get-StoreCerts {
    param([string]$StoreName, [string]$Location)
    $loc = [System.Security.Cryptography.X509Certificates.StoreLocation]$Location
    $nm = [System.Security.Cryptography.X509Certificates.StoreName]$StoreName
    $st = New-Object System.Security.Cryptography.X509Certificates.X509Store($nm, $loc)
    try {
        $st.Open([System.Security.Cryptography.X509Certificates.OpenFlags]'ReadOnly')
        $list = @()
        foreach ($c in $st.Certificates) { $list += $c }
        return $list
    } finally {
        $st.Close()
    }
}

# 服务/驱动行
function New-SvcRow {
    param($Obj, [string]$Kind)
    $kind2 = $Kind
    if (($Kind -ne 'service') -and (([string]$Obj.ServiceType) -match 'File System')) { $kind2 = 'fs_driver' }
    $raw = [string]$Obj.PathName
    $img = Resolve-ImagePath $raw
    $dll = ''
    if (($kind2 -eq 'service') -and ($img -match '(?i)\\svchost\.exe$')) {
        try {
            $pp = Get-ItemProperty -LiteralPath ('HKLM:\SYSTEM\CurrentControlSet\Services\' + $Obj.Name + '\Parameters') -ErrorAction SilentlyContinue
            if (($null -ne $pp) -and $pp.ServiceDll) { $dll = Resolve-ImagePath ([string]$pp.ServiceDll) }
        } catch {
        }
    }
    $target = $img
    if ($dll -ne '') { $target = $dll }
    if (($target -eq '') -and ($kind2 -ne 'service')) {
        $cand = $env:SystemRoot + '\System32\drivers\' + $Obj.Name + '.sys'
        if (Test-Path -LiteralPath $cand) { $target = $cand }
    }
    $exists = $false
    $company = ''
    $product = ''
    $desc = ''
    $ver = ''
    $isMs = $false
    $sigStatus = ''
    $signer = ''
    if ($target -ne '') {
        $meta = Get-FileMeta $target $false
        if ($meta.Exists) {
            $exists = $true
            $isMs = [bool]($meta.Company -match 'Microsoft')
            if ($script:AllDrivers -or (-not $isMs)) {
                $meta = Get-FileMeta $target $true
                $sigStatus = $meta.SigStatus
                $signer = $meta.Signer
            } else {
                $sigStatus = '未检查（公司名含 Microsoft）'
            }
            $company = $meta.Company
            $product = $meta.Product
            $desc = $meta.Description
            $ver = $meta.Version
        } else {
            $sigStatus = '文件不存在'
        }
    }
    return (New-Row 'Kind' $kind2 'Name' $Obj.Name 'DisplayName' $Obj.DisplayName 'Start' $Obj.StartMode 'State' $Obj.State 'Pid' $Obj.ProcessId 'Account' $Obj.StartName 'RawImagePath' $raw 'ResolvedPath' $img 'ServiceDll' $dll 'FileExists' $exists 'Company' $company 'Product' $product 'Description' $desc 'Version' $ver 'IsMicrosoftCompany' $isMs 'SigStatus' $sigStatus 'Signer' $signer)
}

# 记录一行摘要
function Add-Summary {
    param([string]$Name, [string]$Files, [string]$Status, [int]$Ms, [string]$Note)
    [void]$script:Summary.Add((New-Row 'Name' $Name 'Files' $Files 'Status' $Status 'Ms' $Ms 'Note' $Note))
}

# 采集项运行器：独立 try/catch、计时、记录摘要
function Invoke-Collect {
    param([string]$Name, [string]$Files, [scriptblock]$Action)
    $script:ItemNote = ''
    $script:ItemStatus = ''
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $st = '成功'
    $note = ''
    try {
        & $Action | Out-Null
        if ($script:ItemStatus -ne '') { $st = $script:ItemStatus }
        $note = $script:ItemNote
    } catch {
        $err = $_
        $st = '失败'
        $note = '错误: ' + $err.Exception.Message
        if ($script:ItemNote -ne '') { $note = $note + '; ' + $script:ItemNote }
        $pos = ''
        if ($null -ne $err.InvocationInfo) { $pos = [string]$err.InvocationInfo.PositionMessage }
        [void]$script:ErrorDetails.Add($Name + ' : ' + $err.ToString() + ' ' + $pos)
    }
    $sw.Stop()
    $ms = [int]$sw.Elapsed.TotalMilliseconds
    Add-Summary $Name $Files $st $ms $note
    $color = 'Green'
    if ($st -eq '失败') { $color = 'Red' } elseif ($st -ne '成功') { $color = 'Yellow' }
    Write-Host ('[' + $st + '] ' + $Name + ' (' + $ms + ' ms)') -ForegroundColor $color
}

# ===============================================================
# 一、系统概况
# ===============================================================
Invoke-Collect '系统概况' '01-system.txt' {
    $L = New-Object System.Collections.ArrayList
    [void]$L.Add('计算机名: ' + $env:COMPUTERNAME)
    [void]$L.Add('当前用户: ' + [Security.Principal.WindowsIdentity]::GetCurrent().Name)
    [void]$L.Add('是否管理员（已提升）: ' + $script:IsAdmin)
    [void]$L.Add('会话名: ' + $env:SESSIONNAME + '（RDP 开头表示远程桌面会话）')
    [void]$L.Add('PowerShell 版本: ' + $PSVersionTable.PSVersion.ToString() + '  CLR: ' + $PSVersionTable.CLRVersion.ToString())
    [void]$L.Add('PowerShell 进程位数: ' + $(if ($script:Is64Proc) { '64' } else { '32' }) + '  系统位数: ' + $(if ($script:Is64OS) { '64' } else { '32' }))
    [void]$L.Add('Environment.OSVersion: ' + [Environment]::OSVersion.VersionString)
    [void]$L.Add('')
    try {
        $os = Get-WmiObject -Class Win32_OperatingSystem -ErrorAction Stop
        [void]$L.Add('[操作系统 Win32_OperatingSystem]')
        [void]$L.Add('  名称: ' + $os.Caption)
        [void]$L.Add('  版本号: ' + $os.Version + '  Build ' + $os.BuildNumber + '  ' + $os.CSDVersion)
        [void]$L.Add('  架构: ' + $os.OSArchitecture)
        [void]$L.Add('  系统目录: ' + $os.WindowsDirectory)
        [void]$L.Add('  代码页 ACP: ' + $os.CodePage)
        [void]$L.Add('  区域代码 Locale（十六进制）: ' + $os.Locale)
        [void]$L.Add('  系统语言 OSLanguage: ' + $os.OSLanguage)
        [void]$L.Add('  安装日期: ' + $os.ConvertToDateTime($os.InstallDate))
        [void]$L.Add('  上次启动: ' + $os.ConvertToDateTime($os.LastBootUpTime))
    } catch {
        [void]$L.Add('[Win32_OperatingSystem 读取失败] ' + $_.Exception.Message)
        Add-Note ('Win32_OperatingSystem 读取失败: ' + $_.Exception.Message) '部分失败'
    }
    [void]$L.Add('')
    try {
        $cv = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
        [void]$L.Add('[注册表 CurrentVersion]')
        [void]$L.Add('  ProductName: ' + $cv.ProductName)
        [void]$L.Add('  EditionID: ' + $cv.EditionID)
        [void]$L.Add('  InstallationType: ' + $cv.InstallationType)
        [void]$L.Add('  ReleaseId: ' + $cv.ReleaseId)
        [void]$L.Add('  DisplayVersion: ' + $cv.DisplayVersion)
        [void]$L.Add('  CurrentBuild: ' + $cv.CurrentBuild + '  UBR: ' + $cv.UBR)
    } catch {
        [void]$L.Add('[注册表 CurrentVersion 读取失败] ' + $_.Exception.Message)
        Add-Note ('CurrentVersion 读取失败: ' + $_.Exception.Message) '部分失败'
    }
    [void]$L.Add('')
    try {
        $cs = Get-WmiObject -Class Win32_ComputerSystem -ErrorAction Stop
        [void]$L.Add('[计算机 Win32_ComputerSystem]')
        [void]$L.Add('  域/工作组: ' + $cs.Domain)
        [void]$L.Add('  是否加入域: ' + $cs.PartOfDomain)
        [void]$L.Add('  厂商/型号: ' + $cs.Manufacturer + ' / ' + $cs.Model)
        [void]$L.Add('  内存(MB): ' + [math]::Round($cs.TotalPhysicalMemory / 1MB))
        [void]$L.Add('  登录用户: ' + $cs.UserName)
        [void]$L.Add('  DomainRole: ' + $cs.DomainRole + '（0/1 独立或成员工作站，2/3 成员服务器，4/5 域控）')
    } catch {
        [void]$L.Add('[Win32_ComputerSystem 读取失败] ' + $_.Exception.Message)
        Add-Note ('Win32_ComputerSystem 读取失败: ' + $_.Exception.Message) '部分失败'
    }
    [void]$L.Add('')
    [void]$L.Add('[区域设置]')
    [void]$L.Add('  当前区域 Get-Culture: ' + (Get-Culture).Name)
    [void]$L.Add('  当前 UI 语言: ' + [Globalization.CultureInfo]::CurrentUICulture.Name)
    [void]$L.Add('  系统安装 UI 语言: ' + [Globalization.CultureInfo]::InstalledUICulture.Name)
    try {
        $tz = Get-WmiObject -Class Win32_TimeZone -ErrorAction Stop
        [void]$L.Add('  时区: ' + $tz.Caption)
    } catch {
        [void]$L.Add('  时区读取失败: ' + $_.Exception.Message)
    }
    [void]$L.Add('')
    if (Get-Command Confirm-SecureBootUEFI -ErrorAction SilentlyContinue) {
        try {
            $sb = Confirm-SecureBootUEFI -ErrorAction Stop
            [void]$L.Add('安全启动 Secure Boot: ' + $sb)
        } catch {
            [void]$L.Add('安全启动 Secure Boot: 无法判断（' + $_.Exception.Message + '）')
        }
    } else {
        [void]$L.Add('安全启动 Secure Boot: 本系统没有 Confirm-SecureBootUEFI，已跳过')
    }
    Save-Text '01-system.txt' $L
}

Invoke-Collect '已安装补丁' '01-hotfixes.csv' {
    $hf = @(Get-WmiObject -Class Win32_QuickFixEngineering -ErrorAction Stop | ForEach-Object {
        New-Row 'HotFixID' $_.HotFixID 'Description' $_.Description 'InstalledOn' $_.InstalledOn 'InstalledBy' $_.InstalledBy 'Caption' $_.Caption
    })
    Save-Csv '01-hotfixes.csv' $hf
    Add-Note ('补丁数量 ' + $hf.Count)
}

Invoke-Collect 'systeminfo' '01-systeminfo.txt' {
    Save-NativeItem '01-systeminfo.txt' 'systeminfo' @('/FO', 'LIST') $false
}

Invoke-Collect 'whoami /all' '01-whoami.txt' {
    Save-NativeItem '01-whoami.txt' 'whoami' @('/all') $false
}

# ===============================================================
# 二、安全中心登记的产品
# ===============================================================
Invoke-Collect '安全中心登记产品' '02-securitycenter.csv' {
    $rows = New-Object System.Collections.ArrayList
    foreach ($cls in @('AntiVirusProduct', 'FirewallProduct', 'AntiSpywareProduct')) {
        $items = @()
        try {
            $items = @(Get-WmiObject -Namespace 'root\SecurityCenter2' -Class $cls -ErrorAction Stop)
        } catch {
            Add-Note ($cls + ' 读取失败（服务器系统没有 SecurityCenter2，或无权限）: ' + $_.Exception.Message) '部分失败'
            continue
        }
        foreach ($it in $items) {
            $stv = 0
            try { $stv = [int]$it.productState } catch { }
            # productState 解码：中间字节 0x10 位表示已启用，最低字节 0 表示特征库最新
            $b2 = [int]([math]::Floor($stv / 256) % 256)
            $b1 = [int]($stv % 256)
            $enabled = (($b2 -band 16) -ne 0)
            $upToDate = ($b1 -eq 0)
            if ($cls -eq 'FirewallProduct') { $upToDate = '' }
            $hex = '0x{0:X6}' -f $stv
            [void]$rows.Add((New-Row 'Category' $cls 'Name' $it.displayName 'ExePath' $it.pathToSignedProductExe 'ReportingExe' $it.pathToSignedReportingExe 'StateRaw' $hex 'Enabled' $enabled 'UpToDate' $upToDate 'Timestamp' $it.timestamp 'InstanceGuid' $it.instanceGuid))
        }
    }
    Save-Csv '02-securitycenter.csv' $rows
    Add-Note ('登记产品数量 ' + $rows.Count)
}

# ===============================================================
# 三、已安装软件
# ===============================================================
Invoke-Collect '已安装软件' '03-installed-software.csv' {
    $rows = New-Object System.Collections.ArrayList
    $targets = @(
        @('machine64', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'),
        @('machine32', 'HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall'),
        @('user', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall')
    )
    foreach ($t in $targets) {
        $scope = $t[0]
        $basePath = $t[1]
        if (-not (Test-Path -LiteralPath $basePath)) {
            Add-Note ($scope + ' 卸载注册表项不存在（32 位系统没有 Wow6432Node 属正常）')
            continue
        }
        foreach ($k in @(Get-ChildItem -LiteralPath $basePath -ErrorAction SilentlyContinue)) {
            $p = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue
            if (($null -eq $p) -or [string]::IsNullOrEmpty([string]$p.DisplayName)) { continue }
            [void]$rows.Add((New-Row 'Scope' $scope 'KeyName' $k.PSChildName 'DisplayName' $p.DisplayName 'Publisher' $p.Publisher 'Version' $p.DisplayVersion 'InstallLocation' $p.InstallLocation 'InstallDate' $p.InstallDate 'SystemComponent' $p.SystemComponent 'UninstallString' $p.UninstallString))
        }
    }
    $sorted = @($rows | Sort-Object DisplayName)
    Save-Csv '03-installed-software.csv' $sorted
    Add-Note ('软件数量 ' + $sorted.Count)
}

# ===============================================================
# 四、服务和驱动
# ===============================================================
Invoke-Collect '服务与驱动清单（含非微软文件签名）' '04-services-drivers.csv, 04-nonmicrosoft.csv' {
    $rows = New-Object System.Collections.ArrayList
    $drvCount = 0
    $svcCount = 0
    $drivers = @()
    $services = @()
    try {
        $drivers = @(Get-WmiObject -Class Win32_SystemDriver -ErrorAction Stop)
    } catch {
        Add-Note ('Win32_SystemDriver 读取失败: ' + $_.Exception.Message) '部分失败'
    }
    try {
        $services = @(Get-WmiObject -Class Win32_Service -ErrorAction Stop)
    } catch {
        Add-Note ('Win32_Service 读取失败: ' + $_.Exception.Message) '部分失败'
    }
    if (($drivers.Count -eq 0) -and ($services.Count -eq 0)) {
        throw 'WMI 没有返回任何服务或驱动（WMI 可能被禁用或损坏）'
    }
    Write-Host ('    共 ' + $drivers.Count + ' 个驱动、' + $services.Count + ' 个服务，正在检查文件信息和签名，可能需要一两分钟...')
    foreach ($d in $drivers) {
        [void]$rows.Add((New-SvcRow $d 'kernel_driver'))
        $drvCount++
    }
    foreach ($s in $services) {
        [void]$rows.Add((New-SvcRow $s 'service'))
        $svcCount++
    }
    Save-Csv '04-services-drivers.csv' $rows
    $nonMs = @($rows | Where-Object { $_.FileExists -and (-not $_.IsMicrosoftCompany) })
    Save-Csv '04-nonmicrosoft.csv' $nonMs
    Add-Note ('驱动 ' + $drvCount + ' 个，服务 ' + $svcCount + ' 个，非微软公司名的文件 ' + $nonMs.Count + ' 个')
}

# ===============================================================
# 五、文件过滤驱动
# ===============================================================
Invoke-Collect 'fltmc filters' '05-fltmc-filters.txt' {
    Save-NativeItem '05-fltmc-filters.txt' 'fltmc' @('filters') $true
}

Invoke-Collect 'fltmc instances' '05-fltmc-instances.txt' {
    Save-NativeItem '05-fltmc-instances.txt' 'fltmc' @('instances') $true
}

# 注册表里的 minifilter 实例和高度，不需要管理员权限，可在 fltmc 被拒绝时作为补充
Invoke-Collect 'minifilter 注册表高度（补充）' '05-minifilter-registry.csv' {
    $rows = New-Object System.Collections.ArrayList
    $base = 'HKLM:\SYSTEM\CurrentControlSet\Services'
    foreach ($k in @(Get-ChildItem -LiteralPath $base -ErrorAction SilentlyContinue)) {
        $instKey = $k.PSPath + '\Instances'
        if (-not (Test-Path -LiteralPath $instKey)) { continue }
        $ip = Get-ItemProperty -LiteralPath $instKey -ErrorAction SilentlyContinue
        $def = [string]$ip.DefaultInstance
        $sp = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue
        $img = Resolve-ImagePath ([string]$sp.ImagePath)
        $company = ''
        if ($img -ne '') {
            $meta = Get-FileMeta $img $false
            $company = $meta.Company
        }
        foreach ($ik in @(Get-ChildItem -LiteralPath $instKey -ErrorAction SilentlyContinue)) {
            $ap = Get-ItemProperty -LiteralPath $ik.PSPath -ErrorAction SilentlyContinue
            $alt = [string]$ap.Altitude
            $isDef = ($ik.PSChildName -eq $def)
            [void]$rows.Add((New-Row 'Service' $k.PSChildName 'Instance' $ik.PSChildName 'IsDefault' $isDef 'Altitude' $alt 'AltitudeClassZh' (Get-AltitudeClass $alt) 'Flags' $ap.Flags 'ImagePath' $img 'Company' $company))
        }
    }
    $sorted = @($rows | Sort-Object Service)
    Save-Csv '05-minifilter-registry.csv' $sorted
    Add-Note ('minifilter 实例数 ' + $sorted.Count)
}

# ===============================================================
# 六、网络
# ===============================================================
Invoke-Collect 'Winsock 目录' '06-winsock-catalog.txt' {
    Save-NativeItem '06-winsock-catalog.txt' 'netsh' @('winsock', 'show', 'catalog') $false
}

Invoke-Collect 'WFP 状态 netsh wfp show state' '06-wfp-state.xml, 06-wfp-cmd.txt' {
    $xmlName = '06-wfp-state.xml'
    $fileArg = 'file=' + $xmlName
    $argList = @('wfp', 'show', 'state', $fileArg)
    $oldCwd = [Environment]::CurrentDirectory
    $r = $null
    try {
        # 原生命令的工作目录取自 [Environment]::CurrentDirectory，临时切到输出目录，
        # 这样 file= 可以用相对文件名，避免路径含空格时的引号问题；用完立刻还原
        [Environment]::CurrentDirectory = $script:OutPath
        $r = Invoke-Native 'netsh' $argList
    } finally {
        [Environment]::CurrentDirectory = $oldCwd
    }
    Save-NativeResult '06-wfp-cmd.txt' 'netsh' $argList $r $true
    $xmlPath = Join-Path $script:OutPath $xmlName
    if (Test-Path -LiteralPath $xmlPath) {
        $len = (Get-Item -LiteralPath $xmlPath).Length
        Add-Note ('已生成 ' + $xmlName + '（' + $len + ' 字节）')
    } else {
        if (-not $script:IsAdmin) {
            Add-Note '需要管理员权限：未生成 WFP 状态 XML' '需管理员'
        } else {
            Add-Note '未生成 WFP 状态 XML' '失败'
        }
    }
}

Invoke-Collect 'WinHTTP 代理' '06-winhttp-proxy.txt' {
    Save-NativeItem '06-winhttp-proxy.txt' 'netsh' @('winhttp', 'show', 'proxy') $false
}

Invoke-Collect '代理设置（IE / 环境变量）' '06-proxy-user.txt' {
    $L = New-Object System.Collections.ArrayList
    $keys = @(
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Internet Settings',
        'HKCU:\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings',
        'HKLM:\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings'
    )
    $names = @('ProxyEnable', 'ProxyServer', 'ProxyOverride', 'AutoConfigURL', 'AutoDetect', 'ProxySettingsPerUser', 'EnableAutoProxyResultCache')
    foreach ($k in $keys) {
        [void]$L.Add('[' + $k + ']')
        if (-not (Test-Path -LiteralPath $k)) {
            [void]$L.Add('  （项不存在）')
            continue
        }
        $p = Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue
        foreach ($n in $names) {
            $v = $p.$n
            if ($null -ne $v) { [void]$L.Add('  ' + $n + ' = ' + $v) }
        }
    }
    [void]$L.Add('')
    [void]$L.Add('[当前用户 DefaultConnectionSettings 标志位]')
    $cp = Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings\Connections' -ErrorAction SilentlyContinue
    $bytes = $cp.DefaultConnectionSettings
    if (($null -ne $bytes) -and ($bytes.Length -gt 8)) {
        $f = [int]$bytes[8]
        [void]$L.Add('  标志字节 = ' + $f)
        [void]$L.Add('  使用手动代理: ' + (($f -band 2) -ne 0))
        [void]$L.Add('  使用自动配置脚本(PAC): ' + (($f -band 4) -ne 0))
        [void]$L.Add('  自动检测设置: ' + (($f -band 8) -ne 0))
    } else {
        [void]$L.Add('  （没有该值）')
    }
    [void]$L.Add('')
    [void]$L.Add('[代理相关环境变量]')
    foreach ($n in @('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'FTP_PROXY', 'NO_PROXY')) {
        foreach ($sc in @('Process', 'User', 'Machine')) {
            $v = [Environment]::GetEnvironmentVariable($n, $sc)
            if (-not [string]::IsNullOrEmpty($v)) { [void]$L.Add('  ' + $n + ' (' + $sc + ') = ' + $v) }
        }
    }
    Save-Text '06-proxy-user.txt' $L
}

Invoke-Collect 'ipconfig /all' '06-ipconfig-all.txt' {
    Save-NativeItem '06-ipconfig-all.txt' 'ipconfig' @('/all') $false
}

Invoke-Collect 'route print' '06-route-print.txt' {
    Save-NativeItem '06-route-print.txt' 'route' @('print') $false
}

Invoke-Collect 'hosts 文件' '06-hosts.txt' {
    $hp = $env:SystemRoot + '\System32\drivers\etc\hosts'
    if (-not (Test-Path -LiteralPath $hp)) {
        Save-Text '06-hosts.txt' @('hosts 文件不存在: ' + $hp)
        Add-Note 'hosts 文件不存在'
        return
    }
    $content = @(Get-Content -LiteralPath $hp -ErrorAction Stop)
    $out = @(('# 文件: ' + $hp)) + $content
    Save-Text '06-hosts.txt' $out
}

Invoke-Collect '防火墙配置文件' '06-firewall.txt' {
    $L = New-Object System.Collections.ArrayList
    $profiles = @(
        @('域 Domain', 'DomainProfile', 'DomainProfile'),
        @('专用 Private', 'StandardProfile', 'StandardProfile'),
        @('公用 Public', 'PublicProfile', 'PublicProfile')
    )
    foreach ($pf in $profiles) {
        $label = $pf[0]
        $local = 'HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\' + $pf[1]
        $gpo = 'HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\' + $pf[2]
        $lv = (Get-ItemProperty -LiteralPath $local -ErrorAction SilentlyContinue).EnableFirewall
        $gv = (Get-ItemProperty -LiteralPath $gpo -ErrorAction SilentlyContinue).EnableFirewall
        $lt = '未读到'
        if ($null -ne $lv) { if ($lv -eq 1) { $lt = '启用' } else { $lt = '关闭' } }
        $gt = '未配置'
        if ($null -ne $gv) { if ($gv -eq 1) { $gt = '启用' } else { $gt = '关闭' } }
        [void]$L.Add($label + ' : 本机设置=' + $lt + '  组策略=' + $gt)
    }
    $svc = Get-Service -Name 'MpsSvc' -ErrorAction SilentlyContinue
    if ($null -ne $svc) {
        [void]$L.Add('Windows 防火墙服务 MpsSvc: ' + $svc.Status)
    } else {
        [void]$L.Add('Windows 防火墙服务 MpsSvc: 未找到')
    }
    [void]$L.Add('')
    $r = Invoke-Native 'netsh' @('advfirewall', 'show', 'allprofiles')
    if ($r.Found) {
        [void]$L.Add('# netsh advfirewall show allprofiles（返回码 ' + $r.ExitCode + '）')
        foreach ($ln in $r.Lines) { [void]$L.Add($ln) }
        if ($r.ExitCode -ne 0) { Add-Note ('netsh advfirewall 返回码 ' + $r.ExitCode) '部分失败' }
    } else {
        [void]$L.Add('netsh 不存在')
        Add-Note 'netsh 不存在' '部分失败'
    }
    Save-Text '06-firewall.txt' $L
}

Invoke-Collect '网卡绑定的组件' '06-adapter-bindings.csv' {
    if (-not (Get-Command Get-NetAdapterBinding -ErrorAction SilentlyContinue)) {
        Save-Text '06-adapter-bindings.csv' @('已跳过：本系统没有 Get-NetAdapterBinding（Windows 8 / Server 2012 以前，或 NetAdapter 模块缺失）')
        Add-Note '没有 Get-NetAdapterBinding，已跳过；可参考 ipconfig /all 和手工查看网卡属性' '跳过'
        return
    }
    $rows = @(Get-NetAdapterBinding -ErrorAction Stop | ForEach-Object {
        New-Row 'Adapter' $_.Name 'ComponentID' $_.ComponentID 'DisplayName' $_.DisplayName 'Enabled' $_.Enabled
    })
    Save-Csv '06-adapter-bindings.csv' $rows
    Add-Note ('绑定记录 ' + $rows.Count + ' 条')
}

# ===============================================================
# 七、根证书
# ===============================================================
Invoke-Collect '额外根证书' '07-extra-roots.csv' {
    $auth = @{}
    $authCerts = @(Get-StoreCerts 'AuthRoot' 'LocalMachine')
    foreach ($c in $authCerts) {
        $atp = [string]$c.Thumbprint
        $auth[$atp] = $true
    }
    $rows = New-Object System.Collections.ArrayList
    $total = 0
    foreach ($spec in @(@('Root', 'LocalMachine'), @('Root', 'CurrentUser'))) {
        $storeName = $spec[0]
        $loc = $spec[1]
        $certs = @()
        try {
            $certs = @(Get-StoreCerts $storeName $loc)
        } catch {
            Add-Note ($loc + '\' + $storeName + ' 读取失败: ' + $_.Exception.Message) '部分失败'
            continue
        }
        foreach ($c in $certs) {
            $total++
            $tp = [string]$c.Thumbprint
            if ($auth.ContainsKey($tp)) { continue }
            $subj = [string]$c.Subject
            [void]$rows.Add((New-Row 'Store' $loc 'Subject' $subj 'Issuer' $c.Issuer 'Thumbprint' $tp 'NotBefore' $c.NotBefore.ToString('yyyy-MM-dd', $script:Inv) 'NotAfter' $c.NotAfter.ToString('yyyy-MM-dd', $script:Inv) 'SelfSigned' ($subj -eq [string]$c.Issuer) 'MicrosoftSubject' ([bool]($subj -match 'Microsoft'))))
        }
    }
    Save-Csv '07-extra-roots.csv' $rows
    Add-Note ('根证书总数 ' + $total + '，不在 LocalMachine\AuthRoot 的 ' + $rows.Count + ' 个，AuthRoot 共 ' + $authCerts.Count + ' 个')
    if ($authCerts.Count -eq 0) {
        Add-Note 'LocalMachine\AuthRoot 为空（可能尚未自动更新或被策略禁用），所有根证书都会被列为额外，结果仅供参考' '部分失败'
    }
}

# ===============================================================
# 八、注入入口
# ===============================================================
$script:RegViews = @('64', '32')
if (-not $script:Is64OS) { $script:RegViews = @('') }

Invoke-Collect 'AppInit_DLLs' '08-appinit.txt' {
    $L = New-Object System.Collections.ArrayList
    $key = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows'
    foreach ($v in $script:RegViews) {
        $label = $v + ' 位视图'
        if ($v -eq '') { $label = '唯一视图（32 位系统）' }
        [void]$L.Add('[' + $label + '] ' + $key)
        $r = Get-RegQuery $key $v $false
        if (-not $r.Found) {
            [void]$L.Add('  reg.exe 不存在')
            Add-Note 'reg.exe 不存在' '失败'
            continue
        }
        if ($r.ExitCode -ne 0) {
            [void]$L.Add('  读取失败或项不存在: ' + ($r.Lines -join ' '))
            Add-Note ($label + ' 读取失败') '部分失败'
            continue
        }
        $dlls = ''
        foreach ($x in @(Read-RegValues $r.Lines)) {
            if (@('AppInit_DLLs', 'LoadAppInit_DLLs', 'RequireSignedAppInit_DLLs') -contains $x.Name) {
                [void]$L.Add('  ' + $x.Name + ' = ' + $x.Data + '  (' + $x.Type + ')')
                if ($x.Name -eq 'AppInit_DLLs') { $dlls = $x.Data }
            }
        }
        if ($dlls.Trim() -ne '') {
            $sysDir = $env:SystemRoot + '\System32\'
            if (($v -eq '32') -and $script:Is64OS) { $sysDir = $env:SystemRoot + '\SysWOW64\' }
            foreach ($d in @($dlls -split '[,\s]+' | Where-Object { $_ })) {
                $dp = Resolve-ImagePath $d
                if ($dp -notmatch '[\\/]') { $dp = $sysDir + $dp }
                $meta = Get-FileMeta $dp $true
                [void]$L.Add('    DLL: ' + $dp + ' | 存在=' + $meta.Exists + ' | 公司=' + $meta.Company + ' | 版本=' + $meta.Version + ' | 签名=' + $meta.SigStatus + ' ' + $meta.Signer)
            }
        } else {
            [void]$L.Add('  AppInit_DLLs 为空')
        }
        [void]$L.Add('')
    }
    Save-Text '08-appinit.txt' $L
}

Invoke-Collect 'AppCertDlls' '08-appcertdlls.txt' {
    $k = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls'
    if (-not (Test-Path -LiteralPath $k)) {
        Save-Text '08-appcertdlls.txt' @('AppCertDlls 项不存在（正常，未被使用）')
        return
    }
    $L = New-Object System.Collections.ArrayList
    $p = Get-ItemProperty -LiteralPath $k -ErrorAction Stop
    $skip = @('PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider')
    $n = 0
    foreach ($pr in $p.PSObject.Properties) {
        if ($skip -contains $pr.Name) { continue }
        $n++
        $dp = Resolve-ImagePath ([string]$pr.Value)
        $meta = Get-FileMeta $dp $true
        [void]$L.Add($pr.Name + ' = ' + $pr.Value + ' | 存在=' + $meta.Exists + ' | 公司=' + $meta.Company + ' | 签名=' + $meta.SigStatus + ' ' + $meta.Signer)
    }
    if ($n -eq 0) { [void]$L.Add('AppCertDlls 项存在，但没有值') }
    Save-Text '08-appcertdlls.txt' $L
    Add-Note ('AppCertDlls 条目 ' + $n)
}

Invoke-Collect 'IFEO（Debugger / VerifierDlls / GlobalFlag）' '08-ifeo.csv' {
    $rows = @()
    $key = 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
    foreach ($v in $script:RegViews) {
        $r = Get-RegQuery $key $v $true
        if (-not $r.Found) {
            Add-Note 'reg.exe 不存在' '失败'
            break
        }
        if ($r.ExitCode -ne 0) {
            Add-Note ('IFEO ' + $v + ' 位视图读取失败或项不存在') '部分失败'
            continue
        }
        $viewName = $v
        if ($viewName -eq '') { $viewName = '32(唯一视图)' }
        foreach ($x in @(Read-RegValues $r.Lines)) {
            if (@('Debugger', 'VerifierDlls', 'GlobalFlag') -contains $x.Name) {
                $img = $x.Key.Substring($x.Key.LastIndexOf('\') + 1)
                $rows += New-Row 'View' $viewName 'Image' $img 'Name' $x.Name 'Data' $x.Data 'Key' $x.Key
            }
        }
    }
    Save-Csv '08-ifeo.csv' $rows
    Add-Note ('IFEO 命中项 ' + @($rows).Count)
}

# ===============================================================
# 九、系统策略
# ===============================================================
Invoke-Collect 'Defender 状态与首选项' '09-defender.txt' {
    $L = New-Object System.Collections.ArrayList
    $svc = Get-Service -Name 'WinDefend' -ErrorAction SilentlyContinue
    if ($null -ne $svc) {
        [void]$L.Add('WinDefend 服务状态: ' + $svc.Status)
    } else {
        [void]$L.Add('WinDefend 服务: 未找到')
    }
    [void]$L.Add('')
    if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
        try {
            $s = Get-MpComputerStatus -ErrorAction Stop
            Add-PropLines $L $s '[Get-MpComputerStatus]'
        } catch {
            [void]$L.Add('[Get-MpComputerStatus 失败] ' + $_.Exception.Message)
            Add-Note ('Get-MpComputerStatus 失败: ' + $_.Exception.Message) '部分失败'
        }
    } else {
        [void]$L.Add('[Get-MpComputerStatus] 本系统没有该 cmdlet，已跳过')
        Add-Note '没有 Get-MpComputerStatus，已跳过'
    }
    [void]$L.Add('')
    if (Get-Command Get-MpPreference -ErrorAction SilentlyContinue) {
        try {
            $pf = Get-MpPreference -ErrorAction Stop
            Add-PropLines $L $pf '[Get-MpPreference]'
            if (-not $script:IsAdmin) {
                Add-Note '非管理员时排除项等字段可能显示 N/A，需要管理员权限才能看到完整内容' '需管理员'
            }
        } catch {
            [void]$L.Add('[Get-MpPreference 失败] ' + $_.Exception.Message)
            Add-Note ('Get-MpPreference 失败: ' + $_.Exception.Message) '部分失败'
        }
    } else {
        [void]$L.Add('[Get-MpPreference] 本系统没有该 cmdlet，已跳过')
        Add-Note '没有 Get-MpPreference，已跳过'
    }
    [void]$L.Add('')
    [void]$L.Add('# 以下为注册表中的排除项和策略（部分键需要管理员权限才能读取）')
    foreach ($rk in @(
        'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths',
        'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\Extensions',
        'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes',
        'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender',
        'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection',
        'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions'
    )) {
        Add-RegDump $L $rk
    }
    Save-Text '09-defender.txt' $L
}

Invoke-Collect 'AppLocker 注册表配置' '09-applocker.csv, 09-applocker-effective.xml' {
    $base = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\SrpV2'
    $rows = New-Object System.Collections.ArrayList
    foreach ($c in @('Exe', 'Dll', 'Script', 'Msi', 'Appx')) {
        $ck = $base + '\' + $c
        $enf = '未配置（无该规则集合键）'
        $cnt = 0
        if (Test-Path -LiteralPath $ck) {
            $pp = Get-ItemProperty -LiteralPath $ck -ErrorAction SilentlyContinue
            $mode = $pp.EnforcementMode
            if ($null -eq $mode) {
                $enf = '键存在，但没有 EnforcementMode 值'
            } elseif ($mode -eq 0) {
                $enf = '仅审核 (Audit only)'
            } elseif ($mode -eq 1) {
                $enf = '强制 (Enforce)'
            } else {
                $enf = '未知值 ' + $mode
            }
            $cnt = @(Get-ChildItem -LiteralPath $ck -ErrorAction SilentlyContinue).Count
        }
        [void]$rows.Add((New-Row 'Collection' $c 'Enforcement' $enf 'RuleCount' $cnt))
    }
    Save-Csv '09-applocker.csv' $rows
    $svc = Get-Service -Name 'AppIDSvc' -ErrorAction SilentlyContinue
    if ($null -ne $svc) {
        Add-Note ('AppIDSvc 服务状态: ' + $svc.Status)
    } else {
        Add-Note 'AppIDSvc 服务未找到'
    }
    if (Get-Command Get-AppLockerPolicy -ErrorAction SilentlyContinue) {
        try {
            $xml = Get-AppLockerPolicy -Effective -Xml -ErrorAction Stop
            Save-Text '09-applocker-effective.xml' $xml
        } catch {
            Add-Note ('Get-AppLockerPolicy 失败: ' + $_.Exception.Message) '部分失败'
        }
    } else {
        Add-Note '没有 Get-AppLockerPolicy，已跳过有效策略导出'
    }
}

Invoke-Collect '软件限制策略 SRP' '09-srp.txt' {
    $L = New-Object System.Collections.ArrayList
    Add-RegDump $L 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Safer\CodeIdentifiers'
    Save-Text '09-srp.txt' $L
}

Invoke-Collect 'UAC 设置' '09-uac.txt' {
    $L = New-Object System.Collections.ArrayList
    $k = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $p = Get-ItemProperty -LiteralPath $k -ErrorAction Stop
    $descs = @{
        'EnableLUA' = '1 = 启用 UAC';
        'ConsentPromptBehaviorAdmin' = '管理员的提升提示行为（0 不提示，2 安全桌面提示，5 默认）';
        'ConsentPromptBehaviorUser' = '标准用户的提升提示行为';
        'PromptOnSecureDesktop' = '1 = 在安全桌面上提示';
        'FilterAdministratorToken' = '内置管理员是否使用审批模式';
        'EnableInstallerDetection' = '安装程序检测';
        'EnableVirtualization' = '文件和注册表虚拟化';
        'LocalAccountTokenFilterPolicy' = '1 = 远程连接的本地管理员不过滤令牌'
    }
    foreach ($n in @('EnableLUA', 'ConsentPromptBehaviorAdmin', 'ConsentPromptBehaviorUser', 'PromptOnSecureDesktop', 'FilterAdministratorToken', 'EnableInstallerDetection', 'EnableVirtualization', 'LocalAccountTokenFilterPolicy')) {
        $v = $p.$n
        $t = '（未设置）'
        if ($null -ne $v) { $t = [string]$v }
        [void]$L.Add($n + ' = ' + $t + '    # ' + $descs[$n])
    }
    Save-Text '09-uac.txt' $L
}

# ===============================================================
# 十、指定进程的模块清单
# ===============================================================
$wantProc = @()
foreach ($pn in @($ProcessName)) {
    if ($null -eq $pn) { continue }
    foreach ($part in ([string]$pn -split '[,;]')) {
        $nn = $part.Trim()
        if ($nn -eq '') { continue }
        if ($nn.ToLower().EndsWith('.exe')) { $nn = $nn.Substring(0, $nn.Length - 4) }
        $wantProc += $nn
    }
}
$script:WantProc = $wantProc

if ($script:WantProc.Count -eq 0) {
    Add-Summary '指定进程模块清单' '' '跳过' 0 '未指定 -ProcessName'
    Write-Host '[跳过] 指定进程模块清单（未指定 -ProcessName）'
} else {
    Invoke-Collect '指定进程模块清单' '10-processes.csv, 10-modules.csv' {
        $procRows = New-Object System.Collections.ArrayList
        $modRows = New-Object System.Collections.ArrayList
        $seen = @{}
        $procs = @()
        foreach ($nm in $script:WantProc) {
            $found = @(Get-Process -Name $nm -ErrorAction SilentlyContinue)
            if ($found.Count -eq 0) {
                Add-Note ('未找到进程: ' + $nm)
                continue
            }
            foreach ($f in $found) {
                if (-not $seen.ContainsKey($f.Id)) {
                    $seen[$f.Id] = $true
                    $procs += $f
                }
            }
        }
        foreach ($p in $procs) {
            $procId = $p.Id
            $wmi = $null
            try { $wmi = Get-WmiObject -Class Win32_Process -Filter ('ProcessId=' + $procId) -ErrorAction Stop } catch { }
            $exePath = ''
            $cmdLine = ''
            $ppid = ''
            if ($null -ne $wmi) {
                $exePath = [string]$wmi.ExecutablePath
                $cmdLine = [string]$wmi.CommandLine
                $ppid = $wmi.ParentProcessId
            }
            $startTime = ''
            try { $startTime = $p.StartTime.ToString('yyyy-MM-dd HH:mm:ss', $script:Inv) } catch { }
            $mods = @()
            try { $mods = @($p.Modules) } catch { }
            $mods = @($mods | Where-Object { $null -ne $_ })
            $modErr = ''
            if ($mods.Count -eq 0) {
                if ($script:IsAdmin) {
                    $modErr = '无法读取模块列表（受保护进程，或 32/64 位不匹配）'
                } else {
                    $modErr = '无法读取模块列表：需要管理员权限（或受保护进程、32/64 位不匹配）'
                    Add-Note ('进程 ' + $p.ProcessName + '(' + $procId + ') 需要管理员权限才能读取模块') '需管理员'
                }
            }
            [void]$procRows.Add((New-Row 'Name' $p.ProcessName 'Pid' $procId 'Ppid' $ppid 'Path' $exePath 'CommandLine' $cmdLine 'SessionId' $p.SessionId 'StartTime' $startTime 'ModuleCount' $mods.Count 'ModuleError' $modErr))
            $mainDir = ''
            if ($exePath -ne '') { $mainDir = Split-Path -Parent $exePath }
            foreach ($m in $mods) {
                $mp = [string]$m.FileName
                $meta = Get-FileMeta $mp $true
                $cat = 'unknown'
                if (($mainDir -ne '') -and $mp.StartsWith($mainDir + '\', [StringComparison]::OrdinalIgnoreCase)) {
                    $cat = 'self'
                } elseif (($meta.Company -match 'Microsoft') -or ($meta.Signer -match 'Microsoft')) {
                    $cat = 'microsoft'
                } elseif (($meta.SigStatus -eq 'Valid') -or ($meta.Company -ne '')) {
                    $cat = 'third_party'
                }
                $baseHex = ''
                try { $baseHex = '0x{0:X}' -f $m.BaseAddress.ToInt64() } catch { }
                [void]$modRows.Add((New-Row 'ProcessName' $p.ProcessName 'Pid' $procId 'ModuleName' $m.ModuleName 'Path' $mp 'Base' $baseHex 'Size' $m.ModuleMemorySize 'Category' $cat 'Company' $meta.Company 'Product' $meta.Product 'Description' $meta.Description 'Version' $meta.Version 'SigStatus' $meta.SigStatus 'Signer' $meta.Signer))
            }
        }
        Save-Csv '10-processes.csv' $procRows
        Save-Csv '10-modules.csv' $modRows
        Add-Note ('匹配进程 ' + $procRows.Count + ' 个，模块 ' + $modRows.Count + ' 条；Category 为按路径、公司名、签名者估算，仅供参考；对 32 位目标进程请使用 32 位 PowerShell 才能枚举完整模块')
    }
}

# ===============================================================
# 摘要和打包
# ===============================================================
$span = (Get-Date) - $script:StartTime
$totalSec = [int]$span.TotalSeconds
$S = New-Object System.Collections.ArrayList
[void]$S.Add('EnvDoctor 降级采集摘要')
[void]$S.Add('计算机名: ' + $env:COMPUTERNAME)
[void]$S.Add('开始时间: ' + $script:StartTime.ToString('yyyy-MM-dd HH:mm:ss', $script:Inv))
[void]$S.Add('总耗时: ' + $totalSec + ' 秒')
[void]$S.Add('是否管理员（已提升）: ' + $script:IsAdmin)
[void]$S.Add('PowerShell 版本: ' + $PSVersionTable.PSVersion.ToString() + '（' + $(if ($script:Is64Proc) { '64' } else { '32' }) + ' 位进程，' + $(if ($script:Is64OS) { '64' } else { '32' }) + ' 位系统）')
if (-not $script:IsAdmin) {
    [void]$S.Add('提示: 非管理员运行，标记为 需管理员 的项缺少数据，建议以管理员身份重新运行。')
}
[void]$S.Add('')
[void]$S.Add('状态 | 耗时 | 采集项 | 文件 | 说明')
foreach ($e in $script:Summary) {
    [void]$S.Add($e.Status + ' | ' + $e.Ms + ' ms | ' + $e.Name + ' | ' + $e.Files + ' | ' + $e.Note)
}
if ($script:ErrorDetails.Count -gt 0) {
    [void]$S.Add('')
    [void]$S.Add('错误详情:')
    foreach ($d in $script:ErrorDetails) { [void]$S.Add($d) }
}
Save-Text 'summary.txt' $S

Write-Host ''
Write-Host ('采集完成，总耗时 ' + $totalSec + ' 秒。结果目录: ' + $script:OutPath)

$zipPath = $script:OutPath + '.zip'
$canZip = $false
if ($PSVersionTable.PSVersion.Major -ge 5) {
    if (Get-Command Compress-Archive -ErrorAction SilentlyContinue) { $canZip = $true }
}
if ($canZip) {
    try {
        Compress-Archive -Path $script:OutPath -DestinationPath $zipPath -Force -ErrorAction Stop
        Write-Host ('已打包: ' + $zipPath) -ForegroundColor Green
    } catch {
        Write-Host ('[提示] 自动打包失败（' + $_.Exception.Message + '），已保留结果目录，请手工压缩后发回。') -ForegroundColor Yellow
    }
} else {
    Write-Host '[提示] PowerShell 版本低于 5，没有 Compress-Archive。已保留结果目录，请手工压缩（右键 发送到 压缩文件夹）后发回。' -ForegroundColor Yellow
}
