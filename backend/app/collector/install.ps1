# Kaskan: установка коллектора kaskan-agent на Windows (только чтение).
#
# Коллектор собирает сборку и обновления Windows, установленные программы, слушающие порты,
# службы, локальные учетки и администраторов, состояние фаервола и настроек безопасности из
# реестра. Он ничего не ставит и не меняет конфигурацию, команд от панели не принимает, внешних
# программ (PowerShell, WMI) не запускает. Обновляется сам: задача планировщика kaskan-agent-update
# от SYSTEM раз в 6 часов ставит сборку, подписанную ключом релиза (как таймер на Linux); выключить -
# "C:\Program Files\Kaskan\kaskan-agent.exe" auto-update off. Повторный запуск установщика ставит и задачу.
#
# Запуск - из PowerShell от администратора, одна команда для всех версий: Windows 10/11 и Windows
# Server 2016 и новее (Windows PowerShell 5.1 или PowerShell 7), Windows Server 2008 R2 SP1, 2012
# и 2012 R2 (PowerShell 2.0 - 4.0). Команду с адресом панели и токеном дает панель:
#
#   $env:KASKAN_TOKEN='kse_...'; [Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072; & ([scriptblock]::Create((New-Object Net.WebClient).DownloadString('https://PANEL/api/collector/install.ps1').TrimStart([char]0xFEFF))) -Panel 'https://PANEL' -LegacySha256 'SHA256'
#
# Токен установки одноразовый и с коротким сроком (как в команде для Linux). Скрипт сразу удаляет
# KASKAN_TOKEN из сессии, а в конце - строки с токеном из файла истории PSReadLine (если он есть).
# Без KASKAN_TOKEN и -Token скрипт спросит токен сам (ввод без эха). Можно и скачать файл (панель
# отдает его с BOM, его читает и Windows PowerShell 5.1):
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File .\kaskan-install.ps1 -Panel https://PANEL
#
# Весь файл разбирается в PowerShell 2.0 (Server 2008 R2): в общем пути нет синтаксиса и командлетов
# PowerShell 3+. Windows 10/11 и Server 2016+ - путь ниже с проверкой подписи манифеста (нужен
# PowerShell 3+ и .NET 4). Server 2008 R2 SP1 - 2012 R2 - сборка агента для них (Go 1.20): скрипт
# скачивает kaskan-agent.exe с панели в C:\Program Files\Kaskan-setup (пишут только администраторы),
# сверяет SHA-256 с -LegacySha256 из команды панели и запускает kaskan-agent.exe install, токен - через
# KASKAN_TOKEN, не в аргументах. Exe сам сверяет себя с подписанным манифестом панели ключами релиза
# (Ed25519 в PowerShell 2.0 без BigInteger не проверить).
#
#   -Panel URL                  служба kaskan-agent: отчеты сама, без входящих портов
#   -LegacySha256 HEX           SHA-256 kaskan-agent.exe для Server 2008 R2 SP1 - 2012 R2 (из команды панели)
#   -Once                       разовый сбор и отправка, на сервере ничего не остается
#   -Verify                     только проверить подпись сборки (без токена)
#   -Dist DIR                   сборки из каталога (закрытый контур) вместо панели
#   -Uninstall                  удалить службу, бинарник, конфиг и состояние
#   -AllowDowngrade             поставить сборку старше установленной (осознанный откат)
#
# Служба работает под виртуальной учеткой NT SERVICE\kaskan-agent без прав администратора и
# без привилегий, кроме SeChangeNotifyPrivilege. Конфиг с токеном агента -
# C:\ProgramData\Kaskan\agent.conf; каталог C:\ProgramData\Kaskan закрыт для всех, кроме
# SYSTEM, Administrators и службы (служба только читает), писать служба может только в
# C:\ProgramData\Kaskan\state. Бинарник - C:\Program Files\Kaskan\kaskan-agent.exe.
#
# Перед запуском бинарника проверяется подпись манифеста сборок Windows (ed25519, RFC 8032,
# здесь же на BigInteger: в .NET проверки Ed25519 нет) и SHA-256 бинарника. Ключи проверки
# вшиты ниже: TrustedKeys - опубликованные ключи Kaskan (их отпечатки - в SECURITY.md и release
# notes), PanelKeys - ключ панели, которая отдала этот файл. Ключ из ответа панели не
# принимается. Сборка младше MinVersion или младше установленной не ставится (последнее - без
# -AllowDowngrade).
#
# @@BUILD@@
[CmdletBinding()]
param(
    [string]$Panel = '',
    [string]$Token = '',
    [switch]$Once,
    [switch]$Verify,
    [switch]$Uninstall,
    [switch]$AllowDowngrade,
    [string]$Dist = '',
    [string]$LegacySha256 = ''
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$TrustedKeys = '@@TRUSTED_KEYS@@'
$PanelKeys = '@@PANEL_KEYS@@'
$MinVersion = '@@MIN_VERSION@@'

$ServiceName = 'kaskan-agent'
$ServiceAccount = "NT SERVICE\$ServiceName"
$InstallDir = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Kaskan'
$Exe = Join-Path $InstallDir 'kaskan-agent.exe'
$DataDir = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'Kaskan'
$StateDir = Join-Path $DataDir 'state'
$ConfPath = Join-Path $DataDir 'agent.conf'
$EventSource = "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\$ServiceName"
# задача самообновления и ее описание рядом с exe (по нему служба сообщает панели, что самообновление есть)
$TaskName = 'kaskan-agent-update'
$TaskFile = Join-Path $InstallDir 'kaskan-agent-update.xml'
# файлы агента по именам: только их удаляет -Uninstall и принимает проверка каталога данных
$InstallFiles = @('kaskan-agent.exe', 'kaskan-agent.exe.new', 'kaskan-agent.exe.prev', 'version.txt', 'release.json',
    'release.json.prev', 'kaskan-agent-update.xml', 'kaskan-install.ps1')
$DataFiles = @('agent.conf', 'agent.conf.new', 'update.json', 'update.lock')
$FetchMax = 209715200
$Arch = 'amd64'
# Windows Server 2008 R2 SP1 - 2012 R2: копия exe для установки (каталог только для администраторов)
$SetupDir = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Kaskan-setup'
# NT SERVICE\TrustedInstaller - владелец Program Files
$SidTrustedInstaller = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'

# изменяемое состояние установки - в хэш-таблице: у scriptblock из команды панели область script - это
# сессия пользователя, туда не должны попасть токен и адрес панели
$Ctx = @{ Panel = ''; Token = ''; EnvToken = ''; Base = $null; KeyFp = ''; KeyKind = ''; NewVersion = ''; Released = ''; Build = ''; Self = '' }
# токен из команды панели: сразу убрать из сессии, что бы ни случилось дальше (отказ по версии Windows,
# нет прав администратора); строки с ним (и с токеном из -Token) в истории PSReadLine убирает Clear-TokenHistory
# в конце
if ($null -ne $env:KASKAN_TOKEN) { $Ctx.EnvToken = '' + $env:KASKAN_TOKEN }
Remove-Item Env:\KASKAN_TOKEN -ErrorAction SilentlyContinue

function Say([string]$Message) { Write-Host "kaskan: $Message" }
function Die([string]$Message) { throw "kaskan: ошибка: $Message" }

# Get-WinKind - какой путь установки: modern (Windows 10/11, Server 2016 и новее) или legacy (Server 2008 R2
# SP1, 2012, 2012 R2), иначе понятный отказ. Номер сборки - из реестра: [Environment]::OSVersion у процесса
# без манифеста совместимости на 8.1 и новее показывает 6.2.
function Get-WinKind {
    $cv = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $build = 0
    $p = $cv.PSObject.Properties['CurrentBuildNumber']
    if ($null -eq $p -or -not [int]::TryParse(('' + $p.Value), [ref]$build)) { $build = [Environment]::OSVersion.Version.Build }
    $name = ''
    $p = $cv.PSObject.Properties['ProductName']
    if ($null -ne $p) { $name = '' + $p.Value }
    if ($build -ge 10240) { return 'modern' }
    $type = ''
    $po = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\ProductOptions' -ErrorAction SilentlyContinue
    if ($null -ne $po -and $null -ne $po.PSObject.Properties['ProductType']) { $type = '' + $po.ProductType }
    $server = @('ServerNT', 'LanmanNT') -contains $type
    if ($server -and @(7601, 9200, 9600) -contains $build) { return 'legacy' }
    if ($server -and $build -eq 7600) {
        Die "$name (сборка 7600) без Service Pack 1: установите SP1 (KB976932) и запустите команду снова"
    }
    if (-not $server -and $build -ge 7600) {
        Die "$name (сборка $build): агент ставится на Windows 10/11 и Windows Server 2008 R2 SP1 и новее, клиентские Windows 7/8/8.1 не поддерживаются"
    }
    Die "$name (сборка $build): этой версии Windows агент не поддерживает, нужен Windows Server 2008 R2 SP1 или новее. Для Server 2008 без R2 панель показывает находку о системе вне поддержки по сетевому скану"
}

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Assert-Admin {
    if (-not (Test-Admin)) { Die 'нужны права администратора: запустите PowerShell от имени администратора' }
}

# ---------------------------------------------------------------- ed25519 (RFC 8032, 5.1.7)
# Только путь Windows 10/11 и Server 2016+: BigInteger - .NET 4 (System.Numerics). Константы $BI, $EdP, $EdL,
# $EdD, $EdI задает Initialize-Modern в конце файла, на уровне скрипта.
function Mod-P($a) {
    $r = $BI::Remainder($a, $EdP)
    if ($r.Sign -lt 0) { $r = $BI::Add($r, $EdP) }
    return $r
}
function Mul-P($a, $b) { return (Mod-P ($BI::Multiply($a, $b))) }
function Inv-P($a) { return $BI::ModPow($a, $BI::Subtract($EdP, 2), $EdP) }

function Get-LEInt([byte[]]$Bytes) {
    $b = New-Object byte[] ($Bytes.Length + 1)
    [Array]::Copy($Bytes, $b, $Bytes.Length)
    return (New-Object System.Numerics.BigInteger -ArgumentList (, $b))
}

function Get-RecoveredX($y, [int]$sign) {
    if ($BI::Compare($y, $EdP) -ge 0) { return $null }
    $y2 = Mul-P $y $y
    $x2 = Mul-P ($BI::Subtract($y2, 1)) (Inv-P (Mod-P ($BI::Add((Mul-P $EdD $y2), 1))))
    if ($x2.IsZero) {
        if ($sign -ne 0) { return $null }
        return $x2
    }
    $x = $BI::ModPow($x2, $BI::Divide($BI::Add($EdP, 3), 8), $EdP)
    if (-not (Mod-P ($BI::Subtract((Mul-P $x $x), $x2))).IsZero) { $x = Mul-P $x $EdI }
    if (-not (Mod-P ($BI::Subtract((Mul-P $x $x), $x2))).IsZero) { return $null }
    if ([int]($BI::Remainder($x, 2)) -ne $sign) { $x = $BI::Subtract($EdP, $x) }
    return $x
}

# точки - расширенные координаты (X, Y, Z, T), x = X/Z, y = Y/Z, x*y = T/Z
function Add-Point($p1, $p2) {
    $a = Mul-P ($BI::Subtract($p1[1], $p1[0])) ($BI::Subtract($p2[1], $p2[0]))
    $b = Mul-P ($BI::Add($p1[1], $p1[0])) ($BI::Add($p2[1], $p2[0]))
    $c = Mul-P (Mul-P ($BI::Multiply(2, $p1[3])) $p2[3]) $EdD
    $d = Mul-P ($BI::Multiply(2, $p1[2])) $p2[2]
    $e = $BI::Subtract($b, $a); $f = $BI::Subtract($d, $c); $g = $BI::Add($d, $c); $h = $BI::Add($b, $a)
    return , @((Mul-P $e $f), (Mul-P $g $h), (Mul-P $f $g), (Mul-P $e $h))
}

function Get-ScalarMul($s, $pt) {
    $q = @($BI::Zero, $BI::One, $BI::One, $BI::Zero)
    while ($s.Sign -gt 0) {
        if (-not $s.IsEven) { $q = Add-Point $q $pt }
        $pt = Add-Point $pt $pt
        $s = $BI::Divide($s, 2)
    }
    return , $q
}

function Get-Decompressed([byte[]]$Bytes) {
    if ($Bytes.Length -ne 32) { return $null }
    $y = Get-LEInt $Bytes
    $sign = 0
    if (($Bytes[31] -band 0x80) -ne 0) { $sign = 1 }
    $y = $BI::Subtract($y, $BI::Multiply($BI::Pow(2, 255), $sign))
    $x = Get-RecoveredX $y $sign
    if ($null -eq $x) { return $null }
    return , @($x, $y, $BI::One, (Mul-P $x $y))
}

function Test-PointEqual($p1, $p2) {
    $a = Mod-P ($BI::Subtract((Mul-P $p1[0] $p2[2]), (Mul-P $p2[0] $p1[2])))
    $b = Mod-P ($BI::Subtract((Mul-P $p1[1] $p2[2]), (Mul-P $p2[1] $p1[2])))
    return ($a.IsZero -and $b.IsZero)
}

function Get-BasePoint {
    if ($null -eq $Ctx.Base) {
        $gy = Mul-P 4 (Inv-P ([System.Numerics.BigInteger]5))
        $gx = Get-RecoveredX $gy 0
        $Ctx.Base = @($gx, $gy, $BI::One, (Mul-P $gx $gy))
    }
    return , $Ctx.Base
}

function Test-Ed25519([byte[]]$Public, [byte[]]$Message, [byte[]]$Signature) {
    if ($Public.Length -ne 32 -or $Signature.Length -ne 64) { return $false }
    $a = Get-Decompressed $Public
    $rBytes = [byte[]]$Signature[0..31]
    $r = Get-Decompressed $rBytes
    if ($null -eq $a -or $null -eq $r) { return $false }
    $s = Get-LEInt ([byte[]]$Signature[32..63])
    if ($BI::Compare($s, $EdL) -ge 0) { return $false }
    $sha = [Security.Cryptography.SHA512]::Create()
    $h = $sha.ComputeHash([byte[]]($rBytes + $Public + $Message))
    $k = $BI::Remainder((Get-LEInt $h), $EdL)
    $sb = Get-ScalarMul $s (Get-BasePoint)
    $ka = Get-ScalarMul $k $a
    return (Test-PointEqual $sb (Add-Point $r $ka))
}

function Get-KeyFingerprint([string]$Key) {
    $sha = [Security.Cryptography.SHA256]::Create()
    return 'SHA256:' + [Convert]::ToBase64String($sha.ComputeHash([Convert]::FromBase64String($Key))).TrimEnd('=')
}

# Get-Keys - список ключей; вызывать как @(Get-Keys ...): иначе один ключ - строка, и + склеит строки
function Get-Keys([string]$List) {
    return @($List.Split(' ', [StringSplitOptions]::RemoveEmptyEntries))
}

function Get-AllKeys { return @(@(Get-Keys $TrustedKeys) + @(Get-Keys $PanelKeys)) }

function Assert-Keys {
    if ($TrustedKeys.Contains('@@') -or $PanelKeys.Contains('@@')) {
        Die 'в установщике нет ключей проверки: возьмите его с панели (/api/collector/install.ps1) или из релиза'
    }
    if (@(Get-AllKeys).Count -eq 0) { Die 'в установщике нет ключей проверки' }
}

# ---------------------------------------------------------------- панель и HTTP
function Test-PanelUrl {
    $Ctx.Panel = $Panel.TrimEnd('/')
    if ($Ctx.Panel -eq '') { Die 'укажите адрес панели: -Panel https://...' }
    if ($Ctx.Panel -notmatch '^[A-Za-z0-9.:/_\[\]-]+$') { Die 'в адресе панели недопустимые символы' }
    # http допускается только к локальному адресу (например, через SSH-туннель)
    if ($Ctx.Panel -notmatch '^https://' -and $Ctx.Panel -notmatch '^http://(127\.0\.0\.1|localhost|\[::1\])(:[0-9]+)?$') {
        Die 'адрес панели должен начинаться с https://'
    }
}

# Read-InstallToken - токен установки: из -Token, из переменной окружения KASKAN_TOKEN (ее скрипт удалил из
# сессии в самом начале) или с клавиатуры без эха
function Read-InstallToken {
    $Ctx.Token = $Token
    if ($Ctx.Token -eq '') { $Ctx.Token = $Ctx.EnvToken }
    if ($Ctx.Token -eq '') {
        $secure = Read-Host -AsSecureString 'kaskan: вставьте токен установки и нажмите Enter'
        $ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
        try { $Ctx.Token = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr) }
        finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr) }
    }
    $Ctx.Token = $Ctx.Token.Trim()
    if ($Ctx.Token -notmatch '^kse_') { Die 'нужен токен установки kse_...: возьмите команду в панели' }
    if ($Ctx.Token -notmatch '^[A-Za-z0-9_-]+$') { Die 'в токене недопустимые символы' }
}

# Invoke-Panel - запрос без редиректов (токен уходит только по указанному адресу), ответ не
# больше MaxBytes. Возвращает код и тело (байты); при ошибке сети код 0.
function Invoke-Panel([string]$Method, [string]$Url, [byte[]]$Body = $null, [string]$Bearer = '', [long]$MaxBytes = 1048576) {
    $req = [System.Net.HttpWebRequest]::Create($Url)
    $req.Method = $Method
    $req.AllowAutoRedirect = $false
    $req.Timeout = 300000
    $req.ReadWriteTimeout = 300000
    $req.UserAgent = 'kaskan-install.ps1'
    if ($Bearer -ne '') { $req.Headers.Add('Authorization', "Bearer $Bearer") }
    $resp = $null
    try {
        if ($null -ne $Body) {
            $req.ContentType = 'application/json'
            $req.Headers.Add('X-Kaskan-Request', '1')
            $req.ContentLength = $Body.Length
            $stream = $req.GetRequestStream()
            try { $stream.Write($Body, 0, $Body.Length) } finally { $stream.Close() }
        }
        $resp = $req.GetResponse()
    } catch {
        $ex = $_.Exception
        while ($null -ne $ex -and -not ($ex -is [System.Net.WebException])) { $ex = $ex.InnerException }
        if ($null -eq $ex -or $null -eq $ex.Response) {
            $msg = $_.Exception.Message
            if ($null -ne $ex) { $msg = $ex.Message }
            return @{ Code = 0; Body = [byte[]]@(); Error = $msg }
        }
        $resp = $ex.Response
    }
    try {
        $code = [int]$resp.StatusCode
        $in = $resp.GetResponseStream()
        $buf = New-Object byte[] 65536
        $ms = New-Object System.IO.MemoryStream
        while (($n = $in.Read($buf, 0, $buf.Length)) -gt 0) {
            $ms.Write($buf, 0, $n)
            if ($ms.Length -gt $MaxBytes) { Die "ответ панели больше $MaxBytes байт: $Url" }
        }
        return @{ Code = $code; Body = $ms.ToArray(); Error = '' }
    } finally { $resp.Close() }
}

function Get-PanelFile([string]$Path, [string]$OutFile, [long]$MaxBytes) {
    $r = Invoke-Panel 'GET' ($Ctx.Panel + $Path) $null '' $MaxBytes
    if ($r.Code -ne 200) {
        if ($r.Code -eq 0) { Die "панель недоступна ($($r.Error)): проверьте, что сервер достает до $($Ctx.Panel) по HTTPS" }
        Die "не удалось скачать $Path`: панель ответила кодом $($r.Code)"
    }
    [IO.File]::WriteAllBytes($OutFile, $r.Body)
}

# Send-Panel - POST с токеном установки; при отказе - понятная причина
function Send-Panel([string]$Path, [string]$Json) {
    $r = Invoke-Panel 'POST' ($Ctx.Panel + $Path) ([Text.Encoding]::UTF8.GetBytes($Json)) $Ctx.Token
    $text = [Text.Encoding]::UTF8.GetString($r.Body)
    if ($r.Code -ge 200 -and $r.Code -lt 300) { return $text }
    if ($text -match '"ip_denied"') {
        $ip = ''
        if ($text -match '"reason":"([0-9A-Fa-f.:]*)"') { $ip = $Matches[1] }
        Die "панель не пускает этот сервер: запрос пришел с адреса $ip. Разрешите адрес в окне подключения панели (кнопка «Разрешить») и запустите команду снова"
    }
    switch ($r.Code) {
        401 { Die 'панель не приняла токен установки (истек или уже использован?): получите команду заново' }
        429 { Die 'слишком много неудачных попыток с этого адреса: подождите 15 минут' }
        0 { Die "панель недоступна ($($r.Error)): проверьте, что сервер достает до $($Ctx.Panel) по HTTPS" }
        default { Die "панель ответила кодом $($r.Code)" }
    }
}

function Send-Hello {
    [void](Send-Panel '/api/collector/hello' '{}')
    Say 'панель на связи: токен и адрес сервера приняты'
}

# ---------------------------------------------------------------- сборка
# Compare-VersionFields - числовые поля по порядку (недостающее - ноль): -1, 0 или 1
function Compare-VersionFields([string]$A, [string]$B) {
    $x = @($A -split '[^0-9]+')
    $y = @($B -split '[^0-9]+')
    for ($i = 0; $i -lt [Math]::Max($x.Count, $y.Count); $i++) {
        $p = '0'; $q = '0'
        if ($i -lt $x.Count -and $x[$i] -ne '') { $p = $x[$i] }
        if ($i -lt $y.Count -and $y[$i] -ne '') { $q = $y[$i] }
        $c = $BI::Compare($BI::Parse($p), $BI::Parse($q))
        if ($c -ne 0) { return $c }
    }
    return 0
}

# Split-Prerelease - '1.0.0-rc1' -> ('1.0.0', 'rc1'): пред-выпуск - дефис и буква; цифры после дефиса
# (0.12.0-1) - пересборка, просто еще одно числовое поле
function Split-Prerelease([string]$V) {
    $m = [regex]::Match($V, '-[A-Za-z]')
    if ($m.Success) { return @($V.Substring(0, $m.Index), $V.Substring($m.Index + 1).ToLowerInvariant()) }
    return @($V, '')
}

# Compare-VersionLess - A младше B, как versionLess у агента, ver_lt в install.sh и version_less панели:
# числовые поля по порядку (0.9.1 < 0.10.0); пред-выпуск младше выпуска с теми же числами (1.0.0-rc1 <
# 1.0.0), два пред-выпуска - по метке (alpha < beta < rc), затем по ее числам. Раньше пред-выпуск не
# учитывался: 1.0.0-rc1 не считалась младше 1.0.0 и проходила мимо MinVersion и проверки отката
function Compare-VersionLess([string]$A, [string]$B) {
    $va = Split-Prerelease ($A -creplace '^v', '')
    $vb = Split-Prerelease ($B -creplace '^v', '')
    $c = Compare-VersionFields $va[0] $vb[0]
    if ($c -ne 0) { return ($c -lt 0) }
    $pa = $va[1]; $pb = $vb[1]
    if ($pa -eq '' -or $pb -eq '') { return ($pa -ne '' -and $pb -eq '') }
    $la = [regex]::Match($pa, '^[a-z]*').Value
    $lb = [regex]::Match($pb, '^[a-z]*').Value
    if ($la -ne $lb) { return ([string]::CompareOrdinal($la, $lb) -lt 0) }
    return ((Compare-VersionFields $pa $pb) -lt 0)
}

function Get-InstalledVersion {
    $f = Join-Path $InstallDir 'version.txt'
    if (Test-Path -LiteralPath $f) {
        return ((Get-Content -LiteralPath $f -TotalCount 1) -replace '[^0-9A-Za-z.+-]', '')
    }
    return ''
}

function New-WorkDir {
    $dir = Join-Path ([IO.Path]::GetTempPath()) ('kaskan.' + [Guid]::NewGuid().ToString('N'))
    [void](New-Item -ItemType Directory -Path $dir)
    # только этот пользователь, SYSTEM и администраторы: проверенный бинарник не подменить до копирования
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    & icacls.exe $dir /inheritance:r /grant:r "*${me}:(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' /Q | Out-Null
    if ($LASTEXITCODE -ne 0) { Die "не удалось закрыть временный каталог $dir" }
    return $dir
}

# Get-Agent - манифест, подпись и бинарник; подпись вшитым ключом, версия и SHA-256.
# Результат - путь к проверенному kaskan-agent.exe во временном каталоге.
function Get-Agent([string]$Work, [string]$What) {
    $manifest = Join-Path $Work 'manifest.txt'
    $sigFile = Join-Path $Work 'manifest.sig'
    $gz = Join-Path $Work 'agent.exe.gz'
    if ($Dist -ne '') {
        foreach ($pair in @(@('manifest-windows.txt', $manifest), @('manifest-windows.sig', $sigFile), @("kaskan-agent-windows-$Arch.exe.gz", $gz))) {
            $src = Join-Path $Dist $pair[0]
            if (-not (Test-Path -LiteralPath $src)) { Die "в $Dist нет $($pair[0])" }
            Copy-Item -LiteralPath $src -Destination $pair[1]
        }
    } else {
        Get-PanelFile '/api/collector/manifest-windows.txt' $manifest 4096
        Get-PanelFile '/api/collector/manifest-windows.sig' $sigFile 512
        Get-PanelFile "/api/collector/download/windows-$Arch" $gz $FetchMax
    }
    $mbytes = [IO.File]::ReadAllBytes($manifest)
    if ($mbytes.Length -gt 4096) { Die 'манифест слишком большой' }
    try { $sig = [Convert]::FromBase64String(([IO.File]::ReadAllText($sigFile)).Trim()) } catch { Die 'подпись повреждена' }
    $Ctx.KeyFp = ''
    $Ctx.KeyKind = ''
    foreach ($k in @(Get-AllKeys)) {
        if (Test-Ed25519 ([Convert]::FromBase64String($k)) $mbytes $sig) {
            $Ctx.KeyFp = Get-KeyFingerprint $k
            if (@(Get-Keys $TrustedKeys) -contains $k) { $Ctx.KeyKind = 'ключ релиза Kaskan' }
            else { $Ctx.KeyKind = 'ключ этой панели, его нет среди ключей релиза' }
            break
        }
    }
    if ($Ctx.KeyFp -eq '') {
        $fps = (@(Get-AllKeys) | ForEach-Object { Get-KeyFingerprint $_ }) -join ' '
        Die "подпись манифеста не сошлась ни с одним ключом установщика: $fps. Сборке доверять нельзя"
    }
    $text = [Text.Encoding]::ASCII.GetString($mbytes)
    $lines = $text -split "`n"
    if ($lines[0] -ne 'kaskan-agent-manifest 1') { Die 'неизвестный формат манифеста' }
    $Ctx.NewVersion = ''
    $Ctx.Released = ''
    $want = ''; $size = -1
    foreach ($line in $lines) {
        if ($line -match '^version ([0-9A-Za-z.+-]{1,32})$') { $Ctx.NewVersion = $Matches[1] }
        elseif ($line -match '^released ([0-9A-Za-z:.+-]{1,32})$') { $Ctx.Released = $Matches[1] }
        elseif ($line -match "^windows-$Arch ([0-9a-f]{64}) ([0-9]{1,12})$") { $want = $Matches[1]; $size = [long]$Matches[2] }
    }
    if ($Ctx.NewVersion -eq '') { Die 'в манифесте нет версии сборки' }
    if ($MinVersion -ne '0' -and (Compare-VersionLess $Ctx.NewVersion $MinVersion)) {
        Die "панель отдает сборку $($Ctx.NewVersion), а этот установщик ставит сборки не младше $MinVersion`: это может быть откат на старую подписанную сборку. Обновите панель или возьмите установщик ее версии"
    }
    if ($What -eq 'install') {
        $old = Get-InstalledVersion
        if ($old -ne '' -and (Compare-VersionLess $Ctx.NewVersion $old)) {
            if ($AllowDowngrade) { Say "внимание: ставлю сборку $($Ctx.NewVersion) вместо более новой $old (-AllowDowngrade)" }
            else { Die "на сервере уже стоит коллектор $old, а панель отдает более старую сборку $($Ctx.NewVersion)`: откат отклонен. Если он нужен, запустите установщик с -AllowDowngrade" }
        }
    }
    if ($want -eq '' -or $size -le 0) { Die "в манифесте нет сборки windows-$Arch" }
    # архив еще не проверен: распаковываем не больше размера из подписанного манифеста (+1 байт)
    $exeTmp = Join-Path $Work 'kaskan-agent.exe'
    $in = [IO.File]::OpenRead($gz)
    try {
        $unz = New-Object IO.Compression.GZipStream($in, [IO.Compression.CompressionMode]::Decompress)
        $out = [IO.File]::Create($exeTmp)
        try {
            $buf = New-Object byte[] 65536
            $total = [long]0
            try {
                while (($n = $unz.Read($buf, 0, $buf.Length)) -gt 0) {
                    $total += $n
                    if ($total -gt $size) { Die 'архив коллектора больше сборки из подписанного манифеста' }
                    $out.Write($buf, 0, $n)
                }
            } catch [System.IO.InvalidDataException] { Die 'архив коллектора поврежден' }
        } finally { $out.Close() }
    } finally { $in.Close() }
    $sha = [Security.Cryptography.SHA256]::Create()
    $fs = [IO.File]::OpenRead($exeTmp)
    try { $got = (($sha.ComputeHash($fs) | ForEach-Object { $_.ToString('x2') }) -join '') } finally { $fs.Close() }
    if ($got -ne $want) { Die 'SHA-256 коллектора не совпал с подписанным манифестом' }
    $Ctx.Build = $got
    $rel = ''
    if ($Ctx.Released -ne '') { $rel = " от $($Ctx.Released)" }
    Say "подпись и SHA-256 проверены: версия $($Ctx.NewVersion)$rel, $($Ctx.KeyKind) $($Ctx.KeyFp)"
    return $exeTmp
}

# ---------------------------------------------------------------- установка службы
function Get-ParsedAnswer([string]$Text) {
    $map = @{}
    foreach ($line in ($Text -split "`n")) {
        $kv = $line.Trim().Split('=', 2)
        if ($kv.Count -eq 2) { $map[$kv[0]] = $kv[1] }
    }
    return $map
}

# ConvertTo-CmdArg - аргумент по правилам разбора командной строки MSVCRT (кавычки внутри через \",
# обратные слеши перед кавычкой удваиваются). Windows PowerShell 5.1 сам вложенные кавычки не
# экранирует, и binPath= "C:\Program Files\...\kaskan-agent.exe" agent ... доходил до sc.exe разорванным.
function ConvertTo-CmdArg([string]$Arg) {
    if ($Arg -ne '' -and $Arg -notmatch '[\s"]') { return $Arg }
    $s = [regex]::Replace($Arg, '(\\*)"', { param($m) ($m.Groups[1].Value * 2) + '\"' })
    return '"' + [regex]::Replace($s, '(\\+)$', '$1$1') + '"'
}

function Invoke-Sc([string[]]$ScArgs) {
    $psi = New-Object Diagnostics.ProcessStartInfo
    $psi.FileName = Join-Path ([Environment]::SystemDirectory) 'sc.exe'
    $psi.Arguments = ($ScArgs | ForEach-Object { ConvertTo-CmdArg $_ }) -join ' '
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $p = [Diagnostics.Process]::Start($psi)
    $out = $p.StandardOutput.ReadToEnd() + $p.StandardError.ReadToEnd()
    $p.WaitForExit()
    if ($p.ExitCode -ne 0) { Die "sc.exe $($psi.Arguments): $(($out -replace '\s+', ' ').Trim())" }
}

# Stop-AgentService - остановить службу (30 секунд). $Hint - что делать, если она не остановилась (при установке
# токен к этому времени уже израсходован)
function Stop-AgentService([string]$Hint = '') {
    $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
    if ($null -eq $svc) { return $false }
    if ($svc.Status -ne 'Stopped') {
        Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
        try { $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30)) } catch {
            $msg = "служба $ServiceName не остановилась за 30 секунд"
            if ($Hint -ne '') { $msg = "${msg}: $Hint" }
            Die $msg
        }
    }
    return $true
}

# Get-ServiceSid - SID службы (NT SERVICE\имя): S-1-5-80- и SHA-1 имени в верхнем регистре (UTF-16),
# как его считает Windows (sc.exe showsid); не зависит от того, создана ли служба
function Get-ServiceSid([string]$Name) {
    $h = [Security.Cryptography.SHA1]::Create().ComputeHash([Text.Encoding]::Unicode.GetBytes($Name.ToUpperInvariant()))
    return 'S-1-5-80-' + ((0..4 | ForEach-Object { [BitConverter]::ToUInt32($h, $_ * 4) }) -join '-')
}

# Дескрипторы каталогов данных: владелец Administrators, DACL защищен от наследования из ProgramData
# (там Users могут создавать файлы и папки). Служба читает каталог и пишет только в state.
function Get-DataSddl([string]$Svc) { return "O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;$Svc)" }
function Get-StateSddl([string]$Svc) { return "O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;$Svc)" }
function Get-ConfSddl([string]$Svc) { return "O:BAG:SYD:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x120089;;;$Svc)" }

function Test-Reparse($Item) { return [bool]($Item.Attributes -band [IO.FileAttributes]::ReparsePoint) }

# New-SecureDir - каталог сразу с нужным дескриптором (без окна между созданием и закрытием ACL)
function New-SecureDir([string]$Path, [string]$Sddl) {
    $ds = New-Object Security.AccessControl.DirectorySecurity
    $ds.SetSecurityDescriptorSddlForm($Sddl)
    if ($PSVersionTable.PSEdition -eq 'Core') { [void][IO.FileSystemAclExtensions]::CreateDirectory($ds, $Path) }
    else { [void][IO.Directory]::CreateDirectory($Path, $ds) }
}

# права службы: в каталоге данных - чтение (как в Get-DataSddl), в state - и запись (Get-StateSddl); шире - чужие
$DataSvcMask = 0x1200a9
$StateSvcMask = 0x1301bf

# Test-SecureDir - каталог наш: не ссылка, владелец Administrators или SYSTEM, наследование выключено,
# доступ есть только у SYSTEM, Administrators и службы, и у службы не больше $SvcMask. Возвращает причину
# отказа или $null. Права существующего каталога установщик не меняет: смена DACL распространяется на
# вложенные объекты, а внутри мог оказаться чужой junction. Чужой каталог не трогает и -Uninstall.
function Test-SecureDir([string]$Path, [string]$Svc, [int64]$SvcMask) {
    $item = Get-Item -LiteralPath $Path -Force
    if (-not $item.PSIsContainer -or (Test-Reparse $item)) { return "$Path - ссылка или файл, а не каталог" }
    $acl = Get-Acl -LiteralPath $Path
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    $rules = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
    $bad = @($rules | Where-Object { @('S-1-5-18', 'S-1-5-32-544', $Svc) -notcontains $_.IdentityReference.Value })
    $wide = @($rules | Where-Object { $_.IdentityReference.Value -eq $Svc -and $_.AccessControlType -eq 'Allow' -and
        (([int64]$_.FileSystemRights) -band (-bnot $SvcMask)) -ne 0 })
    if (@('S-1-5-32-544', 'S-1-5-18') -notcontains $owner -or -not $acl.AreAccessRulesProtected -or $bad.Count -gt 0 -or $wide.Count -gt 0) {
        return "у $Path чужие владелец или права ($owner): каталог мог создать или изменить другой пользователь"
    }
    return $null
}

function Assert-SecureDir([string]$Path, [string]$Svc, [int64]$SvcMask) {
    $why = Test-SecureDir $Path $Svc $SvcMask
    if ($why) { Die "${why}. Проверьте его содержимое, удалите вручную и установите снова" }
}

# Test-Owned - имя из списка или временный файл от него (имя.tmp-<pid>, запись самообновления оборвалась); в
# каталоге установки и прежний exe, отложенный до перезагрузки (kaskan-agent.exe.<hex>.old)
function Test-Owned([string]$Name, [string[]]$Names) {
    if ($Names -contains $Name) { return $true }
    if ($Name -match '^(.+)\.tmp-[0-9]{1,10}$') { return ($Names -contains $Matches[1]) }
    if ($Names -contains 'kaskan-agent.exe' -and $Name -match '^kaskan-agent\.exe\.[0-9a-f]{12}\.old$') { return $true }
    return $false
}

# Assert-DataContents - в каталоге данных только agent.conf[.new], update.json, update.lock и state с файлами, без ссылок
function Assert-DataContents([string]$Svc) {
    $owners = @('S-1-5-32-544', 'S-1-5-18', $Svc)
    $items = @(Get-ChildItem -LiteralPath $DataDir -Force)
    if (Test-Path -LiteralPath $StateDir) { $items += @(Get-ChildItem -LiteralPath $StateDir -Force) }
    foreach ($i in $items) {
        $parent = Split-Path -Parent $i.FullName
        $ok = -not (Test-Reparse $i)
        if ($ok -and $parent -eq $DataDir) {
            $ok = ($i.PSIsContainer -and $i.Name -eq 'state') -or (-not $i.PSIsContainer -and (Test-Owned $i.Name $DataFiles))
        } elseif ($ok) { $ok = -not $i.PSIsContainer }
        if ($ok) { $ok = $owners -contains (Get-Acl -LiteralPath $i.FullName).GetOwner([Security.Principal.SecurityIdentifier]).Value }
        if (-not $ok) { Die "в $DataDir посторонний объект $($i.FullName): проверьте его, удалите вручную и запустите установку снова" }
    }
}

function Initialize-DataDir([string]$Svc) {
    if (Test-Path -LiteralPath $DataDir) { Assert-SecureDir $DataDir $Svc $DataSvcMask } else { New-SecureDir $DataDir (Get-DataSddl $Svc) }
    # CreateDirectory не падает, если каталог успели создать раньше нас: проверка после создания
    Assert-SecureDir $DataDir $Svc $DataSvcMask
    if (-not (Test-Path -LiteralPath $StateDir)) { New-SecureDir $StateDir (Get-StateSddl $Svc) }
    Assert-SecureDir $StateDir $Svc $StateSvcMask
    Assert-DataContents $Svc
}

# Write-Config - agent.conf: новый файл (CreateNew), затем владелец Administrators и защищенный DACL явно
# (при выключенном UAC владельцем стал бы сам администратор, и агент отказался бы читать конфиг)
function Write-Config([string]$Text, [string]$Svc) {
    $tmp = "$ConfPath.new"
    if (Test-Path -LiteralPath $tmp) { [IO.File]::Delete($tmp) }
    $bytes = (New-Object Text.UTF8Encoding $false).GetBytes($Text)
    $fs = [IO.File]::Open($tmp, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $fs.Write($bytes, 0, $bytes.Length) } finally { $fs.Close() }
    $sec = New-Object Security.AccessControl.FileSecurity
    $sec.SetSecurityDescriptorSddlForm((Get-ConfSddl $Svc))
    Set-Acl -LiteralPath $tmp -AclObject $sec
    Move-Item -LiteralPath $tmp -Destination $ConfPath -Force
    $owner = (Get-Acl -LiteralPath $ConfPath).GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($owner -ne 'S-1-5-32-544') { Die "не удалось сделать владельцем $ConfPath группу Administrators ($owner)" }
}

# Remove-Entry - удалить один объект, не переходя по ссылке: файл, ссылку (саму ссылку, не цель) или пустой
# каталог; обычный каталог - только при -Dir. Удаляет только в каталогах, куда пишут лишь SYSTEM и
# Administrators (служба к этому времени остановлена), поэтому подменить объект между проверкой и удалением
# некому. $true - удален или его нет.
function Remove-Entry([string]$Path, [switch]$Dir) {
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if ($null -eq $item) { return $true }
    try {
        if ($item.PSIsContainer) {
            if (-not (Test-Reparse $item) -and -not $Dir) { return $false }
            [IO.Directory]::Delete($item.FullName, $false)  # без рекурсии: у ссылки удаляется сама ссылка
        } else {
            if (-not (Test-Reparse $item) -and ($item.Attributes -band [IO.FileAttributes]::ReadOnly)) { $item.Attributes = $item.Attributes -bxor [IO.FileAttributes]::ReadOnly }
            [IO.File]::Delete($item.FullName)
        }
        return $true
    } catch { return $false }
}

# Remove-Known - из каталога только перечисленные имена, затем он сам, если опустел. Возвращает то, что осталось
function Remove-Known([string]$Path, [string[]]$Names) {
    $left = @()
    foreach ($c in @(Get-ChildItem -LiteralPath $Path -Force)) {
        if (-not (Test-Owned $c.Name $Names) -or -not (Remove-Entry $c.FullName)) { $left += $c.FullName }
    }
    if ($left.Count -eq 0 -and -not (Remove-Entry $Path -Dir)) { $left += $Path }
    return , $left
}

# Remove-DataDir - каталог данных. С чужими владельцем или правами не трогается вовсе: в ProgramData его мог
# создать обычный пользователь, и внутри могут быть его ссылки. В своем - agent.conf[.new] и state: ссылка
# удаляется сама, свой state - его файлы и ссылки без спуска во вложенные каталоги.
function Remove-DataDir([string]$Svc) {
    $why = Test-SecureDir $DataDir $Svc $DataSvcMask
    if ($why) { return , @("$DataDir ($why)") }
    $left = @()
    $state = Get-Item -LiteralPath $StateDir -Force -ErrorAction SilentlyContinue
    if ($null -ne $state) {
        if (-not $state.PSIsContainer -or (Test-Reparse $state)) {
            if (-not (Remove-Entry $StateDir)) { $left += $StateDir }
        } elseif (Test-SecureDir $StateDir $Svc $StateSvcMask) {
            $left += $StateDir
        } else {
            $names = @(Get-ChildItem -LiteralPath $StateDir -Force | Where-Object { -not $_.PSIsContainer -or (Test-Reparse $_) } | ForEach-Object { $_.Name })
            $left += Remove-Known $StateDir $names
        }
    }
    if ($left.Count -gt 0) { return , $left }
    return , (Remove-Known $DataDir $DataFiles)
}

# Lock-Update - замок самообновления (update.lock в каталоге данных, тот же, что берет kaskan-agent.exe update):
# установка не идет посреди обновления по задаче. Ждет до 4 минут; вернуть - .Close()
function Lock-Update {
    $path = Join-Path $DataDir 'update.lock'
    $fs = [IO.File]::Open($path, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::ReadWrite)
    $until = [DateTime]::UtcNow.AddMinutes(4)
    while ($true) {
        try { $fs.Lock(0, 1); return $fs } catch {
            if ([DateTime]::UtcNow -gt $until) { $fs.Close(); Die 'на сервере идет самообновление агента: запустите команду снова через несколько минут' }
            Start-Sleep -Seconds 3
        }
    }
}

# Get-AutoUpdate - самообновление включено, если его не выключил владелец сервера: "auto_update": false в прежнем
# конфиге при уже установленной задаче. Установщики до самообновления на Windows писали false всегда, и без
# задачи это не выбор владельца.
function Get-AutoUpdate {
    if (-not (Test-Path -LiteralPath $TaskFile) -or -not (Test-Path -LiteralPath $ConfPath)) { return 'true' }
    $text = ''
    try { $text = [IO.File]::ReadAllText($ConfPath) } catch { return 'true' }
    if ($text -match '"auto_update"\s*:\s*false') { return 'false' }
    return 'true'
}

# Install-UpdateTask - задача самообновления ставит сам exe (kaskan-agent.exe update-task install: описание
# задачи и schtasks /Create /XML). Сбой не отменяет установку: агент работает, но сам не обновится.
function Install-UpdateTask {
    $eap = $ErrorActionPreference
    $out = ''
    $code = 1
    try {
        $ErrorActionPreference = 'Continue'
        $out = (& $Exe update-task install 2>&1 | ForEach-Object { '' + $_ }) -join ' '
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $eap }
    if ($code -ne 0) {
        Say "внимание: задача самообновления не установлена ($out): агент работает, но сам не обновится. Поставить задачу: & `"$Exe`" update-task install"
        return $false
    }
    return $true
}

# Remove-UpdateTask - задача самообновления, если она есть (schtasks есть и в PowerShell 2.0)
function Remove-UpdateTask {
    $schtasks = Join-Path ([Environment]::SystemDirectory) 'schtasks.exe'
    $eap = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        & $schtasks /Query /TN $TaskName 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) {
            $out = (& $schtasks /Delete /TN $TaskName /F 2>&1 | ForEach-Object { '' + $_ }) -join ' '
            if ($LASTEXITCODE -ne 0) { Die "не удалось удалить задачу самообновления $TaskName`: $out" }
            Say "задача самообновления $TaskName удалена"
        }
    } finally { $ErrorActionPreference = $eap }
}

# Assert-InstallDir - существующий C:\Program Files\Kaskan должен быть каталогом, а не ссылкой (junction, symlink)
# или файлом: иначе exe и копия установщика легли бы туда, куда ведет ссылка (как checkInstallDir в exe)
function Assert-InstallDir {
    if (-not (Test-Path -LiteralPath $InstallDir)) { return }
    $item = Get-Item -LiteralPath $InstallDir -Force
    if (-not $item.PSIsContainer -or (Test-Reparse $item)) {
        Die "$InstallDir - ссылка или файл, а не каталог: проверьте, удалите его и запустите установку снова"
    }
}

function Write-Utf8([string]$Path, [string]$Text) {
    [IO.File]::WriteAllText($Path, $Text, (New-Object Text.UTF8Encoding $false))
}

function Install-Agent {
    Assert-Admin
    Assert-Keys
    Test-PanelUrl
    Read-InstallToken
    $lock = $null
    $work = New-WorkDir
    try {
        Send-Hello
        $exeTmp = Get-Agent $work 'install'
        # каталог данных - до enroll: если он чужой, токен установки не тратится
        $svcSid = Get-ServiceSid $ServiceName
        Initialize-DataDir $svcSid
        # каталог установки - тоже до регистрации: ссылку (junction) вместо него не принимаем, как и exe
        Assert-InstallDir
        # до регистрации: если идет самообновление, токен установки не тратится
        $lock = Lock-Update
        $autoUpdate = Get-AutoUpdate
        $build = [Environment]::OSVersion.Version.Build
        $hostName = ([Environment]::MachineName -replace '[^A-Za-z0-9._-]', '')
        if ($hostName.Length -gt 200) { $hostName = $hostName.Substring(0, 200) }
        $json = '{"mode":"agent","hostname":"' + $hostName + '","os_id":"windows","os_version":"10.0.' + $build +
            '","arch":"' + $Arch + '","host_keys":[]}'
        $answer = Get-ParsedAnswer (Send-Panel '/api/collector/enroll' $json)
        $agentToken = '' + $answer['agent_token']
        if ($agentToken -notmatch '^ksa_[A-Za-z0-9_-]+$') { Die 'панель не выдала токен агента' }

        $existed = Stop-AgentService ('токен установки уже израсходован: остановите службу (Stop-Service ' +
            "$ServiceName -Force), возьмите в панели новую команду установки и запустите ее")
        if (-not (Test-Path -LiteralPath $InstallDir)) { [void](New-Item -ItemType Directory -Path $InstallDir) }
        Assert-InstallDir
        Copy-Item -LiteralPath $exeTmp -Destination "$Exe.new" -Force
        Move-Item -LiteralPath "$Exe.new" -Destination $Exe -Force
        Write-Utf8 (Join-Path $InstallDir 'version.txt') "$($Ctx.NewVersion)`n"
        Write-Utf8 (Join-Path $InstallDir 'release.json') ('{"version":"' + $Ctx.NewVersion + '","released":"' +
            $Ctx.Released + '","build":"' + $Ctx.Build + '"}')
        # копия установщика: удаление и переустановка без панели
        # с BOM: Windows PowerShell 5.1 читает файл без BOM в кодировке ANSI и ломается на кириллице
        [IO.File]::WriteAllText((Join-Path $InstallDir 'kaskan-install.ps1'), $Ctx.Self, (New-Object Text.UTF8Encoding $true))

        $binPath = "`"$Exe`" agent --config `"$ConfPath`""
        # служба сразу под виртуальной учеткой (одним вызовом: при сбое дальше не останется службы
        # под LocalSystem), без привилегий, с перезапуском при сбое
        if (-not $existed) {
            Invoke-Sc @('create', $ServiceName, 'binPath=', $binPath, 'start=', 'auto', 'obj=', $ServiceAccount,
                'DisplayName=', 'Kaskan collector agent (read-only)')
        } else {
            Invoke-Sc @('config', $ServiceName, 'binPath=', $binPath, 'start=', 'auto', 'obj=', $ServiceAccount)
        }
        Invoke-Sc @('sidtype', $ServiceName, 'unrestricted')
        Invoke-Sc @('privs', $ServiceName, 'SeChangeNotifyPrivilege')
        Invoke-Sc @('description', $ServiceName, 'Kaskan: read-only collector. Sends reports to the panel, accepts no commands.')
        Invoke-Sc @('failure', $ServiceName, 'reset=', '86400', 'actions=', 'restart/60000/restart/60000/restart/60000')
        Invoke-Sc @('failureflag', $ServiceName, '1')

        Write-Config ('{"panel":"' + $Ctx.Panel + '","token":"' + $agentToken + '","auto_update":' + $autoUpdate + '}' + "`n") $svcSid

        if (-not (Test-Path -LiteralPath $EventSource)) {
            [void](New-Item -Path $EventSource -Force)
            [void](New-ItemProperty -Path $EventSource -Name 'EventMessageFile' -PropertyType ExpandString -Value '%SystemRoot%\System32\EventCreate.exe' -Force)
            [void](New-ItemProperty -Path $EventSource -Name 'TypesSupported' -PropertyType DWord -Value 7 -Force)
        }
        Start-Service -Name $ServiceName
        $svc = Get-Service -Name $ServiceName
        try { $svc.WaitForStatus('Running', [TimeSpan]::FromSeconds(30)) } catch {
            Die 'служба kaskan-agent не запустилась: смотрите журнал «Приложение» (источник kaskan-agent)'
        }
        if (Install-UpdateTask) {
            if ($autoUpdate -eq 'true') {
                Say "самообновление: задача $TaskName (SYSTEM) раз в 6 часов ставит подписанную сборку с панели; выключить: & `"$Exe`" auto-update off"
            } else {
                Say "самообновление выключено (`"auto_update`": false сохранен с прошлой установки); включить: & `"$Exe`" auto-update on"
            }
        }
        Say "готово: служба $ServiceName запущена под $ServiceAccount; удаление: powershell -NoProfile -ExecutionPolicy Bypass -File `"$InstallDir\kaskan-install.ps1`" -Uninstall"
    } finally {
        if ($null -ne $lock) { $lock.Close() }
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Invoke-Once {
    Assert-Keys
    Test-PanelUrl
    Read-InstallToken
    if (-not (Test-Admin)) { Say 'внимание: без прав администратора часть данных (владельцы процессов служб) не соберется' }
    $work = New-WorkDir
    try {
        Send-Hello
        $exeTmp = Get-Agent $work 'once'
        $env:KASKAN_TOKEN = $Ctx.Token
        try { & $exeTmp collect --upload $Ctx.Panel --mode once } finally { Remove-Item Env:\KASKAN_TOKEN -ErrorAction SilentlyContinue }
        if ($LASTEXITCODE -ne 0) { Die "сбор завершился с кодом $LASTEXITCODE" }
        Say 'готово: отчет отправлен, на сервере ничего не осталось'
    } finally {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Invoke-Verify {
    Assert-Keys
    if ($Dist -eq '') { Test-PanelUrl }
    $work = New-WorkDir
    try {
        [void](Get-Agent $work 'verify')
        Say "сборка windows-$Arch проверена, SHA-256 $($Ctx.Build). Ничего не установлено"
    } finally {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# Uninstall-Agent удаляет задачу самообновления, службу, источник журнала и только свои файлы по известным именам,
# не переходя по ссылкам
function Uninstall-Agent {
    Assert-Admin
    # сначала задача: она не должна запуститься посреди удаления
    Remove-UpdateTask
    # schtasks /Delete не останавливает уже запущенную проверку: она положила бы новый exe после удаления. Ждем ее
    # конца по тому же замку (в своем каталоге данных) и сразу отпускаем его: новая проверка не начнется, задачи нет
    if ((Test-Path -LiteralPath $DataDir) -and $null -eq (Test-SecureDir $DataDir (Get-ServiceSid $ServiceName) $DataSvcMask)) {
        (Lock-Update).Close()
    }
    if (Stop-AgentService) {
        Invoke-Sc @('delete', $ServiceName)
        Say "служба $ServiceName удалена"
    }
    if (Test-Path -LiteralPath $EventSource) { Remove-Item -LiteralPath $EventSource -Recurse -Force }
    $left = @()
    $inst = Get-Item -LiteralPath $InstallDir -Force -ErrorAction SilentlyContinue
    if ($null -ne $inst) {
        if (Test-Reparse $inst) { if (-not (Remove-Entry $InstallDir)) { $left += $InstallDir } }
        elseif (-not $inst.PSIsContainer) { $left += $InstallDir }
        else { $left += Remove-Known $InstallDir $InstallFiles }
    }
    if (Test-Path -LiteralPath $DataDir) { $left += Remove-DataDir (Get-ServiceSid $ServiceName) }
    if ($left.Count -gt 0) {
        Die ("служба удалена, но остались (их создал не установщик или удалить не удалось): " + ($left -join ', ') + '. Проверьте и удалите вручную')
    }
    Say 'коллектор удален полностью (подключение в панели отзовите в окне сервера)'
}

# ---------------------------------------------------------------- Windows Server 2008 R2 SP1 - 2012 R2
# Только синтаксис и классы PowerShell 2.0 / .NET 2.0: на 2008 R2 нет ни PowerShell 3+, ни .NET 4.

# Test-AdminOnlyDir - каталог не ссылка, владелец SYSTEM, Administrators или TrustedInstaller, и создавать,
# удалять или менять в нем что-то могут только они (как adminOnlyDir в exe: из каталога, куда пишут другие,
# exe рядом с подложенной DLL запустился бы с правами администратора). Возвращает причину отказа или $null.
function Test-AdminOnlyDir([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force
    if (-not $item.PSIsContainer -or (Test-Reparse $item)) { return "$Path - ссылка или файл, а не каталог" }
    $trusted = @('S-1-5-18', 'S-1-5-32-544', $SidTrustedInstaller)
    # не Get-Acl: в PowerShell 2.0 у него нет -LiteralPath
    $acl = $item.GetAccessControl()
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    # создание файлов и каталогов, удаление, смена DACL и владельца, GENERIC_ALL/WRITE, MAXIMUM_ALLOWED
    $write = [int64](0x2 -bor 0x4 -bor 0x40 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x2000000 -bor 0x10000000 -bor 0x40000000)
    $bad = @($acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | Where-Object {
        $_.AccessControlType -eq 'Allow' -and $trusted -notcontains $_.IdentityReference.Value -and
        ([int64]$_.FileSystemRights -band $write) -ne 0 -and ([int]$_.PropagationFlags -band 2) -eq 0 })
    if ($trusted -notcontains $owner -or $bad.Count -gt 0) {
        return "в $Path могут писать не только администраторы (владелец $owner)"
    }
    return $null
}

# Initialize-SetupDir - C:\Program Files\Kaskan-setup: новый - сразу с владельцем Administrators и защищенным
# DACL (SYSTEM и Administrators); существующий (например, от ручной установки) - только проверка
function Initialize-SetupDir {
    if (-not (Test-Path -LiteralPath $SetupDir)) {
        $ds = New-Object Security.AccessControl.DirectorySecurity
        $ds.SetSecurityDescriptorSddlForm('O:BAG:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
        [void][IO.Directory]::CreateDirectory($SetupDir, $ds)
    }
    $why = Test-AdminOnlyDir $SetupDir
    if ($why) { Die "${why}. Проверьте каталог, удалите его вручную и запустите команду снова" }
}

function Get-HexSha256([byte[]]$Bytes) {
    $sha = [Security.Cryptography.SHA256]::Create()
    return (($sha.ComputeHash($Bytes) | ForEach-Object { $_.ToString('x2') }) -join '')
}

# Die-LegacyNetwork - понятная причина, почему сервер 2008 R2 - 2012 R2 не достал до панели по HTTPS
function Die-LegacyNetwork([string]$Err) {
    Die ("панель недоступна по HTTPS ($Err). На Windows Server 2008 R2 для этого нужны TLS 1.2 в .NET 3.5.1 " +
        '(обновление KB3154518 или накопительное обновление .NET новее), включенный клиент TLS 1.2 в Schannel ' +
        '(KB3140245, ключ HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.2\Client: ' +
        'Enabled=1, DisabledByDefault=0) и корневой сертификат центра, выпустившего сертификат панели (обновление ' +
        "корневых сертификатов Windows). Проверьте и доступ к $($Ctx.Panel) с этого сервера. Или используйте ручной " +
        'способ из окна подключения панели («Если команда не сработала»): kaskan-agent.exe проверяет сертификат ' +
        'встроенными корнями и TLS 1.2 у него свой')
}

# Install-Legacy - kaskan-agent.exe для 2008 R2 SP1 - 2012 R2 с панели в каталог только для администраторов, сверка
# SHA-256 с командой панели и kaskan-agent.exe install. Exe сам сверяет себя с подписанным манифестом панели
# ключами релиза, проверяет права, ставит службу и регистрируется; токен получает через KASKAN_TOKEN.
function Install-Legacy {
    Assert-Admin
    Test-PanelUrl
    $want = $LegacySha256.Trim().ToLowerInvariant()
    if ($want -eq '') {
        Die 'в команде нет SHA-256 сборки для Windows Server 2008 R2 - 2012 R2 (-LegacySha256): возьмите команду в окне подключения панели. Если ее там нет, на панели нет этой сборки'
    }
    if ($want -notmatch '^[0-9a-f]{64}$') { Die 'недопустимый -LegacySha256: нужен SHA-256 из 64 шестнадцатеричных знаков' }
    if ($env:PROCESSOR_ARCHITECTURE -ne 'AMD64') { Die "сборка для этих версий Windows - только x64, а здесь $env:PROCESSOR_ARCHITECTURE" }
    Read-InstallToken
    Initialize-SetupDir
    $exe = Join-Path $SetupDir 'kaskan-agent.exe'
    $r = Invoke-Panel 'GET' ($Ctx.Panel + '/api/collector/kaskan-agent-legacy.exe') $null '' $FetchMax
    if ($r.Code -eq 0) { Die-LegacyNetwork $r.Error }
    if ($r.Code -ne 200) { Die "не удалось скачать kaskan-agent.exe для этой версии Windows: панель ответила кодом $($r.Code)" }
    $got = Get-HexSha256 $r.Body
    if ($got -ne $want) {
        Die "SHA-256 скачанного kaskan-agent.exe ($got) не совпал с командой панели ($want): сборка на панели обновилась или файл подменен. Возьмите команду в панели заново"
    }
    if (-not (Remove-Entry $exe)) { Die "не удалось заменить $exe (он запущен?)" }
    $fs = [IO.File]::Open($exe, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $fs.Write($r.Body, 0, $r.Body.Length) } finally { $fs.Close() }
    Say "kaskan-agent.exe для Windows Server 2008 R2 - 2012 R2 скачан, SHA-256 совпал с командой панели: $got"
    $code = 1
    $eap = $ErrorActionPreference
    $env:KASKAN_TOKEN = $Ctx.Token
    try {
        # вывод exe (stderr - тоже) построчно на экран; код возврата - его
        $ErrorActionPreference = 'Continue'
        & $exe install --panel $Ctx.Panel 2>&1 | ForEach-Object { Write-Host ('' + $_) }
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $eap
        Remove-Item Env:\KASKAN_TOKEN -ErrorAction SilentlyContinue
        [void](Remove-Entry $exe)
    }
    if ($code -ne 0) { Die "kaskan-agent.exe install завершился с кодом ${code}: причина - в строках выше" }
    Say "готово: агент установлен службой $ServiceName; удаление: `"$InstallDir\kaskan-agent.exe`" uninstall"
}

function Uninstall-Legacy {
    Assert-Admin
    if (-not (Test-Path -LiteralPath $Exe)) { Die "агент не установлен: нет $Exe" }
    $code = 1
    $eap = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        & $Exe uninstall 2>&1 | ForEach-Object { Write-Host ('' + $_) }
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $eap }
    if ($code -ne 0) { Die "kaskan-agent.exe uninstall завершился с кодом ${code}" }
}

# ---------------------------------------------------------------- токен в истории
# Clear-TokenHistory - строки с токенами из файла истории PSReadLine (Windows PowerShell 5.1 пишет туда команду
# до ее выполнения): из KASKAN_TOKEN команды панели и из -Token, набранного руками. Без PSReadLine (PowerShell
# 2.0 - 4.0) нечего чистить. Ошибки не мешают установке.
function Clear-TokenHistory([string[]]$Secrets) {
    $list = @($Secrets | Where-Object { $null -ne $_ -and $_.Trim().Length -ge 8 } | ForEach-Object { $_.Trim() })
    if ($list.Count -eq 0) { return }
    try {
        if ($null -eq (Get-Command Get-PSReadLineOption -ErrorAction SilentlyContinue)) { return }
        $path = '' + (Get-PSReadLineOption).HistorySavePath
        if ($path -eq '' -or -not (Test-Path -LiteralPath $path)) { return }
        $lines = [IO.File]::ReadAllLines($path)
        $keep = @($lines | Where-Object { $line = $_; @($list | Where-Object { $line.Contains($_) }).Count -eq 0 })
        if ($keep.Count -ne $lines.Count) {
            [IO.File]::WriteAllLines($path, [string[]]$keep, (New-Object Text.UTF8Encoding $false))
            Say 'токен удален из файла истории PowerShell (PSReadLine)'
        }
    } catch {
        Say "внимание: не удалось убрать токен из истории PowerShell ($($_.Exception.Message)); он одноразовый"
    }
}

# ---------------------------------------------------------------- запуск
# Initialize-Modern - Windows 10/11 и Server 2016+: PowerShell 3+ и .NET 4 (BigInteger для Ed25519). Вызывать
# с точкой (. Initialize-Modern): константы нужны на уровне скрипта, их читают функции выше.
function Initialize-Modern {
    if ($PSVersionTable.PSVersion.Major -lt 3) {
        Die 'на этой версии Windows установщику нужен Windows PowerShell 5.1 или PowerShell 7, а запущен PowerShell 2.0'
    }
    Add-Type -AssemblyName System.Numerics
    $BI = [System.Numerics.BigInteger]
    $EdP = $BI::Subtract($BI::Pow(2, 255), 19)
    $EdL = $BI::Add($BI::Pow(2, 252), $BI::Parse('27742317777372353535851937790883648493'))
    $EdD = Mul-P ($BI::Negate(121665)) (Inv-P ([System.Numerics.BigInteger]121666))
    $EdI = $BI::ModPow(2, $BI::Divide($BI::Subtract($EdP, 1), 4), $EdP)
    # TLS 1.2 для Windows PowerShell 5.1 на старых .NET (на новых он уже включен)
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
}

# текст самого установщика: копия ляжет рядом с бинарником для удаления без панели (только путь 2016+)
try { $Ctx.Self = $MyInvocation.MyCommand.ScriptBlock.ToString() } catch { $Ctx.Self = '' }

try {
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { Die 'этот установщик - для Windows; для Linux есть install.sh' }
    # 32-битный PowerShell на 64-битной Windows: пути Program Files и реестр ушли бы в WOW64
    if ($null -ne $env:PROCESSOR_ARCHITEW6432) { Die 'запустите 64-битный PowerShell (не «Windows PowerShell (x86)»)' }
    $modes = @($Once, $Verify, $Uninstall) | Where-Object { $_ }
    if (@($modes).Count -gt 1) { Die 'выберите один режим: -Once, -Verify или -Uninstall' }
    if ((Get-WinKind) -eq 'legacy') {
        # TLS 1.2 в .NET 3.5.1 - с обновлением KB3154518, в .NET 4.5 (Server 2012 и 2012 R2) - всегда
        try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072 } catch { }
        if ($Once -or $Verify -or $Dist -ne '') {
            Die 'на Windows Server 2008 R2 - 2012 R2 этот установщик только ставит и удаляет агент (-Uninstall)'
        }
        if ($Uninstall) { Uninstall-Legacy } else { Install-Legacy }
    } else {
        . Initialize-Modern
        if ($Uninstall) { Uninstall-Agent }
        elseif ($Verify) { Invoke-Verify }
        elseif ($Once) { Invoke-Once }
        else { Install-Agent }
    }
} finally {
    Clear-TokenHistory @($Ctx.EnvToken, $Token)
    $Ctx.Token = ''
    $Ctx.EnvToken = ''
}
