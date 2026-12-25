# Проверка Ed25519 и сравнения версий из install.ps1 (pwsh или Windows PowerShell 5.1, любая ОС):
#   pwsh -NoProfile -File backend/tests/install_ps1_test.ps1
# Векторы RFC 8032 (раздел 7.1, тесты 1-3) должны проходить, а испорченная подпись, s >= L,
# неканонический y (>= p) в ключе и в R, чужое сообщение и неверная длина - отклоняться.
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

$src = [IO.File]::ReadAllText((Join-Path $PSScriptRoot '../app/collector/install.ps1'), [Text.Encoding]::UTF8)
$rule = '# ----------------------------------------------------------------'
$begin = $src.IndexOf("$rule ed25519")
$end = if ($begin -ge 0) { $src.IndexOf($rule, $begin + $rule.Length) } else { -1 }
if ($begin -lt 0 -or $end -le $begin) { throw 'install.ps1: ed25519 section not found' }
. ([scriptblock]::Create($src.Substring($begin, $end - $begin)))
# константы $BI, $EdP, $EdL, $EdD, $EdI задает Initialize-Modern в конце install.ps1: тот же вызов с точкой
$initBegin = $src.IndexOf('function Initialize-Modern {')
$initEnd = if ($initBegin -ge 0) { $src.IndexOf("`n}", $initBegin) } else { -1 }
if ($initBegin -lt 0 -or $initEnd -le $initBegin) { throw 'install.ps1: Initialize-Modern not found' }
. ([scriptblock]::Create($src.Substring($initBegin, $initEnd + 2 - $initBegin)))
. Initialize-Modern
# кэш базовой точки - в $Ctx.Base, как в установщике
$Ctx = @{ Base = $null }

function Get-Bytes([string]$Hex) {
    $b = New-Object byte[] ($Hex.Length / 2)
    for ($i = 0; $i -lt $b.Length; $i++) { $b[$i] = [Convert]::ToByte($Hex.Substring($i * 2, 2), 16) }
    return , $b
}

# число как 32 байта little-endian
function Get-LE32($N) {
    $raw = $N.ToByteArray()
    $b = New-Object byte[] 32
    [Array]::Copy($raw, $b, [Math]::Min(32, $raw.Length))
    return , $b
}

$fail = 0
function Check([string]$Name, [bool]$Got, [bool]$Want) {
    if ($Got -ne $Want) { Write-Host "FAIL $Name`: got $Got, want $Want"; $script:fail++ } else { Write-Host "ok   $Name" }
}

$vectors = @(
    @('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a', '',
      'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b'),
    @('3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c', '72',
      '92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00'),
    @('fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025', 'af82',
      '6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a')
)
$n = 0
foreach ($v in $vectors) {
    $n++
    $pub = Get-Bytes $v[0]; $msg = Get-Bytes $v[1]; $sig = Get-Bytes $v[2]
    Check "rfc8032 test $n" (Test-Ed25519 $pub $msg $sig) $true
    $bad = $sig.Clone(); $bad[10] = $bad[10] -bxor 1
    Check "rfc8032 test $n, corrupted R" (Test-Ed25519 $pub $msg $bad) $false
    $bad = $sig.Clone(); $bad[40] = $bad[40] -bxor 1
    Check "rfc8032 test $n, corrupted S" (Test-Ed25519 $pub $msg $bad) $false
    Check "rfc8032 test $n, other message" (Test-Ed25519 $pub ([byte[]](@($msg) + 0x01)) $sig) $false
    # s + L: та же точка, но неканоническое s - RFC 8032 требует отказ
    $s = Get-LEInt ([byte[]]$sig[32..63])
    $sPlusL = $BI::Add($s, $EdL)
    if ($sPlusL.CompareTo($BI::Pow(2, 256)) -lt 0) {
        $bad = [byte[]]($sig[0..31] + (Get-LE32 $sPlusL))
        Check "rfc8032 test $n, s + L" (Test-Ed25519 $pub $msg $bad) $false
    }
}

$pub = Get-Bytes $vectors[0][0]; $sig = Get-Bytes $vectors[0][2]; $msg = [byte[]]@()
# y = p + 1: та же точка, что y = 1 (нейтральный элемент), но кодировка неканоническая
$nonCanonical = Get-LE32 ($BI::Add($EdP, 1))
Check 'non-canonical y in the key' (Test-Ed25519 $nonCanonical $msg $sig) $false
Check 'non-canonical y in R' (Test-Ed25519 $pub $msg ([byte[]]($nonCanonical + $sig[32..63]))) $false
Check 'short signature' (Test-Ed25519 $pub $msg ([byte[]]$sig[0..62])) $false
Check 'short key' (Test-Ed25519 ([byte[]]$pub[0..30]) $msg $sig) $false
Check 'fingerprint' ((Get-KeyFingerprint ([Convert]::ToBase64String($pub))) -match '^SHA256:[A-Za-z0-9+/]{43}$') $true

# Compare-VersionLess (раздел «сборка»): та же семантика, что у versionLess агента, ver_lt install.sh и
# version_less панели (VERSION_CASES в test_collector_release.py). Регрессия: пред-выпуск не учитывался,
# 1.0.0-rc1 не считалась младше 1.0.0 и проходила мимо MinVersion и проверки отката
$verBegin = $src.IndexOf('function Compare-VersionFields(')
$verEnd = if ($verBegin -ge 0) { $src.IndexOf('function Get-InstalledVersion', $verBegin) } else { -1 }
if ($verBegin -lt 0 -or $verEnd -le $verBegin) { throw 'install.ps1: Compare-VersionLess not found' }
. ([scriptblock]::Create($src.Substring($verBegin, $verEnd - $verBegin)))
$versionCases = @(
    @('0.9.1', '0.10.0', $true), @('0.10.0', '0.9.1', $false), @('0.12.0', '0.12.0', $false), @('0.12', '0.12.0', $false),
    @('v0.12.0', '0.13', $true), @('dev', '0.1.0', $true), @('', '0.0.1', $true), @('0.12.0', '0.12.0-1', $true),
    @('0.12.0', '0.12.1', $true), @('1.0.0', '', $false), @('99999999999999999999.0', '100000000000000000000.0', $true),
    @('1.0.0-rc1', '1.0.0', $true), @('1.0.0', '1.0.0-rc1', $false), @('0.12.0', '1.0.0-rc1', $true),
    @('1.0.0-rc1', '0.12.0', $false), @('1.0.0-rc1', '1.0.0-rc2', $true), @('1.0.0-beta.2', '1.0.0-rc.1', $true),
    @('1.0.0-alpha', '1.0.0-beta', $true), @('1.0.0-RC1', '1.0.0-rc1', $false), @('1.0.0-rc1', '1.0.0-1', $true)
)
foreach ($c in $versionCases) {
    Check "version $($c[0]) < $($c[1])" (Compare-VersionLess $c[0] $c[1]) $c[2]
}

if ($fail -gt 0) { Write-Host "$fail check(s) failed"; exit 1 }
Write-Host 'all Ed25519 and version checks passed'
