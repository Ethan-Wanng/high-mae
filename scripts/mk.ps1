# wing 1.0.8 构建脚本 (Rust Tauri v2 + 瘦身无头 Go 核心 + React 19 Liquid Glass)
# 使用方法: .\scripts\mk.ps1 [build|package|installer|core|desktop|test|run|legacy-flutter]

$ErrorActionPreference = "Stop"

# Windows 桌面端 TUN 使用 system 栈，不引入仅移动端需要的 gVisor（可再减重 ~3.8 MB）
$coreTags = "with_quic,with_utls,with_naive_outbound,with_purego,wing_headless"
$testTags = "with_quic,with_utls,with_naive_outbound,with_purego"
$coreLdflags = "-s -w -H windowsgui"
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$goCache = Join-Path $repoRoot ".gocache"
$legacyGoModCache = Join-Path $repoRoot "gomodcache2"
$desktopDir = Join-Path $repoRoot "desktop"
$tauriDir = Join-Path $desktopDir "src-tauri"
$tauriReleaseExe = Join-Path $tauriDir "target\release\wing.exe"
$outBinDir = Join-Path $repoRoot "build\bin"
$coreExe = Join-Path $outBinDir "wing-core.exe"
$desktopExe = Join-Path $outBinDir "wing.exe"
$innoPackageScript = Join-Path $repoRoot "scripts\package.ps1"
$portablePackageScript = Join-Path $repoRoot "scripts\package-portable.ps1"
$cronetWindowsAMD64Version = "v0.0.0-20260309101654-0cbdcfddded9"
$cronetDllSha256 = "8ef1f8bbde77f954af1ae47bee1819ac8dc2354bb0e1d4baba3dad9e58d7a6f7"

function Ensure-CargoInPath {
    $cargoBin = Join-Path $env:USERPROFILE ".cargo\bin"
    if ((Test-Path $cargoBin) -and ($env:PATH -notlike "*$cargoBin*")) {
        $env:PATH = "$cargoBin;$env:PATH"
    }
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
        throw "未找到 cargo / rustc，请先安装 Rust 工具链。"
    }
}

function Stop-BuildOutputProcesses {
    param([string[]]$TargetRoots)

    $fullRoots = @($TargetRoots | ForEach-Object {
        if ($_ -and (Test-Path $_)) {
            [System.IO.Path]::GetFullPath($_).TrimEnd('\')
        }
    })
    if ($fullRoots.Count -eq 0) {
        return
    }

    $processes = Get-Process -Name "wing", "wing-core", "wing_ui" -ErrorAction SilentlyContinue | Where-Object {
        $processPath = $null
        try { $processPath = $_.Path } catch { $processPath = $null }
        if (-not $processPath) { return $false }
        $fullProcessPath = [System.IO.Path]::GetFullPath($processPath)
        foreach ($root in $fullRoots) {
            if ($fullProcessPath.StartsWith($root, [System.StringComparison]::OrdinalIgnoreCase)) {
                return $true
            }
        }
        return $false
    }

    foreach ($process in $processes) {
        Write-Host "🛑 正在停止旧构建进程 $($process.ProcessName) (PID $($process.Id))..." -ForegroundColor Yellow
        Stop-Process -Id $process.Id -Force
        Wait-Process -Id $process.Id -Timeout 10 -ErrorAction SilentlyContinue
    }
}

function Protect-LegacyGoModCache {
    if (Test-Path $legacyGoModCache) {
        $legacyGoMod = Join-Path $legacyGoModCache "go.mod"
        if (-not (Test-Path $legacyGoMod)) {
            @"
module wing/gomodcache2

go 1.25.0
"@ | Set-Content -LiteralPath $legacyGoMod -Encoding ASCII
        }
    }
}

function Invoke-WithProjectGoCache {
    param([scriptblock]$Action)

    $oldGoCache = $env:GOCACHE
    try {
        New-Item -ItemType Directory -Path $goCache -Force | Out-Null
        Protect-LegacyGoModCache
        $env:GOCACHE = $goCache
        & $Action
    }
    finally {
        $env:GOCACHE = $oldGoCache
    }
}

function Copy-CronetDllOptional {
    $destBuild = Join-Path $outBinDir "libcronet.dll"
    New-Item -ItemType Directory -Path $outBinDir -Force | Out-Null
    $goPath = if ($env:GOPATH) { $env:GOPATH } else { Join-Path $env:USERPROFILE "go" }
    $modPath = Join-Path $goPath "pkg\mod\github.com\sagernet\cronet-go\lib\windows_amd64@$cronetWindowsAMD64Version\libcronet.dll"
    if (Test-Path -LiteralPath $modPath) {
        $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $modPath).Hash.ToLowerInvariant()
        if ($actual -eq $cronetDllSha256) {
            Copy-Item $modPath -Destination $destBuild -Force
            Write-Host "✅ 已拷贝可选 libcronet.dll 到 build/bin/" -ForegroundColor Green
        }
    } else {
        Write-Warning "未在 Go 模块缓存找到 libcronet.dll，跳过（仅 Naive QUIC 节点需要）。"
    }
}

function Build-SlimCore {
    Write-Host "🚀 正在构建瘦身无头 Go 代理核心 (wing-core.exe)..." -ForegroundColor Cyan
    New-Item -ItemType Directory -Path $outBinDir -Force | Out-Null
    Stop-BuildOutputProcesses @($outBinDir, $repoRoot)

    Invoke-WithProjectGoCache {
        go build -trimpath -tags $coreTags -ldflags $coreLdflags -o $coreExe ./cmd/wing-core
    }
    if ($LASTEXITCODE -ne 0) {
        throw "Go 核心构建失败，退出码: $LASTEXITCODE"
    }

    Copy-Item $coreExe -Destination (Join-Path $repoRoot "wing-core.exe") -Force
    $sizeMB = [math]::Round((Get-Item $coreExe).Length / 1MB, 2)
    Write-Host "✅ Go 代理核心构建完成: build\bin\wing-core.exe ($sizeMB MB)" -ForegroundColor Green
}

function Build-RustDesktop {
    Ensure-CargoInPath
    Write-Host "✨ 正在构建 React 19 + Liquid Glass 前端..." -ForegroundColor Cyan
    Push-Location $desktopDir
    try {
        if (-not (Test-Path (Join-Path $desktopDir "node_modules"))) {
            npm install
            if ($LASTEXITCODE -ne 0) { throw "npm install 失败" }
        }
        npm run build
        if ($LASTEXITCODE -ne 0) { throw "前端构建失败" }
    }
    finally {
        Pop-Location
    }

    Write-Host "🦀 正在构建 Rust Tauri v2 桌面壳 (wing.exe)..." -ForegroundColor Cyan
    Push-Location $tauriDir
    try {
        cargo build --release
        if ($LASTEXITCODE -ne 0) { throw "Rust Tauri 构建失败" }
    }
    finally {
        Pop-Location
    }

    if (-not (Test-Path $tauriReleaseExe)) {
        throw "未找到 Rust 构建产物: $tauriReleaseExe"
    }

    New-Item -ItemType Directory -Path $outBinDir -Force | Out-Null
    Stop-BuildOutputProcesses @($outBinDir, $repoRoot)
    Copy-Item $tauriReleaseExe -Destination $desktopExe -Force
    Copy-Item $tauriReleaseExe -Destination (Join-Path $repoRoot "wing.exe") -Force
    Copy-Item (Join-Path $repoRoot "assets\icon.ico") -Destination (Join-Path $outBinDir "icon.ico") -Force
    $sizeMB = [math]::Round((Get-Item $desktopExe).Length / 1MB, 2)
    Write-Host "✅ Rust 桌面端构建完成: build\bin\wing.exe ($sizeMB MB)" -ForegroundColor Green
}

function Invoke-InnoPackage {
    $packageArgs = @()
    if ($args.Count -gt 1) {
        $packageArgs = $args[1..($args.Count - 1)]
    }
    & $innoPackageScript @packageArgs
    if ($LASTEXITCODE -ne 0) {
        throw "安装包生成失败，退出码: $LASTEXITCODE"
    }
}

switch ($args[0]) {
    "build" {
        Build-SlimCore
        Build-RustDesktop
        Write-Host "🎉 wing 1.0.8 (Rust Tauri + 瘦身 Go 核心) 构建完成。" -ForegroundColor Green
    }
    "package" {
        Build-SlimCore
        Build-RustDesktop
        Invoke-InnoPackage @args
    }
    "installer" {
        Build-SlimCore
        Build-RustDesktop
        Invoke-InnoPackage @args
    }
    "inno" {
        Build-SlimCore
        Build-RustDesktop
        Invoke-InnoPackage @args
    }
    "portable" {
        Build-SlimCore
        Build-RustDesktop
        & $portablePackageScript
        if ($LASTEXITCODE -ne 0) { throw "便携包生成失败" }
    }
    "core" {
        Build-SlimCore
    }
    "backend" {
        Build-SlimCore
    }
    "desktop" {
        Build-RustDesktop
    }
    "ui" {
        Build-RustDesktop
    }
    "cronet" {
        Copy-CronetDllOptional
    }
    "test" {
        Invoke-WithProjectGoCache {
            go test -tags $testTags -v ./pkg/... ./protocol
        }
        if ($LASTEXITCODE -ne 0) { throw "测试失败，退出码: $LASTEXITCODE" }
    }
    "run" {
        Build-SlimCore
        Build-RustDesktop
        Start-Process -FilePath $desktopExe -WorkingDirectory $outBinDir
    }
    default {
        Write-Host "用法: .\mk.ps1 [build|package|installer|core|desktop|cronet|test|run]"
        Write-Host "  build     - 构建瘦身 Go 代理核心与 Rust Tauri Liquid Glass 桌面端"
        Write-Host "  package   - 构建并生成 dist\wing-1.0.8-windows-x64-setup.exe 标准安装包"
        Write-Host "  installer - 同 package"
        Write-Host "  core      - 仅构建无头 Go 核心 (wing-core.exe)"
        Write-Host "  desktop   - 仅构建 React Liquid Glass + Rust 桌面端 (wing.exe)"
        Write-Host "  cronet    - 可选拷贝 Naive QUIC 所需的 libcronet.dll"
        Write-Host "  test      - 运行 Go 单元测试"
        Write-Host "  run       - 构建并启动 wing 1.0.8"
    }
}
