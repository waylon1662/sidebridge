# BridgeHelper 本地发版：本地构建 NSIS 安装包 + 签名 + 上传 GitHub release。
# 不走 GitHub Actions 自动构建（Nolan 2026-12-31 定）。
#
# 前置（一次性）：
#   1. Node 在 D:\software\node（或 PATH 里有 node/npx）
#   2. gh 已登录：gh auth login（token 失效时重登一次）
#   3. 签名私钥在 D:\software\sidebridge-helper\updater\bridgehelper.key
#      密码在 D:\software\sidebridge-helper\updater-key-password.txt
#      （VPS /opt/bridgehelper-updater/ 另有一份加密备份）
#
# 用法：在仓库 tools\bridge-helper-tauri 目录下
#   powershell -ExecutionPolicy Bypass -File .\release-local.ps1 -Notes "更新内容第一条`n更新内容第二条"
# 每版必须传中文更新内容（Nolan 2027-01-01 定）：写进 latest.json 的 notes，
# 更新弹窗会逐条显示；不写通用套话。
# 发版前先改版本号：src-tauri\tauri.conf.json、src-tauri\Cargo.toml 两处一致；
# 界面版本号启动时向本体读取（index.html APP_VER 只是浏览器演示兜底，顺手同步）。

param([Parameter(Mandatory=$true)][string]$Notes)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
if (Test-Path 'D:\software\node\node.exe') { $env:Path = "D:\software\node;$env:Path" }

$version = (Get-Content "$root\src-tauri\tauri.conf.json" -Raw | ConvertFrom-Json).version
"version = $version"

$env:TAURI_SIGNING_PRIVATE_KEY = 'D:\software\sidebridge-helper\updater\bridgehelper.key'
$env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD = (Get-Content 'D:\software\sidebridge-helper\updater-key-password.txt' -Raw).Trim()

Set-Location $root
& npx.cmd -y '@tauri-apps/cli@^2' build --bundles nsis
if ($LASTEXITCODE -ne 0) { throw "tauri build failed: $LASTEXITCODE" }

$nsis = "$root\src-tauri\target\release\bundle\nsis"
$setup = "BridgeHelper_${version}_x64-setup.exe"
if (-not (Test-Path "$nsis\$setup")) { throw "installer not found: $nsis\$setup" }
$sig = (Get-Content "$nsis\$setup.sig" -Raw).Trim()

# latest.json：下载地址用 github.com 直链，不用 api.github.com
# （API 地址吃未登录 60 次/小时限流，会 403）。
$url = "https://github.com/waylon1662/sidebridge/releases/download/helper-latest/$setup"
$latest = [ordered]@{
  version   = $version
  notes     = $Notes
  pub_date  = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
  platforms = [ordered]@{
    'windows-x86_64'      = [ordered]@{ signature = $sig; url = $url }
    'windows-x86_64-nsis' = [ordered]@{ signature = $sig; url = $url }
  }
}
$latest | ConvertTo-Json -Depth 10 | Set-Content "$nsis\latest.json" -Encoding utf8

# 上传到滚动 release helper-latest（同名覆盖）。需要 gh 登录有效。
gh release upload helper-latest "$nsis\$setup" "$nsis\$setup.sig" "$nsis\latest.json" `
  --repo waylon1662/sidebridge --clobber
if ($LASTEXITCODE -ne 0) { throw "gh upload failed (先 gh auth login): $LASTEXITCODE" }

"done: $setup 已上传 helper-latest"
"验证: https://github.com/waylon1662/sidebridge/releases/download/helper-latest/latest.json"
