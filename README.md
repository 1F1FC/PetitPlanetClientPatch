# PetitPlanetClientPatch · 星布谷地 1.0.0 客户端补丁

适用于精确指纹匹配的 Windows 构建 `CNRELWin1.0.0`，将 SDK、区服和网络入口指向 `http://127.0.0.1:21011`。
仓库包含补丁制作、安装与还原工具源码；预制补丁包在 [Releases](https://github.com/1F1FC/PetitPlanetClientPatch/releases/tag/v1.0.0-20261204) 下载。不包含完整客户端。

配套服务端：[PetitPlanetServer](https://github.com/1F1FC/PetitPlanetServer)。

## 安装预制补丁

1. 完全退出客户端，备份将覆盖的文件。
2. 下载 Release 中的 ZIP，用 `Get-FileHash -Algorithm SHA256` 核对 `SHA256SUMS`。
3. 对照 `patch-manifest.json` 的 `original_sha256` 核对客户端原文件。仅支持这些精确版本，指纹不匹配时不要覆盖。
4. 将 ZIP 中 `GameAssembly.dll` 和 `PetitPlanet_Data/` 按相对路径覆盖至客户端根目录。`boot.config` 用于启动日志，可按需覆盖。
5. 启动本地服务端后再手动启动客户端。

还原预制补丁时，完全退出客户端并恢复自己保存的原文件。ZIP 本身不包含原件或服务端。

## 从源码制作补丁

需要 Windows 和 Python 3.14。以未打补丁的对应客户端为输入：

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-analysis.txt
.\.venv\Scripts\python.exe tools/client_patch.py stage --client 'K:\星布谷地\PetitPlanet Game' --stage .\state\client-patch
.\.venv\Scripts\python.exe tools/client_patch.py apply
```

工具生成的状态和原件备份保存在 `state/`。退出客户端后运行 `tools/client_patch.py restore` 还原；工具会核对指纹。
`repair_sdk_bundle.py` 和 `repair_dispatch_asset.py` 为历史修复工具，使用前请阅读源码与各自的 `--help`。

预制 ZIP 为现存的 2026-12-04 补丁备份，发布前已逐个核验其 payload 的 SHA-256。仓库源码与该预制包分别保留；本次发布未重新生成补丁或启动游戏。

## 许可证

原创 Python 工具以 MIT 许可证发布。Release 中客户端派生的二进制和资源不适用此 MIT 授权，相关权利归各自权利人。
