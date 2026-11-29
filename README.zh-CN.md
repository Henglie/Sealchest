<p align="center"><img src="assets/logo.svg" width="120" height="120" alt="匿匣 Sealchest 标志" /></p>

# 匿匣 Sealchest

在 Android 手机上无 root 打开和管理 VeraCrypt 文件容器。

[English](README.md) · [下载安装包](https://github.com/Henglie/Sealchest/releases) · [反馈问题](https://github.com/Henglie/Sealchest/issues)

支持 Android 6.0+（API 23），架构为 arm64-v8a、armeabi-v7a、x86_64。从项目发行页获取 APK，或按 [开发说明](CONTRIBUTING.md) 构建 debug 包。安装前查看对应发行条目的版本和验证范围；下方开发更新不代表已发布新版本。

## 第一次使用

1. 备份容器，准备桌面 VeraCrypt，用于检查手机写入后的互通结果。
2. 安装 APK，通过系统文件选择器选择容器，输入密码及实际使用的 PIM、PRF、keyfile。
3. 在内置浏览器查看文件；来源授予写权限后才启用可写挂载。
4. 使用结束后上锁。重要修改先在桌面 VeraCrypt 回验，再用于正式数据。

外置盘没有出现在选择器中时，可点“其他文件管理器”，或在能看到容器的管理器中使用“打开方式／分享 → 匿匣”。临时权限与只读状态会如实显示；MatePad Air 2025 / HarmonyOS 6.0、7.0 经卓易通的文件桥接仍需真机验证，见 [OTG 与卓易通指南](docs/storage-access.md)。

<p align="center">
<img src="演示图片/主界面.jpg" width="24%" alt="容器选择主界面" />
<img src="演示图片/解锁.jpg" width="24%" alt="输入密码并解锁容器" />
<img src="演示图片/容器内.jpg" width="24%" alt="容器内置文件浏览器" />
</p>

## 能力与限制

| 范围 | 当前实现 |
|---|---|
| 文件系统 | FAT12/16/32、exFAT、NTFS；通过内置浏览器浏览和读写文件 |
| 卷管理 | 创建、改密码/PIM/PRF/keyfile、卷头备份恢复、扩容；创建隐藏卷仅支持 FAT 外层 |
| 密码学 | 使用上游 VeraCrypt 核心；创建界面提供 AES、Serpent、Twofish、Camellia、Kuznyechik 五个单算法及五个 PRF |
| 系统文件选择器 | SAF DocumentsProvider 为只读；写操作走内置浏览器 |
| 应用门禁 | Argon2id PIN、Panic 操作、生物识别和自动上锁；不能替代容器密码 |
| 界面 | Compose Material 3、动态取色、浅/深/系统模式；现有 16 语言资源、英文回退及阿拉伯语 RTL |
| root 可选项 | 块设备访问和明文文件暴露属于实验能力；普通文件容器无需 root |

原生核心也包含级联和 Argon2id 容器派生代码；编入核心不等于每种组合都已通过界面验证。PIN 的 Argon2id 是独立功能，具体边界见 [上游说明](docs/upstream.md) 和 [测试矩阵](docs/testing.md)。

NTFS 支持受已实现的磁盘结构约束，不能据此承诺压缩/加密文件、任意深度索引等完整 Windows NTFS 能力。当前实现初始 MFT 为 256 条记录，索引深度有上限。

当前卷头路径没有建立直接打开 TrueCrypt 原生格式的兼容保证；此类容器请先使用桌面工具转换并验证。系统盘加密、隐藏操作系统和无 root 内核挂载不在应用范围内。

## 明文与隐私

普通浏览和 SAF 读取按扇区解密，不会为这些路径把整个容器解包。媒体播放和“用其它应用打开”会在应用缓存生成临时明文；关闭页面或上锁时尝试清理，但删除不等于安全擦除。

主动导出和 root 文件暴露会在选定目标写出明文，接收文件的应用也可能保留副本。应用 Manifest 不请求联网权限；用户选用的文件提供方可能自行访问远程存储。

先用可丢弃容器副本验证写入兼容。历史真机结果不代表所有 Android 版本、设备和容器布局均已验证。

## 开发更新

未发布：增加外部打开、分享和其他文件管理器入口；修复临时写授权误判、keyfile读取失败被忽略和PIN存储异常放行。完整记录见 [CHANGELOG](CHANGELOG.md)。

[参与开发](CONTRIBUTING.md) · [开发 SOP](docs/development.md) · [发布清单](docs/release.md)

## 许可

匿匣自有代码采用 [Apache License 2.0](LICENSE)。第三方组件保留原许可，见 [NOTICE](NOTICE) 与 [VeraCrypt 许可原文](app/src/main/assets/licenses/veracrypt-LICENSE.txt)。匿匣是独立项目，不隶属于 VeraCrypt 或 TrueCrypt。

作者：恒烈 / Henglie / EternalBlaze。
