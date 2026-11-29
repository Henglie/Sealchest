# 测试矩阵与验收

每次记录源码基线、工具与参考版本、输入夹具、操作、独立期望、实际输出、SHA-256 和未测项。历史结果只能在基线及依赖未变时作为有限参考。

## 自动检查

| 检查 | 入口 | 通过判据与边界 |
|---|---|---|
| 工程约束 | python tools/check_project.py | 本地文档链接、资源键、格式参数、上游源码与许可锁一致；缺译单列 |
| 宿主单测 | :app:testDebugUnitTest | JUnit 无失败；NTFS 结构和读写覆盖见源码测试，不代表 Android 运行 |
| 静态分析 | :app:lintDebug | 无未处置错误；警告留原始报告，不能批量禁用 |
| 三 ABI | :app:assembleDebug | 三种架构各有 libsealchest.so 和 libc++_shared.so，APK 元数据正确 |
| APK 结构 | python tools/check_project.py --apk app/build/outputs/apk/debug/app-debug.apk | ABI 集、必需许可和 Manifest 存在；安装、签名与运行另验 |

常规 JUnit 的 NTFS 原始镜像使用临时目录。只有需要桌面分析时显式保留：

```powershell
.\gradlew.bat :app:testDebugUnitTest --tests '*NtfsEmitRawTest' '-Dntfs.emit.dir=<绝对输出目录>' --rerun-tasks
```

## 设备与互通

外部来源专项见 [OTG 与卓易通](storage-access.md)。使用专用无个人数据的模拟器安装 androidTest APK；不要在保存私人 PIN/容器的安装上跑测试。

```powershell
$env:ANDROID_SERIAL = '<专用模拟器序列号>'
.\gradlew.bat :app:connectedDebugAndroidTest --console=plain --no-daemon
```

测试提供者与发送 Activity 只存在于 androidTest APK，不进入用户 APK。其读写授权模拟文件管理器，不模拟物理 OTG 或鸿蒙文件桥接。

凭据专项：KeyfileBuffersTest覆盖1MiB读取上限、空文件、失效来源、部分读取/关闭失败、全部缓冲清理；KeyfileAccessTest用实际未授权URI验证操作不继续及取消传播。PinStorageTest模拟Keystore打开失败、损坏字段和commit失败；ContainerEntryTest向实际加密PIN偏好注入坏盐，验证外部打开仍被拦截、修复后重试回到PIN门禁。故障注入只使用专用模拟器，原凭据字段在finally恢复。

| 场景 | 操作与通过判据 |
|---|---|
| 安装 / 更新 | 核 API 23 和较新 Android；debug 与正式包可并存，无 authority 冲突；更新签名符合原安装 |
| SAF | 解锁后系统文件选择器出现入口；上锁后消失；读取与源文件哈希一致；异常/取消/锁定不以成功的短文件结束 |
| 文件系统 | FAT12/16/32、exFAT、NTFS 各用专用副本，覆盖建/读/改/删、空文件、多层目录及边界簇 |
| 四路互通 | 桌面生成→手机还原，手机生成→桌面还原，桌面自身往返，手机自身往返；同口令、PIM、PRF、keyfile |
| NTFS | 覆盖 512B～64KiB 与自动簇；Windows 只读 chkdsk 结果无错；修复模式只能针对可丢弃副本且单独记“修复后” |
| 卷操作 | 创建、改密、头备份恢复、扩容、隐藏卷分别验主备头和失败保护；隐藏卷创建仅 FAT 外层 |
| 上锁 / 缓存 | 手动、息屏、后台、超时、Panic、进程重建；密钥释放和临时明文清理分列，异常终止不能声称安全擦除 |
| 前台服务 | 有卷才启动；无卷重建不保留虚假通知；Android 15+ dataSync 超时后停止服务并上锁 |
| UI / i18n | 浅/深/系统主题、长文案、小屏、大字体、TalkBack、RTL、API 23～32 与 33+ 的语言切换 |
| root 可选增强 | 无 root/拒绝时主线正常；块设备与同步明文暴露只在专用测试设备确认后验证 |

先确认测试对象和备份。不能循环批量挂卸 VeraCrypt 或终止用户的既有进程；单容器完成并卸载后再继续。FAT/exFAT 不运行可能交互阻塞的修复命令。

## 当前验证口径

自动检查与设备检查是独立结论。未取得同一基线的 APK、真实设备和桌面参考证据前，不发布“全算法、全系统、全机型已验证”的表述。独立复核应由非作者执行；当前只有作者验证时如实标注。
