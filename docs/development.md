# 开发与验证 SOP

本流程适用于维护现有 Android 工程。工具链升级、容器格式变化和发行是独立变更，不随文档更新自动进行。

## 环境准备

依赖版本以 gradle/libs.versions.toml、gradle/wrapper/gradle-wrapper.properties 和 app/build.gradle.kts 为准：AGP 8.11.1、Gradle 8.13、Kotlin 2.1.20、SDK 36、NDK 30.0.14904198（r30 beta1）、CMake 3.22.1，Java 编译目标 17。运行 Gradle 使用 JDK 21。

设置 JAVA_HOME 为可用 JDK 21；local.properties 的 sdk.dir 指向本机 SDK，不进入版本控制。也可在本机 ~/.gradle/gradle.properties 配置 org.gradle.java.home，或通过命令行 -Dorg.gradle.java.home 指定；仓库共享配置不保存机器绝对路径。

在 Android Studio SDK Manager 安装上述组件并接受所需许可。NDK 为锁定的预览版；命令行 SDK Manager 需 --channel=3。PowerShell 调用 .bat 时，含分号的包参数应保留内层双引号，例如：

```powershell
& "$env:ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager.bat" --channel=3 '"ndk;30.0.14904198"' '"cmake;3.22.1"'
```

这是安装示例，须先设置 ANDROID_HOME。不要把“组件目录存在”记为项目构建通过。

## 每轮修改

1. 核对分支、未提交差量、运行版本与需求；先保留其他人的改动，确定文件写者。
2. 写清触发条件、正常结果、失败结果和验收方式。可复现 Bug 先重现，再修改；存储样本只用副本。
3. 做最小完整修复，更新同一轮 Unreleased 记录及受影响的文档。上游核心同步按 [专项流程](upstream.md)。
4. 运行适用检查并保存原始输出、基线、样本与产物哈希；失败要解决根因，不能通过过滤测试或放宽断言求绿。
5. 核差量和未测项，记录接入、自动验证、独立复核与人工状态。用户入口未验证时明确写出。
6. 如需发行，按 [发布流程](release.md) 的入口条件和八步执行。

## 仓库根目录命令

Python 检查只使用标准库；Windows 可用 py -3.11 代替 python。

```powershell
python tools/check_project.py
.\gradlew.bat :app:testDebugUnitTest :app:lintDebug :app:assembleDebug --console=plain --no-daemon
git diff --check
```

macOS / Linux 使用相同 Gradle 任务，入口为 ./gradlew。debug 包位于 app/build/outputs/apk/debug/app-debug.apk，包名带 .debug。检查程序核对资源、文档、版本和上游锁，不替代实际编译或互通。

若 Windows 非 ASCII 路径导致 Kotlin/JUnit 无法加载类，先核日志，再将当前仓库映射到一个空闲 ASCII 盘符，原地构建；示例中的盘符必须空闲：

```powershell
subst S: "$PWD"
Push-Location S:/
.\gradlew.bat :app:testDebugUnitTest :app:lintDebug :app:assembleDebug --console=plain --no-daemon
Pop-Location
subst S: /d
```

该方法不复制源码，不删除文件。NDK/CMake 缓存若保留旧机绝对路径，应先将对应 app/.cxx 缓存可恢复地移出，再重新配置。不要用关闭检查掩盖路径错误。

## 验证强度与停止点

普通说明修订做文档及事实核对。Manifest、Gradle、资源和服务修改必须编译、Lint，并检查合并后的 Manifest / APK；涉及系统回调的行为另做设备回归。

文件系统与卷头变化须覆盖正常、边界、异常及桌面参考。VHD / JVM 检查只说明对应层正确；自往返不能替代双向互通。[测试矩阵](testing.md) 列出操作与判据。

失败记录包括命令、退出码、原因、修复与复验。真机缺失或必要参考不可得时保留未测项，继续完成不依赖它的工作；不得将历史 PASS 迁成当前 PASS。

## 签名与版本

versionName 和 versionCode 只以 app/build.gradle.kts 为权威。现有本地版本序列沿用，发布目标由维护者明确决定。

正式签名使用未跟踪的 keystore.properties，字段为 storeFile、storePassword、keyAlias、keyPassword；storeFile 的相对路径以 app 模块为基准。四字段完整时配置 release，缺失时 release 保持未签名；不使用 debug 证书兜底。不要把凭据写入命令行、PR 或日志。

正式包需另经发行确认后执行 :app:assembleRelease，并用 SDK apksigner verify --verbose --print-certs 核证书与签名。证书应与既有安装更新链一致；签名验证通过仍不等于真机和互通验收通过。
