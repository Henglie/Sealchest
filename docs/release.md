# 发布清单与发行 SOP

文件选择以 [tools/release-manifest.json](../tools/release-manifest.json) 为唯一机器清单；本页说明用途和验收。构建配置负责 APK 内容，源码导出脚本消费该清单。清单变更必须重新核包。

## 发布物

| 发布物 | 来源 / 包内路径 | 用途与要求 |
|---|---|---|
| Android release APK | app/build/outputs/apk/release/ | 完整应用；minSdk 23，三 ABI；正式证书，minify 与资源收缩；unsigned 不可发行 |
| 公开源码 ZIP | python tools/package_source.py --output <新输出目录> | 按清单导出并逐文件校验；带源码、Gradle Wrapper、构建说明、许可和源码锁 |
| debug APK | app/build/outputs/apk/debug/app-debug.apk | 工程验证用，包名带 .debug；不冒充正式发行物 |

版本读取 app/build.gradle.kts，不在打包脚本另设版本。正式发行版本与渠道由维护者确定；仅恢复开发不意味着本轮已建立新发行目标。没有独立渠道变体、增量包或 AAB 的交付承诺。

APK 必须带三 ABI native 库、DEX、资源、Manifest 和 assets/licenses/ 下的声明。公开源码包含 tools/release-manifest.json 的 source.include 规则选中文件，清单中的必需项不存在即失败。排除本地配置、签名材料、内部规则/进度/任务板、证据、缓存、构建中间物、完整参考克隆和开发启动器。日志与测试容器不进入用户包。

## 入口条件与八步

本轮全部需求完成或经维护者明确处置，获准进入发行准备后执行；构建 smoke 不代表已进入此流程。

1. 功能确定性验证：真实入口、规则和独立预期，包括失败分支。
2. 增量 Bug 检查、修复、复验：缺陷报告不能代替修复闭环。
3. 性能评估：同设备同条件记录；无数据不声称性能提升。
4. 帮助与国际化同步：核语言键、占位符、实际界面和已批准缺译。
5. 公开文档同步：中英 README、CHANGELOG、介绍文章、关于页及能力边界一致。
6. 确认打包范围：对账机器清单、版本、许可、ABI、条件项及排除项。
7. 获令制作正式包并验包：白名单导出、构建、归档、独立解包和安装，核签名、更新、离线及人工结果。
8. 获令发布并结案：按确定的分支、tag 和渠道上传已验文件，回下载逐个核 SHA-256；不自动升下一版。

任一步后修改源码、资源或清单，回到受影响检查并刷新下游包。发布前八步当前状态在内部交接常驻记录，未进入流程时不得代填 PASS。

## 可复跑入口

```powershell
python tools/check_project.py
python tools/package_source.py --output dist/source-review
# 正式包仅在发行授权后构建
.\gradlew.bat :app:assembleRelease --console=plain --no-daemon
python tools/check_project.py --apk app/build/outputs/apk/release/app-release.apk
```

源码脚本拒绝覆盖已有输出目录，生成 source/、source.zip、files.json，并从 ZIP 重读比对路径集合和 SHA-256。这证明导出字节一致；干净目录重建、目标机运行和跨机器字节可复现仍需各自证据。无签名配置时 Gradle 输出 app-release-unsigned.apk，不能用上面的正式文件名代称。

使用 SDK apksigner verify --verbose --print-certs、aapt dump badging 检查最终 APK；用 Get-FileHash -Algorithm SHA256 记录产物身份。在独立目录解包实际 ZIP，并从导出源码重新运行构建和检查，核不存在私有文件依赖。安装和桌面互通按 [测试矩阵](testing.md)。

交付记录须有文件名、字节数、SHA-256、源码/清单基线、证书、设备与互通结果、未测项、人工验收和发布授权；线上回下载结果另记。不会从旧归档“通过”推断新包已验。
