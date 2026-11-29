# 参与开发

本项目使用 Kotlin、Compose Material 3 和 JNI。加密核心来自锁定版本的 VeraCrypt；修改前先区分上游源码与平台适配层。

1. 阅读 [开发与验证 SOP](docs/development.md)，准备项目锁定的工具链。
2. 在干净分支处理一个明确问题，保留无私人数据的复现；涉及存储写入时先准备可丢弃容器。
3. 运行 python tools/check_project.py，以及改动适用的单测、Lint、构建和互通检查。
4. 提交 PR 时写清用户可见变化、根因、验证命令和未测范围。文档、更新记录与行为一起更新。

构建 debug 不需要发行密钥。运行版本由 app/build.gradle.kts 管理，不因 Bug 修复自行递增。请保留现有版权和许可证，不直接修改 app/src/main/cpp/veracrypt/ 中的算法实现。

问题报告请附应用版本、Android 版本与 ABI、容器文件系统、相关参数、最小复现、期望与实际结果。不要上传口令、keyfile、私人容器、签名材料或带敏感路径的完整日志。

相关入口：[验证矩阵](docs/testing.md) · [上游来源](docs/upstream.md) · [发布清单](docs/release.md) · [更新记录](CHANGELOG.md)。
