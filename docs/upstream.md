# 上游来源与同步

加密源码的锁定身份由 app/build.gradle.kts 的 VC_UPSTREAM_* 字段及 [源码哈希清单](../tools/upstream-lock.json) 共同约束。当前副本来自 VeraCrypt 1.26.29、commit 21dba20af41101e59c36bf9a29c26af2870d30b3。这是已采用基线，不代表上游最新版本。

官方仓库：https://github.com/veracrypt/VeraCrypt

## 源码边界

- app/src/main/cpp/veracrypt/：编入项目的上游副本，CMakeLists.txt 选择实际编译文件。保留所需头文件，不为瘦身任意删除。
- app/src/main/cpp/ 下其余文件：JNI、平台类型/线程适配、卷操作及随机池适配，不因此变成独立密码学实现。
- third_party/VeraCrypt/：本地完整参考克隆，不随主仓库发布；正常构建只用已纳入仓库的副本。
- app/src/main/assets/licenses/：随 APK 和公开源码携带的许可原文及源码版权声明；入口见 [NOTICE](../NOTICE)。

## 同步 SOP

1. 明确要解决的问题和目标上游身份，读取官方变更及适用公告；核 tag/commit 与签名来源，记录实际验证，不能只写“官方”。
2. 冻结现用树与源码锁，保留原始差量。逐文件核更新，平台补丁与上游变更分开，不重写算法语义。
3. 同步 BuildConfig 来源字段、上游哈希清单、许可及 NOTICE，核 CMake 实际编译集合。
4. 运行三 ABI 编译、官方向量/参考判据、加解密自检、已知容器解锁及四路互通；按影响覆盖 PRF、PIM、keyfile、隐藏卷和文件系统。
5. 对声明能力做真实入口复验。没有参考夹具或真机证据的能力继续标未测；任一关键失败不发布。
6. 更新同一版 CHANGELOG 和证据。上游同步本身不授权升应用版本或公开发布。

## 兼容声明

上游核心编入 AES、Serpent、Twofish、Camellia、Kuznyechik 及级联，含 Argon2id 代码；当前创建界面只列 5 个单算法和 5 个 PRF。PIN 的 Argon2id 与容器 KDF 是不同功能，不能相互代证。Argon2id 容器自动探测和各级联的实际兼容要按矩阵验证。

当前卷头入口针对 VeraCrypt VERA 格式。未建立 TrueCrypt 原生格式路径和独立样本证据，因此公开文档不再承诺直接打开 TrueCrypt 容器；可先在桌面工具中转换并验证。
