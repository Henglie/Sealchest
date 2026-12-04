package com.henglie.sealchest.core

import com.henglie.sealchest.fs.FsEntry
import com.henglie.sealchest.fs.MountManager
import com.henglie.sealchest.fs.VolumeFs
import java.io.File
import java.io.IOException

/**
 * 系统级容器暴露（路线图 F3，root-gated）。
 *
 * ## 为什么存在
 * 主线（SAF/DocumentsProvider + 内置浏览器）只能让本 app 自己的组件、或主动走 SAF 的
 * 文件管理器访问解密卷。路线图 F3 要求：**有真 root 时**，把已解锁卷的明文文件树暴露
 * 到本机一个目录，让**任意** app（不论是否实现 SAF）都能直接 open/read。
 *
 * ## 诚实声明（重要）
 * VeraCrypt 容器是用户态加密的文件容器，**不是**标准内核可挂载格式（不是 ext4/NTFS
 * 块设备、不走 dm-crypt）。系统 `mount -o loop,encryption=...` 没有对应 VC 加密类型，
 * 纯 app 层也装不了 dm-crypt/FUSE 内核模块。因此 F3 **不是真正的内核挂载**，而是
 * 「同步暴露」：把 [com.henglie.sealchest.fs.VolumeReader] 解密出的明文文件树，遍历
 * [VolumeFs] 逐个写到目标目录。结果对其它 app 而言「能直接 open 路径读明文」，达到
 * 暴露效果；代价是明文落盘（见安全红线）。真内核挂载（loop + dm-crypt 或 FUSE 守护）
 * 需独立内核模块工程，不在此卡。
 *
 * ## 设计红线（路线图「能力分层」定，与 RootManager / BlockDeviceEnumerator 一致）
 *  - **纯增量**：无 root 或用户拒绝时，[isAvailable] 返 false，调用方隐藏入口即可，
 *    第一层（SAF / 内置浏览器）零影响。本类绝不主动请求 root（请求归
 *    [RootManager.requestRoot]）。
 *  - **默认关、知情同意才开**：明文落盘是显著增大的安全风险，调用方**必须**在用户
 *    明确同意「允许容器内容暴露于系统」后才能调 [syncExpose]。本类不替调用方做这道
 *    同意门 —— 它只提供能力、不替 UI 担责。
 *  - **绝不让主线依赖 root**：本类任何失败 / 不可用都不影响解锁 / 读写 / 创建等主线能力。
 *
 * ## 安全风险与责任
 * [syncExpose] 会把**解密后的明文**写到目标目录（如 /data/local/tmp/sealchest_exposed/）。
 * 一旦落盘，这些文件脱离了 VeraCrypt 的加密保护，任何能访问该路径的 app 都可读。因此：
 *  - 用完**必须**调 [cleanupExpose] 清掉明文；
 *  - 卷**上锁**（[MountManager.lock]）时，调用方**必须**先 [cleanupExpose] 再上锁，
 *    避免明文残留于加密保护之外；
 *  - 目标目录尽量选不可被其它用户写的位置（降低被篡改风险）；777 是为让本 app 能写、
 *    其它 app 能读，是「暴露」语义的必然代价。
 *  - 注意：现代 Android 的 SELinux 可能仍限制 app 进程写 /data/local/tmp 等 path，
 *    即便权限是 777。若 [syncExpose] 抛 IOException，调用方应换 app 可写目录重试
 *    （如 app 私有目录下再放开权限）。
 *
 * 线程：[syncExpose] 起多个 `su -c` 子进程 + 串行读 [VolumeFs]，阻塞且耗时，**必须**
 * 放后台线程。[isAvailable] / [cleanupExpose] 轻量可任意线程。
 */
object SystemMounter {

    /** 单次读盘块大小（64KB，与解密 reader 的簇 / 扇区访问粒度匹配，平衡 IO 与内存）。 */
    private const val SYNC_CHUNK = 64 * 1024

    /** 已暴露过明文的目录集合，供上锁/自毁时自动清理，防止锁卷后明文残留。 */
    private val trackedExposeDirs = java.util.Collections.synchronizedSet(LinkedHashSet<String>())

    /** 禁止把系统根目录或危险顶层目录作为暴露/清空目标。 */
    private val FORBIDDEN_DIRS = setOf(
        "/", "/system", "/vendor", "/product", "/data", "/data/data", "/data/user",
        "/sdcard", "/storage", "/storage/emulated", "/storage/emulated/0", "/dev", "/proc", "/sys",
    )

    /** POSIX 单引号安全转义，彻底杜绝 `su -c` shell 命令注入。 */
    internal fun shellQuote(arg: String): String =
        "'" + arg.replace("'", "'\"'\"'") + "'"

    /** 校验目标暴露目录非空、规范化且不在危险顶层目录列表内。 */
    private fun validateExposeDir(targetDir: File): File {
        val canon = targetDir.canonicalFile
        val path = canon.path.trimEnd('/').ifEmpty { "/" }
        require(path !in FORBIDDEN_DIRS && !path.contains('\u0000')) {
            "禁止将系统顶层目录作为暴露路径：$path"
        }
        return canon
    }

    /**
     * 是否具备系统挂载（暴露）能力。当前唯一前提是 root 已授权。
     * 不触发探测、不弹框 —— 仅返回 [RootManager.isGranted] 的快照。
     * 调用方据此决定是否显示「系统暴露」入口。
     */
    fun isAvailable(): Boolean = RootManager.isGranted()

    fun syncExpose(targetDir: File, onProgress: (String) -> Unit): Int {
        check(isAvailable()) { "未授予 root，无法做系统暴露" }
        val canonRoot = validateExposeDir(targetDir)
        val quoted = shellQuote(canonRoot.path)
        if (!execRoot("mkdir -p -- $quoted && chmod 777 -- $quoted"))
            throw IOException("无法创建目标目录：${canonRoot.path}")

        trackedExposeDirs.add(canonRoot.path)
        val mountId = MountManager.currentMountId()
        if (mountId == 0L) throw IllegalStateException("当前未挂载任何卷")

        val count = try {
            MountManager.withMount(mountId) { fs ->
                val n = intArrayOf(0)
                recursiveSync(fs, fs.listRoot(), canonRoot, canonRoot, "", onProgress, n)
                n[0]
            } ?: throw IllegalStateException("当前未挂载任何卷")
        } catch (t: Throwable) {
            runCatching { cleanupExpose(canonRoot) }
            throw t
        }

        // 收尾：把新写入的文件放开读权限，让其它 app 可访问。
        execRoot("chmod -R 777 -- $quoted")
        return count
    }

    fun cleanupExpose(targetDir: File) {
        if (!isAvailable()) return
        val canon = runCatching { validateExposeDir(targetDir) }.getOrNull() ?: return
        val quoted = shellQuote(canon.path)
        if (execRoot("find $quoted -mindepth 1 -delete")) {
            trackedExposeDirs.remove(canon.path)
        }
    }

    /** 上锁自动清理回调：清空所有活跃暴露目录，防止锁卷/自动锁/自毁后明文留盘。 */
    internal fun cleanupTrackedOnLock() {
        val dirs: List<String> = synchronized(trackedExposeDirs) {
            if (trackedExposeDirs.isEmpty()) return
            trackedExposeDirs.toList()
        }
        val runner = Runnable {
            for (p in dirs) {
                runCatching { cleanupExpose(File(p)) }
            }
        }
        if (android.os.Looper.myLooper() == android.os.Looper.getMainLooper()) {
            Thread(runner, "sc-expose-cleanup").apply { isDaemon = true }.start()
        } else {
            runner.run()
        }
    }

    private fun recursiveSync(
        fs: VolumeFs,
        entries: List<FsEntry>,
        rootCanon: File,
        targetDir: File,
        prefix: String,
        onProgress: (String) -> Unit,
        countRef: IntArray,
    ) {
        val parentCanon = targetDir.canonicalFile
        for (entry in entries) {
            val name = entry.name
            if (name.isEmpty() || name == "." || name == ".." ||
                name.contains('/') || name.contains('\\') || name.contains('\u0000')
            ) {
                throw IOException("检测到非法容器条目名，拒绝暴露：$name")
            }
            val target = File(parentCanon, name)
            val targetCanon = target.canonicalFile
            if (targetCanon.parentFile != parentCanon ||
                !targetCanon.path.startsWith(rootCanon.path + File.separator)
            ) {
                throw IOException("检测到路径穿越风险，拒绝暴露：$name")
            }

            val rel = if (prefix.isEmpty()) name else "$prefix/$name"
            onProgress(rel)
            if (entry.isDirectory) {
                if (!targetCanon.exists() && !targetCanon.mkdirs())
                    throw IOException("无法创建目录：${targetCanon.path}")
                recursiveSync(fs, fs.listDir(entry.firstCluster), rootCanon, targetCanon, rel, onProgress, countRef)
            } else {
                targetCanon.outputStream().use { out ->
                    var pos = 0L
                    while (pos < entry.size) {
                        val want = minOf(SYNC_CHUNK.toLong(), entry.size - pos).toInt()
                        if (want <= 0) break
                        val chunk = fs.readFile(entry.firstCluster, entry.size, pos, want)
                        if (chunk.isEmpty()) {
                            throw IOException("读取文件发生截断：$rel（pos=$pos, size=${entry.size}）")
                        }
                        out.write(chunk)
                        pos += chunk.size
                    }
                    out.flush()
                }
                countRef[0]++
            }
        }
    }

    /**
     * 用 root 执行 [cmd]（`su -c`）。成功（exit 0）返 true，否则 false。
     * 排空 stdout 避免子进程因管道满而阻塞。失败（无 su / 异常）返 false，不抛。
     */
    private fun execRoot(cmd: String): Boolean = runCatching {
        val process = ProcessBuilder("su", "-c", cmd)
            .redirectErrorStream(true)
            .start()
        process.inputStream.bufferedReader().use { it.readText() }
        process.waitFor() == 0
    }.getOrDefault(false)
}
