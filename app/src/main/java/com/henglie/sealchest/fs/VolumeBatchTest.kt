package com.henglie.sealchest.fs

import android.content.Context
import android.net.Uri
import androidx.documentfile.provider.DocumentFile
import com.henglie.sealchest.browse.FileExport
import com.henglie.sealchest.crypto.KeyfileMixer
import com.henglie.sealchest.crypto.NativeBridge
import java.io.File
import java.nio.ByteBuffer

/**
 * 卷端到端自检器（设备/模拟器侧「一键测试」核心）。
 *
 * 全程走真实 [VolumeCreator] / [HiddenVolumeCreator] / [PasswordChanger] / [VolumeHeaderTool] /
 * [VolumeExpander] / [MountManager] / JNI 与 SAF（或应用私有目录）I/O，不依赖内存模拟。
 *
 * 提供两个入口：
 *  1. [runSafetySuiteQuick] —— 一键安全回归快测（免选目录，约 15~30 秒，覆盖本次全部 P0/P1/P2
 *     数据安全与防损坏修复，测完自动清理临时容器）。
 *  2. [runFullBatch] —— 完整 42 项批量自检（在用户选定的 SAF 目录内跑 27 项 FS×全簇矩阵 +
 *     10 项 VC 功能变体 + 5 项数据安全专项闭环，容器留盘供桌面 VeraCrypt + chkdsk 复验）。
 */
object VolumeBatchTest {

    /** 批量测试固定口令（测试专用容器，非真实数据）。每次取新数组（调用方会 fill(0) 抹除）。 */
    private val testPassword get() = "sealchest-test-1234".toByteArray(Charsets.UTF_8)
    /** 改密码测试用的新口令。 */
    private val newTestPassword get() = "sealchest-new-9876".toByteArray(Charsets.UTF_8)
    /** 隐藏卷测试口令（与外层卷不同，验隐藏卷独立密钥）。 */
    private val hiddenPassword get() = "sealchest-hidden-5678".toByteArray(Charsets.UTF_8)

    private const val EA_AES = 1
    private const val EA_SERPENT = 2
    private const val EA_TWOFISH = 3
    private const val PRF_SHA512 = 1
    private const val PRF_SHA256 = 3

    private fun testKeyfile(seed: Int): ByteArray = ByteArray(1024) { ((it * 31 + seed * 7) and 0xFF).toByte() }
    private const val TEST_DATA_SIZE = 10L * 1024 * 1024
    private const val HEADER_AREA = 131072L
    private const val HIDDEN_HEADER_OFF = 65536L
    private const val ROOT = 0L

    private data class Config(
        val label: String,
        val fsType: Int,
        val cluster: Int,
        val ea: Int = EA_AES,
        val prf: Int = PRF_SHA512,
        val pim: Int = 0,
        val keyfileSeeds: List<Int> = emptyList(),
        val dynamic: Boolean = false,
        val hidden: Boolean = false,
    ) {
        fun keyfiles(): List<ByteArray> = keyfileSeeds.map { testKeyfile(it) }
    }

    private val CLUSTER_MATRIX = listOf(0, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536)

    private fun clusterTag(c: Int): String =
        if (c == 0) "auto" else if (c < 1024) "${c}b" else "${c / 1024}k"

    private fun buildMatrix(): List<Config> {
        val out = ArrayList<Config>()
        // A. FS × 全簇矩阵（27 容器）。
        for (c in CLUSTER_MATRIX) out.add(Config("fat_${clusterTag(c)}", 0, c))
        for (c in CLUSTER_MATRIX) out.add(Config("exfat_${clusterTag(c)}", 1, c))
        for (c in CLUSTER_MATRIX) out.add(Config("ntfs_${clusterTag(c)}", 2, c))
        // B. VC 功能矩阵（10 容器）。
        out.add(Config("kf1_exfat", 1, 4096, keyfileSeeds = listOf(1)))
        out.add(Config("kf3_ntfs", 2, 4096, keyfileSeeds = listOf(1, 2, 3)))
        out.add(Config("ea_serpent_fat", 0, 4096, ea = EA_SERPENT))
        out.add(Config("ea_twofish_exfat", 1, 4096, ea = EA_TWOFISH))
        out.add(Config("prf_sha256_ntfs", 2, 4096, prf = PRF_SHA256))
        out.add(Config("pim_fat", 0, 4096, pim = 15))
        out.add(Config("kf_pim_serpent_ntfs", 2, 4096, ea = EA_SERPENT, pim = 20, keyfileSeeds = listOf(5, 6)))
        out.add(Config("dynamic_exfat", 1, 4096, dynamic = true))
        out.add(Config("hidden_plain", 0, 4096, hidden = true))
        out.add(Config("hidden_kf", 0, 4096, hidden = true, keyfileSeeds = listOf(9)))
        return out
    }

    /** 容器文件存储抽象：SAF 目录留盘版 / 应用缓存快测版共用一套测试逻辑。 */
    private interface ContainerStore {
        fun createFile(name: String): Uri?
        fun deleteFile(name: String)
    }

    private class SafStore(private val tree: DocumentFile) : ContainerStore {
        override fun createFile(name: String): Uri? {
            tree.findFile(name)?.delete()
            return tree.createFile("application/octet-stream", name)?.uri
        }
        override fun deleteFile(name: String) {
            runCatching { tree.findFile(name)?.delete() }
        }
    }

    private class DirStore(private val dir: File) : ContainerStore {
        override fun createFile(name: String): Uri? {
            if (!dir.exists()) dir.mkdirs()
            val f = File(dir, name)
            if (f.exists()) f.delete()
            if (!f.createNewFile()) return null
            return Uri.fromFile(f)
        }
        override fun deleteFile(name: String) {
            runCatching { File(dir, name).delete() }
        }
    }

    /** 单个用例结果。[ok] 真 = 通过；[detail] 附失败细节或关键数字。 */
    data class Case(val name: String, val ok: Boolean, val detail: String = "")

    /** 一个容器/专项一轮完整自检的汇总。 */
    data class Report(val containerName: String, val cases: List<Case>) {
        val allPassed: Boolean get() = cases.isNotEmpty() && cases.all { it.ok }
        val passCount: Int get() = cases.count { it.ok }
    }

    /** 全批量结果：每项一份 Report + 是否全绿。 */
    data class BatchResult(val reports: List<Report>) {
        val allPassed: Boolean get() = reports.isNotEmpty() && reports.all { it.allPassed }
        fun summary(): String = buildString {
            val green = reports.count { it.allPassed }
            val totalCases = reports.sumOf { it.cases.size }
            val passCases = reports.sumOf { it.passCount }
            append("批量自检：").append(green).append('/').append(reports.size)
                .append(" 项全通过（用例 ").append(passCases).append('/').append(totalCases).append("）\n\n")
            for (r in reports) {
                append(if (r.allPassed) "✓ " else "✗ ")
                append(r.containerName).append("  ").append(r.passCount).append('/').append(r.cases.size)
                append('\n')
                for (c in r.cases) if (!c.ok) {
                    append("    ✗ ").append(c.name).append(": ").append(c.detail).append('\n')
                }
            }
        }
    }

    /**
     * 一键安全回归快测（免选 SAF 目录，适合模拟器快速复核）：
     * 覆盖 FAT32 / exFAT / NTFS / 隐藏卷四类代表容器 + 全部 5 项数据安全专项闭环（共 9 份报告）。
     * 在应用 cacheDir/selftest_quick 下运行，结束后自动清理全部临时容器。
     */
    fun runSafetySuiteQuick(
        context: Context,
        onProgress: (String) -> Unit = {},
    ): BatchResult {
        val tempDir = File(context.cacheDir, "selftest_quick").apply {
            if (exists()) deleteRecursively()
            mkdirs()
        }
        val store = DirStore(tempDir)
        val quickConfigs = listOf(
            Config("quick_fat32", 0, 4096),
            Config("quick_exfat", 1, 4096),
            Config("quick_ntfs", 2, 4096),
            Config("quick_hidden", 0, 4096, hidden = true, keyfileSeeds = listOf(9)),
        )
        val reports = ArrayList<Report>()
        val total = quickConfigs.size + 5
        try {
            for ((idx, cfg) in quickConfigs.withIndex()) {
                val fileName = "${cfg.label}.hc"
                onProgress("[${idx + 1}/$total] 创建并自检 $fileName …")
                val uri = store.createFile(fileName)
                if (uri == null) {
                    reports.add(Report(fileName, listOf(Case("创建文件", false, "无法创建临时容器"))))
                    continue
                }
                reports.add(runConfigEndToEnd(context, uri, fileName, cfg))
                runCatching { MountManager.lock(context) }
            }
            reports.addAll(runDedicatedSafetySuites(context, store, quickConfigs.size, total, onProgress))
        } finally {
            runCatching { MountManager.lock(context) }
            runCatching { tempDir.deleteRecursively() }
        }
        return BatchResult(reports)
    }

    /**
     * 全自动批量测试：在 SAF 目录 [treeUri] 下跑完整 37 容器矩阵 + 5 项数据安全专项闭环 = 42 项。
     * 必须在 IO 线程调用。测试容器留在目录里，供桌面 VC + chkdsk 复验。
     */
    fun runFullBatch(
        context: Context,
        treeUri: Uri,
        onProgress: (String) -> Unit = {},
    ): BatchResult {
        val tree = DocumentFile.fromTreeUri(context, treeUri)
            ?: return BatchResult(emptyList())
        val store = SafStore(tree)
        val matrix = buildMatrix()
        val total = matrix.size + 5
        val reports = ArrayList<Report>()

        for ((idx, cfg) in matrix.withIndex()) {
            val fileName = "${cfg.label}_10m.hc"
            onProgress("[${idx + 1}/$total] 创建 + 自检 $fileName …")
            val uri = store.createFile(fileName)
            if (uri == null) {
                reports.add(Report(fileName, listOf(Case("创建容器文件", false, "SAF createFile 返回 null"))))
                continue
            }
            reports.add(runConfigEndToEnd(context, uri, fileName, cfg))
            runCatching { MountManager.lock(context) }
        }

        reports.addAll(runDedicatedSafetySuites(context, store, matrix.size, total, onProgress))
        runCatching { MountManager.lock(context) }
        return BatchResult(reports)
    }

    // ==================== 单容器创建 + 头组验真 + 全用例 ====================

    private fun runConfigEndToEnd(
        context: Context,
        uri: Uri,
        fileName: String,
        cfg: Config,
    ): Report = runCatching {
        createOneContainer(context, uri, cfg)
        val preCases = verifyContainerStructure(context, uri, cfg)
        val rwReport = mountAndTest(context, uri, fileName, cfg)
        Report(fileName, preCases + rwReport.cases)
    }.getOrElse { t ->
        Report(fileName, listOf(Case("造盘/挂载", false, t.message ?: t.toString())))
    }

    /** 校验容器精确总长、主头组随机填充、以及卷尾备份头可真实开卷。 */
    private fun verifyContainerStructure(context: Context, uri: Uri, cfg: Config): List<Case> {
        val cases = ArrayList<Case>()
        val expectedTotal = TEST_DATA_SIZE + 2L * HEADER_AREA
        cases.add(runCase("容器总长与头组完整") {
            val actualSize = SAFChannelOpener.openReadOnly(context.contentResolver, uri).use { it.size() }
            val pad512 = readRawExact(context, uri, 512L, 512)
            val nonZeroPad = pad512.any { it != 0.toByte() }
            val ok = actualSize == expectedTotal && nonZeroPad
            ok to "size=$actualSize(期望$expectedTotal) padRandom=$nonZeroPad"
        })
        cases.add(runCase("内嵌备份头可开卷") {
            val backupOff = if (cfg.hidden) expectedTotal - HIDDEN_HEADER_OFF else expectedTotal - HEADER_AREA
            val backupHdr = readRawExact(context, uri, backupOff, 512)
            val pw = if (cfg.hidden) hiddenPassword else testPassword
            val eff = KeyfileMixer.apply(pw, cfg.keyfiles())
            try {
                val vol = NativeBridge.openVolume(backupHdr, eff, cfg.pim, cfg.prf)
                val ok = if (vol != null) {
                    val vSize = vol.volumeSize
                    vol.close()
                    if (cfg.hidden) vSize > 0L else vSize == TEST_DATA_SIZE
                } else false
                ok to if (ok) "offset=$backupOff" else "备份头开卷失败(off=$backupOff)"
            } finally {
                pw.fill(0)
                eff.fill(0)
            }
        })
        return cases
    }

    private fun createOneContainer(context: Context, uri: Uri, cfg: Config) {
        val resolver = context.contentResolver
        if (cfg.hidden) {
            val outerPw = testPassword
            try {
                VolumeCreator.create(
                    resolver = resolver,
                    containerUri = uri,
                    ea = EA_AES,
                    prf = PRF_SHA512,
                    pim = 0,
                    password = outerPw,
                    keyfiles = emptyList(),
                    volumeSizeBytes = TEST_DATA_SIZE,
                    fsType = 0,
                    clusterSize = cfg.cluster,
                    dynamic = false,
                    randomFill = false,
                ).getOrThrow()
            } finally {
                outerPw.fill(0)
            }
            val hiddenGross = TEST_DATA_SIZE / 2
            val outerPw2 = testPassword
            val hiddenPw = hiddenPassword
            try {
                HiddenVolumeCreator.create(
                    resolver = resolver,
                    containerUri = uri,
                    outerPassword = outerPw2,
                    outerPim = 0,
                    outerPrf = PRF_SHA512,
                    outerKeyfiles = emptyList(),
                    hiddenEa = cfg.ea,
                    hiddenPrf = cfg.prf,
                    hiddenPim = cfg.pim,
                    hiddenPassword = hiddenPw,
                    hiddenKeyfiles = cfg.keyfiles(),
                    hiddenVolumeBytes = hiddenGross,
                ).getOrThrow()
            } finally {
                outerPw2.fill(0)
                hiddenPw.fill(0)
            }
        } else {
            val pw = testPassword
            try {
                VolumeCreator.create(
                    resolver = resolver,
                    containerUri = uri,
                    ea = cfg.ea,
                    prf = cfg.prf,
                    pim = cfg.pim,
                    password = pw,
                    keyfiles = cfg.keyfiles(),
                    volumeSizeBytes = TEST_DATA_SIZE,
                    fsType = cfg.fsType,
                    clusterSize = cfg.cluster,
                    dynamic = cfg.dynamic,
                    randomFill = false,
                ).getOrThrow()
            } finally {
                pw.fill(0)
            }
        }
    }

    private fun mountAndTest(context: Context, uri: Uri, containerName: String, cfg: Config): Report {
        val pw = if (cfg.hidden) hiddenPassword else testPassword
        try {
            MountManager.unlock(
                context = context,
                uri = uri,
                displayName = containerName,
                password = pw,
                pim = cfg.pim,
                prf = cfg.prf,
                writable = true,
                keyfiles = cfg.keyfiles(),
            )
        } finally {
            pw.fill(0)
        }
        return runCases(containerName)
    }

    fun runOnCurrentMount(): Report? {
        val mount = MountManager.currentMount() ?: return null
        if (mount.closed || !mount.writable) return null
        return runCases(mount.displayName)
    }

    /** 全部读写与数据安全用例（要求当前已可写挂载一个卷）。 */
    private fun runCases(containerName: String): Report {
        val cases = ArrayList<Case>()

        fun writeReadBack(dir: Long, name: String, bytes: ByteArray): Boolean {
            val w = MountManager.withWritableFs { it.writeFile(dir, name, bytes) } ?: false
            if (!w) return false
            val entries = MountManager.withFs { it.listDir(dir) } ?: return false
            val e = entries.firstOrNull { it.name == name } ?: return false
            val read = MountManager.withFs { it.readFile(e.firstCluster, e.size, 0, bytes.size) } ?: return false
            return read.contentEquals(bytes)
        }

        // 用例 1：小文件
        cases.add(runCase("小文件读写") {
            val data = "Hello, 匿匣! 小文件测试".toByteArray(Charsets.UTF_8)
            writeReadBack(ROOT, "small.txt", data) to ""
        })

        // 用例 2：200KB 多簇大文件
        cases.add(runCase("大文件读写") {
            val data = ByteArray(200 * 1024) { ((it * 31 + 7) and 0xFF).toByte() }
            writeReadBack(ROOT, "big.bin", data) to "200KB 多簇"
        })

        // 用例 3：子目录 + 目录内文件
        var subDirRef = 0L
        cases.add(runCase("子目录建文件") {
            subDirRef = MountManager.withWritableFs { it.mkdir(ROOT, "subdir") } ?: 0L
            val made = subDirRef > 0
            val data = "子目录内文件".toByteArray(Charsets.UTF_8)
            val wrote = made && writeReadBack(subDirRef, "inner.txt", data)
            wrote to (if (wrote) "ref=$subDirRef" else "mkdir 或写入失败")
        })

        // 用例 4：重命名
        cases.add(runCase("重命名文件") {
            val renamed = MountManager.withWritableFs { it.rename(ROOT, "small.txt", "renamed.txt") } ?: false
            val entries = MountManager.withFs { it.listDir(ROOT) } ?: emptyList()
            val ok = renamed && entries.any { it.name == "renamed.txt" } && entries.none { it.name == "small.txt" }
            ok to ""
        })

        // 用例 5：移动到子目录
        cases.add(runCase("移动文件到子目录") {
            val ok = if (subDirRef > 0) {
                val moved = MountManager.withWritableFs { it.move(ROOT, "renamed.txt", subDirRef) } ?: false
                val rootEntries = MountManager.withFs { it.listDir(ROOT) } ?: emptyList()
                val subEntries = MountManager.withFs { it.listDir(subDirRef) } ?: emptyList()
                moved && rootEntries.none { it.name == "renamed.txt" } && subEntries.any { it.name == "renamed.txt" }
            } else false
            ok to ""
        })

        // 用例 6：删除文件
        cases.add(runCase("删除文件") {
            MountManager.withWritableFs { it.writeFile(ROOT, "todelete.txt", "x".toByteArray()) }
            val deleted = MountManager.withWritableFs { it.deleteFile(ROOT, "todelete.txt") } ?: false
            val entries = MountManager.withFs { it.listDir(ROOT) } ?: emptyList()
            (deleted && entries.none { it.name == "todelete.txt" }) to ""
        })

        // 用例 7：覆写
        cases.add(runCase("覆写文件") {
            MountManager.withWritableFs { it.writeFile(ROOT, "over.txt", "旧内容".toByteArray(Charsets.UTF_8)) }
            val newData = "新内容，比原来更长一些的覆写测试数据".toByteArray(Charsets.UTF_8)
            val over = MountManager.withWritableFs { it.overwriteFile(ROOT, "over.txt", newData) } ?: false
            val entries = MountManager.withFs { it.listDir(ROOT) } ?: emptyList()
            val e = entries.firstOrNull { it.name == "over.txt" }
            val readBack = if (e != null) MountManager.withFs { it.readFile(e.firstCluster, e.size, 0, newData.size) } else null
            (over && readBack != null && readBack.contentEquals(newData)) to ""
        })

        // 用例 8：批量 50 文件
        cases.add(runCase("批量建 50 文件") {
            var allWrote = true
            for (i in 1..50) {
                val w = MountManager.withWritableFs {
                    it.writeFile(ROOT, "batch_%03d.dat".format(i), "file $i".toByteArray())
                } ?: false
                if (!w) { allWrote = false; break }
            }
            val entries = MountManager.withFs { it.listDir(ROOT) } ?: emptyList()
            val count = entries.count { it.name.startsWith("batch_") }
            (allWrote && count == 50) to "listed=$count"
        })

        // 用例 9：递归删子目录
        cases.add(runCase("递归删子目录") {
            val ok = if (subDirRef > 0) {
                val removed = MountManager.withWritableFs { it.rmdir(ROOT, "subdir", true) } ?: false
                val entries = MountManager.withFs { it.listDir(ROOT) } ?: emptyList()
                removed && entries.none { it.name == "subdir" }
            } else false
            ok to ""
        })

        // 用例 10：中文与特殊字符文件名（重点覆盖 FAT 0x00 '一' / 0xE5 '以' 与 NTFS $UpCase）
        cases.add(runCase("中文与特殊文件名") {
            val cjkDir = MountManager.withWritableFs { it.mkdir(ROOT, "cjk_dir") } ?: 0L
            if (cjkDir <= 0L) return@runCase false to "建 cjk_dir 失败"
            val samples = linkedMapOf(
                "一.txt" to "low-byte-00".toByteArray(),
                "以.txt" to "low-byte-e5".toByteArray(),
                "测试.TXT" to "cjk-short".toByteArray(),
                "照片" to "two-cjk".toByteArray(),
                "a b[1]+c.txt" to "spaces-brackets".toByteArray(),
                "éclair.txt" to "unicode-accent".toByteArray(),
                "trailing_ok.txt" to "must-exist".toByteArray(),
            )
            for ((nm, bytes) in samples) {
                val ok = MountManager.withWritableFs { it.writeFile(cjkDir, nm, bytes) } ?: false
                if (!ok) return@runCase false to "写 $nm 失败"
            }
            val listed = MountManager.withFs { it.listDir(cjkDir) } ?: emptyList()
            val map = listed.associateBy { it.name }
            if (map.keys != samples.keys) {
                return@runCase false to "列出不完整(${map.size}/${samples.size}): ${map.keys}"
            }
            for ((nm, expected) in samples) {
                val e = map.getValue(nm)
                val got = MountManager.withFs { it.readFile(e.firstCluster, e.size, 0, expected.size) }
                if (got == null || !got.contentEquals(expected)) {
                    return@runCase false to "回读不匹配: $nm"
                }
            }
            true to "7项中文/特殊名全通"
        })

        // 用例 11：大小写碰撞、目录误删、目录移动成环与非法名拦截
        cases.add(runCase("安全防护边界拦截") {
            val w1 = MountManager.withWritableFs { it.writeFile(ROOT, "CaseDup.txt", "v1".toByteArray()) } ?: false
            val dupBlocked = !(MountManager.withWritableFs { it.writeFile(ROOT, "CASEDUP.TXT", "v2".toByteArray()) } ?: true)
            val caseRenameOk = MountManager.withWritableFs { it.rename(ROOT, "CaseDup.txt", "CASEDUP.TXT") } ?: false
            val badNameBlocked = !(MountManager.withWritableFs { it.writeFile(ROOT, "bad/name.txt", byteArrayOf(1)) } ?: true)

            val g1 = MountManager.withWritableFs { it.mkdir(ROOT, "guard_a") } ?: 0L
            val g2 = if (g1 > 0L) (MountManager.withWritableFs { it.mkdir(g1, "guard_b") } ?: 0L) else 0L
            val delDirBlocked = !(MountManager.withWritableFs { it.deleteFile(ROOT, "guard_a") } ?: true)
            val selfMoveBlocked = !(MountManager.withWritableFs { it.move(ROOT, "guard_a", g1) } ?: true)
            val descMoveBlocked = !(MountManager.withWritableFs { it.move(ROOT, "guard_a", g2) } ?: true)
            val cleanOk = MountManager.withWritableFs { it.rmdir(ROOT, "guard_a", true) } ?: false

            val ok = w1 && dupBlocked && caseRenameOk && badNameBlocked &&
                g1 > 0L && g2 > 0L && delDirBlocked && selfMoveBlocked && descMoveBlocked && cleanOk
            ok to "dup=$dupBlocked caseRen=$caseRenameOk bad=$badNameBlocked delDir=$delDirBlocked cyc=${selfMoveBlocked && descMoveBlocked}"
        })

        // 用例 12：大目录（多簇 / NTFS 非驻留 $INDEX_ALLOCATION）递归删除与后续写
        cases.add(runCase("大目录非驻留递归删") {
            val bigDir = MountManager.withWritableFs { it.mkdir(ROOT, "big_rm_dir") } ?: 0L
            if (bigDir <= 0L) return@runCase false to "建 big_rm_dir 失败"
            for (i in 1..45) {
                val ok = MountManager.withWritableFs {
                    it.writeFile(bigDir, "long_entry_%03d_verification.dat".format(i), "v$i".toByteArray())
                } ?: false
                if (!ok) return@runCase false to "写入第 $i 项失败"
            }
            val before = MountManager.withFs { it.listDir(bigDir) }?.size ?: 0
            val removed = MountManager.withWritableFs { it.rmdir(ROOT, "big_rm_dir", true) } ?: false
            val afterWrite = writeReadBack(ROOT, "after_big_rm.txt", "reused-ok".toByteArray())
            val ok = before == 45 && removed && afterWrite
            ok to "before=$before removed=$removed reuse=$afterWrite"
        })

        // 用例 13：索引 B+树内存自测（仅 NTFS）
        run {
            val fs = MountManager.currentMount()?.fs
            if (fs is NtfsFileSystem) {
                cases.add(runCase("索引B+树自测") {
                    val rpt = fs.ntfsIndexSelfTest()
                    (!rpt.contains("FAIL")) to rpt.replace("\n", " ; ")
                })
            }
        }

        return Report(containerName, cases)
    }

    // ==================== Section C：5 项专项数据安全闭环 ====================

    private fun runDedicatedSafetySuites(
        context: Context,
        store: ContainerStore,
        offsetIdx: Int,
        total: Int,
        onProgress: (String) -> Unit,
    ): List<Report> {
        val out = ArrayList<Report>()

        onProgress("[${offsetIdx + 1}/$total] 安全专项 1/5：改密 + 双路径救砖 …")
        out.add(suiteRekeyAndRestore(context, store))
        runCatching { MountManager.lock(context) }

        onProgress("[${offsetIdx + 2}/$total] 安全专项 2/5：在线扩卷 10MB→12MB …")
        out.add(suiteExpandVolume(context, store))
        runCatching { MountManager.lock(context) }

        onProgress("[${offsetIdx + 3}/$total] 安全专项 3/5：NTFS 碎片多段分配 + 脏位保护 …")
        out.add(suiteNtfsFragmentationAndDirty(context, store))
        runCatching { MountManager.lock(context) }

        onProgress("[${offsetIdx + 4}/$total] 安全专项 4/5：exFAT 多簇 NoFatChain 迁移扩容 …")
        out.add(suiteExFatMultiClusterNoFatChain(context, store))
        runCatching { MountManager.lock(context) }

        onProgress("[${offsetIdx + 5}/$total] 安全专项 5/5：JNI 口令防污 + PFD/GC 压力 + 导出清缓存 …")
        out.add(suiteRuntimeSecurity(context, store))
        runCatching { MountManager.lock(context) }

        return out
    }

    /** 专项 1：改密码 + 内嵌备份头救砖 + 外部备份文件救砖（验证头组对齐、不覆写数据区）。 */
    private fun suiteRekeyAndRestore(context: Context, store: ContainerStore): Report {
        val name = "safety_rekey_restore.hc"
        val cases = ArrayList<Case>()
        val uri = store.createFile(name) ?: return Report(name, listOf(Case("创建文件", false, "createFile 失败")))
        val rescue1 = store.createFile("safety_rescue_1.bin")
        val rescue2 = store.createFile("safety_rescue_2.bin")
        val headerBak = store.createFile("safety_header_bak.bin")
        if (rescue1 == null || rescue2 == null || headerBak == null) {
            return Report(name, listOf(Case("创建救援文件", false, "createFile 失败")))
        }
        val payload = ByteArray(100 * 1024) { ((it * 17 + 5) and 0xFF).toByte() }
        try {
            // 1. 建卷并写入中英文数据
            cases.add(runCase("建卷并写入测试数据") {
                val pw = testPassword
                try {
                    VolumeCreator.create(
                        context.contentResolver, uri, EA_AES, PRF_SHA512, 0, pw, emptyList(),
                        TEST_DATA_SIZE, fsType = 0, clusterSize = 4096,
                    ).getOrThrow()
                } finally { pw.fill(0) }
                val pw2 = testPassword
                try {
                    MountManager.unlock(context, uri, name, pw2, 0, PRF_SHA512, writable = true)
                } finally { pw2.fill(0) }
                val ok1 = MountManager.withWritableFs { it.writeFile(ROOT, "一.txt", "zero-low".toByteArray()) } ?: false
                val ok2 = MountManager.withWritableFs { it.writeFile(ROOT, "payload.bin", payload) } ?: false
                MountManager.lock(context)
                (ok1 && ok2) to ""
            })

            // 2. 改密码 + 改 PRF，验证旧口令拒、新口令开、数据完整且卷尾新备份头有效
            cases.add(runCase("改密码不破坏数据区") {
                val oldPw = testPassword
                val newPw = newTestPassword
                try {
                    PasswordChanger.change(
                        context.contentResolver, uri,
                        oldPw, 0, PRF_SHA512, emptyList(),
                        newPw, 0, PRF_SHA256, emptyList(),
                        rescue1,
                    ).getOrThrow()
                } finally { oldPw.fill(0); newPw.fill(0) }

                // 旧口令应失败
                val oldFail = runCatching {
                    val p = testPassword
                    try { MountManager.unlock(context, uri, name, p, 0, PRF_SHA512, writable = false) }
                    finally { p.fill(0) }
                }.isFailure
                // 新口令打开并验证数据
                val pNew = newTestPassword
                try { MountManager.unlock(context, uri, name, pNew, 0, PRF_SHA256, writable = false) }
                finally { pNew.fill(0) }
                val entries = MountManager.withFs { it.listRoot() } ?: emptyList()
                val e1 = entries.firstOrNull { it.name == "一.txt" }
                val e2 = entries.firstOrNull { it.name == "payload.bin" }
                val d1 = e1?.let { MountManager.withFs { fs -> fs.readFile(it.firstCluster, it.size, 0, it.size.toInt()) } }
                val d2 = e2?.let { MountManager.withFs { fs -> fs.readFile(it.firstCluster, it.size, 0, it.size.toInt()) } }
                MountManager.lock(context)
                val ok = oldFail && d1 != null && d1.contentEquals("zero-low".toByteArray()) &&
                    d2 != null && d2.contentEquals(payload)
                ok to "oldRejected=$oldFail dataIntact=${d2?.contentEquals(payload)}"
            })

            // 3. 导出卷头 → 故意破坏主头 512B → 内嵌备份头救砖
            cases.add(runCase("毁主头后内嵌备份头救砖") {
                VolumeHeaderTool.export(context.contentResolver, uri, headerBak).getOrThrow()
                corruptPrimaryHeader(context, uri)
                val broken = runCatching {
                    val p = newTestPassword
                    try { MountManager.unlock(context, uri, name, p, 0, PRF_SHA256, writable = false) }
                    finally { p.fill(0) }
                }.isFailure
                val pRestore = newTestPassword
                try {
                    VolumeHeaderTool.restoreFromEmbedded(
                        context.contentResolver, uri, pRestore, 0, PRF_SHA256, emptyList(), rescue2
                    ).getOrThrow()
                } finally { pRestore.fill(0) }
                val pCheck = newTestPassword
                try { MountManager.unlock(context, uri, name, pCheck, 0, PRF_SHA256, writable = false) }
                finally { pCheck.fill(0) }
                val e2 = MountManager.withFs { it.listRoot() }?.firstOrNull { it.name == "payload.bin" }
                val d2 = e2?.let { MountManager.withFs { fs -> fs.readFile(it.firstCluster, it.size, 0, it.size.toInt()) } }
                MountManager.lock(context)
                (broken && d2 != null && d2.contentEquals(payload)) to ""
            })

            // 4. 再次破坏主头 → 外部备份文件救砖
            cases.add(runCase("毁主头后外部备份文件救砖") {
                corruptPrimaryHeader(context, uri)
                val pRestore = newTestPassword
                try {
                    VolumeHeaderTool.restoreFromFile(
                        context.contentResolver, uri, headerBak, pRestore, 0, PRF_SHA256, emptyList(), rescue2
                    ).getOrThrow()
                } finally { pRestore.fill(0) }
                val pCheck = newTestPassword
                try { MountManager.unlock(context, uri, name, pCheck, 0, PRF_SHA256, writable = false) }
                finally { pCheck.fill(0) }
                val e2 = MountManager.withFs { it.listRoot() }?.firstOrNull { it.name == "payload.bin" }
                val d2 = e2?.let { MountManager.withFs { fs -> fs.readFile(it.firstCluster, it.size, 0, it.size.toInt()) } }
                MountManager.lock(context)
                (d2 != null && d2.contentEquals(payload)) to ""
            })
        } finally {
            store.deleteFile("safety_rescue_1.bin")
            store.deleteFile("safety_rescue_2.bin")
            store.deleteFile("safety_header_bak.bin")
        }
        return Report(name, cases)
    }

    /** 专项 2：在线扩卷 10MB → 12MB，验证精确总长、新主备头与既有数据完好。 */
    private fun suiteExpandVolume(context: Context, store: ContainerStore): Report {
        val name = "safety_expand.hc"
        val cases = ArrayList<Case>()
        val uri = store.createFile(name) ?: return Report(name, listOf(Case("创建文件", false, "createFile 失败")))
        val rescue = store.createFile("safety_expand_rescue.bin")
            ?: return Report(name, listOf(Case("创建救援文件", false, "createFile 失败")))
        val payload = ByteArray(64 * 1024) { ((it * 29 + 11) and 0xFF).toByte() }
        val newDataSize = 12L * 1024 * 1024
        try {
            cases.add(runCase("扩卷 10MB→12MB 及数据完好") {
                val pw = testPassword
                try {
                    VolumeCreator.create(
                        context.contentResolver, uri, EA_AES, PRF_SHA512, 0, pw, emptyList(),
                        TEST_DATA_SIZE, fsType = 0, clusterSize = 4096,
                    ).getOrThrow()
                } finally { pw.fill(0) }

                val pwMount = testPassword
                try { MountManager.unlock(context, uri, name, pwMount, 0, PRF_SHA512, writable = true) }
                finally { pwMount.fill(0) }
                val wrote = MountManager.withWritableFs { it.writeFile(ROOT, "keep_me.bin", payload) } ?: false
                MountManager.lock(context)
                if (!wrote) return@runCase false to "扩卷前写测试文件失败"

                val pwExp = testPassword
                try {
                    VolumeExpander.expand(
                        context.contentResolver, uri, pwExp, 0, PRF_SHA512, emptyList(),
                        newDataSize, rescue,
                    ).getOrThrow()
                } finally { pwExp.fill(0) }

                val actualSize = SAFChannelOpener.openReadOnly(context.contentResolver, uri).use { it.size() }
                val expectedSize = newDataSize + 2L * HEADER_AREA
                // 验新备份头可开且 volumeSize == 12MB
                val bakHdr = readRawExact(context, uri, newDataSize + HEADER_AREA, 512)
                val pwBak = testPassword
                val bakVolSize = try {
                    NativeBridge.openVolume(bakHdr, pwBak, 0, PRF_SHA512)?.use { it.volumeSize } ?: -1L
                } finally { pwBak.fill(0) }

                val pwCheck = testPassword
                try { MountManager.unlock(context, uri, name, pwCheck, 0, PRF_SHA512, writable = false) }
                finally { pwCheck.fill(0) }
                val mountedDataSize = MountManager.currentMount()?.dataSize ?: -1L
                val e = MountManager.withFs { it.listRoot() }?.firstOrNull { it.name == "keep_me.bin" }
                val got = e?.let { MountManager.withFs { fs -> fs.readFile(it.firstCluster, it.size, 0, it.size.toInt()) } }
                MountManager.lock(context)

                val ok = actualSize == expectedSize && bakVolSize == newDataSize &&
                    mountedDataSize == newDataSize && got != null && got.contentEquals(payload)
                ok to "size=$actualSize bakVol=$bakVolSize mountVol=$mountedDataSize"
            })
        } finally {
            store.deleteFile("safety_expand_rescue.bin")
        }
        return Report(name, cases)
    }

    /** 专项 3：真实加密 8MB NTFS 容器碎片化多段分配防覆写 + 脏位清零与挂载前脏位保护。 */
    private fun suiteNtfsFragmentationAndDirty(context: Context, store: ContainerStore): Report {
        val name = "safety_ntfs_frag.hc"
        val cases = ArrayList<Case>()
        val uri = store.createFile(name) ?: return Report(name, listOf(Case("创建文件", false, "createFile 失败")))
        val ntfsSize = 8L * 1024 * 1024

        cases.add(runCase("NTFS 碎片多段分配防覆写") {
            val pw = testPassword
            try {
                VolumeCreator.create(
                    context.contentResolver, uri, EA_AES, PRF_SHA512, 0, pw, emptyList(),
                    ntfsSize, fsType = 2, clusterSize = 4096,
                ).getOrThrow()
            } finally { pw.fill(0) }

            val pwM1 = testPassword
            try { MountManager.unlock(context, uri, name, pwM1, 0, PRF_SHA512, writable = true) }
            finally { pwM1.fill(0) }

            val created = ArrayList<String>()
            var idx = 0
            while (idx < 20) {
                val fn = "fill_%02d.bin".format(idx++)
                val ok = runCatching {
                    MountManager.withWritableFs { it.writeFile(ROOT, fn, ByteArray(512 * 1024) { (idx + it).toByte() }) } ?: false
                }.getOrDefault(false)
                if (!ok) break
                created.add(fn)
            }
            if (created.size < 6) {
                MountManager.lock(context)
                return@runCase false to "填充文件数不足(${created.size})"
            }
            MountManager.withWritableFs { it.deleteFile(ROOT, created[0]) }
            MountManager.withWritableFs { it.deleteFile(ROOT, created[2]) }
            MountManager.withWritableFs { it.deleteFile(ROOT, created[4]) }

            val frag1 = ByteArray(800 * 1024) { ((it * 7 + 3) and 0xFF).toByte() }
            val frag2 = ByteArray(400 * 1024) { ((it * 11 + 9) and 0xFF).toByte() }
            val w1 = MountManager.withWritableFs { it.writeFile(ROOT, "frag1.bin", frag1) } ?: false
            val w2 = MountManager.withWritableFs { it.writeFile(ROOT, "frag2.bin", frag2) } ?: false
            MountManager.lock(context)

            // 重挂载验证：两文件字节级一致 + 多段 runs 总簇数严格等于 200 + 卷 clean（wasDirtyAtMount=false）
            val pwM2 = testPassword
            try { MountManager.unlock(context, uri, name, pwM2, 0, PRF_SHA512, writable = false) }
            finally { pwM2.fill(0) }
            val wasDirty = MountManager.withFs { it.wasDirtyAtMount() } ?: true
            val list = MountManager.withFs { it.listRoot() }?.associateBy { it.name } ?: emptyMap()
            val e1 = list["frag1.bin"]
            val e2 = list["frag2.bin"]
            val r1 = e1?.let { MountManager.withFs { fs -> fs.readFile(it.firstCluster, it.size, 0, frag1.size) } }
            val r2 = e2?.let { MountManager.withFs { fs -> fs.readFile(it.firstCluster, it.size, 0, frag2.size) } }
            val fs = MountManager.currentMount()?.fs as? NtfsFileSystem
            val runsInfo = if (fs != null && e1 != null) {
                val rec = fs.mftRecord(e1.firstCluster)
                val dAttr = rec?.let { NtfsRecordCodec.findAttr(NtfsRecordCodec.parseAttrs(it), NtfsRecordCodec.ATTR_DATA) }
                val runs = dAttr?.let { NtfsRecordCodec.decodeRuns(it.recordBuf, it.runsOffset) } ?: emptyList()
                runs.size to runs.sumOf { it.length }
            } else 0 to 0L
            MountManager.lock(context)

            val ok = w1 && w2 && !wasDirty &&
                r1 != null && r1.contentEquals(frag1) &&
                r2 != null && r2.contentEquals(frag2) &&
                runsInfo.first >= 2 && runsInfo.second == 200L
            ok to "runs=${runsInfo.first}/${runsInfo.second} clean=${!wasDirty}"
        })

        return Report(name, cases)
    }

    /** 专项 4：真实加密 exFAT 容器 2 簇连续 NoFatChain=1 目录读取与扩容补链。 */
    private fun suiteExFatMultiClusterNoFatChain(context: Context, store: ContainerStore): Report {
        val name = "safety_exfat_nofatchain.hc"
        val cases = ArrayList<Case>()
        val uri = store.createFile(name) ?: return Report(name, listOf(Case("创建文件", false, "createFile 失败")))

        cases.add(runCase("exFAT 2簇 NoFatChain 目录读与扩容") {
            val pw = testPassword
            try {
                VolumeCreator.create(
                    context.contentResolver, uri, EA_AES, PRF_SHA512, 0, pw, emptyList(),
                    TEST_DATA_SIZE, fsType = 1, clusterSize = 4096,
                ).getOrThrow()
            } finally { pw.fill(0) }

            val pw1 = testPassword
            try { MountManager.unlock(context, uri, name, pw1, 0, PRF_SHA512, writable = true) }
            finally { pw1.fill(0) }

            val sub = MountManager.withWritableFs { it.mkdir(ROOT, "win_dir") } ?: 0L
            if (sub < 2L) { MountManager.lock(context); return@runCase false to "mkdir 失败" }
            for (i in 1..45) {
                val w = MountManager.withWritableFs {
                    it.writeFile(sub, "item_%03d_longfilename.bin".format(i), "d$i".toByteArray())
                } ?: false
                if (!w) { MountManager.lock(context); return@runCase false to "写第 $i 项失败" }
            }

            // 通过真实加密 VolumeReader 把 win_dir 改造成 Windows 风格 2 簇连续 NoFatChain=1（FAT 清 0）
            val reader = MountManager.currentMount()?.reader
                ?: return@runCase false to "无 reader"
            val boot = ExFatBoot.parse(reader.read(0, 512))
            val fatB = reader.read(boot.fatByteOffset + sub * 4, 4)
            val c2 = ((fatB[0].toInt() and 0xFF).toLong()) or ((fatB[1].toInt() and 0xFF).toLong() shl 8) or
                ((fatB[2].toInt() and 0xFF).toLong() shl 16) or ((fatB[3].toInt() and 0xFF).toLong() shl 24)
            if (c2 < 2L || c2 >= 0xFFFFFFF0L) {
                MountManager.lock(context)
                return@runCase false to "子目录未扩至第2簇(c2=$c2)"
            }
            val newBase = 500L
            reader.write(boot.clusterToOffset(newBase), reader.read(boot.clusterToOffset(sub), boot.bytesPerCluster))
            reader.write(boot.clusterToOffset(newBase + 1), reader.read(boot.clusterToOffset(c2), boot.bytesPerCluster))
            val bmpOff = boot.clusterToOffset(2L)
            for (c in longArrayOf(newBase, newBase + 1)) {
                val bitIdx = (c - 2).toInt()
                val bp = bmpOff + (bitIdx ushr 3)
                val cur = reader.read(bp, 1)[0].toInt() and 0xFF
                reader.write(bp, byteArrayOf((cur or (1 shl (bitIdx and 7))).toByte()))
            }
            reader.write(boot.fatByteOffset + newBase * 4, ByteArray(8))
            val rootOff = boot.clusterToOffset(boot.rootCluster)
            val rootBuf = reader.read(rootOff, boot.bytesPerCluster)
            var i = 0
            var patched = false
            while (i + 64 <= rootBuf.size) {
                if ((rootBuf[i].toInt() and 0xFF) == 0x85 && (rootBuf[i + 32].toInt() and 0xFF) == 0xC0) {
                    val fc = ((rootBuf[i + 32 + 20].toInt() and 0xFF).toLong()) or
                        ((rootBuf[i + 32 + 21].toInt() and 0xFF).toLong() shl 8) or
                        ((rootBuf[i + 32 + 22].toInt() and 0xFF).toLong() shl 16) or
                        ((rootBuf[i + 32 + 23].toInt() and 0xFF).toLong() shl 24)
                    if (fc == sub) {
                        val count = (rootBuf[i + 1].toInt() and 0xFF) + 1
                        val set = rootBuf.copyOfRange(i, i + count * 32)
                        set[32 + 1] = 0x03.toByte()
                        val dlen = 2L * boot.bytesPerCluster
                        for (k in 0 until 8) {
                            set[32 + 8 + k] = ((dlen ushr (8 * k)) and 0xFF).toByte()
                            set[32 + 24 + k] = ((dlen ushr (8 * k)) and 0xFF).toByte()
                        }
                        for (k in 0 until 4) set[32 + 20 + k] = ((newBase ushr (8 * k)) and 0xFF).toByte()
                        var sum = 0
                        for (idx in set.indices) {
                            if (idx == 2 || idx == 3) continue
                            sum = (((sum and 1) shl 15) or ((sum and 0xFFFF) ushr 1)) + (set[idx].toInt() and 0xFF)
                            sum = sum and 0xFFFF
                        }
                        set[2] = (sum and 0xFF).toByte(); set[3] = ((sum shr 8) and 0xFF).toByte()
                        reader.write(rootOff + i, set)
                        patched = true
                        break
                    }
                }
                i += 32
            }
            reader.flush()
            MountManager.lock(context)
            if (!patched) return@runCase false to "改造 NoFatChain 失败"

            // 重新挂载验证 45 项全可读 → 再追加 50 项触发 expandDir → 再重挂载验 95 项全在
            val pw2 = testPassword
            try { MountManager.unlock(context, uri, name, pw2, 0, PRF_SHA512, writable = true) }
            finally { pw2.fill(0) }
            val sub2 = MountManager.withFs { it.listRoot() }?.firstOrNull { it.name == "win_dir" }?.firstCluster ?: 0L
            val seen45 = MountManager.withFs { it.listDir(sub2) }?.size ?: 0
            for (k in 46..95) {
                val w = MountManager.withWritableFs {
                    it.writeFile(sub2, "item_%03d_longfilename.bin".format(k), "d$k".toByteArray())
                } ?: false
                if (!w) { MountManager.lock(context); return@runCase false to "扩容写第 $k 项失败" }
            }
            MountManager.lock(context)

            val pw3 = testPassword
            try { MountManager.unlock(context, uri, name, pw3, 0, PRF_SHA512, writable = false) }
            finally { pw3.fill(0) }
            val sub3 = MountManager.withFs { it.listRoot() }?.firstOrNull { it.name == "win_dir" }?.firstCluster ?: 0L
            val after = MountManager.withFs { it.listDir(sub3) } ?: emptyList()
            val s45 = after.firstOrNull { it.name == "item_045_longfilename.bin" }
            val r45 = s45?.let { MountManager.withFs { fs -> fs.readFile(it.firstCluster, it.size, 0, it.size.toInt()) } }
            MountManager.lock(context)

            val ok = seen45 == 45 && after.size == 95 && r45 != null && r45.contentEquals("d45".toByteArray())
            ok to "before=$seen45 after=${after.size}"
        })

        return Report(name, cases)
    }

    /** 专项 5：运行时 JNI 口令不污染、随机填充 JNI 符号、SAF PFD+GC 压力、导出上锁清缓存。 */
    private fun suiteRuntimeSecurity(context: Context, store: ContainerStore): Report {
        val cases = ArrayList<Case>()

        cases.add(runCase("JNI口令数组不被原地清零") {
            val orig = "jni-pin-safety-check-123".toByteArray(Charsets.UTF_8)
            val copy = orig.copyOf()
            // 故意传全 0 卷头使 nativeOpenVolume 失败，校验 Java 侧密码数组原封不动
            val vol = NativeBridge.openVolume(ByteArray(512), copy, 0, PRF_SHA512)
            vol?.close()
            val intact = copy.contentEquals(orig)
            copy.fill(0)
            intact to if (intact) "未污染" else "JNI 原地篡改了密码数组!"
        })

        cases.add(runCase("JNI随机填充接口连通") {
            val ok = NativeBridge.selfTestRandomFill()
            ok to ""
        })

        val stressName = "safety_pfd_gc.hc"
        val stressUri = store.createFile(stressName)
        cases.add(runCase("SAF PFD+GC 压力与导出清缓存") {
            if (stressUri == null) return@runCase false to "无法创建临时容器"
            val pw = testPassword
            try {
                VolumeCreator.create(
                    context.contentResolver, stressUri, EA_AES, PRF_SHA512, 0, pw, emptyList(),
                    2L * 1024 * 1024, fsType = 0, clusterSize = 4096,
                ).getOrThrow()
            } finally { pw.fill(0) }

            // 连续 5 轮：可写解锁 → 写入 → 强制 GC/Finalization → 再写入校验 → 上锁（验 PFD 不被提前关/不漏 fd）
            for (round in 1..5) {
                val p = testPassword
                try { MountManager.unlock(context, stressUri, stressName, p, 0, PRF_SHA512, writable = true) }
                finally { p.fill(0) }
                val aOk = MountManager.withWritableFs { it.writeFile(ROOT, "gc_${round}_a.txt", "before-gc-$round".toByteArray()) } ?: false
                System.gc()
                System.runFinalization()
                val bOk = MountManager.withWritableFs { it.writeFile(ROOT, "gc_${round}_b.txt", "after-gc-$round".toByteArray()) } ?: false
                if (!aOk || !bOk) {
                    MountManager.lock(context)
                    return@runCase false to "第 $round 轮 GC 后写失败(a=$aOk b=$bOk)"
                }
                MountManager.lock(context)
            }

            // 验导出到 cache + 锁卷自动清缓存
            val pExp = testPassword
            try { MountManager.unlock(context, stressUri, stressName, pExp, 0, PRF_SHA512, writable = false) }
            finally { pExp.fill(0) }
            val entry = MountManager.withFs { it.listRoot() }?.firstOrNull { it.name == "gc_5_b.txt" }
                ?: run { MountManager.lock(context); return@runCase false to "找不到 gc_5_b.txt" }
            val exported = FileExport.exportToCache(context, entry.name, entry.firstCluster, entry.size)
            val expOk = exported != null && exported.exists() &&
                exported.readBytes().contentEquals("after-gc-5".toByteArray())
            MountManager.lock(context)
            val wipedAfterLock = exported == null || !exported.exists()
            (expOk && wipedAfterLock) to "5轮GC通过 exp=$expOk wiped=$wipedAfterLock"
        })
        store.deleteFile(stressName)

        return Report("runtime_safety", cases)
    }

    // ==================== 内部工具 ====================

    private fun runCase(name: String, body: () -> Pair<Boolean, String>): Case {
        val (ok, detail) = runCatching { body() }.getOrElse { false to (it.message ?: it.toString()) }
        return Case(name, ok, if (ok) detail else detail.ifEmpty { "失败" })
    }

    private fun readRawExact(context: Context, uri: Uri, offset: Long, len: Int): ByteArray {
        SAFChannelOpener.openReadOnly(context.contentResolver, uri).use { ch ->
            val buf = ByteArray(len)
            val bb = ByteBuffer.wrap(buf)
            var pos = offset
            while (bb.hasRemaining()) {
                val n = ch.read(bb, pos)
                if (n <= 0) throw java.io.EOFException("短读 offset=$pos remaining=${bb.remaining()}")
                pos += n
            }
            return buf
        }
    }

    private fun corruptPrimaryHeader(context: Context, uri: Uri) {
        SAFChannelOpener.openReadWrite(context.contentResolver, uri).use { ch ->
            val zeros = ByteBuffer.wrap(ByteArray(512))
            var pos = 0L
            while (zeros.hasRemaining()) {
                val n = ch.write(zeros, pos)
                if (n <= 0) throw java.io.IOException("写坏主头失败")
                pos += n
            }
            ch.force(true)
        }
    }
}
