package com.henglie.sealchest

import com.henglie.sealchest.core.SystemMounter
import com.henglie.sealchest.create.CreateParams
import com.henglie.sealchest.fs.ExFatFileSystem
import com.henglie.sealchest.fs.ExFatFormatter
import com.henglie.sealchest.fs.FatFileSystem
import com.henglie.sealchest.fs.FatFormatter
import com.henglie.sealchest.fs.NtfsBoot
import com.henglie.sealchest.fs.NtfsFileSystem
import com.henglie.sealchest.fs.NtfsFormatter
import com.henglie.sealchest.fs.NtfsRecordCodec
import com.henglie.sealchest.fs.VolumeReader
import java.io.File
import java.io.IOException
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.channels.FileLock
import java.nio.channels.ReadableByteChannel
import java.nio.channels.WritableByteChannel
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 文件数据安全与防容器损坏核心回归测试集（纯 JVM，覆盖 FAT / exFAT / NTFS / VolumeReader / 安全辅助）。
 */
class DataSafetyRegressionTest {

    private class MemReader(val image: ByteArray) : VolumeReader(null, null) {
        override val dataSize: Long get() = image.size.toLong()
        override fun read(logicalOffset: Long, length: Int): ByteArray {
            val out = ByteArray(length)
            read(logicalOffset, out, 0, length)
            return out
        }
        override fun read(logicalOffset: Long, dst: ByteArray, dstOff: Int, length: Int): Int {
            for (i in 0 until length) {
                val p = logicalOffset + i
                dst[dstOff + i] = if (p in 0 until image.size.toLong()) image[p.toInt()] else 0
            }
            return length
        }
        override fun write(logicalOffset: Long, src: ByteArray, srcOff: Int, length: Int) {
            for (i in 0 until length) {
                val p = logicalOffset + i
                if (p in 0 until image.size.toLong()) image[p.toInt()] = src[srcOff + i]
            }
        }
        override fun write(logicalOffset: Long, src: ByteArray) = write(logicalOffset, src, 0, src.size)
        override fun flush() {}
    }

    private class IdentityChannelReader(ch: FileChannel, private val size: Long) : VolumeReader(ch, null) {
        override val dataSize: Long get() = size
        override fun decryptUnitData(unitNo: Long, buf: ByteArray) {}
        override fun encryptUnitData(unitNo: Long, buf: ByteArray) {}
    }

    private fun buildFat32(sizeBytes: Long = 40L * 1024 * 1024): Pair<MemReader, FatFileSystem> {
        val image = ByteArray(sizeBytes.toInt())
        val img = FatFormatter.buildEmptyFat(sizeBytes)
        for ((off, bytes) in img.sectors) System.arraycopy(bytes, 0, image, off.toInt(), bytes.size)
        val r = MemReader(image)
        return r to FatFileSystem.mount(r)
    }

    private fun buildExFat(sizeBytes: Long = 10L * 1024 * 1024): Pair<MemReader, ExFatFileSystem> {
        val image = ByteArray(sizeBytes.toInt())
        val img = ExFatFormatter.buildEmpty(sizeBytes)
        for ((off, bytes) in img.sectors) System.arraycopy(bytes, 0, image, off.toInt(), bytes.size)
        val r = MemReader(image)
        return r to ExFatFileSystem.mount(r)
    }

    private fun buildNtfs(sizeBytes: Long = 10L * 1024 * 1024, clusterSize: Int = 4096): Pair<MemReader, NtfsFileSystem> {
        val image = ByteArray(sizeBytes.toInt())
        val img = NtfsFormatter.buildEmpty(sizeBytes, clusterSize)
        for ((off, bytes) in img.sectors) System.arraycopy(bytes, 0, image, off.toInt(), bytes.size)
        val r = MemReader(image)
        return r to NtfsFileSystem.mount(r)
    }

    // ==================== FAT 安全回归 ====================

    @Test
    fun fatChineseAndSpecialFilenamesNeverCorruptDirectoryOrTruncate() {
        val (_, fs) = buildFat32()
        // '一'(U+4E00) 低字节=0x00（曾误作目录结束符），'以'(U+4EE5) 低字节=0xE5（曾误作已删除标记）
        val samples = linkedMapOf(
            "一.txt" to "first-zero-low-byte".toByteArray(),
            "以.txt" to "second-e5-low-byte".toByteArray(),
            "测试.TXT" to "short-chinese-upper-ext".toByteArray(),
            "照片" to "two-cjk-chars-no-ext".toByteArray(),
            "a b[1]+c.txt" to "illegal-83-chars".toByteArray(),
            "after.txt" to "must-remain-visible".toByteArray(),
        )
        for ((name, content) in samples) {
            assertTrue("writeFile($name) 应成功", fs.writeFile(0, name, content))
        }
        val listed = fs.listRoot()
        val byName = listed.associateBy { it.name }
        assertEquals("全部 6 个文件都必须完整列出", samples.keys, byName.keys)
        for ((name, expected) in samples) {
            val e = byName.getValue(name)
            val actual = fs.readFile(e.firstCluster, e.size, 0, expected.size)
            assertArrayEquals("文件 $name 读回内容须一致", expected, actual)
        }
    }

    @Test
    fun fatCaseInsensitiveDuplicateAndCycleMoveRejected() {
        val (_, fs) = buildFat32()
        assertTrue(fs.writeFile(0, "Report.txt", "v1".toByteArray()))
        assertFalse("大小写不同同名文件应拒绝", fs.writeFile(0, "REPORT.TXT", "v2".toByteArray()))
        assertTrue("仅改大小写重命名应允许", fs.rename(0, "Report.txt", "REPORT.TXT"))
        assertEquals(listOf("REPORT.TXT"), fs.listRoot().map { it.name })

        // 目录环检测：不允许把父目录移动到自身或子目录中
        val dirA = fs.mkdir(0, "dirA")
        assertTrue(dirA >= 2)
        val dirB = fs.mkdir(dirA, "dirB")
        assertTrue(dirB >= 2)
        assertFalse("不得移动目录到自身", fs.move(0, "dirA", dirA))
        assertFalse("不得移动目录到后代子目录", fs.move(0, "dirA", dirB))

        // 覆写跨簇数变更 + 非法文件名拒绝
        assertFalse(fs.writeFile(0, "bad/name.txt", byteArrayOf(1)))
        assertFalse(fs.writeFile(0, "..", byteArrayOf(1)))
        val big = ByteArray(100_000) { (it * 13).toByte() }
        assertTrue(fs.overwriteFile(0, "REPORT.TXT", big))
        val updated = fs.listRoot().first { it.name == "REPORT.TXT" }
        assertArrayEquals(big, fs.readFile(updated.firstCluster, updated.size, 0, big.size))
    }

    @Test
    fun fatLargeDirectoryClusterExpansionKeepsAllLfnEntriesVisible() {
        // 同时覆盖 FAT32（40MB 默认簇）与 FAT16（4MB 小簇，类似隐藏卷），写入 45 个 31 字符 LFN 文件跨多个目录簇，
        // 验证跨簇扩展后不会在旧簇尾部残留 0x00 目录终止符导致第 32+/第 16+ 文件失踪，且递归 rmdir 可完整回收。
        for (volSize in longArrayOf(40L * 1024 * 1024, 4L * 1024 * 1024)) {
            val (_, fs) = buildFat32(volSize)
            val sub = fs.mkdir(0, "big_lfn_dir")
            assertTrue("mkdir($volSize) 应成功", sub >= 2)
            val total = 45
            for (i in 0 until total) {
                val name = "long_entry_%03d_verification.dat".format(i)
                val payload = "fat-expand-$volSize-$i".toByteArray()
                assertTrue("writeFile($name) @ $volSize 应成功", fs.writeFile(sub, name, payload))
            }
            val listed = fs.listDir(sub)
            assertEquals("volSize=$volSize 扩簇后全部 $total 个长名文件必须完整可见", total, listed.size)
            val byName = listed.associateBy { it.name }
            for (i in 0 until total) {
                val name = "long_entry_%03d_verification.dat".format(i)
                val entry = byName[name] ?: error("缺少条目 $name @ volSize=$volSize")
                val expected = "fat-expand-$volSize-$i".toByteArray()
                val actual = fs.readFile(entry.firstCluster, entry.size, 0, expected.size)
                assertArrayEquals("条目 $name 内容须逐字节一致", expected, actual)
            }
            // 删除跨簇边界上的文件后，再写入一条超长名（200 字符，17 槽），所有现存条目仍须完整可见
            assertTrue(fs.deleteFile(sub, "long_entry_031_verification.dat"))
            val veryLong = "x".repeat(196) + ".bin"
            val veryLongData = "long-name-cross-cluster".toByteArray()
            assertTrue("200 字符 LFN 写入应成功", fs.writeFile(sub, veryLong, veryLongData))
            val afterLong = fs.listDir(sub)
            assertEquals(total, afterLong.size)
            val vlEntry = afterLong.first { it.name == veryLong }
            assertArrayEquals(veryLongData, fs.readFile(vlEntry.firstCluster, vlEntry.size, 0, veryLongData.size))

            assertTrue("大目录递归 rmdir 应成功", fs.rmdir(0, "big_lfn_dir", recursive = true))
            assertTrue("删除后根目录不应残留 big_lfn_dir", fs.listRoot().none { it.name == "big_lfn_dir" })
            assertTrue("删除后可立即复用同名目录", fs.mkdir(0, "big_lfn_dir") >= 2)
        }
    }

    // ==================== exFAT 安全回归 ====================

    @Test
    fun exFatMultiClusterNoFatChainDirectoryReadsAndExpandsWithoutOrphaning() {
        val (reader, fs) = buildExFat()
        val sub = fs.mkdir(0, "win_dir")
        assertTrue(sub >= 2)

        // 先往子目录塞足够多文件使其扩成 2 簇
        for (i in 1..45) {
            assertTrue(fs.writeFile(sub, "item_%03d_longfilename.bin".format(i), "d$i".toByteArray()))
        }
        val beforeNames = fs.listDir(sub).map { it.name }.toSet()
        assertEquals(45, beforeNames.size)

        // 手工构造 Windows 风格多簇连续目录（NoFatChain=1 且 FAT 表内对应项全清 0）：
        // 确认两簇紧邻（连续），若不相邻则搬移第 2 簇紧跟 sub+1，再把根目录 0xC0 置 NoFatChain=1 并清 FAT[sub]/FAT[sub+1]。
        val boot = com.henglie.sealchest.fs.ExFatBoot.parse(reader.read(0, 512))
        val fatEntrySub = reader.read(boot.fatByteOffset + sub * 4, 4)
        val c2 = ((fatEntrySub[0].toInt() and 0xFF).toLong()) or
            ((fatEntrySub[1].toInt() and 0xFF).toLong() shl 8) or
            ((fatEntrySub[2].toInt() and 0xFF).toLong() shl 16) or
            ((fatEntrySub[3].toInt() and 0xFF).toLong() shl 24)
        assertTrue("子目录应已扩至第 2 簇", c2 >= 2 && c2 < 0xFFFFFFF0L)
        // 把第 2 簇搬到紧邻 sub+1（空卷中 sub 后面空簇可搬；若已在 sub+1 直接原地）
        val contiguousC2 = sub + 1
        if (c2 != contiguousC2) {
            // 找一个空闲连续双簇对太繁琐，改为直接把 c2 簇内容写到 contiguousC2 仅当它未占用；
            // 更简单：先给根目录找 win_dir 项，把 win_dir 的第 1、2 簇放到末尾全新连续 2 簇，更新 FirstCluster + NoFatChain=1！
            val newBase = 500L
            val b1 = reader.read(boot.clusterToOffset(sub), boot.bytesPerCluster)
            val b2 = reader.read(boot.clusterToOffset(c2), boot.bytesPerCluster)
            reader.write(boot.clusterToOffset(newBase), b1)
            reader.write(boot.clusterToOffset(newBase + 1), b2)
            // 同步标记簇 500/501 在分配位图（簇 2）中已占，防止后续 allocCluster 复用到它们
            val bmpOff = boot.clusterToOffset(2L)
            for (c in longArrayOf(newBase, newBase + 1)) {
                val bitIdx = (c - 2).toInt()
                val bytePos = bmpOff + (bitIdx ushr 3)
                val cur = reader.read(bytePos, 1)[0].toInt() and 0xFF
                reader.write(bytePos, byteArrayOf((cur or (1 shl (bitIdx and 7))).toByte()))
            }
            // 清零 FAT[newBase] 与 FAT[newBase+1]（模拟 Windows NoFatChain=1 不写 FAT 链）
            reader.write(boot.fatByteOffset + newBase * 4, ByteArray(8))
            // 更新根目录里 win_dir 的 0xC0：FirstCluster=newBase, DataLength=2*cluster, Flags=0x03(AllocPossible|NoFatChain)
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
                        set[32 + 1] = 0x03.toByte() // AllocationPossible | NoFatChain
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
            assertTrue("应成功把 win_dir 改造成 2 簇 NoFatChain=1 目录", patched)
        } else {
            reader.write(boot.fatByteOffset + sub * 4, ByteArray(8))
        }

        // 用全新挂载的 fs2（无内存 chainHint）直接测试 listDir 与继续 expandDir 扩容
        val fs2 = ExFatFileSystem.mount(reader)
        val subEntry = fs2.listRoot().first { it.name == "win_dir" }
        assertEquals("应完整读取 2 簇 NoFatChain=1 目录中的全部 45 个文件", beforeNames, fs2.listDir(subEntry.firstCluster).map { it.name }.toSet())

        // 继续写入 50 个文件强制触发 expandDir（NoFatChain=1 → FAT 链迁移）：第 2 簇绝不能被孤立！
        for (i in 46..95) {
            assertTrue(fs2.writeFile(subEntry.firstCluster, "item_%03d_longfilename.bin".format(i), "d$i".toByteArray()))
        }
        val fs3 = ExFatFileSystem.mount(reader)
        val subEntry3 = fs3.listRoot().first { it.name == "win_dir" }
        val after = fs3.listDir(subEntry3.firstCluster)
        assertEquals("扩容重挂载后 95 个文件必须一个不少", 95, after.size)
        val sample1 = after.first { it.name == "item_001_longfilename.bin" }
        val sample45 = after.first { it.name == "item_045_longfilename.bin" }
        val sample95 = after.first { it.name == "item_095_longfilename.bin" }
        assertArrayEquals("d1".toByteArray(), fs3.readFile(sample1.firstCluster, sample1.size, 0, 2))
        assertArrayEquals("d45".toByteArray(), fs3.readFile(sample45.firstCluster, sample45.size, 0, 3))
        assertArrayEquals("d95".toByteArray(), fs3.readFile(sample95.firstCluster, sample95.size, 0, 3))
    }

    @Test
    fun exFatGuardsDeleteDirCycleMoveEmptyAllocBitAndCaseDuplicate() {
        val (reader, fs) = buildExFat()
        val d1 = fs.mkdir(0, "Alpha")
        assertTrue(d1 >= 2)
        val d2 = fs.mkdir(d1, "Beta")
        assertTrue(d2 >= 2)
        assertFalse("deleteFile 不得删除目录", fs.deleteFile(0, "Alpha"))
        assertFalse("move 不得移入自身", fs.move(0, "Alpha", d1))
        assertFalse("move 不得移入后代子目录", fs.move(0, "Alpha", d2))

        // 大小写不敏感查重 & 空文件 AllocationPossible 位
        assertTrue(fs.writeFile(0, "empty.txt", ByteArray(0)))
        assertFalse(fs.writeFile(0, "EMPTY.TXT", byteArrayOf(1)))
        assertTrue(fs.rename(0, "empty.txt", "EMPTY.TXT"))

        // 覆写改变文件大小（原地更新目录项组不丢文件）
        val payload = ByteArray(16_384) { (it xor 0x5A).toByte() }
        assertTrue(fs.overwriteFile(0, "EMPTY.TXT", payload))
        val entry = fs.listRoot().first { it.name == "EMPTY.TXT" }
        assertArrayEquals(payload, fs.readFile(entry.firstCluster, entry.size, 0, payload.size))

        // 验证空文件的 0xC0 流扩展 flags bit0 (AllocationPossible) 恒置 1
        assertTrue(fs.writeFile(0, "zero.dat", ByteArray(0)))
        val boot = com.henglie.sealchest.fs.ExFatBoot.parse(reader.read(0, 512))
        val rootBuf = reader.read(boot.clusterToOffset(boot.rootCluster), boot.bytesPerCluster)
        var foundZeroStreamFlags = -1
        var off = 0
        while (off + 96 <= rootBuf.size) {
            if ((rootBuf[off].toInt() and 0xFF) == 0x85 && (rootBuf[off + 32].toInt() and 0xFF) == 0xC0) {
                val firstC = ((rootBuf[off + 32 + 20].toInt() and 0xFF).toLong()) or
                    ((rootBuf[off + 32 + 21].toInt() and 0xFF).toLong() shl 8) or
                    ((rootBuf[off + 32 + 22].toInt() and 0xFF).toLong() shl 16) or
                    ((rootBuf[off + 32 + 23].toInt() and 0xFF).toLong() shl 24)
                val len = ((rootBuf[off + 32 + 24].toInt() and 0xFF).toLong())
                if (firstC == 0L && len == 0L) {
                    foundZeroStreamFlags = rootBuf[off + 32 + 1].toInt() and 0xFF
                }
            }
            off += 32
        }
        assertTrue("空文件 0xC0 AllocationPossible(0x01) 必须置 1", foundZeroStreamFlags >= 0 && (foundZeroStreamFlags and 0x01) != 0)
    }

    // ==================== NTFS 安全回归 ====================

    @Test
    fun ntfsFragmentedMultiClusterAllocMarksBitmapAndNeverOverwrites() {
        // 使用 8MB 卷 + 4KB 簇，故意把空闲区打碎成不连续的小洞，逼出 allocMultipleClusters 路径
        val (_, fs) = buildNtfs(sizeBytes = 8L * 1024 * 1024, clusterSize = 4096)
        val chunk = ByteArray(512 * 1024) { 0x11 } // 128 簇/文件
        val created = ArrayList<String>()
        var idx = 0
        while (true) {
            val name = "fill_%02d.bin".format(idx++)
            val ok = try {
                fs.writeFile(0, name, ByteArray(chunk.size) { (idx + it).toByte() })
            } catch (_: com.henglie.sealchest.fs.VolumeFullException) {
                false
            }
            if (!ok) break
            created.add(name)
        }
        assertTrue("至少应写入 6 个填充文件才能制造碎片，实际=${created.size}", created.size >= 6)

        // 隔一个删一个（只留 128 簇不连续空洞，最大连续空洞 = 128 簇）
        assertTrue(fs.deleteFile(0, created[0]))
        assertTrue(fs.deleteFile(0, created[2]))
        assertTrue(fs.deleteFile(0, created[4]))

        // 写入 800KB（200 簇 > 单洞 128 簇）→ 必然走碎片化 allocMultipleClusters！
        val frag1 = ByteArray(800 * 1024) { ((it * 7 + 3) and 0xFF).toByte() }
        assertTrue("碎片化写入 frag1 应成功", fs.writeFile(0, "frag1.bin", frag1))

        // 紧接着再写入 400KB（100 簇）→ 若 frag1 未标 $Bitmap，frag2 会直接覆盖 frag1 的簇！
        val frag2 = ByteArray(400 * 1024) { ((it * 11 + 9) and 0xFF).toByte() }
        assertTrue("紧随其后写入 frag2 应成功", fs.writeFile(0, "frag2.bin", frag2))

        val entries = fs.listRoot().associateBy { it.name }
        val e1 = entries.getValue("frag1.bin")
        val e2 = entries.getValue("frag2.bin")
        assertArrayEquals("frag1 不得被后续分配覆写", frag1, fs.readFile(e1.firstCluster, e1.size, 0, frag1.size))
        assertArrayEquals("frag2 必须完整可读", frag2, fs.readFile(e2.firstCluster, e2.size, 0, frag2.size))

        // 同时验证 frag1 的 DataRuns 总簇数精确等于 200（不越界吞光整盘）且分了多段
        val rec1 = fs.mftRecord(e1.firstCluster)!!
        val data1 = NtfsRecordCodec.findAttr(NtfsRecordCodec.parseAttrs(rec1), NtfsRecordCodec.ATTR_DATA)!!
        val runs1 = NtfsRecordCodec.decodeRuns(data1.recordBuf, data1.runsOffset)
        assertTrue("frag1 必须走了多段碎片分配", runs1.size >= 2)
        assertEquals(200L, runs1.sumOf { it.length })
    }

    @Test
    fun ntfsRespectsIndexBitmapAndDoesNotResurrectFreedIndxBlock() {
        val (reader, fs) = buildNtfs()
        val dirRef = fs.mkdir(0, "bigdir")
        assertTrue(dirRef >= 16)
        // 写入 45 个长名文件强制溢出成 2 层 B+ 树（多个 INDX 块）
        for (i in 1..45) {
            assertTrue(fs.writeFile(dirRef, "long_entry_name_%03d_abcdef.dat".format(i), "x$i".toByteArray()))
        }
        val recBefore = fs.mftRecord(dirRef)!!
        val attrsBefore = NtfsRecordCodec.parseAttrs(recBefore)
        val bmpAttr = NtfsRecordCodec.findAttr(attrsBefore, NtfsRecordCodec.ATTR_BITMAP, "\$I30")
        assertTrue("大目录必须存在 \$BITMAP(\$I30)", bmpAttr != null && !bmpAttr.nonResident)

        // 模拟 Windows 释放第 0 个 INDX 块：把 $BITMAP bit0 清 0，但不擦除磁盘上的 "INDX" 字节
        val clearedRec = recBefore.copyOf()
        val bmpOff = bmpAttr!!.residentValueOffset
        clearedRec[bmpOff] = (clearedRec[bmpOff].toInt() and 0xFE).toByte()
        // 写回 MFT 记录
        val codec = NtfsRecordCodec(fs.bootRef())
        val stamped = clearedRec.copyOf()
        codec.stampUsa(stamped)
        val mft0 = NtfsRecordCodec.parseAttrs(fs.mftRecord(0L)!!)
        val mftRuns = NtfsRecordCodec.decodeRuns(
            NtfsRecordCodec.findAttr(mft0, NtfsRecordCodec.ATTR_DATA)!!.recordBuf,
            NtfsRecordCodec.findAttr(mft0, NtfsRecordCodec.ATTR_DATA)!!.runsOffset,
        )
        val mftOff = mftRuns[0].lcn * fs.clusterSize + dirRef * fs.recordSize
        reader.write(mftOff, stamped, 0, stamped.size)

        val visibleAfterClear = fs.listDir(dirRef).map { it.name }.toSet()
        assertTrue("释放 bit0 后可见条目数必须明显少于 45", visibleAfterClear.size < 45)

        // 写入一个新文件触发 B+ 树重建：已释放 INDX 块里的旧项绝对不能“复活”
        assertTrue(fs.writeFile(dirRef, "zzz_new.txt", "ok".toByteArray()))
        val afterRebuild = fs.listDir(dirRef).map { it.name }.toSet()
        assertEquals(visibleAfterClear + "zzz_new.txt", afterRebuild)
    }

    @Test
    fun ntfsRecursiveRmdirOnNonResidentDirPreservesIntegrityAndSequenceNumbers() {
        val (_, fs) = buildNtfs()
        val bigDir = fs.mkdir(0, "rmdir_big")
        assertTrue(bigDir >= 16)
        for (i in 1..40) {
            assertTrue(fs.writeFile(bigDir, "child_file_name_%03d_xyz.txt".format(i), "hello$i".toByteArray()))
        }
        assertFalse("deleteFile 不得删除目录", fs.deleteFile(0, "rmdir_big"))
        assertTrue("递归删除带 \$INDEX_ALLOCATION 的大目录应成功", fs.rmdir(0, "rmdir_big", recursive = true))
        assertTrue(fs.listRoot().none { it.name == "rmdir_big" })

        // 复用已删 MFT 记录号时，序列号必须递增（>=2，不得重置回 1）
        assertTrue(fs.writeFile(0, "reused.txt", "after-reuse".toByteArray()))
        val reused = fs.listRoot().first { it.name == "reused.txt" }
        val rec = fs.mftRecord(reused.firstCluster)!!
        val seq = NtfsRecordCodec.u16(rec, 16)
        assertTrue("复用 MFT 槽位的序列号应 >= 2，实际=$seq", seq >= 2)

        // 非 ASCII 大小写折叠（$UpCase 排序）+ 大小写不敏感判重 + 目录环拒绝
        assertTrue(fs.writeFile(0, "éclair.txt", "e1".toByteArray()))
        assertFalse("Unicode 大小写碰撞应拒绝", fs.writeFile(0, "ÉCLAIR.TXT", "e2".toByteArray()))
        val d1 = fs.mkdir(0, "p1")
        val d2 = fs.mkdir(d1, "p2")
        assertFalse("NTFS move 不得成环", fs.move(0, "p1", d2))
    }

    @Test
    fun ntfsPreExistingDirtyFlagIsNotClearedByClearDirtyFlag() {
        val (reader, fs1) = buildNtfs()
        // 触发一次写，让 $Volume 置脏且不调 clearDirtyFlag（模拟先前异常卸载的脏卷）
        assertTrue(fs1.writeFile(0, "seed.txt", "abc".toByteArray()))
        // 重新挂载：此时卷挂载前即处于脏态
        val fs2 = NtfsFileSystem.mount(reader)
        assertTrue("挂载前已脏的卷 wasDirtyAtMount 必须为 true", fs2.wasDirtyAtMount())
        fs2.clearDirtyFlag()
        // 再重新挂载确认脏位未被误清除
        val fs3 = NtfsFileSystem.mount(reader)
        assertTrue("挂载前已脏的卷清脏后仍应保留 dirty 位给 chkdsk", fs3.wasDirtyAtMount())
    }

    @Test
    fun ntfsUsaSafetyAvoidsZeroAndChecksBounds() {
        val boot = NtfsBoot.parse(NtfsFormatter.buildEmpty(8L * 1024 * 1024, 4096).sectors.first { it.first == 0L }.second)
        val codec = NtfsRecordCodec(boot)
        // 越界 usaOff/usaCount 必须返回 false 而不崩溃
        val bad = ByteArray(1024)
        NtfsRecordCodec.putU16(bad, 4, 1020)
        NtfsRecordCodec.putU16(bad, 6, 10)
        assertFalse(codec.applyUsaFixup(bad))

        // USN 从 0xFFFE 递增不得产生非法值 0xFFFF 或 0x0000
        val good = ByteArray(1024)
        NtfsRecordCodec.putU16(good, 4, 0x30)
        NtfsRecordCodec.putU16(good, 6, 3)
        NtfsRecordCodec.putU16(good, 0x30, 0xFFFE)
        codec.stampUsa(good)
        val usn = NtfsRecordCodec.u16(good, 0x30)
        assertNotEquals(0, usn)
        assertNotEquals(0xFFFF, usn)
        assertEquals(1, usn)
    }

    // ==================== VolumeReader 与安全辅助回归 ====================

    @Test
    fun volumeReaderBoundsCheckCachePoisoningAndTruncatedEof() {
        val f = File.createTempFile("vr_safety_", ".img")
        f.deleteOnExit()
        RandomAccessFile(f, "rw").use { it.setLength(4096L) }

        var failWrites = false
        val baseCh = RandomAccessFile(f, "rw").channel
        val wrapped = object : FileChannel() {
            override fun read(dst: ByteBuffer) = baseCh.read(dst)
            override fun read(dsts: Array<out ByteBuffer>, offset: Int, length: Int) = baseCh.read(dsts, offset, length)
            override fun read(dst: ByteBuffer, position: Long) = baseCh.read(dst, position)
            override fun write(src: ByteBuffer) = if (failWrites) throw IOException("injected") else baseCh.write(src)
            override fun write(srcs: Array<out ByteBuffer>, offset: Int, length: Int) =
                if (failWrites) throw IOException("injected") else baseCh.write(srcs, offset, length)
            override fun write(src: ByteBuffer, position: Long) =
                if (failWrites) throw IOException("injected") else baseCh.write(src, position)
            override fun position() = baseCh.position()
            override fun position(newPosition: Long) = apply { baseCh.position(newPosition) }
            override fun size() = baseCh.size()
            override fun truncate(size: Long) = apply { baseCh.truncate(size) }
            override fun force(metaData: Boolean) = baseCh.force(metaData)
            override fun transferTo(position: Long, count: Long, target: WritableByteChannel) =
                baseCh.transferTo(position, count, target)
            override fun transferFrom(src: ReadableByteChannel, position: Long, count: Long) =
                baseCh.transferFrom(src, position, count)
            override fun map(mode: MapMode, position: Long, size: Long) = baseCh.map(mode, position, size)
            override fun lock(position: Long, size: Long, shared: Boolean): FileLock = baseCh.lock(position, size, shared)
            override fun tryLock(position: Long, size: Long, shared: Boolean): FileLock? = baseCh.tryLock(position, size, shared)
            override fun implCloseChannel() = baseCh.close()
        }

        wrapped.use { ch ->
            val reader = IdentityChannelReader(ch, 4096L)
            reader.write(0, "ORIG".toByteArray())
            assertArrayEquals("ORIG".toByteArray(), reader.read(0, 4))

            // 1. 越界写必须被拦截
            assertThrows(IOException::class.java) { reader.write(-1, byteArrayOf(1)) }
            assertThrows(IOException::class.java) { reader.write(4096, byteArrayOf(1)) }
            assertThrows(IOException::class.java) { reader.write(4090, ByteArray(10)) }

            // 2. 写盘失败绝不能污染缓存
            failWrites = true
            assertThrows(IOException::class.java) { reader.write(0, "POIS".toByteArray()) }
            failWrites = false
            assertArrayEquals("写失败后读回须仍是旧落盘数据 ORIG", "ORIG".toByteArray(), reader.read(0, 4))

            // 3. 容器截断 EOF 不得静默解密零字节当有效数据
            val shortReader = IdentityChannelReader(ch, 8192L)
            assertThrows(IOException::class.java) { shortReader.read(4096, 512) }
        }
    }

    @Test
    fun shellQuoteAndCreateParamsEqualsWorkCorrectly() {
        assertEquals("'simple/path'", SystemMounter.shellQuote("simple/path"))
        assertEquals("'a'\"'\"'b \$(rm -rf /)'", SystemMounter.shellQuote("a'b \$(rm -rf /)"))

        val p1 = CreateParams(1, 1, 0, 1024L * 1024, byteArrayOf(1, 2), fsType = 0, clusterSize = 0, dynamic = false, randomFill = false)
        val p2 = CreateParams(1, 1, 0, 1024L * 1024, byteArrayOf(1, 2), fsType = 0, clusterSize = 0, dynamic = false, randomFill = true)
        assertNotEquals("CreateParams.equals 必须区分 randomFill", p1, p2)
    }
}
