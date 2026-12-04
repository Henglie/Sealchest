package com.henglie.sealchest.fs

import com.henglie.sealchest.fs.NtfsRecordCodec.Attr
import com.henglie.sealchest.fs.NtfsRecordCodec.DataRun
import com.henglie.sealchest.fs.NtfsRecordCodec.Companion.ATTR_ATTRIBUTE_LIST
import com.henglie.sealchest.fs.NtfsRecordCodec.Companion.ATTR_DATA
import com.henglie.sealchest.fs.NtfsRecordCodec.Companion.ATTR_END
import com.henglie.sealchest.fs.NtfsRecordCodec.Companion.ATTR_FILE_NAME
import com.henglie.sealchest.fs.NtfsRecordCodec.Companion.ATTR_INDEX_ALLOCATION
import com.henglie.sealchest.fs.NtfsRecordCodec.Companion.ATTR_STANDARD_INFO
import com.henglie.sealchest.fs.NtfsRecordCodec.Companion.ATTR_VOLUME_NAME
import com.henglie.sealchest.fs.NtfsRecordCodec.Companion.FLAG_DIRECTORY
import com.henglie.sealchest.fs.NtfsRecordCodec.Companion.FLAG_IN_USE
import com.henglie.sealchest.fs.NtfsRecordCodec.Companion.MFT_ROOT_DIR
import com.henglie.sealchest.fs.NtfsRecordCodec.Companion.MFT_VOLUME
import com.henglie.sealchest.fs.NtfsRecordCodec.Companion.align8
import com.henglie.sealchest.fs.NtfsRecordCodec.Companion.align8Long
import com.henglie.sealchest.fs.NtfsRecordCodec.Companion.buildFileNameForIndex
import com.henglie.sealchest.fs.NtfsRecordCodec.Companion.collationCompare
import com.henglie.sealchest.fs.NtfsRecordCodec.Companion.planFileNames
import com.henglie.sealchest.fs.NtfsRecordCodec.Companion.decodeRuns
import com.henglie.sealchest.fs.NtfsRecordCodec.Companion.encodeMultiRun
import com.henglie.sealchest.fs.NtfsRecordCodec.Companion.encodeSingleRun
import com.henglie.sealchest.fs.NtfsRecordCodec.Companion.findAttr
import com.henglie.sealchest.fs.NtfsRecordCodec.Companion.msToNtfsTime
import com.henglie.sealchest.fs.NtfsRecordCodec.Companion.parseAttrs
import com.henglie.sealchest.fs.NtfsRecordCodec.Companion.putU16
import com.henglie.sealchest.fs.NtfsRecordCodec.Companion.putU32
import com.henglie.sealchest.fs.NtfsRecordCodec.Companion.putU64
import com.henglie.sealchest.fs.NtfsRecordCodec.Companion.u16
import com.henglie.sealchest.fs.NtfsRecordCodec.Companion.u32
import com.henglie.sealchest.fs.NtfsRecordCodec.Companion.u64

/**
 * NTFS 文件数据操作：文件读/写/删、目录创建/删除/重命名/移动、卷标读取。
 *
 * 从 [NtfsFileSystem] 拆出的高层操作层。无自身状态。调用 [NtfsMftManager] 分配/释放
 * MFT 记录与簇、调用 [NtfsIndex] 维护目录索引、调用 [NtfsRecordCodec] 工具方法。
 *
 * 依赖方向：RecordCodec ← MftManager ← Index ← DataOps ← FileSystem。
 */
class NtfsDataOps(
    private val mftMgr: NtfsMftManager,
    private val index: NtfsIndex,
    private val codec: NtfsRecordCodec,
    private val reader: VolumeReader,
    private val boot: NtfsBoot,
) {
    private val recordSize = boot.fileRecordSize
    private val clusterSize = boot.bytesPerCluster

    internal fun isValidName(name: String): Boolean {
        if (name.isEmpty() || name.length > 255 || name == "." || name == "..") return false
        for (c in name) {
            if (c.code < 0x20) return false
            when (c) {
                '"', '*', '/', ':', '<', '>', '?', '\\', '|' -> return false
            }
        }
        return true
    }

    internal fun nameMatches(a: String, b: String): Boolean =
        collationCompare(a, b, mftMgr.upcaseTable) == 0

    private fun findDirEntryRef(dirRef: Long, name: String): Pair<Long, String>? {
        val entries = listDirEntriesWithRef(dirRef)
        return entries.firstOrNull { it.second == name }
            ?: entries.firstOrNull { nameMatches(it.second, name) }
    }

    private fun hasAttributeList(attrs: List<Attr>): Boolean =
        attrs.any { it.type == ATTR_ATTRIBUTE_LIST }

    private fun readExistingFnTimestamps(rec: ByteArray): LongArray? {
        for (a in parseAttrs(rec)) {
            if (a.type == ATTR_FILE_NAME && a.name.isEmpty() && !a.nonResident) {
                val v = a.residentValue()
                if (v.size >= 0x28) {
                    return longArrayOf(u64(v, 0x08), u64(v, 0x10), u64(v, 0x18), u64(v, 0x20))
                }
            }
        }
        return null
    }

    // ================= 文件读 =================

    /** 读 MFT 记录 [recordNo] 的 $DATA（无名默认流）。 */
    internal fun readData(recordNo: Long, start: Long, length: Int): ByteArray {
        if (length <= 0 || start < 0L) return ByteArray(0)
        val rec = mftMgr.readMftRecord(recordNo) ?: return ByteArray(0)
        val attrs = parseAttrs(rec)
        if (hasAttributeList(attrs)) {
            throw UnsupportedOperationException("暂不支持读取含 \$ATTRIBUTE_LIST 扩展属性的 NTFS 文件")
        }
        val data = findAttr(attrs, ATTR_DATA) ?: return ByteArray(0)
        // 拒绝 NTFS 压缩(0x0001) 与 EFS 加密(0x4000) 流，避免把原始压缩/密文字节当明文返回。
        if ((data.flags and 0x0001) != 0 || (data.flags and 0x4000) != 0) {
            throw UnsupportedOperationException("暂不支持读取 NTFS 压缩或 EFS 加密文件")
        }
        if (!data.nonResident) {
            // 驻留：直接切。
            val v = data.residentValue()
            if (start >= v.size.toLong()) return ByteArray(0)
            val from = start.toInt()
            val to = minOf(from + length, v.size)
            if (to <= from) return ByteArray(0)
            return v.copyOfRange(from, to)
        }
        val runs = decodeRuns(data.recordBuf, data.runsOffset)
        val realSize = data.realSize
        if (start >= realSize) return ByteArray(0)
        val end = minOf(start + length.toLong(), realSize)
        val want = (end - start).toInt()
        if (want <= 0) return ByteArray(0)
        val initSize = data.initializedSize.coerceIn(0L, realSize)
        if (start >= initSize) {
            // 超过 initializedSize 的有效区间按 NTFS 规范必须返回零，不得暴露未初始化磁盘残留。
            return ByteArray(want)
        }
        val initEnd = minOf(end, initSize)
        val initWant = (initEnd - start).toInt()
        val loaded = mftMgr.readFromRuns(runs, start, initWant) ?: return ByteArray(0)
        if (initWant == want) return loaded
        val out = ByteArray(want)
        System.arraycopy(loaded, 0, out, 0, minOf(loaded.size, initWant))
        return out
    }

    /** 读 $DATA 真实大小（驻留取内容长，非驻留取 realSize；无 $DATA 返回 0）。 */
    internal fun readDataRealSize(attrs: List<Attr>): Long {
        val data = findAttr(attrs, ATTR_DATA) ?: return 0L
        return if (data.nonResident) data.realSize else data.residentValueLength.toLong()
    }

    /** 读 $DATA 分配大小（非驻留 = realSize 向上簇对齐；驻留 = 内容长）。 */
    internal fun readDataAllocSize(attrs: List<Attr>): Long {
        val data = findAttr(attrs, ATTR_DATA) ?: return 0L
        return if (data.nonResident) {
            val clusters = (data.realSize + clusterSize - 1) / clusterSize
            clusters * clusterSize
        } else data.residentValueLength.toLong()
    }

    // ================= 文件写 =================

    /**
     * 在目录 [dirRef] 下建名为 [name] 的文件，内容 [bytes]。成功 true。
     * 拒绝场景：名已存在 / MFT 满 / 簇不足 / 父目录索引放不下（需 B+树分裂）/ 名过长。
     */
    internal fun ntfsWriteFile(dirRef: Long, name: String, bytes: ByteArray): Boolean {
        if (!isValidName(name)) return false
        // 大小写不敏感判重（遵循 NTFS Win32 语义与 $UpCase），避免产生重复索引键。
        if (index.listDirEntries(dirRef).any { nameMatches(it.name, name) }) return false

        // 规划 1~2 个 $FILE_NAME（合法 8.3 → 单项 ns=3；非 8.3 → 长名 ns=1 + DOS 短名 ns=2）。
        val existingShortNames = index.listDosShortNamesWithRef(dirRef).map { it.first }.toSet()
        val plan = planFileNames(name, existingShortNames)

        // 分配新 MFT 记录号并保留该槽位原递增序列号（避免复用记录时重置为 1）。
        val newRef = mftMgr.allocMftRecord()
        if (newRef < 0) return false
        val newSeq = mftMgr.readRecordSequence(newRef)
        val parentSeq = mftMgr.readRecordSequence(dirRef)

        // 决定 $DATA 驻留 / 非驻留：能塞进记录剩余空间就驻留，否则分配簇。
        val totalFnAttrLen = plan.sumOf { align8(0x18 + 0x42 + it.first.length * 2) }
        val stdAttrLen = align8(0x18 + 0x48)
        val headerAndFixed = 0x38 + 8 /*USA*/ + stdAttrLen + totalFnAttrLen + 8 /*$END*/
        val residentDataMax = recordSize - headerAndFixed - 0x18 /*$DATA 头*/ - 8
        val resident = bytes.size <= residentDataMax && residentDataMax > 0

        var dataLcn = -1L
        var dataClusters = 0L
        var multiRuns: List<DataRun>? = null
        if (!resident && bytes.isNotEmpty()) {
            dataClusters = (bytes.size + clusterSize - 1).toLong() / clusterSize
            dataLcn = mftMgr.allocContiguousClusters(dataClusters)
            if (dataLcn < 0) {
                try {
                    multiRuns = mftMgr.allocMultipleClusters(dataClusters)
                } catch (t: Throwable) {
                    mftMgr.freeMftRecord(newRef)
                    throw t
                }
                dataLcn = -1L
            }
        }

        val allocSize = allocForIndex(resident, bytes.size.toLong(), dataClusters)
        val rec = if (multiRuns != null) {
            buildFileRecordMulti(newRef, newSeq, dirRef, parentSeq, plan, multiRuns, bytes.size.toLong())
        } else {
            buildFileRecord(newRef, newSeq, dirRef, parentSeq, plan, bytes, resident, dataLcn, dataClusters)
        }
        if (rec == null) {
            if (dataLcn >= 0) mftMgr.freeClusters(dataLcn, dataClusters)
            if (multiRuns != null) mftMgr.freeMultiClusters(multiRuns)
            mftMgr.freeMftRecord(newRef)
            return false
        }

        // ① 崩溃安全顺序：先写非驻留数据簇，再写 FILE 记录，最后插入父目录索引。
        //    任一步崩溃都不会出现「目录中可见但数据簇未落盘」的垃圾文件。
        if (!resident && bytes.isNotEmpty()) {
            try {
                if (multiRuns != null) writeMultiClustersData(multiRuns, bytes)
                else writeClustersData(dataLcn, bytes)
            } catch (t: Throwable) {
                if (dataLcn >= 0) mftMgr.freeClusters(dataLcn, dataClusters)
                if (multiRuns != null) mftMgr.freeMultiClusters(multiRuns)
                mftMgr.freeMftRecord(newRef)
                throw t
            }
        }

        // ② 落 FILE 记录。
        if (!mftMgr.writeMftRecord(newRef, rec)) {
            if (dataLcn >= 0) mftMgr.freeClusters(dataLcn, dataClusters)
            if (multiRuns != null) mftMgr.freeMultiClusters(multiRuns)
            mftMgr.freeMftRecord(newRef)
            return false
        }

        // ③ 插入父目录索引项（1~2 项），失败则回滚索引、清除 IN_USE 并归还资源。
        val inserted = ArrayList<String>()
        var allInserted = true
        for ((nm, ns) in plan) {
            val fnEntry = buildFileNameForIndex(newRef, dirRef, nm, bytes.size.toLong(), allocSize, false, ns, parentSeq)
            if (!index.insertIndexEntry(dirRef, fnEntry, newRef, newSeq)) {
                allInserted = false
                break
            }
            inserted.add(nm)
        }
        if (!allInserted) {
            for (nm in inserted) index.removeIndexEntry(dirRef, nm)
            val bad = rec.copyOf()
            putU16(bad, 0x16, u16(rec, 0x16) and FLAG_IN_USE.inv())
            putU16(bad, 16, mftMgr.nextSequenceNumber(u16(rec, 16)))
            mftMgr.writeMftRecord(newRef, bad)
            if (dataLcn >= 0) mftMgr.freeClusters(dataLcn, dataClusters)
            if (multiRuns != null) mftMgr.freeMultiClusters(multiRuns)
            mftMgr.freeMftRecord(newRef)
            return false
        }
        return true
    }

    private fun allocForIndex(resident: Boolean, size: Long, clusters: Long): Long =
        if (resident) align8Long(size) else clusters * clusterSize

    /**
     * 组装一条 FILE 记录（明文，含 $STD_INFO + 1~2×$FILE_NAME + $DATA + $END）。
     */
    private fun buildFileRecord(
        recordNo: Long, recordSeq: Long, parentRef: Long, parentSeq: Long,
        plan: List<Pair<String, Int>>, bytes: ByteArray,
        resident: Boolean, dataLcn: Long, dataClusters: Long,
    ): ByteArray? {
        val rec = ByteArray(recordSize)
        val sectorCount = recordSize / codec.bootSectorSize()
        val usaCount = sectorCount + 1
        val usaOff = 0x30
        rec[0] = 'F'.code.toByte(); rec[1] = 'I'.code.toByte(); rec[2] = 'L'.code.toByte(); rec[3] = 'E'.code.toByte()
        putU16(rec, 4, usaOff)
        putU16(rec, 6, usaCount)
        putU64(rec, 8, mftMgr.nextLsn())
        putU16(rec, 16, recordSeq.toInt() and 0xFFFF)
        putU16(rec, 18, plan.size)
        val firstAttrOff = align8(usaOff + usaCount * 2)
        putU16(rec, 20, firstAttrOff)
        putU16(rec, 22, FLAG_IN_USE)
        putU16(rec, 0x28, 7)
        putU16(rec, 0x2A, 0)
        putU32(rec, 0x2C, recordNo)

        var off = firstAttrOff
        off = writeStdInfo(rec, off)
        off = writeFileNameAttrs(rec, off, parentRef, parentSeq, plan, bytes.size.toLong(),
            if (resident) align8Long(bytes.size.toLong()) else dataClusters * clusterSize, isDir = false, startAttrId = 1, timestamps = null)
        if (off < 0) return null
        off = if (resident) writeResidentData(rec, off, bytes)
              else writeNonResidentData(rec, off, dataLcn, dataClusters, bytes.size.toLong())
        if (off < 0) return null
        if (off + 8 > recordSize) return null
        putU32(rec, off, ATTR_END)
        putU32(rec, 0x18, (off + 8).toLong())
        putU32(rec, 0x1C, recordSize.toLong())
        return rec
    }

    /**
     * 组装 FILE 记录（多段 $DATA）。
     */
    private fun buildFileRecordMulti(
        recordNo: Long, recordSeq: Long, parentRef: Long, parentSeq: Long,
        plan: List<Pair<String, Int>>, runs: List<DataRun>, realSize: Long,
    ): ByteArray? {
        val rec = ByteArray(recordSize)
        val sectorCount = recordSize / codec.bootSectorSize()
        val usaCount = sectorCount + 1
        val usaOff = 0x30
        rec[0] = 'F'.code.toByte(); rec[1] = 'I'.code.toByte(); rec[2] = 'L'.code.toByte(); rec[3] = 'E'.code.toByte()
        putU16(rec, 4, usaOff)
        putU16(rec, 6, usaCount)
        putU64(rec, 8, mftMgr.nextLsn())
        putU16(rec, 16, recordSeq.toInt() and 0xFFFF)
        putU16(rec, 18, plan.size)
        val firstAttrOff = align8(usaOff + usaCount * 2)
        putU16(rec, 20, firstAttrOff)
        putU16(rec, 22, FLAG_IN_USE)
        putU16(rec, 0x28, 7)
        putU16(rec, 0x2A, 0)
        putU32(rec, 0x2C, recordNo)
        var off = firstAttrOff
        off = writeStdInfo(rec, off)
        val totalClusters = runs.sumOf { it.length }
        off = writeFileNameAttrs(rec, off, parentRef, parentSeq, plan, realSize, totalClusters * clusterSize, isDir = false, startAttrId = 1, timestamps = null)
        if (off < 0) return null
        off = writeNonResidentDataMulti(rec, off, runs, realSize)
        if (off < 0) return null
        if (off + 8 > recordSize) return null
        putU32(rec, off, ATTR_END)
        putU32(rec, 0x18, (off + 8).toLong())
        putU32(rec, 0x1C, recordSize.toLong())
        return rec
    }

    /** 写 $STANDARD_INFORMATION，返回下一属性偏移。[isDir]=true 时置目录位 0x10000000。 */
    private fun writeStdInfo(rec: ByteArray, off: Int, isDir: Boolean = false): Int {
        val contentLen = 0x48
        val hdr = 0x18
        val total = align8(hdr + contentLen)
        putU32(rec, off, ATTR_STANDARD_INFO)
        putU32(rec, off + 4, total.toLong())
        rec[off + 8] = 0                       // 驻留
        putU16(rec, off + 10, 0)               // 无名
        putU32(rec, off + 0x10, contentLen.toLong())
        putU16(rec, off + 0x14, hdr)
        val now = msToNtfsTime(System.currentTimeMillis())
        putU64(rec, off + hdr + 0x00, now)     // Creation
        putU64(rec, off + hdr + 0x08, now)     // Altered
        putU64(rec, off + hdr + 0x10, now)     // MFT changed
        putU64(rec, off + hdr + 0x18, now)     // Read
        // 目录 = I30_INDEX_PRESENT(0x10000000)；文件 = ARCHIVE(0x20)。目录写 ARCHIVE 与记录头
        //   FLAG_DIRECTORY + $I30 矛盾 → chkdsk 报「文件属性不一致」并重写。与 $FILE_NAME 0x38 同步。
        putU32(rec, off + hdr + 0x20, if (isDir) NtfsFormatter.FILE_ATTR_I30_INDEX_PRESENT else 0x20L)
        // security_id（内容偏移 0x34）指向 $Secure 的共享 SD（0x100）→ 运行时新建文件也带可解析
        //   安全描述符，手动 chkdsk 不再逐个补 ACL。owner_id/quota/usn 留 0（合法）。
        putU32(rec, off + hdr + 0x34, NtfsSecure.FIRST_SECURITY_ID.toLong())
        return off + total
    }

    /**
     * 写 1~2 个 $FILE_NAME 属性（由 [plan] 决定）。返回下一属性偏移；越界返回 -1。
     * 每个属性的 attr-instance-id 从 1 递增（STD=0, FN=1, FN2=2, DATA=6）。
     */
    private fun writeFileNameAttrs(
        rec: ByteArray, off: Int, parentRef: Long, parentSeq: Long,
        plan: List<Pair<String, Int>>,
        realSize: Long, allocSize: Long, isDir: Boolean,
        startAttrId: Int, timestamps: LongArray?,
    ): Int {
        var p = off
        var attrId = startAttrId
        for ((nm, ns) in plan) {
            p = writeFileNameAttr(rec, p, parentRef, parentSeq, nm, realSize, allocSize, isDir, ns, attrId, timestamps)
            if (p < 0) return -1
            attrId++
        }
        return p
    }

    /** 写单个 $FILE_NAME 属性，返回下一属性偏移；越界返回 -1。 */
    private fun writeFileNameAttr(
        rec: ByteArray, off: Int, parentRef: Long, parentSeq: Long, name: String,
        realSize: Long, allocSize: Long, isDir: Boolean,
        ns: Int, attrId: Int, timestamps: LongArray?,
    ): Int {
        val fn = buildFileNameForIndex(0L, parentRef, name, realSize, allocSize, isDir, ns, parentSeq, timestamps)
        val contentLen = fn.size
        val hdr = 0x18
        val total = align8(hdr + contentLen)
        if (off + total > recordSize) return -1
        putU32(rec, off, ATTR_FILE_NAME)
        putU32(rec, off + 4, total.toLong())
        rec[off + 8] = 0
        rec[off + 9] = 0
        putU16(rec, off + 10, 0)
        putU16(rec, off + 12, 0)
        putU16(rec, off + 14, attrId and 0xFFFF)
        putU32(rec, off + 0x10, contentLen.toLong())
        putU16(rec, off + 0x14, hdr)
        rec[off + 0x16] = 1
        System.arraycopy(fn, 0, rec, off + hdr, contentLen)
        return off + total
    }

    /** 写驻留 $DATA。返回下一偏移；越界 -1。 */
    private fun writeResidentData(rec: ByteArray, off: Int, bytes: ByteArray): Int {
        val hdr = 0x18
        val total = align8(hdr + bytes.size)
        if (off + total > recordSize) return -1
        putU32(rec, off, ATTR_DATA)
        putU32(rec, off + 4, total.toLong())
        rec[off + 8] = 0                       // 驻留
        putU16(rec, off + 10, 0)
        putU16(rec, off + 12, 0)               // flags（0x0C，非压缩/加密/稀疏）
        putU16(rec, off + 14, 6)               // attr instance id（0x0E）
        putU32(rec, off + 0x10, bytes.size.toLong())
        putU16(rec, off + 0x14, hdr)
        System.arraycopy(bytes, 0, rec, off + hdr, bytes.size)
        return off + total
    }

    /** 写非驻留 $DATA（单 run）。返回下一偏移；越界 -1。 */
    private fun writeNonResidentData(rec: ByteArray, off: Int, lcn: Long, clusters: Long, realSize: Long): Int {
        // 单 run 编码：header(len字节数|offLcn字节数<<4) + length + lcn。
        val runBytes = encodeSingleRun(lcn, clusters)
        val hdr = 0x40 + runBytes.size
        val total = align8(hdr)
        if (off + total > recordSize) return -1
        val allocSize = clusters * clusterSize
        putU32(rec, off, ATTR_DATA)
        putU32(rec, off + 4, total.toLong())
        rec[off + 8] = 1                       // 非驻留
        putU16(rec, off + 10, 0)
        putU16(rec, off + 12, 0)               // flags（0x0C）
        putU16(rec, off + 14, 6)               // attr instance id（0x0E）
        putU64(rec, off + 0x10, 0L)            // 起始 VCN
        putU64(rec, off + 0x18, clusters - 1)  // 结束 VCN
        putU16(rec, off + 0x20, 0x40)          // runs 偏移
        putU64(rec, off + 0x28, allocSize)     // 分配大小
        putU64(rec, off + 0x30, realSize)      // 真实大小
        putU64(rec, off + 0x38, realSize)      // 初始化大小
        System.arraycopy(runBytes, 0, rec, off + 0x40, runBytes.size)
        return off + total
    }

    /** 写非驻留 $DATA（多段）。runs 为绝对 LCN 段；realSize=真实字节；总簇数=runs 之和。 */
    private fun writeNonResidentDataMulti(rec: ByteArray, off: Int, runs: List<DataRun>, realSize: Long): Int {
        val runBytes = encodeMultiRun(runs)
        val totalClusters = runs.sumOf { it.length }
        val hdr = 0x40 + runBytes.size
        val total = align8(hdr)
        if (off + total > recordSize) return -1
        val allocSize = totalClusters * clusterSize
        putU32(rec, off, ATTR_DATA)
        putU32(rec, off + 4, total.toLong())
        rec[off + 8] = 1                       // 非驻留
        putU16(rec, off + 10, 0)
        putU16(rec, off + 12, 0)               // flags（0x0C）
        putU16(rec, off + 14, 6)               // attr instance id（0x0E）
        putU64(rec, off + 0x10, 0L)            // 起始 VCN
        putU64(rec, off + 0x18, totalClusters - 1)  // 结束 VCN
        putU16(rec, off + 0x20, 0x40)          // runs 偏移
        putU64(rec, off + 0x28, allocSize)     // 分配大小
        putU64(rec, off + 0x30, realSize)      // 真实大小
        putU64(rec, off + 0x38, realSize)      // 初始化大小
        System.arraycopy(runBytes, 0, rec, off + 0x40, runBytes.size)
        return off + total
    }

    private fun writeClustersData(lcn: Long, bytes: ByteArray) {
        // 逐簇流式写入（仅尾簇不足整簇时分配单簇补零缓冲），避免整文件翻倍拷贝 OOM。
        val fullClusters = bytes.size / clusterSize
        val fullBytes = fullClusters * clusterSize
        if (fullBytes > 0) {
            reader.write(lcn * clusterSize, bytes, 0, fullBytes)
        }
        val tail = bytes.size - fullBytes
        if (tail > 0) {
            val pad = ByteArray(clusterSize)
            System.arraycopy(bytes, fullBytes, pad, 0, tail)
            reader.write((lcn + fullClusters) * clusterSize, pad, 0, clusterSize)
        }
    }

    /** 写多段簇数据：按段逐簇写，避免整段分配 OOM 与 Int 溢出，尾簇补零。 */
    private fun writeMultiClustersData(runs: List<DataRun>, bytes: ByteArray) {
        var off = 0
        for (r in runs) {
            var c = 0L
            while (c < r.length && off < bytes.size) {
                val remain = bytes.size - off
                val logical = (r.lcn + c) * clusterSize
                if (remain >= clusterSize) {
                    reader.write(logical, bytes, off, clusterSize)
                    off += clusterSize
                } else {
                    val pad = ByteArray(clusterSize)
                    System.arraycopy(bytes, off, pad, 0, remain)
                    reader.write(logical, pad, 0, clusterSize)
                    off += remain
                }
                c++
            }
            if (off >= bytes.size) break
        }
    }

    // ================= 文件删 =================

    /**
     * 删除目录 [dirRef] 下的文件 [name]。释放其数据簇 + MFT 记录 + 父目录索引项（含孪生 DOS 短名项）。
     */
    internal fun ntfsDeleteFile(dirRef: Long, name: String): Boolean {
        val (target, actualName) = findDirEntryRef(dirRef, name) ?: return false
        val rec = mftMgr.readMftRecord(target) ?: return false
        // 拒绝用 deleteFile 删除目录，防止目录子树与 $INDEX_ALLOCATION 泄漏。
        if ((u16(rec, 0x16) and FLAG_DIRECTORY) != 0) return false
        val attrs = parseAttrs(rec)
        if (hasAttributeList(attrs)) return false
        val pendingRuns = ArrayList<Pair<Long, Long>>()
        val data = findAttr(attrs, ATTR_DATA)
        if (data != null && data.nonResident) {
            val runs = decodeRuns(data.recordBuf, data.runsOffset)
            for (run in runs) if (!run.sparse) pendingRuns.add(Pair(run.lcn, run.length))
        }
        if (!index.removeIndexEntry(dirRef, actualName)) return false
        val flags = u16(rec, 0x16) and FLAG_IN_USE.inv()
        val nr = rec.copyOf()
        putU16(nr, 0x16, flags)
        putU16(nr, 16, mftMgr.nextSequenceNumber(u16(rec, 16)))
        putU64(nr, 8, mftMgr.nextLsn())
        if (!mftMgr.writeMftRecord(target, nr)) return false
        mftMgr.freeMftRecord(target)
        for (run in pendingRuns) mftMgr.freeClusters(run.first, run.second)
        return true
    }

    /** 目录条目带 MFT 记录号（删除定位用）。 */
    internal fun listDirEntriesWithRef(dirRef: Long): List<Pair<Long, String>> {
        val out = ArrayList<Pair<Long, String>>()
        for (e in index.listDirEntries(dirRef)) out.add(Pair(e.firstCluster, e.name))
        return out
    }

    // ================= 目录操作 =================

    /** UI 句柄 < 16 视为根目录（与 listDir/writeFile 同一规则）。 */
    internal fun normDir(ref: Long): Long = if (ref < 16) MFT_ROOT_DIR else ref

    /**
     * 建子目录 [name] 于 [dirRef]。成功返回新目录 MFT 记录号（>0）；失败返回 0。
     * 流程：planFileNames → allocMftRecord → buildDirRecord（含 $INDEX_ROOT 空树）
     *   → writeMftRecord → insertIndexEntry（1~2 项）。任何步骤失败回滚已分配的 MFT 记录。
     */
    internal fun ntfsMkDir(dirRef: Long, name: String): Long {
        if (!isValidName(name)) return 0L
        if (index.listDirEntries(dirRef).any { nameMatches(it.name, name) }) return 0L
        val existingShortNames = index.listDosShortNamesWithRef(dirRef).map { it.first }.toSet()
        val plan = planFileNames(name, existingShortNames)
        val newRef = mftMgr.allocMftRecord()
        if (newRef < 0) return 0L
        val newSeq = mftMgr.readRecordSequence(newRef)
        val parentSeq = mftMgr.readRecordSequence(dirRef)
        val rec = buildDirRecord(newRef, newSeq, dirRef, parentSeq, plan)
        if (rec == null) { mftMgr.freeMftRecord(newRef); return 0L }
        if (!mftMgr.writeMftRecord(newRef, rec)) { mftMgr.freeMftRecord(newRef); return 0L }
        val inserted = ArrayList<String>()
        var allInserted = true
        for ((nm, ns) in plan) {
            val fnContent = buildFileNameForIndex(0L, dirRef, nm, 0L, 0L, isDir = true, ns = ns, parentSeq = parentSeq)
            if (!index.insertIndexEntry(dirRef, fnContent, newRef, newSeq)) {
                allInserted = false
                break
            }
            inserted.add(nm)
        }
        if (!allInserted) {
            for (nm in inserted) index.removeIndexEntry(dirRef, nm)
            val bad = rec.copyOf()
            putU16(bad, 0x16, u16(rec, 0x16) and FLAG_IN_USE.inv())
            putU16(bad, 16, mftMgr.nextSequenceNumber(u16(rec, 16)))
            mftMgr.writeMftRecord(newRef, bad)
            mftMgr.freeMftRecord(newRef)
            return 0L
        }
        return newRef
    }

    private fun buildDirRecord(
        recordNo: Long, recordSeq: Long, parentRef: Long, parentSeq: Long,
        plan: List<Pair<String, Int>>,
    ): ByteArray? {
        val rec = ByteArray(recordSize)
        val sectorCount = recordSize / codec.bootSectorSize()
        val usaCount = sectorCount + 1
        val usaOff = 0x30
        rec[0] = 'F'.code.toByte(); rec[1] = 'I'.code.toByte(); rec[2] = 'L'.code.toByte(); rec[3] = 'E'.code.toByte()
        putU16(rec, 4, usaOff)
        putU16(rec, 6, usaCount)
        putU64(rec, 8, mftMgr.nextLsn())
        putU16(rec, 16, recordSeq.toInt() and 0xFFFF)
        putU16(rec, 18, plan.size)
        val firstAttrOff = align8(usaOff + usaCount * 2)
        putU16(rec, 20, firstAttrOff)
        putU16(rec, 22, FLAG_IN_USE or FLAG_DIRECTORY)
        putU16(rec, 0x28, 7)
        putU16(rec, 0x2A, 0)
        putU32(rec, 0x2C, recordNo)
        var off = firstAttrOff
        off = writeStdInfo(rec, off, isDir = true)
        off = writeFileNameAttrs(rec, off, parentRef, parentSeq, plan, 0L, 0L, isDir = true, startAttrId = 1, timestamps = null)
        if (off < 0) return null
        off = index.writeEmptyIndexRootAttr(rec, off, 3)
        if (off < 0) return null
        if (off + 8 > recordSize) return null
        putU32(rec, off, ATTR_END)
        putU32(rec, 0x18, (off + 8).toLong())
        putU32(rec, 0x1C, recordSize.toLong())
        return rec
    }

    internal fun ntfsRename(dirRef: Long, oldName: String, newName: String): Boolean {
        if (!isValidName(newName)) return false
        if (oldName == newName) return true
        val (target, actualOldName) = findDirEntryRef(dirRef, oldName) ?: return false
        val sameIgnoreCase = nameMatches(actualOldName, newName)
        if (!sameIgnoreCase && index.listDirEntries(dirRef).any { nameMatches(it.name, newName) }) return false
        val rec = mftMgr.readMftRecord(target) ?: return false
        val attrs = parseAttrs(rec)
        if (hasAttributeList(attrs)) return false
        val realSize = readDataRealSize(attrs)
        val allocSize = readDataAllocSize(attrs)
        val isDir = (u16(rec, 0x16) and FLAG_DIRECTORY) != 0
        val targetSeq = u16(rec, 16).toLong().let { if (it == 0L) 1L else it }
        val parentSeq = mftMgr.readRecordSequence(dirRef)
        val origTimestamps = readExistingFnTimestamps(rec)

        val oldPlan = readFileNamePlan(rec)
        val existingShortNames = index.listDosShortNamesWithRef(dirRef)
            .filter { it.second != target }
            .map { it.first }.toSet()
        val newPlan = planFileNames(newName, existingShortNames)

        val newRec = rewriteFileNameSection(rec, dirRef, parentSeq, newPlan, realSize, allocSize, isDir, origTimestamps)
            ?: return false
        if (!mftMgr.writeMftRecord(target, newRec)) return false

        if (!index.removeIndexEntry(dirRef, actualOldName)) {
            val rolled = rewriteFileNameSection(newRec, dirRef, parentSeq, oldPlan, realSize, allocSize, isDir, origTimestamps)
            if (rolled != null) mftMgr.writeMftRecord(target, rolled)
            return false
        }

        val inserted = ArrayList<String>()
        var allInserted = true
        for ((nm, ns) in newPlan) {
            val fnContent = buildFileNameForIndex(0L, dirRef, nm, realSize, allocSize, isDir, ns, parentSeq, origTimestamps)
            if (!index.insertIndexEntry(dirRef, fnContent, target, targetSeq)) {
                allInserted = false
                break
            }
            inserted.add(nm)
        }
        if (!allInserted) {
            for (nm in inserted) index.removeIndexEntry(dirRef, nm)
            for ((nm, ns) in oldPlan) {
                val fnContent = buildFileNameForIndex(0L, dirRef, nm, realSize, allocSize, isDir, ns, parentSeq, origTimestamps)
                index.insertIndexEntry(dirRef, fnContent, target, targetSeq)
            }
            val rolled = rewriteFileNameSection(newRec, dirRef, parentSeq, oldPlan, realSize, allocSize, isDir, origTimestamps)
            if (rolled != null) mftMgr.writeMftRecord(target, rolled)
            return false
        }
        return true
    }

    private fun rewriteFileNameSection(
        rec: ByteArray, parentRef: Long, parentSeq: Long, plan: List<Pair<String, Int>>,
        realSize: Long, allocSize: Long, isDir: Boolean, timestamps: LongArray?,
    ): ByteArray? {
        if (hasAttributeList(parseAttrs(rec))) return null
        val recUsed = u32(rec, 0x18).toInt()

        var firstFnOff = -1
        var lastFnEnd = -1
        var off = u16(rec, 0x14)
        while (off + 8 <= recUsed && off + 8 <= rec.size) {
            val type = u32(rec, off)
            if (type == ATTR_END) break
            val totalLen = u32(rec, off + 4).toInt()
            if (totalLen <= 0 || off + totalLen > recUsed) break
            if (type == ATTR_FILE_NAME) {
                if (firstFnOff < 0) firstFnOff = off
                lastFnEnd = off + totalLen
            }
            off += totalLen
        }
        if (firstFnOff < 0) return null

        val newFnTotal = plan.sumOf { align8(0x18 + 0x42 + it.first.length * 2) }
        val oldFnTotal = lastFnEnd - firstFnOff
        val delta = newFnTotal - oldFnTotal
        if (recUsed + delta > recordSize) return null

        val newRec = rec.copyOf()
        val afterOff = lastFnEnd
        val moveLen = recUsed - afterOff
        if (moveLen > 0) {
            if (delta > 0) {
                System.arraycopy(rec, afterOff, newRec, afterOff + delta,
                    moveLen.coerceAtMost(recordSize - (afterOff + delta)))
            } else if (delta < 0) {
                System.arraycopy(rec, afterOff, newRec, afterOff + delta, moveLen)
                for (k in 0 until -delta) {
                    val idx = afterOff + delta + moveLen + k
                    if (idx in 0 until recordSize) newRec[idx] = 0
                }
            }
        }
        for (i in firstFnOff until firstFnOff + newFnTotal) {
            if (i < recordSize) newRec[i] = 0
        }
        // 从记录原有 next-attr-id 分配新属性实例 ID，避免在 Windows 创建的记录上发生 ID 冲突。
        val baseAttrId = maxOf(u16(rec, 0x28), 1)
        val writeResult = writeFileNameAttrs(
            newRec, firstFnOff, parentRef, parentSeq, plan, realSize, allocSize, isDir, baseAttrId, timestamps
        )
        if (writeResult < 0) return null
        putU16(newRec, 18, plan.size)
        putU16(newRec, 0x28, (baseAttrId + plan.size) and 0xFFFF)
        putU64(newRec, 8, mftMgr.nextLsn())
        putU32(newRec, 0x18, (recUsed + delta).toLong())
        return newRec
    }

    /** 读记录中所有 $FILE_NAME 属性的 (名, namespace)，保留顺序。供 rename/move 回滚用。 */
    private fun readFileNamePlan(rec: ByteArray): List<Pair<String, Int>> {
        val attrs = parseAttrs(rec)
        val out = ArrayList<Pair<String, Int>>()
        for (a in attrs) {
            if (a.type == ATTR_FILE_NAME && a.name.isEmpty() && !a.nonResident) {
                val v = a.residentValue()
                if (v.size >= 0x42) {
                    val nameLen = v[0x40].toInt() and 0xFF
                    val ns = v[0x41].toInt() and 0xFF
                    val sb = StringBuilder(nameLen)
                    for (k in 0 until nameLen) {
                        if (0x42 + k * 2 + 1 < v.size) sb.append(u16(v, 0x42 + k * 2).toChar())
                    }
                    out.add(sb.toString() to ns)
                }
            }
        }
        return out
    }

    /**
     * 同卷内把 [srcDirRef] 下的 [name] 移到 [dstDirRef]。
     * 改 $FILE_NAME 的 parentRef + 重建 FN 区（DOS 短名可能在目标目录冲突 → 重新规划）
     *   + 父目录索引项删旧（含孪生）插新（1~2 项）。不搬数据簇。保守拒绝：目标已存在同名。
     */
    /** 检查 [candidateDescendant] 是否等于 [ancestorRef] 或位于其子树中（防目录移动成环）。 */
    private fun isSameOrDescendant(ancestorRef: Long, candidateDescendant: Long): Boolean {
        var cur = candidateDescendant
        val visited = HashSet<Long>()
        while (cur >= 0L && visited.add(cur)) {
            if (cur == ancestorRef) return true
            if (cur == MFT_ROOT_DIR) return false
            val rec = mftMgr.readMftRecord(cur) ?: break
            val fnAttr = parseAttrs(rec).firstOrNull { it.type == ATTR_FILE_NAME && it.name.isEmpty() && !it.nonResident }
                ?: break
            val v = fnAttr.residentValue()
            if (v.size < 8) break
            cur = u64(v, 0) and 0x0000FFFFFFFFFFFFL
        }
        return false
    }

    internal fun ntfsMove(srcDirRef: Long, name: String, dstDirRef: Long): Boolean {
        if (srcDirRef == dstDirRef) return true
        val (target, actualName) = findDirEntryRef(srcDirRef, name) ?: return false
        if (index.listDirEntries(dstDirRef).any { nameMatches(it.name, actualName) }) return false
        val rec = mftMgr.readMftRecord(target) ?: return false
        val attrs = parseAttrs(rec)
        if (hasAttributeList(attrs)) return false
        val realSize = readDataRealSize(attrs)
        val allocSize = readDataAllocSize(attrs)
        val isDir = (u16(rec, 0x16) and FLAG_DIRECTORY) != 0
        if (isDir && isSameOrDescendant(target, dstDirRef)) return false

        val targetSeq = u16(rec, 16).toLong().let { if (it == 0L) 1L else it }
        val srcParentSeq = mftMgr.readRecordSequence(srcDirRef)
        val dstParentSeq = mftMgr.readRecordSequence(dstDirRef)
        val origTimestamps = readExistingFnTimestamps(rec)
        val oldPlan = readFileNamePlan(rec)

        val existingShortNames = index.listDosShortNamesWithRef(dstDirRef)
            .filter { it.second != target }
            .map { it.first }.toSet()
        val newPlan = planFileNames(actualName, existingShortNames)

        val newRec = rewriteFileNameSection(rec, dstDirRef, dstParentSeq, newPlan, realSize, allocSize, isDir, origTimestamps)
            ?: return false
        if (!mftMgr.writeMftRecord(target, newRec)) return false

        if (!index.removeIndexEntry(srcDirRef, actualName)) {
            val rolled = rewriteFileNameSection(newRec, srcDirRef, srcParentSeq, oldPlan, realSize, allocSize, isDir, origTimestamps)
            if (rolled != null) mftMgr.writeMftRecord(target, rolled)
            return false
        }

        val inserted = ArrayList<String>()
        var allInserted = true
        for ((nm, ns) in newPlan) {
            val fnContent = buildFileNameForIndex(0L, dstDirRef, nm, realSize, allocSize, isDir, ns, dstParentSeq, origTimestamps)
            if (!index.insertIndexEntry(dstDirRef, fnContent, target, targetSeq)) {
                allInserted = false
                break
            }
            inserted.add(nm)
        }
        if (!allInserted) {
            for (nm in inserted) index.removeIndexEntry(dstDirRef, nm)
            for ((nm, ns) in oldPlan) {
                val fnContent = buildFileNameForIndex(0L, srcDirRef, nm, realSize, allocSize, isDir, ns, srcParentSeq, origTimestamps)
                index.insertIndexEntry(srcDirRef, fnContent, target, targetSeq)
            }
            val rolled = rewriteFileNameSection(newRec, srcDirRef, srcParentSeq, oldPlan, realSize, allocSize, isDir, origTimestamps)
            if (rolled != null) mftMgr.writeMftRecord(target, rolled)
            return false
        }
        return true
    }

    internal fun ntfsRmDir(dirRef: Long, name: String, recursive: Boolean): Boolean {
        val (target, actualName) = findDirEntryRef(dirRef, name) ?: return false
        val initialRec = mftMgr.readMftRecord(target) ?: return false
        if ((u16(initialRec, 0x16) and FLAG_DIRECTORY) == 0) return false
        if (hasAttributeList(parseAttrs(initialRec))) return false
        val children = index.listDirEntries(target)
        if (children.isNotEmpty() && !recursive) return false
        if (recursive) {
            for (c in children) {
                val ok = if (c.isDirectory) ntfsRmDir(target, c.name, true)
                         else ntfsDeleteFile(target, c.name)
                if (!ok) return false
            }
            if (index.listDirEntries(target).isNotEmpty()) return false
        }
        // 递归删除子项可能已重建/收缩并释放目标目录旧的 $INDEX_ALLOCATION 簇，
        // 必须重读最新 MFT 记录，避免双重释放旧簇或回写过期记录快照。
        val freshRec = mftMgr.readMftRecord(target) ?: return false
        val pendingAllocRuns = ArrayList<Pair<Long, Long>>()
        val freshAttrs = parseAttrs(freshRec)
        val alloc = findAttr(freshAttrs, ATTR_INDEX_ALLOCATION, "\$I30")
        if (alloc != null && alloc.nonResident) {
            val runs = decodeRuns(alloc.recordBuf, alloc.runsOffset)
            for (run in runs) if (!run.sparse) pendingAllocRuns.add(Pair(run.lcn, run.length))
        }
        if (!index.removeIndexEntry(dirRef, actualName)) return false
        val nr = freshRec.copyOf()
        putU16(nr, 0x16, u16(freshRec, 0x16) and FLAG_IN_USE.inv())
        putU16(nr, 16, mftMgr.nextSequenceNumber(u16(freshRec, 16)))
        putU64(nr, 8, mftMgr.nextLsn())
        if (!mftMgr.writeMftRecord(target, nr)) return false
        mftMgr.freeMftRecord(target)
        for (run in pendingAllocRuns) mftMgr.freeClusters(run.first, run.second)
        return true
    }

    // ================= mount 辅助 =================

    /** 读卷标（$Volume 记录的 $VOLUME_NAME 属性）。无卷标返回空串。 */
    internal fun readVolumeLabel(): String {
        val rec = mftMgr.readMftRecord(MFT_VOLUME) ?: return ""
        val attrs = parseAttrs(rec)
        val vn = findAttr(attrs, ATTR_VOLUME_NAME) ?: return ""
        if (!vn.nonResident) {
            val v = vn.residentValue()
            val sb = StringBuilder()
            var k = 0
            while (k + 1 < v.size) { sb.append(u16(v, k).toChar()); k += 2 }
            return sb.toString()
        }
        return ""
    }
}
