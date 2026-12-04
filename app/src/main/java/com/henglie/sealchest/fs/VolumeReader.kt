package com.henglie.sealchest.fs

import com.henglie.sealchest.crypto.NativeBridge
import java.io.Closeable
import java.nio.ByteBuffer
import java.nio.channels.FileChannel

/**
 * 解密读取层：把「卷内逻辑偏移」翻译成「容器文件绝对单元号」再解密。
 *
 * 逻辑偏移 0 = 卷数据区首字节（= 解密后 FAT 引导扇区）。FAT 层只见逻辑偏移，
 * 不碰加密细节。偏移语义（真容器实测坐实，见 PROGRESS 踩坑）：
 *   文件绝对偏移 = [encStart] + 逻辑偏移
 *   XTS 单元号   = 文件绝对偏移 / [UNIT]
 * 即数据区首扇区的单元号是 [encStart]/512（512KB 测试容器为 256），不是 0。
 *
 * 带一个 512B 解密单元的 LRU 缓存：FAT 表和目录会被反复随机访问，缓存命中省去
 * 重复的密文读 + XTS 解密。线程不安全（VeraCrypt 核心单线程），调用方串行化。
 *
 * [channel] 覆盖容器密文（SAF PFD 的 FileChannel），[volume] 是已开卷句柄。
 * [close] 只关卷（销毁密钥），不负责关 channel / PFD —— 那归 [MountManager]。
 */
open class VolumeReader(
    private val channel: FileChannel?,
    private val volume: NativeBridge.Volume?,
) : Closeable {

    private val encStart: Long = volume?.encryptedAreaStart ?: 0L

    /** 卷数据区字节数（不含头），逻辑偏移上界。 */
    open val dataSize: Long = volume?.volumeSize ?: 0L

    // 卷 crypto 元信息转发（X10 容器信息面板）：只读快照，仅供展示，不参与解密路径。
    /** VeraCrypt 加密算法编号（与创建用 EA ID 同套：1=AES 2=Serpent 3=Twofish 4=Camellia 5=Kuznyechik，其余为级联）。 */
    val encryptionAlgorithm: Int = volume?.encryptionAlgorithm ?: 0
    /** 派生用 PRF 编号（1=SHA512 2=Whirlpool 3=SHA256 4=BLAKE2s 5=Streebog）。 */
    val prf: Int = volume?.prf ?: 0
    /** 扇区大小（字节），通常 512。 */
    val sectorSize: Int = volume?.sectorSize ?: 512
    /** 是否隐藏卷（用隐藏卷头解锁）。 */
    val isHidden: Boolean = volume?.isHidden ?: false

    private companion object {
        const val UNIT = 512
        /** 512B * 512 = 256KB 解密缓存，够覆盖 FAT 表热点。 */
        const val CACHE_UNITS = 512
    }

    /** 访问序 LRU：最近用过的解密单元留下，最旧的淘汰。 */
    private val cache = object : LinkedHashMap<Long, ByteArray>(64, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<Long, ByteArray>?): Boolean =
            size > CACHE_UNITS
    }

    /**
     * 解密单个单元的明文缓冲（in-place）。生产实现调 native decryptUnits。
     * 提取为 open fun 供 JVM 测试用恒等加密 override，从而压测 VolumeReader 自身的
     * 512B 单元 read-modify-write + LRU 缓存逻辑（绕过 native 加密依赖）。
     */
    protected open fun decryptUnitData(unitNo: Long, buf: ByteArray) {
        volume!!.decryptUnits(unitNo, buf, 1)
    }

    /** 加密单个单元的明文缓冲（in-place），与 [decryptUnitData] 对称。 */
    protected open fun encryptUnitData(unitNo: Long, buf: ByteArray) {
        volume!!.encryptUnits(unitNo, buf, 1)
    }

    /** 取（并缓存）绝对单元号 [unitNo] 的解密后 512 字节。短读/EOF 抛 IOException，绝不解密残缺密文。 */
    private fun decryptUnit(unitNo: Long): ByteArray {
        cache[unitNo]?.let { return it }
        val ch = channel ?: throw java.io.IOException("容器读取通道为空")
        val buf = ByteArray(UNIT)
        val bb = ByteBuffer.wrap(buf)
        var pos = unitNo * UNIT
        while (bb.hasRemaining()) {
            val n = ch.read(bb, pos)
            if (n <= 0) {
                throw java.io.IOException(
                    "读取容器失败或遇到截断 EOF：unitNo=$unitNo, pos=$pos, n=$n, remaining=${bb.remaining()}"
                )
            }
            pos += n
        }
        decryptUnitData(unitNo, buf)
        cache[unitNo] = buf
        return buf
    }

    /**
     * 读卷内 [logicalOffset] 起 [length] 字节（解密后），返回新数组。
     * 跨单元自动拼接；越过 [dataSize] 的部分为 0。
     */
    open fun read(logicalOffset: Long, length: Int): ByteArray {
        require(length >= 0) { "读取长度非法：$length" }
        val out = ByteArray(length)
        if (length > 0) read(logicalOffset, out, 0, length)
        return out
    }

    /**
     * 读卷内 [logicalOffset] 起 [length] 字节到 [dst] 的 [dstOff] 处。
     * 返回实际写入字节数（正常 = [length]）。
     */
    open fun read(logicalOffset: Long, dst: ByteArray, dstOff: Int, length: Int): Int {
        require(length >= 0 && dstOff >= 0 && dstOff <= dst.size - length) {
            "读取缓冲参数非法：dstOff=$dstOff length=$length dstSize=${dst.size}"
        }
        require(logicalOffset >= 0L) { "读取偏移为负：$logicalOffset" }
        if (length == 0) return 0

        val limit = dataSize
        if (limit > 0L && logicalOffset >= limit) {
            dst.fill(0, dstOff, dstOff + length)
            return length
        }
        val readable = if (limit > 0L) minOf(length.toLong(), limit - logicalOffset).toInt() else length

        var written = 0
        var lo = logicalOffset
        while (written < readable) {
            val fileOff = encStart + lo
            val unitNo = fileOff / UNIT
            val within = (fileOff - unitNo * UNIT).toInt()
            val chunk = minOf(UNIT - within, readable - written)
            val sec = decryptUnit(unitNo)
            System.arraycopy(sec, within, dst, dstOff + written, chunk)
            written += chunk
            lo += chunk
        }
        if (readable < length) {
            dst.fill(0, dstOff + readable, dstOff + length)
        }
        return length
    }

    /**
     * 写卷内 [logicalOffset] 起 [length] 字节（取自 [src] 的 [srcOff]）。
     *
     * 按 512B 单元 read-modify-write：先写副本加密落盘，channel.write 完整成功后才提交到缓存，
     * 防止写失败造成缓存投毒；严格校验 logicalOffset 落在 [0, dataSize) 内，防止越界覆盖卷头。
     */
    open fun write(logicalOffset: Long, src: ByteArray, srcOff: Int, length: Int) {
        require(length >= 0 && srcOff >= 0 && srcOff <= src.size - length) {
            "写入缓冲参数非法：srcOff=$srcOff length=$length srcSize=${src.size}"
        }
        if (length == 0) return
        val limit = dataSize
        if (logicalOffset < 0L || (limit > 0L && (logicalOffset > limit || length.toLong() > limit - logicalOffset))) {
            throw java.io.IOException(
                "写入越界被拦截：logicalOffset=$logicalOffset, length=$length, dataSize=$limit"
            )
        }
        val ch = channel ?: throw java.io.IOException("容器写入通道为空")

        var done = 0
        var lo = logicalOffset
        while (done < length) {
            val fileOff = encStart + lo
            val unitNo = fileOff / UNIT
            val within = (fileOff - unitNo * UNIT).toInt()
            val chunk = minOf(UNIT - within, length - done)

            // 整单元覆盖无需读旧扇区；部分覆盖在副本上改，绝不提前改坏缓存。
            val updated = if (within == 0 && chunk == UNIT) {
                ByteArray(UNIT)
            } else {
                decryptUnit(unitNo).copyOf()
            }
            System.arraycopy(src, srcOff + done, updated, within, chunk)

            val cipher = updated.copyOf()
            encryptUnitData(unitNo, cipher)
            val bb = ByteBuffer.wrap(cipher)
            var pos = unitNo * UNIT
            try {
                while (bb.hasRemaining()) {
                    val n = ch.write(bb, pos)
                    if (n <= 0) throw java.io.IOException(
                        "写回容器失败：channel.write 返回 $n（pos=$pos, remaining=${bb.remaining()}），设备可能已满或不可写"
                    )
                    pos += n
                }
            } catch (t: Throwable) {
                // 失败或半写时淘汰该单元缓存，防止后续读到未落盘假数据。
                cache.remove(unitNo)
                throw t
            }
            cache[unitNo] = updated
            done += chunk
            lo += chunk
        }
    }

    /** 便捷：整段写。 */
    open fun write(logicalOffset: Long, src: ByteArray) = write(logicalOffset, src, 0, src.size)

    /**
     * 加解密往返自测（写入互通的地基，零风险，全程内存操作、绝不写盘）。
     *
     * 与 cpp/sc_test.c 的往返自测同一套判据，搬进 App 用真机 + 真容器验（比 x86_64
     * 模拟器更接近最终 arm64 ABI）。取数据区首单元的真实密文，验三件事：
     *   1. [encReproduces] 往返1：decrypt(C0)=P0 后 encrypt(P0) 必须复现原密文 C0
     *      —— 证明 encrypt 方向与 decrypt 用同一密钥 / 同一 XTS 单元号语义。这是
     *      写回容器后桌面 VeraCrypt 还能打开的充要条件。
     *   2. [encChanges] 加密确实改变数据（排除 encrypt 空转）。
     *   3. [roundtripLossless] 往返2：造明文 X，encrypt→decrypt 必须无损还原 X。
     * 三者全真才 [SelfTestResult.passed]。任一假 → encrypt 方向有 bug，不许往下做写入。
     *
     * 只在局部数组上加解密，channel 只读一个扇区、绝不写，故对挂载中的卷完全无副作用。
     */
    fun selfTest(): SelfTestResult {
        val unitNo = encStart / UNIT
        val pos = unitNo * UNIT

        // 读数据区首单元的真实密文 C0（直接读 channel，不经缓存、不解密）。
        val c0 = ByteArray(UNIT)
        run {
            val bb = ByteBuffer.wrap(c0)
            var p = pos
            while (bb.hasRemaining()) {
                val n = channel!!.read(bb, p)
                if (n < 0) break
                p += n
            }
        }

        // 往返1：decrypt(C0)=P0，再 encrypt(P0) 应复现 C0。
        val p0 = c0.copyOf()
        volume!!.decryptUnits(unitNo, p0, 1)
        val encChanges = !p0.contentEquals(c0)
        val recc = p0.copyOf()
        volume!!.encryptUnits(unitNo, recc, 1)
        val encReproduces = recc.contentEquals(c0)

        // 往返2：造可辨识明文 X，encrypt 后 decrypt 必须还原 X。
        val x = ByteArray(UNIT) { (it and 0xFF).toByte() }
        val y = x.copyOf()
        volume!!.encryptUnits(unitNo, y, 1)
        volume!!.decryptUnits(unitNo, y, 1)
        val roundtripLossless = y.contentEquals(x)

        return SelfTestResult(encReproduces, encChanges, roundtripLossless)
    }

    /** [selfTest] 三判据结果。[passed] 全真才算 encrypt 方向可用于写入。 */
    data class SelfTestResult(
        val encReproduces: Boolean,
        val encChanges: Boolean,
        val roundtripLossless: Boolean,
    ) {
        val passed: Boolean get() = encReproduces && encChanges && roundtripLossless
    }

    /** 落盘。FAT 写在一批结构改动后调用。 */
    open fun flush() {
        runCatching { channel?.force(false) }
    }

    /**
     * 落盘并返回 fsync 是否确认成功。NTFS 两次 flush 提交协议用它判定：
     * flush① 成功才允许清脏（dirty-first 不变式的物理前提）。force 抛异常
     * （SAF/FUSE 某些 PFD 不支持 fsync）时返回 false，调用方须保留 dirty=1 退化 chkdsk 兜底。
     */
    fun flushChecked(): Boolean = runCatching { channel?.force(false) }.isSuccess

    override fun close() {
        cache.clear()
        volume?.close()
    }
}
