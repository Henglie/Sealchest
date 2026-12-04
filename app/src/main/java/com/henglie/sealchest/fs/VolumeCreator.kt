package com.henglie.sealchest.fs

import android.content.ContentResolver
import android.net.Uri
import com.henglie.sealchest.crypto.KeyfileMixer
import com.henglie.sealchest.crypto.NativeBridge
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.security.SecureRandom

/**
 * 卷创建编排层（B2：创建新 VeraCrypt 容器）。
 *
 * 与 [MountManager]（解锁/挂载已有卷）对称：这里负责把一个「已由 SAF 授权可写、
 * 且已预分配到目标总大小的空文件」写成一个可被桌面 VeraCrypt 打开的合法容器。
 *
 * 全流程严格按序，任一步失败即中止并返回 [Result.failure]，绝不留半成品静默成功。
 * 加解密核心全走 native（官方实现），本层只做编排、偏移计算与资源管理。
 *
 * 文件布局（VeraCrypt 标准卷，非隐藏）：
 *   [ 主头组 128KB ][ 数据区 volumeSizeBytes ][ 备份头组 128KB ]
 *   偏移 0            偏移 131072              偏移 (总大小 - 131072)
 *   文件总大小 = 131072 + volumeSizeBytes + 131072 = volumeSizeBytes + 262144
 *
 * 卷头（主/备份各 512B）是 native 已经加密好的原始字节，直接明文写到 channel 绝对
 * 偏移，不再过 XTS。数据区才是 XTS 密文，经 [VolumeReader] 的 encrypt 写回。
 */
object VolumeCreator {

    /** VeraCrypt 头组大小：主头组 128KB，备份头组 128KB。 */
    private const val HEADER_AREA_SIZE = 131072L

    /** 单个卷头字节数（salt + 加密头），VeraCrypt 固定 512。 */
    private const val HEADER_SIZE = 512

    /** 数据区最小合理下限：256KB（足够放下一个最小 FAT 结构 + 冗余）。 */
    private const val MIN_DATA_SIZE = 256L * 1024

    /** 灌给 native 随机池的熵字节数。4096B 远超一次头生成所需（主密钥 + salt + …）。 */
    private const val ENTROPY_BYTES = 4096

    private const val UNIT = NativeBridge.UNIT_SIZE.toLong()   // 512

    /**
     * 在 [containerUri]（已由 SAF 授予写权限、且已预分配到目标总大小的空文件）创建
     * 新 VeraCrypt 容器。
     *
     * @param volumeSizeBytes 数据区大小（不含两侧头组），必须 512 对齐且 ≥ [MIN_DATA_SIZE]。
     *        文件真实总大小须为 volumeSizeBytes + 262144，调用方预分配时按此。
     * @return [Result.success] 表示容器已写成且可开卷；失败带原因，且不保证文件内容完整
     *         （调用方失败后应删除该半成品文件）。
     */
    fun create(
        resolver: ContentResolver,
        containerUri: Uri,
        ea: Int,
        prf: Int,
        pim: Int,
        password: ByteArray,
        keyfiles: List<ByteArray>,
        volumeSizeBytes: Long,
        fsType: Int = 0,
        clusterSize: Int = 0,
        dynamic: Boolean = false,
        randomFill: Boolean = false,
    ): Result<Unit> {
        // ---------- 1. 参数校验 ----------
        if (!NativeBridge.isAvailable) {
            return Result.failure(IllegalStateException("加密核心库未加载"))
        }
        if (volumeSizeBytes < MIN_DATA_SIZE) {
            return Result.failure(
                IllegalArgumentException("数据区过小：$volumeSizeBytes < 最小 $MIN_DATA_SIZE")
            )
        }
        if (volumeSizeBytes % UNIT != 0L) {
            return Result.failure(
                IllegalArgumentException("数据区大小须 512 对齐：$volumeSizeBytes")
            )
        }
        if (pim < 0) {
            return Result.failure(IllegalArgumentException("PIM 不能为负：$pim"))
        }
        // 文件系统后端：FAT(0)、exFAT(1)、NTFS(2) 均已就绪。非法值交由下方 when 兜底。
        if (fsType != 0 && fsType != 1 && fsType != 2) {
            return Result.failure(
                IllegalArgumentException("不支持的文件系统类型：fsType=$fsType（合法 0=FAT / 1=exFAT / 2=NTFS）")
            )
        }
        // X2：dynamic（稀疏卷）UI 已备，后端稀疏实现待接，暂当普通卷处理。
        // 此处收下标志不使用，待后端实现稀疏分配后接入。
        if (dynamic) {
            // 故意不报错：UI 已勾选，后端按普通卷创建仍能产出合法容器。
        }
        // ea / prf 合法性：本层不硬编码算法枚举（那属 native 常量域），交由 native
        // createVolumeHeaders 校验并在非法时返回 null。此处只挡明显越界。

        if (volumeSizeBytes > Long.MAX_VALUE - HEADER_AREA_SIZE * 2) {
            return Result.failure(IllegalArgumentException("容器尺寸过大导致溢出：$volumeSizeBytes"))
        }
        val totalSize = volumeSizeBytes + HEADER_AREA_SIZE * 2
        val backupHeaderOffset = totalSize - HEADER_AREA_SIZE   // = volumeSizeBytes + 131072

        // ---------- 2. keyfile 混入 ----------
        // 无 keyfile 时 apply 返回 password 的拷贝（等价原密码），故 eff 始终是独立数组，
        // 用完必须 fill(0)。原 password 的生命周期归调用方，本层不动它。
        val eff: ByteArray = try {
            KeyfileMixer.apply(password, keyfiles)
        } catch (t: Throwable) {
            return Result.failure(t)
        }

        var entropy: ByteArray? = null
        try {
            // ---------- 3. 生成熵并灌入 native 随机池 ----------
            entropy = ByteArray(ENTROPY_BYTES)
            SecureRandom().nextBytes(entropy)
            // 把熵混入 native RNG 池（RandomNumberGenerator），供后续取主密钥 / salt。
            NativeBridge.seedRandom(entropy)

            // ---------- 4. native 生成主头 + 备份头（共享同一随机主密钥）----------
            //   volumeSize = 数据区字节数（不含头组）；encStart = 数据区起始偏移 = 131072（主头组之后）。
            //   返回 (主头512B, 备份头512B)，两头共享随机主密钥，仅盐/位置不同；失败返回 null。
            val headers = NativeBridge.createVolumeHeaders(
                ea, prf, pim, eff, volumeSizeBytes, HEADER_AREA_SIZE
            ) ?: return Result.failure(IllegalStateException("native 生成卷头失败"))

            val primary = headers.first
            val backup = headers.second
            if (primary.size < HEADER_SIZE || backup.size < HEADER_SIZE) {
                return Result.failure(
                    IllegalStateException(
                        "卷头长度非法：primary=${primary.size} backup=${backup.size}，须 ≥ $HEADER_SIZE"
                    )
                )
            }

            // ---------- 5~9. 打开可写 channel，写头 + 开卷 + 写 FAT ----------
            return writeContainer(
                resolver = resolver,
                containerUri = containerUri,
                eff = eff,
                pim = pim,
                prf = prf,
                primary = primary,
                backup = backup,
                backupHeaderOffset = backupHeaderOffset,
                volumeSizeBytes = volumeSizeBytes,
                clusterSize = clusterSize,
                fsType = fsType,
                volumeLabel = "",
                randomFill = randomFill,
            )
        } catch (t: Throwable) {
            return Result.failure(t)
        } finally {
            // 敏感数据抹除：eff（有效密码）与 entropy（随机池种子）。
            eff.fill(0)
            entropy?.fill(0)
        }
    }

    /**
     * 打开可写 channel，落主/备份头（明文原始写），再开卷写空 FAT。
     * 独立成函数是为了把 channel/pfd/volume/reader 的资源释放集中在一处 finally。
     */
    private fun writeContainer(
        resolver: ContentResolver,
        containerUri: Uri,
        eff: ByteArray,
        pim: Int,
        prf: Int,
        primary: ByteArray,
        backup: ByteArray,
        backupHeaderOffset: Long,
        volumeSizeBytes: Long,
        clusterSize: Int = 0,
        fsType: Int = 0,
        volumeLabel: String = "",
        randomFill: Boolean = false,
    ): Result<Unit> {
        var channel: FileChannel? = null
        var reader: VolumeReader? = null
        try {
            // 双向 channel：SAFChannelOpener 走 dup fd + FileInputStream/OutputStream，
            // 不碰 /proc/self/fd，兼容 Android 10+ SELinux 限制。
            channel = SAFChannelOpener.openReadWrite(resolver, containerUri)

            // ---------- 5. 写完整主头组（128KB @0）与备份头组（128KB @backupHeaderOffset）----------
            // 写满整个 128KB 备份头组自动将文件扩展到精确 totalSize = volumeSizeBytes + 262144，
            // 同时以随机高熵填充两头组的未使用槽位（[512..131072)），避免 FileChannel.truncate 扩容无效导致文件短缺 130,560B。
            val totalSize = backupHeaderOffset + HEADER_AREA_SIZE
            val rng = SecureRandom()
            val primaryGroup = ByteArray(HEADER_AREA_SIZE.toInt())
            val backupGroup = ByteArray(HEADER_AREA_SIZE.toInt())
            try {
                rng.nextBytes(primaryGroup)
                rng.nextBytes(backupGroup)
                System.arraycopy(primary, 0, primaryGroup, 0, HEADER_SIZE)
                System.arraycopy(backup, 0, backupGroup, 0, HEADER_SIZE)
                writeAbsolute(channel, 0L, primaryGroup, primaryGroup.size)
                writeAbsolute(channel, backupHeaderOffset, backupGroup, backupGroup.size)
            } finally {
                primaryGroup.fill(0)
                backupGroup.fill(0)
            }
            if (channel.size() > totalSize) {
                channel.truncate(totalSize)
            }
            check(channel.size() == totalSize) {
                "容器预分配后长度异常：实际 ${channel.size()}，期望 $totalSize"
            }
            channel.force(true)

            // ---------- 6. 用 eff 开卷，拿 VolumeReader ----------
            // openVolume 读主头 512B 验密码 + 派生密钥。这里用刚写下的 primary（原始字节）。
            val header = primary.copyOf(HEADER_SIZE)
            val volume = NativeBridge.openVolume(header, eff, pim, prf)
                ?: return Result.failure(
                    IllegalStateException("新建后开卷失败：头与密码/PRF 不匹配（native 生成头有误？）")
                )
            reader = VolumeReader(channel, volume)

            // ---------- 7. 全区随机填充（已有可选开关，默认关闭）----------
            // 开启时：在写 FAT 结构前，分块 1MB 生成随机明文 → reader.write 铺满整个数据区。
            //   效果：未用扇区也是高熵密文，明文不可与随机区分 → 「整卷不可区分」强隐私。
            //   代价：GB 级容器创建慢（每个 512B 单元 read-modify-write），用户已被告知。
            //   关闭时只写文件系统元数据；未写区域保留底层文件字节/空洞，
            //   并非“加密后的全零”，可能暴露哪些区域从未写入。
            if (randomFill) {
                val chunkSize = 1 shl 20  // 1 MB
                val chunk = ByteArray(chunkSize)
                val rng = java.security.SecureRandom()
                var filled = 0L
                while (filled < volumeSizeBytes) {
                    val n = Math.min(chunkSize.toLong(), volumeSizeBytes - filled).toInt()
                    if (n < chunkSize) {
                        // 末块：用独立小数组，避免写多余字节
                        val tail = ByteArray(n)
                        rng.nextBytes(tail)
                        reader.write(filled, tail, 0, n)
                    } else {
                        rng.nextBytes(chunk)
                        reader.write(filled, chunk, 0, n)
                    }
                    filled += n
                }
            }

            // ---------- 7.6 FAT 元数据区清零（无条件，不依赖 randomFill）----------
            // Android 创建新文件不保证零填充，残留数据会被 FAT 解析成乱码目录项/幽灵簇链。
            // FatFormatter.buildEmptyFat 只写引导扇区 + FAT 表首扇区，不写 FAT 表剩余扇区和根目录区。
            // 故在此对 FAT 表两份 + 根目录区显式写零（走 reader.write，经 XTS 加密）。
            // exFAT/NTFS 显式写根目录和元数据，不受影响。
            if (fsType == 0 || fsType == 1) {
                val zeroChunk = ByteArray(64 * 1024)
                val regions: List<Pair<Long, Long>> = if (fsType == 0) {
                    FatFormatter.metadataClearRegions(volumeSizeBytes, clusterSize).map { it.first to it.second.toLong() }
                } else {
                    ExFatFormatter.metadataClearRegions(volumeSizeBytes, clusterSize)
                }
                for ((off, len) in regions) {
                    var rem = len
                    var cur = off
                    while (rem > 0L) {
                        val step = minOf(rem, zeroChunk.size.toLong()).toInt()
                        reader.write(cur, zeroChunk, 0, step)
                        cur += step
                        rem -= step
                    }
                }
            }

            // ---------- 8. 写空文件系统结构 ----------
            //   Formatter 返回 FatImage(bytesPerSector, sectors: List<Pair<卷内逻辑偏移, 字节段>>)，
            //   逻辑偏移 0 = 数据区首字节。这里只消费逻辑偏移与字节段，逐段 reader.write。
            //   fsType 分发：0=FAT（FatFormatter），1=exFAT（ExFatFormatter），2=NTFS（NtfsFormatter）。
            val img = when (fsType) {
                1 -> ExFatFormatter.buildEmpty(volumeSizeBytes, clusterSize, volumeLabel)
                2 -> NtfsFormatter.buildEmpty(volumeSizeBytes, clusterSize, volumeLabel)
                else -> FatFormatter.buildEmptyFat(volumeSizeBytes, clusterSize)
            }
            for ((logicalOffset, bytes) in img.sectors) {
                if (bytes.isEmpty()) continue
                // 防御：FAT 段不得越过数据区尾（否则会写进/越过备份头区，破坏容器）。
                if (logicalOffset < 0 || logicalOffset + bytes.size > volumeSizeBytes) {
                    return Result.failure(
                        IllegalStateException(
                            "FAT 段越界：off=$logicalOffset len=${bytes.size} 超出数据区 $volumeSizeBytes"
                        )
                    )
                }
                reader.write(logicalOffset, bytes, 0, bytes.size)
            }

            // ---------- 9. 落盘 ----------
            reader.flush()
            return Result.success(Unit)
        } catch (t: Throwable) {
            return Result.failure(t)
        } finally {
            // 释放顺序：先 reader（销毁密钥 + 清缓存），再 channel。
            runCatching { reader?.close() }
            runCatching { channel?.close() }
        }
    }

    /** 向 channel 的绝对偏移 [offset] 写 [src] 的前 [length] 字节，写满或报错才返回。 */
    private fun writeAbsolute(channel: FileChannel, offset: Long, src: ByteArray, length: Int) {
        val bb = ByteBuffer.wrap(src, 0, length)
        var pos = offset
        while (bb.hasRemaining()) {
            val n = channel.write(bb, pos)
            if (n <= 0) throw java.io.IOException("写卷头到偏移 $offset 失败（channel 返回 $n）")
            pos += n
        }
    }
}
