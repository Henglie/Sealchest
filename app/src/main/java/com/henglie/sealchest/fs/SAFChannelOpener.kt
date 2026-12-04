package com.henglie.sealchest.fs

import android.content.ContentResolver
import android.net.Uri
import android.os.ParcelFileDescriptor
import java.io.FileInputStream
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.channels.FileLock

/**
 * SAF 文件描述符 → [FileChannel] 工厂。
 *
 * 不再走 `/proc/self/fd/<N>` 路径——Android 10+ 真机 SELinux 禁止重开 SAF fd 的 proc 映射。
 * 改用 [FileInputStream] / [FileOutputStream] 直接从 [java.io.FileDescriptor] 取 channel，
 * 读写分别走 dup 出来的独立 fd，共享内核文件位置（同一 open file description）。
 *
 * [ReadWriteFileChannel] 是双向 FileChannel 委托:读→readChannel, 写→writeChannel。
 */
object SAFChannelOpener {

    /** 从 SAF URI 打开只读 FileChannel，强引用持有 PFD 防止 GC 提前关闭底层 fd。 */
    fun openReadOnly(resolver: ContentResolver, uri: Uri): FileChannel {
        val pfd = resolver.openFileDescriptor(uri, "r")
            ?: throw java.io.FileNotFoundException("无法打开 SAF 描述符: $uri")
        return try {
            OwnedFileChannel(FileInputStream(pfd.fileDescriptor).channel, pfd)
        } catch (t: Throwable) {
            runCatching { pfd.close() }
            throw t
        }
    }

    /** 从 SAF URI 打开读写 FileChannel。失败抛异常。 */
    fun openReadWrite(resolver: ContentResolver, uri: Uri): FileChannel {
        val pfd = resolver.openFileDescriptor(uri, "rw")
            ?: throw java.io.FileNotFoundException("无法打开 SAF 描述符: $uri")

        // dup 两份独立 fd 给读写通道，并由 ReadWriteFileChannel 强引用持有直至 close()，
        // 避免 ParcelFileDescriptor 被 GC finalize 提前关掉底层 fd 导致中途 EBADF。
        var readPfd: ParcelFileDescriptor? = null
        var writePfd: ParcelFileDescriptor? = null
        try {
            readPfd = pfd.dup()
            writePfd = pfd.dup()
            pfd.close()  // 只用 dup，原 PFD 不再需要

            val readChannel = FileInputStream(readPfd.fileDescriptor).channel
            val writeChannel = FileOutputStream(writePfd.fileDescriptor).channel
            return ReadWriteFileChannel(readChannel, writeChannel, readPfd, writePfd)
        } catch (t: Throwable) {
            runCatching { pfd.close() }
            runCatching { readPfd?.close() }
            runCatching { writePfd?.close() }
            throw t
        }
    }

    /** 从 SAF URI 打开只写 FileChannel，强引用持有 PFD 防止 GC 提前关闭底层 fd。 */
    fun openWriteOnly(resolver: ContentResolver, uri: Uri): FileChannel {
        val pfd = resolver.openFileDescriptor(uri, "w")
            ?: throw java.io.FileNotFoundException("无法打开 SAF 描述符: $uri")
        return try {
            OwnedFileChannel(FileOutputStream(pfd.fileDescriptor).channel, pfd)
        } catch (t: Throwable) {
            runCatching { pfd.close() }
            throw t
        }
    }
}

/**
 * 单向 [FileChannel] 委托，强引用持有底层 [ParcelFileDescriptor]，close 时先关 channel 再关 PFD。
 */
private class OwnedFileChannel(
    private val delegate: FileChannel,
    private val pfd: ParcelFileDescriptor,
) : FileChannel() {
    override fun read(dst: ByteBuffer) = delegate.read(dst)
    override fun read(dsts: Array<out ByteBuffer>, offset: Int, length: Int) = delegate.read(dsts, offset, length)
    override fun read(dst: ByteBuffer, position: Long) = delegate.read(dst, position)
    override fun write(src: ByteBuffer) = delegate.write(src)
    override fun write(srcs: Array<out ByteBuffer>, offset: Int, length: Int) = delegate.write(srcs, offset, length)
    override fun write(src: ByteBuffer, position: Long) = delegate.write(src, position)
    override fun position() = delegate.position()
    override fun position(newPosition: Long): FileChannel { delegate.position(newPosition); return this }
    override fun size() = delegate.size()
    override fun truncate(size: Long): FileChannel { delegate.truncate(size); return this }
    override fun force(metaData: Boolean) = delegate.force(metaData)
    override fun transferTo(position: Long, count: Long, target: java.nio.channels.WritableByteChannel) =
        delegate.transferTo(position, count, target)
    override fun transferFrom(src: java.nio.channels.ReadableByteChannel, position: Long, count: Long) =
        delegate.transferFrom(src, position, count)
    override fun map(mode: MapMode, position: Long, size: Long) =
        throw UnsupportedOperationException("mmap 不支持 SAF 文件描述符")
    override fun lock(position: Long, size: Long, shared: Boolean): FileLock = delegate.lock(position, size, shared)
    override fun tryLock(position: Long, size: Long, shared: Boolean): FileLock? = delegate.tryLock(position, size, shared)
    override fun implCloseChannel() {
        try { delegate.close() } finally { pfd.close() }
    }
}

/**
 * 双向 [FileChannel]:读操作委托 [readChannel],写操作委托 [writeChannel]。
 * 强引用持有 [readPfd]/[writePfd]，防止 Android GC finalize 提前关闭底层 fd。
 */
private class ReadWriteFileChannel(
    private val readChannel: FileChannel,
    private val writeChannel: FileChannel,
    private val readPfd: ParcelFileDescriptor,
    private val writePfd: ParcelFileDescriptor,
) : FileChannel() {
    // ---- read ----
    override fun read(dst: ByteBuffer) = readChannel.read(dst)
    override fun read(dsts: Array<out ByteBuffer>, offset: Int, length: Int) = readChannel.read(dsts, offset, length)
    override fun read(dst: ByteBuffer, position: Long) = readChannel.read(dst, position)

    // ---- write ----
    override fun write(src: ByteBuffer) = writeChannel.write(src)
    override fun write(srcs: Array<out ByteBuffer>, offset: Int, length: Int) = writeChannel.write(srcs, offset, length)
    override fun write(src: ByteBuffer, position: Long) = writeChannel.write(src, position)

    // ---- position / size ----
    override fun position() = readChannel.position()
    override fun position(newPosition: Long): FileChannel {
        readChannel.position(newPosition)
        writeChannel.position(newPosition)
        return this
    }
    override fun size() = readChannel.size()

    // ---- truncate / force ----
    override fun truncate(size: Long): FileChannel {
        writeChannel.truncate(size)
        return this
    }
    override fun force(metaData: Boolean) { writeChannel.force(metaData) }

    // ---- close ----
    override fun implCloseChannel() {
        var firstErr: Throwable? = null
        fun safeClose(action: () -> Unit) {
            try { action() } catch (t: Throwable) { if (firstErr == null) firstErr = t }
        }
        safeClose { readChannel.close() }
        safeClose { writeChannel.close() }
        safeClose { readPfd.close() }
        safeClose { writePfd.close() }
        firstErr?.let { throw it }
    }

    // ---- transfer ----
    override fun transferTo(position: Long, count: Long, target: java.nio.channels.WritableByteChannel) =
        readChannel.transferTo(position, count, target)
    override fun transferFrom(src: java.nio.channels.ReadableByteChannel, position: Long, count: Long) =
        writeChannel.transferFrom(src, position, count)

    // ---- unsupported for SAF ----
    override fun map(mode: MapMode, position: Long, size: Long) =
        throw UnsupportedOperationException("mmap 不支持 SAF 文件描述符")
    override fun lock(position: Long, size: Long, shared: Boolean): FileLock =
        writeChannel.lock(position, size, shared)
    override fun tryLock(position: Long, size: Long, shared: Boolean): FileLock? =
        writeChannel.tryLock(position, size, shared)
}
