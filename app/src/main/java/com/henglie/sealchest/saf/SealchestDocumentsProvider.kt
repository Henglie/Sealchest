package com.henglie.sealchest.saf

import android.database.Cursor
import android.database.MatrixCursor
import android.os.CancellationSignal
import android.os.ParcelFileDescriptor
import android.provider.DocumentsContract.Document
import android.provider.DocumentsContract.Root
import android.provider.DocumentsProvider
import com.henglie.sealchest.fs.FatFileSystem
import com.henglie.sealchest.fs.MountManager

/**
 * 把当前解锁的 FAT 卷暴露给系统 SAF（文件选择器 / 其它 app）。
 *
 * 文档 ID 语义（docId）：`路径|firstCluster|size|dir`，其中路径仅供展示 / 排错，
 * 定位靠簇号。根 docId 固定 [ROOT_DOC_ID]。这样 openDocument 无需重新遍历目录树，
 * 直接用簇号 + 大小从 [FatFileSystem] 读。
 *
 * 只读：不实现 create / delete / write。openDocument 只给 "r"。
 * 卷未挂载时 queryRoots 返回空 —— 系统不显示本源，符合"锁着看不见"。
 *
 * 明文只在本进程内存在：openDocument 把解密内容写进一对匿名管道，直接喂给调用方，
 * 不落磁盘明文。大文件用后台线程流式写，避免 ANR 与 OOM。
 */
class SealchestDocumentsProvider : DocumentsProvider() {

    private companion object {
        const val ROOT_ID = "sealchest-root"
        const val ROOT_DOC_ID = "root"

        val DEFAULT_ROOT_COLS = arrayOf(
            Root.COLUMN_ROOT_ID,
            Root.COLUMN_FLAGS,
            Root.COLUMN_TITLE,
            Root.COLUMN_DOCUMENT_ID,
            Root.COLUMN_ICON,
        )
        val DEFAULT_DOC_COLS = arrayOf(
            Document.COLUMN_DOCUMENT_ID,
            Document.COLUMN_DISPLAY_NAME,
            Document.COLUMN_MIME_TYPE,
            Document.COLUMN_SIZE,
            Document.COLUMN_LAST_MODIFIED,
            Document.COLUMN_FLAGS,
        )

    }

    override fun onCreate(): Boolean = true

    // ---------------- docId 编解码 ----------------

    private data class DocRef(
        val path: String,
        val firstCluster: Long,
        val size: Long,
        val isDir: Boolean,
    )

    private fun encode(ref: DocRef): String =
        "${android.net.Uri.encode(ref.path)}|${ref.firstCluster}|${ref.size}|${if (ref.isDir) 1 else 0}"

    private fun decode(docId: String): DocRef {
        // 根 docId 不碰 fs：listRoot 内部自判类型定位根目录，这里的 firstCluster 用不上。
        if (docId == ROOT_DOC_ID) return DocRef("", 0, 0, true)
        val parts = docId.split("|")
        require(parts.size == 4) { "非法 docId: $docId" }
        return DocRef(android.net.Uri.decode(parts[0]), parts[1].toLong(), parts[2].toLong(), parts[3] == "1")
    }

    /** 按实时目录树解析相对路径，获取最新首簇/大小/类型，避免文件覆写或删除后读到过期簇。 */
    private fun resolveByPath(fs: com.henglie.sealchest.fs.VolumeFs, path: String): com.henglie.sealchest.fs.FsEntry? {
        if (path.isEmpty()) return null
        val segments = path.split('/').filter { it.isNotEmpty() }
        if (segments.isEmpty()) return null
        var entries = fs.listRoot()
        var current: com.henglie.sealchest.fs.FsEntry? = null
        for ((idx, seg) in segments.withIndex()) {
            val hit = entries.firstOrNull { it.name == seg } ?: return null
            current = hit
            if (idx < segments.lastIndex) {
                if (!hit.isDirectory) return null
                entries = fs.listDir(hit.firstCluster)
            }
        }
        return current
    }

    // ---------------- roots ----------------

    override fun queryRoots(projection: Array<out String>?): Cursor {
        val cursor = MatrixCursor(projection ?: DEFAULT_ROOT_COLS)
        val mount = MountManager.currentMount() ?: return cursor  // 未挂载：无根，SAF 里看不见
        cursor.newRow().apply {
            add(Root.COLUMN_ROOT_ID, ROOT_ID)
            // Root flags 按真实能力声明（老 DocumentsUI 对 flag 敏感，只报实现了的）：
            //  · FLAG_LOCAL_ONLY：解密卷全在本进程本地、无网络。设置后本根在 local-only
            //    选择场景（EXTRA_LOCAL_ONLY）下不会被隐藏，反而更可见——这是老 DocumentsUI
            //    的兼容正解，且诚实（内容确实本地）。
            //  · FLAG_SUPPORTS_IS_CHILD：本类已 override isChildDocument，故声明它，允许系统
            //    做父子关系判定（老 DocumentsUI 的树导航 / move 保护会用）。API 21+，目标机型全支持。
            // 不声明 SUPPORTS_CREATE / SEARCH / RECENTS：无对应回调（createDocument /
            //    querySearchDocuments / queryRecentDocuments 均未实现），虚报会让老 DocumentsUI 调用即崩。
            add(Root.COLUMN_FLAGS, Root.FLAG_LOCAL_ONLY or Root.FLAG_SUPPORTS_IS_CHILD)
            add(Root.COLUMN_TITLE, mount.displayName)
            add(Root.COLUMN_DOCUMENT_ID, ROOT_DOC_ID)
            add(Root.COLUMN_ICON, com.henglie.sealchest.R.mipmap.ic_launcher)
        }
        return cursor
    }

    // ---------------- documents ----------------

    override fun queryDocument(documentId: String, projection: Array<out String>?): Cursor {
        val cursor = MatrixCursor(projection ?: DEFAULT_DOC_COLS)
        val ref = decode(documentId)
        if (documentId == ROOT_DOC_ID) {
            val mount = MountManager.currentMount() ?: throw java.io.FileNotFoundException("未挂载")
            addRow(cursor, ROOT_DOC_ID, mount.displayName, 0, true, 0)
        } else {
            val live = MountManager.withFs { fs -> resolveByPath(fs, ref.path) }
                ?: throw java.io.FileNotFoundException("文件不存在或容器已锁定: ${ref.path}")
            val name = ref.path.substringAfterLast('/')
            addRow(cursor, documentId, name, live.size, live.isDirectory, live.lastModified)
        }
        return cursor
    }

    override fun queryChildDocuments(
        parentDocumentId: String,
        projection: Array<out String>?,
        sortOrder: String?,
    ): Cursor {
        val cursor = MatrixCursor(projection ?: DEFAULT_DOC_COLS)
        val parent = decode(parentDocumentId)

        // 列目录整段在 MountManager 锁内完成：VeraCrypt 核心单线程 + VolumeReader
        // 缓存非线程安全，Provider 又会被系统并发拉起，必须串行化。
        val entries = MountManager.withFs { fs ->
            if (parentDocumentId == ROOT_DOC_ID || parent.path.isEmpty()) fs.listRoot()
            else {
                val liveDir = resolveByPath(fs, parent.path)
                    ?: throw java.io.FileNotFoundException("目录不存在: ${parent.path}")
                if (!liveDir.isDirectory) throw java.io.FileNotFoundException("不是目录: ${parent.path}")
                fs.listDir(liveDir.firstCluster)
            }
        } ?: throw java.io.FileNotFoundException("容器未挂载或已锁定")

        val parentPath = if (parentDocumentId == ROOT_DOC_ID) "" else parent.path
        for (e in entries) {
            val childPath = if (parentPath.isEmpty()) e.name else "$parentPath/${e.name}"
            val childId = encode(DocRef(childPath, e.firstCluster, e.size, e.isDirectory))
            addRow(cursor, childId, e.name, e.size, e.isDirectory, e.lastModified)
        }
        return cursor
    }

    override fun openDocument(
        documentId: String,
        mode: String,
        signal: CancellationSignal?,
    ): ParcelFileDescriptor {
        signal?.throwIfCanceled()
        if (mode != "r") throw UnsupportedOperationException("只读，不支持写入模式: $mode")
        val ref = decode(documentId)
        if (ref.isDir) throw java.io.FileNotFoundException("目录不能作为文件打开")

        // 抓取当前挂载 id 作基准并实时解析最新首簇与大小，避免文件被覆写/删除后读到过期簇。
        val mountId = MountManager.currentMountId()
        if (mountId == 0L) throw java.io.FileNotFoundException("容器未挂载或已锁定")
        val liveEntry = MountManager.withMount(mountId) { fs -> resolveByPath(fs, ref.path) }
            ?: throw java.io.FileNotFoundException("文件不存在或容器已锁定: ${ref.path}")
        if (liveEntry.isDirectory) throw java.io.FileNotFoundException("目录不能作为文件打开")
        val liveCluster = liveEntry.firstCluster
        val liveSize = liveEntry.size

        val pipe = ParcelFileDescriptor.createReliablePipe()
        val readSide = pipe[0]
        val writeSide = pipe[1]

        signal?.setOnCancelListener {
            runCatching { writeSide.closeWithError("Document read cancelled") }
        }
        Thread({
            val os = ParcelFileDescriptor.AutoCloseOutputStream(writeSide)
            try {
                copyDocumentContent(liveSize, os, { signal?.throwIfCanceled() }) { pos, want ->
                    MountManager.withMount(mountId) { fs ->
                        fs.readFile(liveCluster, liveSize, pos, want)
                    } ?: throw java.io.IOException("Container locked or replaced")
                }
            } catch (_: Exception) {
                runCatching { writeSide.closeWithError("Document read failed") }
            } finally {
                signal?.setOnCancelListener(null)
                runCatching { os.close() }
            }
        }, "sc-document-read").start()

        return readSide
    }

    override fun getDocumentType(documentId: String): String {
        val ref = decode(documentId)
        return if (ref.isDir) Document.MIME_TYPE_DIR else mimeOf(ref.path)
    }

    override fun isChildDocument(parentDocumentId: String, documentId: String): Boolean {
        if (parentDocumentId == ROOT_DOC_ID) return true
        val parent = decode(parentDocumentId)
        val child = decode(documentId)
        return child.path.startsWith(if (parent.path.isEmpty()) "" else "${parent.path}/")
    }

    // ---------------- helpers ----------------

    private fun addRow(
        cursor: MatrixCursor,
        docId: String,
        name: String,
        size: Long,
        isDir: Boolean,
        mtime: Long,
    ) {
        cursor.newRow().apply {
            add(Document.COLUMN_DOCUMENT_ID, docId)
            add(Document.COLUMN_DISPLAY_NAME, name)
            add(Document.COLUMN_MIME_TYPE, if (isDir) Document.MIME_TYPE_DIR else mimeOf(name))
            add(Document.COLUMN_SIZE, size)
            add(Document.COLUMN_LAST_MODIFIED, if (mtime > 0) mtime else null)
            // 只读：不给 SUPPORTS_WRITE / DELETE / REMOVE 任何写标志。
            add(Document.COLUMN_FLAGS, 0)
        }
    }

    /** 按扩展名粗判 MIME；认不出给 application/octet-stream。 */
    private fun mimeOf(name: String): String {
        val ext = name.substringAfterLast('.', "").lowercase()
        return when (ext) {
            "txt", "log", "ini", "cfg", "md" -> "text/plain"
            "jpg", "jpeg" -> "image/jpeg"
            "png" -> "image/png"
            "gif" -> "image/gif"
            "webp" -> "image/webp"
            "pdf" -> "application/pdf"
            "zip" -> "application/zip"
            "mp3" -> "audio/mpeg"
            "mp4" -> "video/mp4"
            "json" -> "application/json"
            "xml" -> "application/xml"
            "html", "htm" -> "text/html"
            "csv" -> "text/csv"
            "doc", "docx" -> "application/msword"
            "xls", "xlsx" -> "application/vnd.ms-excel"
            else -> "application/octet-stream"
        }
    }
}
