package com.henglie.sealchest.saf

import java.io.EOFException
import java.io.IOException
import java.io.OutputStream

/** A successful SAF read must deliver the advertised byte count. */
internal fun copyDocumentContent(
    size: Long,
    output: OutputStream,
    checkCancelled: () -> Unit,
    readChunk: (offset: Long, count: Int) -> ByteArray,
) {
    require(size >= 0) { "Negative document size" }
    var offset = 0L
    while (offset < size) {
        checkCancelled()
        val count = minOf(64L * 1024, size - offset).toInt()
        val bytes = readChunk(offset, count)
        try {
            if (bytes.isEmpty()) throw EOFException("Document ended before its declared size")
            if (bytes.size > count) throw IOException("Document reader exceeded requested size")
            output.write(bytes)
            offset += bytes.size
        } finally {
            bytes.fill(0)
        }
    }
    checkCancelled()
    output.flush()
}
