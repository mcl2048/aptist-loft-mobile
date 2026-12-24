package net.aptist.loft.foundation

import java.io.Closeable
import java.nio.ByteBuffer
import java.security.MessageDigest

class MailAssembly(size: Int, private val revision: String, private val instanceId: ULong) : Closeable {
    init { require(instanceId != 0uL) }
    private val bytes = ByteArray(size.also { require(it in 0..MailDocument.MAX_BYTES) })
    private var written = 0

    fun append(instanceId: ULong, offset: Int, chunk: ByteArray) {
        require(this.instanceId == instanceId && written >= 0 && written == offset && chunk.size <= 32768 && chunk.size <= bytes.size - written)
        chunk.copyInto(bytes, written)
        written += chunk.size
    }

    fun decode(): String {
        require(written == bytes.size)
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        require(digest.joinToString("") { (it.toInt() and 255).toString(16).padStart(2, '0') } == revision)
        return Charsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString()
    }

    override fun close() {
        bytes.fill(0)
        written = -1
    }
}
