package net.aptist.loft.service

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertSame
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.IOException
import java.net.URI
import javax.net.ssl.HttpsURLConnection

class HubTransportTest {
    @Test fun consumesOnlyTheDeclaredBudgetEvenWithoutAContentLength() {
        val exact = ByteArray(65_536) { it.toByte() }
        assertArrayEquals(exact, readHubBody(ByteArrayInputStream(exact), exact.size) {})
        assertThrows(HubResponseTooLarge::class.java) {
            readHubBody(ByteArrayInputStream(exact + 0.toByte()), exact.size) {}
        }
    }

    @Test fun cancellationIsCheckedBeforeReadingTheBody() {
        assertThrows(IOException::class.java) {
            readHubBody(ByteArrayInputStream(byteArrayOf(1)), 2) { throw IOException() }
        }
    }

    @Test fun unverifiedTrustIsOptInAndLimitedToTheSelectedWordPressConnection() {
        val uri = URI("https://wordpress.example.invalid")
        val connection = uri.toURL().openConnection() as HttpsURLConnection
        val factory = connection.sslSocketFactory
        val verifier = connection.hostnameVerifier

        configureWordPressTls(connection, uri, wordpress = true, trustUnverified = false, certificatePin = null)
        assertSame(factory, connection.sslSocketFactory)
        assertSame(verifier, connection.hostnameVerifier)
        assertThrows(IOException::class.java) {
            configureWordPressTls(connection, uri, wordpress = false, trustUnverified = true, certificatePin = null)
        }
        assertSame(factory, connection.sslSocketFactory)

        configureWordPressTls(connection, uri, wordpress = true, trustUnverified = true, certificatePin = null)
        assertNotSame(factory, connection.sslSocketFactory)
        assertTrue(connection.hostnameVerifier.verify("wordpress.example.invalid", null))
        assertFalse(connection.hostnameVerifier.verify("other.example.invalid", null))
        val next = uri.toURL().openConnection() as HttpsURLConnection
        assertSame(factory, next.sslSocketFactory)
        assertSame(verifier, next.hostnameVerifier)
    }
}
