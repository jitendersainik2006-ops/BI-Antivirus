package com.biantivirus.security

import com.biantivirus.security.ui.screens.copyLumaPlane
import java.nio.ByteBuffer
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertNull
import org.junit.Test

class QrFrameBufferTest {

    @Test
    fun copiesRowsIgnoringCameraPadding() {
        val input = ByteBuffer.wrap(byteArrayOf(1, 2, 90, 90, 3, 4, 91, 91))
        val actual = copyLumaPlane(
            input, imageWidth = 2, imageHeight = 2, rowStride = 4, pixelStride = 1,
            cropLeft = 0, cropTop = 0, cropWidth = 2, cropHeight = 2
        )
        assertArrayEquals(byteArrayOf(1, 2, 3, 4), actual)
    }

    @Test
    fun respectsPixelStrideAndCropOrigin() {
        val input = ByteBuffer.wrap(byteArrayOf(
            10, 90, 20, 90, 30, 90, 40, 90,
            50, 90, 60, 90, 70, 90, 80, 90
        ))
        val actual = copyLumaPlane(
            input, imageWidth = 4, imageHeight = 2, rowStride = 8, pixelStride = 2,
            cropLeft = 1, cropTop = 0, cropWidth = 2, cropHeight = 2
        )
        assertArrayEquals(byteArrayOf(20, 30, 60, 70), actual)
    }

    @Test
    fun rejectsInvalidOrTruncatedPlaneLayouts() {
        val invalidStride = copyLumaPlane(
            ByteBuffer.wrap(byteArrayOf(1, 2, 3, 4)), imageWidth = 2, imageHeight = 2,
            rowStride = 1, pixelStride = 1, cropLeft = 0, cropTop = 0, cropWidth = 2, cropHeight = 2
        )
        val truncated = copyLumaPlane(
            ByteBuffer.wrap(byteArrayOf(1, 2, 3)), imageWidth = 2, imageHeight = 2,
            rowStride = 2, pixelStride = 1, cropLeft = 0, cropTop = 0, cropWidth = 2, cropHeight = 2
        )
        assertNull(invalidStride)
        assertNull(truncated)
    }
}
