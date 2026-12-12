package com.biantivirus.security.ui.screens

import java.nio.ByteBuffer

/** Copies the cropped Y plane into tightly packed luminance bytes for ZXing. */
internal fun copyLumaPlane(
    buffer: ByteBuffer,
    imageWidth: Int,
    imageHeight: Int,
    rowStride: Int,
    pixelStride: Int,
    cropLeft: Int,
    cropTop: Int,
    cropWidth: Int,
    cropHeight: Int
): ByteArray? {
    if (imageWidth <= 0 || imageHeight <= 0 || rowStride <= 0 || pixelStride <= 0 ||
        cropLeft < 0 || cropTop < 0 || cropWidth <= 0 || cropHeight <= 0 ||
        cropLeft.toLong() + cropWidth > imageWidth || cropTop.toLong() + cropHeight > imageHeight ||
        rowStride.toLong() < imageWidth.toLong() * pixelStride
    ) return null

    val outputSize = cropWidth.toLong() * cropHeight
    if (outputSize > Int.MAX_VALUE) return null

    val base = buffer.position()
    val lastIndex = base.toLong() +
        (cropTop + cropHeight - 1L) * rowStride +
        (cropLeft + cropWidth - 1L) * pixelStride
    if (lastIndex >= buffer.limit()) return null

    val output = ByteArray(outputSize.toInt())
    var outIndex = 0
    for (y in 0 until cropHeight) {
        val rowStart = base + (cropTop + y) * rowStride + cropLeft * pixelStride
        for (x in 0 until cropWidth) {
            output[outIndex++] = buffer.get(rowStart + x * pixelStride)
        }
    }
    return output
}
