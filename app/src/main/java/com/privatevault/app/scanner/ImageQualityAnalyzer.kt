package com.privatevault.app.scanner

import android.graphics.Bitmap
import android.graphics.Color
import kotlin.math.max

sealed class ImageQualityResult {
    data class Acceptable(
        val blurScore: Double,
        val avgLuminance: Double,
        val glareRatio: Double
    ) : ImageQualityResult()

    data class NeedsRescan(
        val reason: String,
        val blurScore: Double,
        val avgLuminance: Double,
        val glareRatio: Double
    ) : ImageQualityResult()
}

/**
 * Offline, on-device image quality gate for Document Scanner.
 * Checks blur (Laplacian variance), low light, and glare ratio without logging pixel/text data.
 */
object ImageQualityAnalyzer {

    fun analyze(
        bitmap: Bitmap,
        minBlurVariance: Double = 90.0,
        minLuminance: Double = 55.0,
        maxGlareRatio: Double = 0.045
    ): ImageQualityResult {
        val scaled = scaleDown(bitmap, maxSide = 512)
        try {
            val w = scaled.width
            val h = scaled.height
            val pixels = IntArray(w * h)
            val gray = IntArray(w * h)
            scaled.getPixels(pixels, 0, w, 0, 0, w, h)

            var lumSum = 0.0
            var glareCount = 0
            for (i in pixels.indices) {
                val p = pixels[i]
                val lum = (0.299 * Color.red(p) + 0.587 * Color.green(p) + 0.114 * Color.blue(p)).toInt()
                gray[i] = lum
                lumSum += lum
                if (lum >= 245) glareCount++
            }

            val avgLum = lumSum / max(1, gray.size)
            val glareRatio = glareCount.toDouble() / max(1, gray.size)
            val blurVar = laplacianVariance(gray, w, h)

            return when {
                avgLum < minLuminance -> ImageQualityResult.NeedsRescan(
                    "Image is too dark — move to brighter light",
                    blurVar,
                    avgLum,
                    glareRatio
                )
                glareRatio > maxGlareRatio -> ImageQualityResult.NeedsRescan(
                    "Glare detected — tilt the document slightly",
                    blurVar,
                    avgLum,
                    glareRatio
                )
                blurVar < minBlurVariance -> ImageQualityResult.NeedsRescan(
                    "Image is blurry — hold steady and rescan",
                    blurVar,
                    avgLum,
                    glareRatio
                )
                else -> ImageQualityResult.Acceptable(blurVar, avgLum, glareRatio)
            }
        } finally {
            if (scaled !== bitmap && !scaled.isRecycled) {
                scaled.recycle()
            }
        }
    }

    /** Creates a contrast-stretched grayscale copy for a secondary OCR pass. */
    fun enhanceContrast(src: Bitmap): Bitmap {
        val w = src.width
        val h = src.height
        val pixels = IntArray(w * h)
        src.getPixels(pixels, 0, w, 0, 0, w, h)

        var minL = 255
        var maxL = 0
        val lum = IntArray(w * h)
        for (i in pixels.indices) {
            val p = pixels[i]
            val l = (0.299 * Color.red(p) + 0.587 * Color.green(p) + 0.114 * Color.blue(p)).toInt()
            lum[i] = l
            if (l < minL) minL = l
            if (l > maxL) maxL = l
        }

        val range = max(1, maxL - minL)
        val out = IntArray(w * h)
        for (i in pixels.indices) {
            val stretched = (((lum[i] - minL) * 255) / range).coerceIn(0, 255)
            out[i] = Color.rgb(stretched, stretched, stretched)
        }
        return Bitmap.createBitmap(out, w, h, Bitmap.Config.ARGB_8888)
    }

    private fun laplacianVariance(gray: IntArray, w: Int, h: Int): Double {
        if (w < 3 || h < 3) return 0.0
        var sum = 0.0
        var sumSq = 0.0
        var count = 0
        for (y in 1 until h - 1) {
            val row = y * w
            for (x in 1 until w - 1) {
                val c = gray[row + x]
                val lap = (gray[row - w + x] + gray[row + w + x] +
                    gray[row + x - 1] + gray[row + x + 1] - 4 * c).toDouble()
                sum += lap
                sumSq += lap * lap
                count++
            }
        }
        if (count == 0) return 0.0
        val mean = sum / count
        return max(0.0, (sumSq / count) - (mean * mean))
    }

    private fun scaleDown(bitmap: Bitmap, maxSide: Int): Bitmap {
        val largest = max(bitmap.width, bitmap.height)
        if (largest <= maxSide) return bitmap
        val ratio = maxSide.toFloat() / largest
        return Bitmap.createScaledBitmap(
            bitmap,
            max(1, (bitmap.width * ratio).toInt()),
            max(1, (bitmap.height * ratio).toInt()),
            true
        )
    }
}
