package com.privatevault.app.scanner

import java.io.File

enum class DocumentType {
    AADHAAR,
    PAN,
    PASSPORT,
    DRIVING_LICENCE,
    VOTER_ID,
    BANK_CARD,
    BANK_DOCUMENT,
    UNKNOWN
}

enum class FieldConfidenceTier {
    AUTO_FILL,   // 98..100 + validated
    REVIEW,      // 90..97 + validated
    BLANK_MANUAL // < 90 or failed validation
}

data class GatedField(
    val key: String,
    val value: String?,
    val confidence: Int,
    val tier: FieldConfidenceTier,
    val validated: Boolean,
    val masked: Boolean = false
)

/**
 * Offline document classification, strict confidence gating, targeted OCR error correction,
 * and safe temp-file cleanup. Never extracts or retains CVV, CVC, PIN, or OTP.
 */
object DocumentExtractor {

    private val FORBIDDEN_KEYS = setOf("cvv", "cvc", "pin", "otp", "atm_pin", "password")

    fun detectType(rawText: String): DocumentType {
        val t = rawText.uppercase()
        val scores = mutableMapOf<DocumentType, Int>()
        fun add(type: DocumentType, pts: Int) {
            scores[type] = (scores[type] ?: 0) + pts
        }

        if (t.contains("INCOME TAX DEPARTMENT") || t.contains("PERMANENT ACCOUNT NUMBER")) add(DocumentType.PAN, 5)
        if (Regex("\\b[A-Z]{5}[0-9]{4}[A-Z]\\b").containsMatchIn(t)) add(DocumentType.PAN, 3)

        if (t.contains("UNIQUE IDENTIFICATION") || t.contains("AADHAAR") || t.contains("MERA AADHAAR")) add(DocumentType.AADHAAR, 5)
        if (Regex("\\b[2-9][0-9]{3}\\s?[0-9]{4}\\s?[0-9]{4}\\b").containsMatchIn(t) && !t.contains("VID")) add(DocumentType.AADHAAR, 2)

        if (t.contains("PASSPORT") || t.contains("REPUBLIC OF INDIA")) add(DocumentType.PASSPORT, 4)
        if (t.contains("P<IND")) add(DocumentType.PASSPORT, 5)

        if (t.contains("DRIVING LICENCE") || t.contains("DRIVING LICENSE") || t.contains("UNION OF INDIA")) add(DocumentType.DRIVING_LICENCE, 4)
        if (t.contains("ELECTION COMMISSION") || t.contains("ELECTOR")) add(DocumentType.VOTER_ID, 5)

        if (t.contains("IFSC") || t.contains("PASSBOOK") || t.contains("ACCOUNT NO")) add(DocumentType.BANK_DOCUMENT, 4)
        if (t.contains("VALID THRU") || t.contains("DEBIT") || t.contains("CREDIT") || t.contains("RUPAY") || t.contains("VISA") || t.contains("MASTERCARD")) {
            add(DocumentType.BANK_CARD, 4)
        }

        val sorted = scores.entries.sortedByDescending { it.value }
        if (sorted.isEmpty() || sorted[0].value < 4) return DocumentType.UNKNOWN
        if (sorted.size >= 2 && (sorted[0].value - sorted[1].value) < 2) return DocumentType.UNKNOWN
        return sorted[0].key
    }

    /** Context-only numeric OCR correction. Never call this on personal names or addresses. */
    fun correctNumericOcr(raw: String): String {
        val sb = StringBuilder(raw.length)
        for (ch in raw.uppercase()) {
            val mapped = when (ch) {
                'O' -> '0'
                'I', 'L' -> '1'
                'S' -> '5'
                'B' -> '8'
                'Z' -> '2'
                'G' -> '6'
                else -> ch
            }
            sb.append(mapped)
        }
        return sb.toString()
    }

    fun gateField(
        key: String,
        rawValue: String?,
        confidence: Int,
        validator: (String) -> Boolean
    ): GatedField {
        val normKey = key.lowercase().trim()
        if (normKey in FORBIDDEN_KEYS) {
            return GatedField(key, null, 0, FieldConfidenceTier.BLANK_MANUAL, validated = false)
        }
        val cleaned = rawValue?.trim().orEmpty()
        if (cleaned.isEmpty()) {
            return GatedField(key, null, 0, FieldConfidenceTier.BLANK_MANUAL, validated = false)
        }
        if (DocumentValidators.isMaskedNumber(cleaned)) {
            return GatedField(key, cleaned, confidence.coerceIn(0, 100), FieldConfidenceTier.REVIEW, validated = true, masked = true)
        }
        val ok = validator(cleaned)
        if (!ok || confidence < 90) {
            return GatedField(key, null, confidence.coerceIn(0, 100), FieldConfidenceTier.BLANK_MANUAL, validated = ok)
        }
        val tier = if (confidence >= 98) FieldConfidenceTier.AUTO_FILL else FieldConfidenceTier.REVIEW
        return GatedField(key, cleaned, confidence.coerceIn(0, 100), tier, validated = true)
    }

    /** Overwrites and removes a temporary decrypted/captured image file. */
    fun clearTempFile(file: File?) {
        if (file == null || !file.exists()) return
        try {
            val len = file.length()
            if (len in 1..10_485_760L) {
                file.outputStream().use { out ->
                    val zeros = ByteArray(4096)
                    var remaining = len
                    while (remaining > 0) {
                        val chunk = minOf(remaining, zeros.size.toLong()).toInt()
                        out.write(zeros, 0, chunk)
                        remaining -= chunk
                    }
                    out.flush()
                }
            }
        } catch (_: Exception) {
            // Best-effort overwrite before unlink
        } finally {
            file.delete()
        }
    }
}
