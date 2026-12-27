package com.privatevault.app.scanner

import java.time.LocalDate
import java.time.format.DateTimeFormatter
import java.time.format.ResolverStyle

/**
 * Pure Kotlin format & checksum validators for offline Document Scanner.
 * Structural validation only — never treated as proof of document authenticity.
 */
object DocumentValidators {

    private val PAN_REGEX = Regex("^[A-Z]{5}[0-9]{4}[A-Z]$")
    private val IFSC_REGEX = Regex("^[A-Z]{4}0[A-Z0-9]{6}$")
    private val PIN_REGEX = Regex("^[1-9][0-9]{5}$")
    private val PASSPORT_IN_REGEX = Regex("^[A-Z][0-9]{7}$")
    private val DATE_FMT = DateTimeFormatter.ofPattern("dd/MM/uuuu").withResolverStyle(ResolverStyle.STRICT)

    private val D = arrayOf(
        intArrayOf(0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
        intArrayOf(1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
        intArrayOf(2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
        intArrayOf(3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
        intArrayOf(4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
        intArrayOf(5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
        intArrayOf(6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
        intArrayOf(7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
        intArrayOf(8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
        intArrayOf(9, 8, 7, 6, 5, 4, 3, 2, 1, 0)
    )

    private val P = arrayOf(
        intArrayOf(0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
        intArrayOf(1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
        intArrayOf(5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
        intArrayOf(8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
        intArrayOf(9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
        intArrayOf(4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
        intArrayOf(2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
        intArrayOf(7, 0, 4, 6, 9, 1, 3, 2, 5, 8)
    )

    private val MRZ_WEIGHTS = intArrayOf(7, 3, 1)

    fun isValidVerhoeff(raw: String): Boolean {
        val digits = raw.replace(Regex("[\\s-]"), "")
        if (digits.length != 12 || !digits.all(Char::isDigit)) return false
        var c = 0
        for (i in digits.indices) {
            val ch = digits[digits.length - 1 - i]
            c = D[c][P[i % 8][ch - '0']]
        }
        return c == 0
    }

    fun isValidLuhn(raw: String): Boolean {
        val digits = raw.replace(Regex("[\\s-]"), "")
        if (digits.length !in 13..19 || !digits.all(Char::isDigit)) return false
        var sum = 0
        var double = false
        for (i in digits.length - 1 downTo 0) {
            var d = digits[i] - '0'
            if (double) {
                d *= 2
                if (d > 9) d -= 9
            }
            sum += d
            double = !double
        }
        return sum % 10 == 0
    }

    fun isValidPan(raw: String): Boolean = PAN_REGEX.matches(raw.trim().uppercase())

    fun isValidIfsc(raw: String): Boolean = IFSC_REGEX.matches(raw.trim().uppercase())

    fun isValidPinCode(raw: String): Boolean = PIN_REGEX.matches(raw.trim())

    fun isValidIndianPassport(raw: String): Boolean = PASSPORT_IN_REGEX.matches(raw.trim().uppercase())

    /** ICAO 9303 MRZ check digit validation. */
    fun isValidMrzCheckDigit(data: String, checkDigit: Char): Boolean {
        if (!checkDigit.isDigit()) return false
        var sum = 0
        data.uppercase().forEachIndexed { idx, ch ->
            val v = when (ch) {
                in '0'..'9' -> ch - '0'
                in 'A'..'Z' -> (ch - 'A') + 10
                '<' -> 0
                else -> return false
            }
            sum += v * MRZ_WEIGHTS[idx % 3]
        }
        return (sum % 10) == (checkDigit - '0')
    }

    fun parseStrictDate(ddMmYyyy: String): LocalDate? {
        return try {
            LocalDate.parse(ddMmYyyy.trim(), DATE_FMT)
        } catch (_: Exception) {
            null
        }
    }

    fun isValidDateOrder(dob: LocalDate?, issue: LocalDate?, expiry: LocalDate?): Boolean {
        if (dob != null && issue != null && !issue.isAfter(dob)) return false
        if (issue != null && expiry != null && !expiry.isAfter(issue)) return false
        if (dob != null && expiry != null && !expiry.isAfter(dob)) return false
        return true
    }

    fun isMaskedNumber(raw: String): Boolean {
        val up = raw.uppercase()
        return up.contains("X") || up.contains("*") || up.contains("•")
    }
}
