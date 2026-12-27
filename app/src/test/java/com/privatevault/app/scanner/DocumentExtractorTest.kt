package com.privatevault.app.scanner

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DocumentExtractorTest {

    @Test
    fun detectType_identifiesCoreDocuments() {
        assertEquals(DocumentType.AADHAAR, DocumentExtractor.detectType("Unique Identification Authority of India AADHAAR"))
        assertEquals(DocumentType.PASSPORT, DocumentExtractor.detectType("PASSPORT P<INDTEST<<USER"))
        assertEquals(DocumentType.VOTER_ID, DocumentExtractor.detectType("ELECTION COMMISSION OF INDIA ELECTOR"))
        assertEquals(DocumentType.BANK_CARD, DocumentExtractor.detectType("DEBIT VALID THRU 12/28 VISA"))
        assertEquals(DocumentType.BANK_DOCUMENT, DocumentExtractor.detectType("IFSC HDFC0001234 PASSBOOK"))
    }

    @Test
    fun detectType_returnsUnknownOnAmbiguousTie() {
        val mixed = "IFSC HDFC0001234 DEBIT VISA"
        assertEquals(DocumentType.UNKNOWN, DocumentExtractor.detectType(mixed))
    }

    @Test
    fun gateField_handlesForbiddenMaskedAndReviewTiers() {
        val otp = DocumentExtractor.gateField("otp", "123456", 100) { true }
        assertNull(otp.value)
        assertEquals(FieldConfidenceTier.BLANK_MANUAL, otp.tier)

        val pin = DocumentExtractor.gateField("atm_pin", "4321", 100) { true }
        assertNull(pin.value)

        val masked = DocumentExtractor.gateField("card", "XXXX XXXX XXXX 1234", 99) { false }
        assertTrue(masked.masked)
        assertEquals(FieldConfidenceTier.REVIEW, masked.tier)

        val review = DocumentExtractor.gateField("pan", "ABCDE1234F", 94, DocumentValidators::isValidPan)
        assertEquals("ABCDE1234F", review.value)
        assertEquals(FieldConfidenceTier.REVIEW, review.tier)

        val bad = DocumentExtractor.gateField("pan", "BAD", 99, DocumentValidators::isValidPan)
        assertNull(bad.value)
        assertFalse(bad.validated)
    }

    @Test
    fun validators_strictDateAndVerhoeffAndMasked() {
        assertNull(DocumentValidators.parseStrictDate("29/02/2026"))
        assertTrue(DocumentValidators.parseStrictDate("29/02/2028") != null)
        assertTrue(DocumentValidators.isMaskedNumber("4111 •••• •••• 1111"))
        assertFalse(DocumentValidators.isMaskedNumber("4111 1111 1111 1111"))
        assertFalse(DocumentValidators.isValidVerhoeff("234567890125"))
        assertTrue(DocumentValidators.isValidVerhoeff("234567890124"))
    }
}
