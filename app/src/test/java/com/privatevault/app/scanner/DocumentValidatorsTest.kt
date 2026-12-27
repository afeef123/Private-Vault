package com.privatevault.app.scanner

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Automated regression tests using strictly synthetic / fake sample data.
 */
class DocumentValidatorsTest {

    @Test
    fun panValidation_checksStructure() {
        assertTrue(DocumentValidators.isValidPan("ABCDE1234F"))
        assertFalse(DocumentValidators.isValidPan("12345ABCDE"))
        assertFalse(DocumentValidators.isValidPan("ABCDE123F"))
    }

    @Test
    fun ifscValidation_distinguishesFromMicr() {
        assertTrue(DocumentValidators.isValidIfsc("HDFC0001234"))
        assertFalse(DocumentValidators.isValidIfsc("676240002")) // MICR format
        assertFalse(DocumentValidators.isValidIfsc("HDFC1001234")) // 5th char must be 0
    }

    @Test
    fun pinCodeValidation_rejectsLeadingZero() {
        assertTrue(DocumentValidators.isValidPinCode("676121"))
        assertFalse(DocumentValidators.isValidPinCode("076121"))
        assertFalse(DocumentValidators.isValidPinCode("67612"))
    }

    @Test
    fun luhnValidation_usesSyntheticTestCard() {
        assertTrue(DocumentValidators.isValidLuhn("4111 1111 1111 1111"))
        assertFalse(DocumentValidators.isValidLuhn("4111 1111 1111 1112"))
    }

    @Test
    fun mrzCheckDigit_validatesSyntheticSegment() {
        assertTrue(DocumentValidators.isValidMrzCheckDigit("L898902C3", '6'))
        assertFalse(DocumentValidators.isValidMrzCheckDigit("L898902C3", '9'))
    }

    @Test
    fun dateOrder_enforcesLogicalSequence() {
        val dob = DocumentValidators.parseStrictDate("15/08/1995")
        val issue = DocumentValidators.parseStrictDate("10/01/2020")
        val expiry = DocumentValidators.parseStrictDate("09/01/2030")
        assertTrue(DocumentValidators.isValidDateOrder(dob, issue, expiry))
        assertFalse(DocumentValidators.isValidDateOrder(issue, dob, expiry))
    }

    @Test
    fun gateField_blocksForbiddenAndLowConfidence() {
        val cvv = DocumentExtractor.gateField("cvv", "123", 100) { true }
        assertNull(cvv.value)
        assertEquals(FieldConfidenceTier.BLANK_MANUAL, cvv.tier)

        val lowPan = DocumentExtractor.gateField("pan", "ABCDE1234F", 82, DocumentValidators::isValidPan)
        assertNull(lowPan.value)
        assertEquals(FieldConfidenceTier.BLANK_MANUAL, lowPan.tier)

        val highPan = DocumentExtractor.gateField("pan", "ABCDE1234F", 99, DocumentValidators::isValidPan)
        assertEquals("ABCDE1234F", highPan.value)
        assertEquals(FieldConfidenceTier.AUTO_FILL, highPan.tier)
    }

    @Test
    fun correctNumericOcr_replacesExpectedDigitsOnly() {
        assertEquals("015826", DocumentExtractor.correctNumericOcr("OISBZ6"))
    }

    @Test
    fun detectType_neverForcesUncertainText() {
        assertEquals(DocumentType.UNKNOWN, DocumentExtractor.detectType("random receipt total 250"))
        assertEquals(DocumentType.PAN, DocumentExtractor.detectType("INCOME TAX DEPARTMENT ABCDE1234F"))
    }
}
