package com.privatevault.app

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Calendar

class ExpiryDateMathTest {

    private fun calOf(year: Int, month1Based: Int, day: Int, hour: Int = 12): Calendar =
        Calendar.getInstance().apply {
            clear()
            set(year, month1Based - 1, day, hour, 0, 0)
        }

    @Test
    fun fullDate_futureTodayAndExpired() {
        val now = calOf(2026, 6, 15, 23)
        assertEquals(0, ExpiryCheckWorker.estimateDaysUntilExpiry(now, "15/06/2026"))
        assertEquals(1, ExpiryCheckWorker.estimateDaysUntilExpiry(now, "16/06/2026"))
        assertEquals(-1, ExpiryCheckWorker.estimateDaysUntilExpiry(now, "14/06/2026"))
        assertEquals(10, ExpiryCheckWorker.estimateDaysUntilExpiry(now, "25-06-2026"))
    }

    @Test
    fun shortMonthYear_usesLastDayOfMonth() {
        val now = calOf(2026, 2, 20)
        // 2026 is not a leap year -> Feb has 28 days
        assertEquals(8, ExpiryCheckWorker.estimateDaysUntilExpiry(now, "02/26"))
        assertEquals(8, ExpiryCheckWorker.estimateDaysUntilExpiry(now, "02/2026"))

        val leapNow = calOf(2028, 2, 20)
        // 2028 is a leap year -> Feb has 29 days
        assertEquals(9, ExpiryCheckWorker.estimateDaysUntilExpiry(leapNow, "02/28"))
    }

    @Test
    fun invalidDates_rejectedStrictly() {
        val now = calOf(2026, 6, 15)
        assertNull(ExpiryCheckWorker.estimateDaysUntilExpiry(now, "32/01/2026"))
        assertNull(ExpiryCheckWorker.estimateDaysUntilExpiry(now, "29/02/2026"))
        assertNull(ExpiryCheckWorker.estimateDaysUntilExpiry(now, "13/26"))
        assertNull(ExpiryCheckWorker.estimateDaysUntilExpiry(now, "No Expiry"))
        assertNull(ExpiryCheckWorker.estimateDaysUntilExpiry(now, ""))
    }

    @Test
    fun pastMonthYear_returnsNegative() {
        val now = calOf(2026, 6, 15)
        val days = ExpiryCheckWorker.estimateDaysUntilExpiry(now, "05/26")
        assertTrue(days != null && days < 0)
    }
}
