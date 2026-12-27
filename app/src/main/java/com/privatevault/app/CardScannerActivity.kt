package com.privatevault.app

import com.privatevault.app.scanner.DocumentValidators

import android.app.Activity
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.PorterDuff
import android.graphics.PorterDuffXfermode
import android.graphics.RectF
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.os.SystemClock
import android.util.Base64
import android.util.TypedValue
import android.view.Gravity
import android.view.MotionEvent
import android.view.ScaleGestureDetector
import android.view.View
import android.view.WindowManager
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import androidx.annotation.OptIn
import androidx.appcompat.app.AppCompatActivity
import androidx.camera.core.Camera
import androidx.camera.core.CameraSelector
import androidx.camera.core.ExperimentalGetImage
import androidx.camera.core.FocusMeteringAction
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.core.content.ContextCompat
import com.google.mlkit.vision.common.InputImage
import com.google.mlkit.vision.text.Text
import com.google.mlkit.vision.text.TextRecognition
import com.google.mlkit.vision.text.latin.TextRecognizerOptions
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

class CardScannerActivity : AppCompatActivity() {

    private lateinit var previewView: PreviewView
    private lateinit var overlayView: CardOverlayView
    private lateinit var statusText: TextView
    private lateinit var torchBtn: TextView
    private lateinit var cameraExecutor: ExecutorService
    private val recognizer by lazy { TextRecognition.getClient(TextRecognizerOptions.DEFAULT_OPTIONS) }

    private var camera: Camera? = null
    private var torchOn = false
    private var lastAnalyzeMs = 0L
    private val isProcessing = AtomicBoolean(false)
    private val isDone = AtomicBoolean(false)

    // Rolling best fields gathered across live frames
    private var bestNumber = ""
    private var bestLuhn = false
    private var bestExpiry = ""
    private var bestHolder = ""
    private var bestBank = ""
    private var bestIfsc = ""
    private var bestAccountNo = ""
    private var bestNetwork = ""
    private var bestTitle = ""
    private var bestKind = "card"
    private var lastRawText = ""
    private var stableHits = 0
    private var lastCandidateDigits = ""

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // Block screenshots during live card scanning
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)

        cameraExecutor = Executors.newSingleThreadExecutor()

        val root = FrameLayout(this).apply {
            setBackgroundColor(Color.BLACK)
        }

        previewView = PreviewView(this).apply {
            scaleType = PreviewView.ScaleType.FILL_CENTER
        }
        root.addView(previewView, FrameLayout.LayoutParams(
            FrameLayout.LayoutParams.MATCH_PARENT,
            FrameLayout.LayoutParams.MATCH_PARENT
        ))

        overlayView = CardOverlayView(this)
        root.addView(overlayView, FrameLayout.LayoutParams(
            FrameLayout.LayoutParams.MATCH_PARENT,
            FrameLayout.LayoutParams.MATCH_PARENT
        ))

        // Top Bar (Close + Title + Torch)
        val topBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(dp(16), dp(42), dp(16), dp(12))
        }

        val closeBtn = makePillButton("✕", 40).apply {
            setOnClickListener { finish() }
        }
        val titleTv = TextView(this).apply {
            text = "Live Card Scanner"
            setTextColor(Color.WHITE)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f)
            typeface = Typeface.DEFAULT_BOLD
            gravity = Gravity.CENTER
        }
        torchBtn = makePillButton("⚡", 40).apply {
            setOnClickListener {
                torchOn = !torchOn
                camera?.cameraControl?.enableTorch(torchOn)
                alpha = if (torchOn) 1f else 0.72f
            }
        }
        topBar.addView(closeBtn, LinearLayout.LayoutParams(dp(40), dp(40)))
        topBar.addView(titleTv, LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f))
        topBar.addView(torchBtn, LinearLayout.LayoutParams(dp(40), dp(40)))

        root.addView(topBar, FrameLayout.LayoutParams(
            FrameLayout.LayoutParams.MATCH_PARENT,
            FrameLayout.LayoutParams.WRAP_CONTENT,
            Gravity.TOP
        ))

        // Bottom Controls (Live Status + Manual Capture Button)
        val bottomBar = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            setPadding(dp(20), dp(12), dp(20), dp(42))
        }

        statusText = TextView(this).apply {
            text = "Align card inside frame • Scanning live offline"
            setTextColor(Color.WHITE)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.5f)
            gravity = Gravity.CENTER
            setPadding(dp(16), dp(9), dp(16), dp(9))
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = dp(99).toFloat()
                setColor(Color.argb(175, 15, 23, 42))
                setStroke(dp(1), Color.argb(70, 255, 255, 255))
            }
        }

        val captureBtn = TextView(this).apply {
            text = "Capture Now"
            setTextColor(Color.WHITE)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
            typeface = Typeface.DEFAULT_BOLD
            gravity = Gravity.CENTER
            setPadding(dp(28), dp(13), dp(28), dp(13))
            background = GradientDrawable().apply {
                shape = GradientDrawable.RECTANGLE
                cornerRadius = dp(99).toFloat()
                setColor(Color.parseColor("#10B981"))
            }
            setOnClickListener { finishWithBestResult(force = true) }
        }

        val hintTv = TextView(this).apply {
            text = "Auto-captures when card number locks • Tap Capture for back/CVV"
            setTextColor(Color.argb(200, 226, 232, 240))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
            gravity = Gravity.CENTER
            setPadding(0, dp(10), 0, 0)
        }

        bottomBar.addView(statusText)
        bottomBar.addView(View(this), LinearLayout.LayoutParams(1, dp(14)))
        bottomBar.addView(captureBtn)
        bottomBar.addView(hintTv)

        root.addView(bottomBar, FrameLayout.LayoutParams(
            FrameLayout.LayoutParams.MATCH_PARENT,
            FrameLayout.LayoutParams.WRAP_CONTENT,
            Gravity.BOTTOM
        ))

        setContentView(root)
        startCamera()
    }

    private fun makePillButton(label: String, sizeDp: Int): TextView = TextView(this).apply {
        text = label
        setTextColor(Color.WHITE)
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f)
        gravity = Gravity.CENTER
        background = GradientDrawable().apply {
            shape = GradientDrawable.OVAL
            setColor(Color.argb(150, 15, 23, 42))
            setStroke(dp(1), Color.argb(80, 255, 255, 255))
        }
    }

    private fun dp(v: Int): Int =
        TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v.toFloat(), resources.displayMetrics).toInt()

    private fun startCamera() {
        val future = ProcessCameraProvider.getInstance(this)
        future.addListener({
            runCatching {
                val provider = future.get()
                val preview = Preview.Builder().build().also {
                    it.setSurfaceProvider(previewView.surfaceProvider)
                }

                val analysis = ImageAnalysis.Builder()
                    .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                    .build()
                    .also { it.setAnalyzer(cameraExecutor, ::analyzeFrame) }

                provider.unbindAll()
                camera = provider.bindToLifecycle(
                    this, CameraSelector.DEFAULT_BACK_CAMERA, preview, analysis
                )
                val scaleDetector = ScaleGestureDetector(this, object : ScaleGestureDetector.SimpleOnScaleGestureListener() {
                    override fun onScale(detector: ScaleGestureDetector): Boolean {
                        val cam = camera ?: return false
                        val z = cam.cameraInfo.zoomState.value ?: return false
                        cam.cameraControl.setZoomRatio((z.zoomRatio * detector.scaleFactor).coerceIn(z.minZoomRatio, z.maxZoomRatio))
                        return true
                    }
                })
                previewView.setOnTouchListener { v, ev ->
                    scaleDetector.onTouchEvent(ev)
                    if (ev.action == MotionEvent.ACTION_UP && !scaleDetector.isInProgress) {
                        val pt = previewView.meteringPointFactory.createPoint(ev.x, ev.y)
                        camera?.cameraControl?.startFocusAndMetering(FocusMeteringAction.Builder(pt).build())
                        v.performClick()
                    }
                    true
                }
            }.onFailure {
                setResult(Activity.RESULT_CANCELED, Intent().putExtra("error", "Could not start live camera"))
                finish()
            }
        }, ContextCompat.getMainExecutor(this))
    }

    @OptIn(ExperimentalGetImage::class)
    private fun analyzeFrame(imageProxy: ImageProxy) {
        if (isDone.get()) {
            imageProxy.close()
            return
        }
        val now = SystemClock.elapsedRealtime()
        if (now - lastAnalyzeMs < 380L || !isProcessing.compareAndSet(false, true)) {
            imageProxy.close()
            return
        }
        lastAnalyzeMs = now

        val mediaImage = imageProxy.image
        if (mediaImage == null) {
            isProcessing.set(false)
            imageProxy.close()
            return
        }

        // Lightweight Y-plane luminance & glare check (samples every 16th byte)
        try {
            val yPlane = imageProxy.planes.firstOrNull()?.buffer
            if (yPlane != null) {
                yPlane.rewind()
                var sum = 0L; var bright = 0; var samples = 0
                val step = 16
                val limit = yPlane.remaining()
                var i = 0
                while (i < limit) {
                    val v = yPlane.get(i).toInt() and 0xFF
                    sum += v
                    if (v >= 250) bright++
                    samples++
                    i += step
                }
                if (samples > 0) {
                    val avg = sum / samples
                    val glarePct = (bright * 100) / samples
                    if (avg < 55 && !bestLuhn) {
                        runOnUiThread { statusText.text = "Improve lighting — try Flashlight" }
                    } else if (glarePct > 12 && !bestLuhn) {
                        runOnUiThread { statusText.text = "Avoid reflection — tilt slightly" }
                    }
                }
            }
        } catch (_: Exception) {}

        val input = InputImage.fromMediaImage(mediaImage, imageProxy.imageInfo.rotationDegrees)
        recognizer.process(input)
            .addOnSuccessListener { visionText ->
                if (!isDone.get()) processVisionText(visionText)
            }
            .addOnCompleteListener {
                isProcessing.set(false)
                imageProxy.close()
            }
    }

    private fun processVisionText(vt: Text) {
        val raw = vt.text
        if (raw.isBlank()) return
        lastRawText = raw

        val lines = extractSortedLines(vt)
        val parsed = CardOcrParser.parse(raw, lines)

        val num = parsed.optString("number")
        val luhn = parsed.optBoolean("luhnValid", false)
        val exp = parsed.optString("expiry")
        val holder = parsed.optString("holder")
        val bank = parsed.optString("bank")
        val net = parsed.optString("network")
        val title = parsed.optString("title")
        val kind = parsed.optString("kind", "card")

        if (num.isNotEmpty() && (luhn || bestNumber.isEmpty())) {
            bestNumber = num
            bestLuhn = luhn
            bestKind = kind
        }
        if (exp.isNotEmpty()) bestExpiry = exp
        if (holder.isNotEmpty()) bestHolder = holder
        val ifsc = parsed.optString("ifsc")
        val accNo = parsed.optString("accountNumber")
        if (bank.isNotEmpty()) bestBank = bank
        if (ifsc.isNotEmpty()) bestIfsc = ifsc
        if (accNo.isNotEmpty()) bestAccountNo = accNo
        if (net.isNotEmpty()) bestNetwork = net
        if (title.isNotEmpty()) bestTitle = title

        val currentDigits = if (luhn) num.filter { it.isDigit() } else ""
        if (luhn && currentDigits.length in 14..16) {
            if (currentDigits == lastCandidateDigits) stableHits++
            else {
                lastCandidateDigits = currentDigits
                stableHits = 1
            }
        }

        runOnUiThread {
            val found = mutableListOf<String>()
            if (bestNumber.isNotEmpty()) found.add("Card No.")
            if (bestExpiry.isNotEmpty()) found.add("Exp")
            if (bestHolder.isNotEmpty()) found.add("Name")
            if (bestBank.isNotEmpty() || bestNetwork.isNotEmpty()) found.add("Bank")
            // CVV intentionally not captured for security

            if (bestLuhn) {
                overlayView.setMatched(true)
                statusText.text = "Card Locked (${found.joinToString(" • ")})"
            } else if (found.isNotEmpty()) {
                statusText.text = "Detected: ${found.joinToString(" • ")} — Hold steady"
            }

            // Auto-finish smoothly once the same Luhn-valid card number is confirmed twice (or has expiry)
            if (bestLuhn && (stableHits >= 2 || (stableHits >= 1 && bestExpiry.isNotEmpty()))) {
                finishWithBestResult(force = false)
            }
        }
    }

    private fun finishWithBestResult(force: Boolean) {
        if (!isDone.compareAndSet(false, true)) return

        var dataUrl = ""
        runCatching {
            val bmp = previewView.bitmap
            if (bmp != null) {
                val maxDim = 1280f
                val scale = minOf(maxDim / bmp.width, maxDim / bmp.height, 1f)
                val outBmp = if (scale < 1f) {
                    Bitmap.createScaledBitmap(
                        bmp,
                        (bmp.width * scale).toInt().coerceAtLeast(1),
                        (bmp.height * scale).toInt().coerceAtLeast(1),
                        true
                    )
                } else bmp
                val baos = ByteArrayOutputStream()
                outBmp.compress(Bitmap.CompressFormat.JPEG, 86, baos)
                val b64 = Base64.encodeToString(baos.toByteArray(), Base64.NO_WRAP)
                dataUrl = "data:image/jpeg;base64,$b64"
                if (outBmp !== bmp && !outBmp.isRecycled) outBmp.recycle()
                if (!bmp.isRecycled) bmp.recycle()
            }
        }

        val json = JSONObject().apply {
            put("kind", bestKind)
            put("title", bestTitle)
            put("number", bestNumber)
            put("luhnValid", bestLuhn)
            put("expiry", bestExpiry)
            put("holder", bestHolder)
            put("cvv", "")
            put("bank", bestBank)
            put("ifsc", bestIfsc)
            put("accountNumber", bestAccountNo)
            put("network", bestNetwork)
            put("rawText", lastRawText.take(600))
        }

        val intent = Intent().apply {
            putExtra("ocrJson", json.toString())
            putExtra("dataUrl", dataUrl)
            putExtra("fileName", if (force) "Card_Capture.jpg" else "Live_Card_Scan.jpg")
        }
        setResult(Activity.RESULT_OK, intent)
        finish()
    }

    private fun extractSortedLines(vt: Text): List<String> {
        data class L(val top: Int, val left: Int, val text: String)
        val items = mutableListOf<L>()
        for (block in vt.textBlocks) {
            for (line in block.lines) {
                val t = line.text.trim()
                if (t.isNotEmpty()) {
                    val b = line.boundingBox
                    items.add(L(b?.top ?: 0, b?.left ?: 0, t))
                }
            }
        }
        return items.sortedWith(compareBy<L> { it.top / 20 }.thenBy { it.left }).map { it.text }
    }

    override fun onDestroy() {
        isDone.set(true)
        cameraExecutor.shutdown()
        runCatching { recognizer.close() }
        super.onDestroy()
    }

    /** Translucent viewfinder mask with an ISO 7810 card cutout (1.586:1 ratio). */
    private class CardOverlayView(context: android.content.Context) : View(context) {
        private var matched = false
        private val dimPaint = Paint().apply { color = Color.argb(155, 5, 8, 15) }
        private val clearPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            xfermode = PorterDuffXfermode(PorterDuff.Mode.CLEAR)
        }
        private val borderPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            style = Paint.Style.STROKE
            strokeWidth = 6f
            color = Color.WHITE
        }
        private val cornerPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply {
            style = Paint.Style.STROKE
            strokeWidth = 12f
            strokeCap = Paint.Cap.ROUND
            color = Color.parseColor("#10B981")
        }

        init { setLayerType(LAYER_TYPE_SOFTWARE, null) }

        fun setMatched(ok: Boolean) {
            if (matched != ok) {
                matched = ok
                borderPaint.color = if (ok) Color.parseColor("#10B981") else Color.WHITE
                invalidate()
            }
        }

        override fun onDraw(canvas: Canvas) {
            super.onDraw(canvas)
            canvas.drawRect(0f, 0f, width.toFloat(), height.toFloat(), dimPaint)
            val cardW = width * 0.88f
            val cardH = cardW / 1.586f
            val left = (width - cardW) / 2f
            val top = (height - cardH) / 2f - height * 0.04f
            val rect = RectF(left, top, left + cardW, top + cardH)
            val r = 34f
            canvas.drawRoundRect(rect, r, r, clearPaint)
            canvas.drawRoundRect(rect, r, r, borderPaint)

            // Crisp emerald corner brackets
            val cl = 54f
            canvas.drawLine(left, top + cl, left, top + r, cornerPaint)
            canvas.drawLine(left + r, top, left + cl, top, cornerPaint)
            canvas.drawLine(left + cardW - cl, top, left + cardW - r, top, cornerPaint)
            canvas.drawLine(left + cardW, top + r, left + cardW, top + cl, cornerPaint)
            canvas.drawLine(left, top + cardH - cl, left, top + cardH - r, cornerPaint)
            canvas.drawLine(left + r, top + cardH, left + cl, top + cardH, cornerPaint)
            canvas.drawLine(left + cardW - cl, top + cardH, left + cardW - r, top + cardH, cornerPaint)
            canvas.drawLine(left + cardW, top + cardH - r, left + cardW, top + cardH - cl, cornerPaint)
        }
    }
}

/** Shared offline credit/debit card & ID parser used by both live CameraX and gallery OCR. */
object CardOcrParser {

    private fun normalizeDigits(s: String): String = buildString {
        for (ch in s) {
            when (ch) {
                'O', 'o' -> append('0')
                'I', 'i', 'l', '|' -> append('1')
                'Z', 'z' -> append('2')
                'S', 's' -> append('5')
                'G' -> append('6')
                'B' -> append('8')
                else -> append(ch)
            }
        }
    }

    private fun isValidLuhn(digits: String): Boolean {
        if (digits.length < 13 || digits.length > 19 || !digits.all { it.isDigit() }) return false
        var sum = 0
        var dbl = false
        for (i in digits.length - 1 downTo 0) {
            var d = digits[i] - '0'
            if (dbl) { d *= 2; if (d > 9) d -= 9 }
            sum += d
            dbl = !dbl
        }
        return sum % 10 == 0
    }

    private fun formatCard(digits: String): String {
        if (digits.length == 15 && (digits.startsWith("34") || digits.startsWith("37"))) {
            return "${digits.substring(0, 4)} ${digits.substring(4, 10)} ${digits.substring(10)}"
        }
        return digits.chunked(4).joinToString(" ")
    }

    private fun detectNetwork(digits: String, upperRaw: String): String = when {
        digits.startsWith("4") -> "Visa"
        Regex("""^(5[1-5]|222[1-9]|22[3-9]\d|2[3-6]\d\d|27[01]\d|2720)""").containsMatchIn(digits) -> "Mastercard"
        digits.startsWith("34") || digits.startsWith("37") -> "Amex"
        digits.startsWith("6011") || Regex("""^64[4-9]""").containsMatchIn(digits) -> "Discover"
        Regex("""^(30[0-5]|36|38)""").containsMatchIn(digits) -> "Diners Club"
        Regex("""^(60|65|81|82|508|353|356)""").containsMatchIn(digits) -> "RuPay"
        digits.startsWith("62") -> "UnionPay"
        upperRaw.contains("MASTERCARD") || upperRaw.contains("MASTER CARD") -> "Mastercard"
        upperRaw.contains("RUPAY") || upperRaw.contains("RU PAY") -> "RuPay"
        upperRaw.contains("AMERICAN EXPRESS") || upperRaw.contains("AMEX") -> "Amex"
        upperRaw.contains("VISA") -> "Visa"
        else -> ""
    }

    private fun detectBank(upperRaw: String, lines: List<String>): String {
        val banks = listOf(
            "SOUTH INDIAN BANK" to "South Indian Bank", "KERALA GRAMIN BANK" to "Kerala Gramin Bank",
            "STATE BANK OF INDIA" to "SBI", "HDFC BANK" to "HDFC", "HDFC" to "HDFC",
            "ICICI BANK" to "ICICI", "ICICI" to "ICICI", "SBI CARD" to "SBI", "SBI" to "SBI",
            "AXIS BANK" to "Axis", "AXIS" to "Axis", "KOTAK MAHINDRA" to "Kotak", "KOTAK" to "Kotak",
            "FEDERAL BANK" to "Federal", "FEDERAL" to "Federal", "CSB BANK" to "CSB",
            "DHANLAXMI" to "Dhanlaxmi", "CANARA" to "Canara", "PUNJAB NATIONAL" to "PNB", "PNB" to "PNB",
            "BANK OF BARODA" to "Bank of Baroda", "BOB" to "Bank of Baroda", "BANK OF INDIA" to "Bank of India",
            "INDIAN BANK" to "Indian Bank", "IOB" to "IOB", "INDUSIND" to "IndusInd",
            "YES BANK" to "Yes Bank", "IDFC FIRST" to "IDFC First", "IDFC" to "IDFC First",
            "UNION BANK" to "Union Bank", "BANDHAN" to "Bandhan", "RBL BANK" to "RBL",
            "ESAF" to "ESAF", "AU BANK" to "AU Bank", "ONECARD" to "OneCard", "JUPITER" to "Jupiter",
            "SLICE" to "Slice", "NIYO" to "Niyo", "EMIRATES NBD" to "Emirates NBD", "ENBD" to "Emirates NBD",
            "EMIRATES ISLAMIC" to "Emirates Islamic", "ADCB" to "ADCB", "ADIB" to "ADIB", "FAB" to "FAB",
            "FIRST ABU DHABI" to "FAB", "MASHREQ" to "Mashreq", "RAKBANK" to "RAKBank",
            "DUBAI ISLAMIC" to "DIB", "DIB" to "DIB", "CBD" to "CBD", "HSBC" to "HSBC",
            "CITIBANK" to "Citi", "CITI" to "Citi", "STANDARD CHARTERED" to "Standard Chartered",
            "QNB" to "QNB", "CHASE" to "Chase", "BARCLAYS" to "Barclays", "REVOLUT" to "Revolut"
        )
        for ((k, v) in banks) {
            if (upperRaw.contains(k)) return v
        }
        for (line in lines) {
            if (line.uppercase().contains("BANK") && line.length in 5..34 && !line.any { it.isDigit() }) {
                val cleaned = line.replace(Regex("""[^A-Za-z\s&]"""), " ").replace(Regex("""\s+"""), " ").trim()
                if (cleaned.length in 5..32) return cleaned
            }
        }
        return ""
    }

    fun parse(raw: String, sortedLines: List<String>): JSONObject {
        val upperRaw = raw.uppercase()
        var bestLuhn = ""
        var fallback = ""

        // 1) Collect standalone 4-digit groups (vertical/split embossed cards)
        val fourGroups = mutableListOf<String>()
        for (line in sortedLines) {
            val norm = normalizeDigits(line)
            val onlyDigits = norm.filter { it.isDigit() }
            if (onlyDigits.length == 4 && line.replace(" ", "").length <= 5) {
                fourGroups.add(onlyDigits)
            }
        }
        if (fourGroups.size >= 4) {
            for (i in 0..fourGroups.size - 4) {
                val joined = fourGroups.subList(i, i + 4).joinToString("")
                if (isValidLuhn(joined)) { bestLuhn = joined; break }
                else if (fallback.isEmpty()) fallback = joined
            }
        }

        // 2) Line & merged-line card number regex
        if (bestLuhn.isEmpty()) {
            val candidates = mutableListOf<String>()
            candidates.addAll(sortedLines)
            for (i in 0 until sortedLines.size - 1) candidates.add(sortedLines[i] + " " + sortedLines[i + 1])
            val cardRegex = Regex("""(?<!\d)(?:\d[\s-]?){13,19}(?!\d)""")
            for (cand in candidates) {
                val norm = normalizeDigits(cand)
                for (m in cardRegex.findAll(norm)) {
                    val d = m.value.filter { it.isDigit() }
                    if (d.length in 14..16 && isValidLuhn(d)) { bestLuhn = d; break }
                    else if (d.length == 15 && isValidLuhn(d) && (d.startsWith("34") || d.startsWith("37"))) { bestLuhn = d; break }
                    else if (fallback.isEmpty() && d.length in 15..16) fallback = d
                }
                if (bestLuhn.isNotEmpty()) break
            }
        }

        val cardDigits = bestLuhn // Never auto-fill unvalidated non-Luhn fallback as a card number
        val emirates = Regex("""\b784-?\d{4}-?\d{7}-?\d\b""").find(raw)
        val panMatch = Regex("""\b[A-Z]{5}\d{4}[A-Z]\b""").find(upperRaw)?.takeIf { DocumentValidators.isValidPan(it.value) }
        val aadhaar = Regex("""\b[2-9]\d{3}\s?\d{4}\s?\d{4}\b""")
            .findAll(raw)
            .firstOrNull { m ->
                val digits = m.value.filter { it.isDigit() }
                val start = maxOf(0, m.range.first - 12)
                val ctx = raw.substring(start, m.range.first).uppercase()
                !ctx.contains("VID") && !ctx.contains("VIRTUAL") && DocumentValidators.isValidVerhoeff(digits)
            }
        val passport = Regex("""\b[A-Z]\d{7}\b""").find(upperRaw)

        val isBack = upperRaw.contains("CVV") || upperRaw.contains("CVC") || upperRaw.contains("CSC") ||
            upperRaw.contains("AUTHORIZED SIGNATURE") || upperRaw.contains("MAGNETIC") || upperRaw.contains("TOLL FREE")
        val isCard = cardDigits.isNotEmpty() || isBack || upperRaw.contains("VALID THRU") ||
            upperRaw.contains("DEBIT CARD") || upperRaw.contains("CREDIT CARD") ||
            upperRaw.contains("MASTERCARD") || upperRaw.contains("RUPAY") || upperRaw.contains("VISA") || upperRaw.contains("PRIORITY PASS")

        val kind = when {
            isCard -> "card"
            emirates != null || panMatch != null || aadhaar != null || passport != null -> "id"
            else -> "doc"
        }
        val num = when {
            cardDigits.isNotEmpty() -> formatCard(cardDigits)
            emirates != null -> emirates.value
            panMatch != null -> panMatch.value
            aadhaar != null -> aadhaar.value.filter { it.isDigit() }.chunked(4).joinToString(" ")
            passport != null -> passport.value
            else -> ""
        }

        // Expiry (same line & next line after VALID / EXP / THRU)
        var expiry = ""
        val expRegex = Regex("""(?<!\d)(0[1-9]|1[0-2])\s?[/\-.\s]\s?(20)?(\d{2})(?!\d)""")
        val expLines = mutableListOf<String>()
        for (i in sortedLines.indices) {
            val u = sortedLines[i].uppercase()
            if (u.contains("VALID") || u.contains("EXP") || u.contains("THRU") || u.contains("GOOD")) {
                expLines.add(sortedLines[i])
                if (i + 1 < sortedLines.size) expLines.add(sortedLines[i + 1])
            }
        }
        for (pl in expLines + sortedLines) {
            val ms = expRegex.findAll(normalizeDigits(pl)).toList()
            if (ms.isNotEmpty()) {
                val chosen = ms.last()
                val yy = chosen.groupValues[3].toIntOrNull() ?: 0
                if (yy in 20..49) { expiry = "${chosen.groupValues[1]}/${chosen.groupValues[3]}"; break }
            }
        }

        // CVV / CVC extraction intentionally removed for security
        val network = if (isCard) detectNetwork(cardDigits, upperRaw) else ""
        val bank = detectBank(upperRaw, sortedLines)

        var holder = ""
        if (isCard && !isBack) {
            val skip = setOf(
                "VISA","MASTER","MASTERCARD","RUPAY","AMEX","EXPRESS","AMERICAN","DISCOVER",
                "CREDIT","DEBIT","CARD","BANK","VALID","THRU","FROM","EXPIRES","EXPIRY",
                "GOOD","MEMBER","SINCE","PLATINUM","GOLD","SILVER","SIGNATURE","INFINITE",
                "WORLD","SELECT","CLASSIC","BUSINESS","CORPORATE","INTERNATIONAL","GLOBAL",
                "INDIA","UAE","DUBAI","AUTHORIZED","NOT","ONLY","ELECTRONIC","USE","CVV","CVC",
                "HDFC","ICICI","SBI","AXIS","KOTAK","FEDERAL","CANARA","PNB","BARODA",
                "INDUSIND","YES","IDFC","FIRST","UNION","EMIRATES","NBD","ADCB","ADIB","FAB",
                "MASHREQ","RAK","HSBC","CITI","CITIBANK","CHASE","BARCLAYS","SOUTH","INDIAN",
                "KERALA","GRAMIN","STATE","OF","THE","LIMITED","LTD","MILLENNIA","REGALIA",
                "CORAL","RUBYX","SAPPHIRO","MONEYBACK","TITANIUM","CONTACTLESS","REWARDS",
                "CASHBACK","PRIME","INFINIA","MAGNUS","BURGUNDY","PREFERRED","IMPERIA","PLUS",
                "PRO","NFC","CHIP","MONTH","YEAR","MM","YY","YYYY","SECURITY","CODE","PAYWAVE"
            )
            for (l in sortedLines.asReversed()) {
                if (l.any { it.isDigit() } || l.contains("/") || l.contains("-")) continue
                val cleaned = l.replace(Regex("""[^A-Za-z\s.']"""), " ").replace(Regex("""\s+"""), " ").trim()
                val ws = cleaned.split(" ").filter { it.isNotEmpty() }
                if (ws.size in 2..4 && cleaned.length in 5..30) {
                    val uw = ws.map { it.uppercase().trim('.', '\'') }
                    if (uw.none { it in skip } && uw.any { it.length >= 3 }) {
                        holder = cleaned.uppercase()
                        break
                    }
                }
            }
        }

        val title = when {
            isCard -> listOf(
                bank, network,
                if (upperRaw.contains("CREDIT")) "Credit Card"
                else if (upperRaw.contains("DEBIT")) "Debit Card"
                else "Card"
            ).filter { it.isNotEmpty() }.joinToString(" ").ifBlank { "Payment Card" }
            upperRaw.contains("PRIORITY PASS") -> "Priority Pass"
            emirates != null -> "Emirates ID"
            panMatch != null -> "PAN Card"
            passport != null -> "Passport Scan"
            aadhaar != null -> "Aadhaar Card"
            else -> ""
        }

        return JSONObject().apply {
            put("kind", kind)
            put("title", title)
            put("number", num)
            put("luhnValid", bestLuhn.isNotEmpty())
            put("expiry", expiry)
            put("holder", holder)
            put("cvv", "")
            put("bank", bank)
            put("network", network)
            put("ifsc", Regex("""\b([A-Z]{4}0[A-Z0-9]{6})\b""").find(upperRaw)?.groupValues?.get(1) ?: "")
            put("accountNumber", Regex("""(?:ACCOUNT|A/C|ACC)\s*(?:NO|NUM|NUMBER)?\D{0,6}(\d{9,18})""", RegexOption.IGNORE_CASE).find(raw)?.groupValues?.get(1) ?: "")
            put("rawText", raw.take(600))
        }
    }
}
