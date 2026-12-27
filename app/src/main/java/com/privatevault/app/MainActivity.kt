package com.privatevault.app

import android.Manifest
import android.annotation.SuppressLint
import android.app.KeyguardManager
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.BroadcastReceiver
import android.content.ClipData
import android.content.IntentFilter
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import java.io.ByteArrayInputStream
import android.media.ExifInterface
import android.graphics.Matrix
import android.graphics.Paint
import android.graphics.ColorMatrixColorFilter
import android.graphics.ColorMatrix
import android.graphics.Canvas
import android.hardware.Sensor
import android.hardware.SensorEvent
import android.hardware.SensorEventListener
import android.hardware.SensorManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Debug
import org.json.JSONArray
import android.os.SystemClock
import java.security.SecureRandom
import java.security.KeyStore
import java.security.KeyPairGenerator
import java.security.KeyFactory
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.KeyGenParameterSpec
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.provider.OpenableColumns
import android.provider.Settings
import android.util.Base64
import android.view.WindowManager
import android.webkit.JavascriptInterface
import android.webkit.ValueCallback
import android.webkit.WebChromeClient
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.FrameLayout
import androidx.activity.OnBackPressedCallback
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.WindowInsetsControllerCompat
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import com.google.mlkit.vision.common.InputImage
import com.google.mlkit.vision.text.TextRecognition
import com.google.mlkit.vision.text.latin.TextRecognizerOptions
import org.json.JSONObject
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.io.ByteArrayOutputStream
import java.io.File

class MainActivity : AppCompatActivity(), SensorEventListener {

    private lateinit var rootContainer: FrameLayout
    private lateinit var webView: WebView
    private var sensorManager: SensorManager? = null
    private var faceDownEnabled: Boolean = true
    private var biometricPromptActive: Boolean = false
    private var pendingBackupPayload: String? = null
    private var pendingKeyfilePayload: String? = null
    private var pendingScanFile: File? = null
    private var fileChooserCallback: ValueCallback<Array<Uri>>? = null
    private val mainHandler = Handler(Looper.getMainLooper())
    private val ioExecutor = Executors.newSingleThreadExecutor()
    private val ocrRecognizer by lazy { TextRecognition.getClient(TextRecognizerOptions.DEFAULT_OPTIONS) }
    private var clipClearRunnable: Runnable? = null
    private var lastCopiedSecretHash: String? = null
    @Volatile private var cachedAttestation: Triple<Boolean, String, Int> = Triple(false, "Checking", 0)
    @Volatile private var lastAttestationMs: Long = 0L

    private val vaultDir: File by lazy {
        File(filesDir, "vault").also { it.mkdirs() }
    }
    private val attachmentsDir: File by lazy {
        File(vaultDir, "attachments").also { it.mkdirs() }
    }
    private val reminderIndexFile: File by lazy {
        File(vaultDir, "reminder_index.enc")
    }
    private var backgroundedElapsedMs: Long = 0L
    private var suppressNextAutoLock: Boolean = false
    private var autoLockTimeoutSec: Int = 0 // 0 = immediate
    @Volatile private var allowScreenshotsSession: Boolean = false

    private val screenOffReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action == Intent.ACTION_SCREEN_OFF) {
                allowScreenshotsSession = false
                applyScreenshotPolicy(false)
                backgroundedElapsedMs = SystemClock.elapsedRealtime()
                evalJs("window.onAppBackgrounded && window.onAppBackgrounded(true);")
            }
        }
    }

    private val vaultFile: File by lazy {
        val dir = File(filesDir, "vault").apply { mkdirs() }
        File(dir, "vault_store.enc")
    }

    private val notifChannelId = "private_vault_reminders"

    private val cameraPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        if (granted) launchLiveCardScanner()
        else evalJs("window.onNativeScanError && window.onNativeScanError('Camera permission denied');")
    }

    private val notifPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { /* handled silently */ }

    private val liveCardScanLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        val data = result.data
        if (result.resultCode == RESULT_OK && data != null) {
            val dataUrl = data.getStringExtra("dataUrl") ?: ""
            val fileName = data.getStringExtra("fileName") ?: "Live_Card_Scan.jpg"
            val ocrJson = data.getStringExtra("ocrJson") ?: "{}"
            if (dataUrl.isNotEmpty()) {
                val safeUrl = JSONObject.quote(dataUrl)
                val safeName = JSONObject.quote(fileName)
                evalJs("window.onNativeScanImage && window.onNativeScanImage($safeUrl, $safeName);")
            }
            val safeJson = JSONObject.quote(ocrJson)
            evalJs("window.onNativeOcrAutofill && window.onNativeOcrAutofill($safeJson);")
        } else {
            val err = data?.getStringExtra("error")
            if (!err.isNullOrBlank()) {
                val safeErr = JSONObject.quote(err)
                evalJs("window.onNativeScanError && window.onNativeScanError($safeErr);")
            }
        }
    }

    private fun decodeSampledBitmap(filePath: String, maxDim: Int): Bitmap? {
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeFile(filePath, bounds)
        if (bounds.outWidth <= 0 || bounds.outHeight <= 0) return null
        val opts = BitmapFactory.Options().apply {
            inSampleSize = calculateInSampleSize(bounds.outWidth, bounds.outHeight, maxDim)
        }
        return BitmapFactory.decodeFile(filePath, opts)
    }

    private fun decodeSampledBitmap(bytes: ByteArray, maxDim: Int): Bitmap? {
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        BitmapFactory.decodeByteArray(bytes, 0, bytes.size, bounds)
        if (bounds.outWidth <= 0 || bounds.outHeight <= 0) return null
        val opts = BitmapFactory.Options().apply {
            inSampleSize = calculateInSampleSize(bounds.outWidth, bounds.outHeight, maxDim)
        }
        return BitmapFactory.decodeByteArray(bytes, 0, bytes.size, opts)
    }

    private fun calculateInSampleSize(width: Int, height: Int, maxDim: Int): Int {
        var sample = 1
        while ((width / sample) > maxDim * 2 || (height / sample) > maxDim * 2) {
            sample *= 2
        }
        return sample.coerceAtLeast(1)
    }

    private fun scaleBitmapDown(src: Bitmap, maxDim: Float): Bitmap {
        val scale = minOf(maxDim / src.width, maxDim / src.height, 1f)
        if (scale >= 1f) return src
        return Bitmap.createScaledBitmap(
            src,
            (src.width * scale).toInt().coerceAtLeast(1),
            (src.height * scale).toInt().coerceAtLeast(1),
            true
        )
    }

    private val takeFullResPhotoLauncher = registerForActivityResult(
        ActivityResultContracts.TakePicture()
    ) { success ->
        val file = pendingScanFile
        pendingScanFile = null
        ioExecutor.execute {
            if (success && file != null && file.exists()) {
                runCatching {
                    val rawDecoded = decodeSampledBitmap(file.absolutePath, 2048)
                    if (rawDecoded != null) {
                        val upright = rotateBitmapByExif(rawDecoded, readExifOrientation(file.absolutePath))
                        if (upright !== rawDecoded) rawDecoded.recycle()
                        val target = scaleBitmapDown(upright, 2048f)
                        if (target !== upright) upright.recycle()
                        val out = ByteArrayOutputStream()
                        target.compress(Bitmap.CompressFormat.JPEG, 90, out)
                        val b64 = Base64.encodeToString(out.toByteArray(), Base64.NO_WRAP)
                        val safeUrl = JSONObject.quote("data:image/jpeg;base64,$b64")
                        val safeName = JSONObject.quote("Camera_Scan.jpg")
                        evalJs("window.onNativeScanImage && window.onNativeScanImage($safeUrl, $safeName);")
                        // Do NOT recycle target here; ML Kit reads it asynchronously inside addOnCompleteListener
                        mainHandler.post { runOfflineOcr(target, recycleWhenDone = true) }
                    }
                }.onFailure {
                    evalJs("window.onNativeScanError && window.onNativeScanError('Failed to process scanned image');")
                }
            }
            // Zero-leak temp cleanup
            file?.parentFile?.let { CryptoHelper.shredDirectory(it) }
        }
    }

    private val pickImageLauncher = registerForActivityResult(
        ActivityResultContracts.GetContent()
    ) { uri: Uri? ->
        if (uri != null) {
            ioExecutor.execute {
                runCatching {
                    val maxBytes = 20L * 1024L * 1024L
                    val name = queryFileName(uri) ?: "Gallery_Scan.jpg"
                    val bytes = contentResolver.openInputStream(uri)?.use { stream ->
                        val out = ByteArrayOutputStream()
                        val buf = ByteArray(8192)
                        var total = 0L
                        var read: Int
                        while (stream.read(buf).also { read = it } != -1) {
                            total += read
                            if (total > maxBytes) error("Image too large (max 20 MB)")
                            out.write(buf, 0, read)
                        }
                        out.toByteArray()
                    } ?: return@runCatching
                    val rawBmp = decodeSampledBitmap(bytes, 2048) ?: error("Invalid image file")
                    val upright = rotateBitmapByExif(rawBmp, readExifOrientation(bytes))
                    if (upright !== rawBmp) rawBmp.recycle()
                    val target = scaleBitmapDown(upright, 2048f)
                    if (target !== upright) upright.recycle()
                    val out = ByteArrayOutputStream()
                    target.compress(Bitmap.CompressFormat.JPEG, 88, out)
                    val b64 = Base64.encodeToString(out.toByteArray(), Base64.NO_WRAP)
                    val safeUrl = JSONObject.quote("data:image/jpeg;base64,$b64")
                    val safeName = JSONObject.quote(name)
                    evalJs("window.onNativeScanImage && window.onNativeScanImage($safeUrl, $safeName);")
                    mainHandler.post { runOfflineOcr(target, recycleWhenDone = true) }
                }.onFailure { err ->
                    val safeErr = JSONObject.quote(err.message ?: "Failed to load selected image")
                    evalJs("window.onNativeScanError && window.onNativeScanError($safeErr);")
                }
            }
        }
    }

    private fun readUriTextWithLimit(uri: Uri, maxBytes: Long): String {
        return contentResolver.openInputStream(uri)?.use { stream ->
            val out = ByteArrayOutputStream()
            val buf = ByteArray(8192)
            var total = 0L
            var read: Int
            while (stream.read(buf).also { read = it } != -1) {
                total += read
                if (total > maxBytes) error("File exceeds safe size limit")
                out.write(buf, 0, read)
            }
            out.toString(Charsets.UTF_8.name())
        } ?: ""
    }

    private val createBackupLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri: Uri? ->
        val payload = pendingBackupPayload
        pendingBackupPayload = null
        if (uri != null && payload != null) {
            ioExecutor.execute {
                runCatching {
                    contentResolver.openOutputStream(uri)?.use { out ->
                        out.write(payload.toByteArray(Charsets.UTF_8))
                    } ?: error("Could not open backup destination")
                    evalJs("window.onNativeBackupSaved && window.onNativeBackupSaved(true);")
                }.onFailure {
                    evalJs("window.onNativeBackupSaved && window.onNativeBackupSaved(false);")
                }
            }
        } else {
            evalJs("window.onNativeBackupSaved && window.onNativeBackupSaved(false);")
        }
    }


    private val createKeyfileLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri: Uri? ->
        val payload = pendingKeyfilePayload
        pendingKeyfilePayload = null
        if (uri != null && payload != null) {
            ioExecutor.execute {
                runCatching {
                    contentResolver.openOutputStream(uri)?.use { out ->
                        out.write(payload.toByteArray(Charsets.UTF_8))
                    } ?: error("Could not open keyfile destination")
                    evalJs("window.onNativeKeyfileSaved && window.onNativeKeyfileSaved(true);")
                }.onFailure {
                    evalJs("window.onNativeKeyfileSaved && window.onNativeKeyfileSaved(false);")
                }
            }
        } else {
            evalJs("window.onNativeKeyfileSaved && window.onNativeKeyfileSaved(false);")
        }
    }

    private val openKeyfileLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        if (uri != null) {
            ioExecutor.execute {
                runCatching {
                    val text = readUriTextWithLimit(uri, 64L * 1024L)
                    val safeJson = JSONObject.quote(text)
                    val safeName = JSONObject.quote(queryFileName(uri) ?: "vault.pvkey")
                    evalJs("window.onNativeKeyfileLoaded && window.onNativeKeyfileLoaded($safeJson, $safeName);")
                }.onFailure {
                    evalJs("window.onNativeScanError && window.onNativeScanError('Could not read .pvkey file');")
                }
            }
        }
    }

    private val openBackupLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        if (uri != null) {
            ioExecutor.execute {
                runCatching {
                    val text = readUriTextWithLimit(uri, 50L * 1024L * 1024L)
                    val safeJson = JSONObject.quote(text)
                    evalJs("window.onNativeBackupLoaded && window.onNativeBackupLoaded($safeJson);")
                }.onFailure { err ->
                    val safeErr = JSONObject.quote(err.message ?: "Could not read .pvault file")
                    evalJs("window.onNativeScanError && window.onNativeScanError($safeErr);")
                }
            }
        }
    }

    private val fileChooserLauncher = registerForActivityResult(
        ActivityResultContracts.OpenMultipleDocuments()
    ) { uris ->
        fileChooserCallback?.onReceiveValue(uris.toTypedArray())
        fileChooserCallback = null
    }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )
        // Tapjacking / Overlay Protection (Android 12+ hides non-system overlays)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            runCatching { window.setHideOverlayWindows(true) }
        }

        createNotificationChannel()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED
            ) {
                notifPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            registerReceiver(screenOffReceiver, IntentFilter(Intent.ACTION_SCREEN_OFF), Context.RECEIVER_NOT_EXPORTED)
        } else {
            @Suppress("DEPRECATION")
            registerReceiver(screenOffReceiver, IntentFilter(Intent.ACTION_SCREEN_OFF))
        }
        WebView.setWebContentsDebuggingEnabled(false)
        webView = WebView(this).apply {
            settings.apply {
                javaScriptEnabled = true
                domStorageEnabled = true
                @Suppress("DEPRECATION")
                databaseEnabled = false
                allowContentAccess = true
                allowFileAccess = false
                blockNetworkLoads = true
                @Suppress("DEPRECATION")
                allowFileAccessFromFileURLs = false
                @Suppress("DEPRECATION")
                allowUniversalAccessFromFileURLs = false
                setGeolocationEnabled(false)
                setSupportMultipleWindows(false)
                mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
                cacheMode = WebSettings.LOAD_NO_CACHE
            }
            webViewClient = object : WebViewClient() {
                override fun shouldOverrideUrlLoading(view: WebView?, request: WebResourceRequest?): Boolean {
                    val url = request?.url?.toString() ?: return true
                    return !url.startsWith("file:///android_asset/")
                }

                override fun onPageFinished(view: WebView?, url: String?) {
                    super.onPageFinished(view, url)
                    handleSharedIntent(intent)
                    pushIntegrityStatus()
                }
            }
            webChromeClient = object : WebChromeClient() {
                override fun onShowFileChooser(
                    view: WebView?,
                    callback: ValueCallback<Array<Uri>>?,
                    params: FileChooserParams?
                ): Boolean {
                    fileChooserCallback?.onReceiveValue(null)
                    fileChooserCallback = callback
                    suppressNextAutoLock = true
                    fileChooserLauncher.launch(arrayOf("*/*"))
                    return true
                }
            }
            filterTouchesWhenObscured = true
            addJavascriptInterface(VaultBridge(), "AndroidVault")
        }

        rootContainer = FrameLayout(this).apply {
            filterTouchesWhenObscured = true
            setBackgroundColor(0xFFF7F8FA.toInt())
            addView(webView, FrameLayout.LayoutParams(
                FrameLayout.LayoutParams.MATCH_PARENT,
                FrameLayout.LayoutParams.MATCH_PARENT
            ))
        }
        setContentView(rootContainer)

        WindowCompat.setDecorFitsSystemWindows(window, false)
        ViewCompat.setOnApplyWindowInsetsListener(rootContainer) { view, windowInsets ->
            val bars = windowInsets.getInsets(
                WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout()
            )
            view.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            windowInsets
        }
        ViewCompat.requestApplyInsets(rootContainer)

        syncSystemBars(isDark = false)
        webView.loadUrl("file:///android_asset/index.html")
        sensorManager = getSystemService(Context.SENSOR_SERVICE) as? SensorManager
        scheduleDailyExpiryCheck()

        // Close open modal/sheet before minimizing app on Back press
        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                webView.evaluateJavascript("(window.handleAndroidBack ? window.handleAndroidBack() : false)") { res ->
                    if (res != "true") {
                        moveTaskToBack(true)
                    }
                }
            }
        })
    }

    private fun launchLiveCardScanner() {
        runCatching {
            suppressNextAutoLock = true
            liveCardScanLauncher.launch(Intent(this, CardScannerActivity::class.java))
        }.onFailure {
            suppressNextAutoLock = false
            launchFullResCamera()
        }
    }

    private fun launchFullResCamera() {
        runCatching {
            val scanDir = File(cacheDir, "scans").apply { mkdirs() }
            val file = File(scanDir, "scan_${System.currentTimeMillis()}.jpg")
            pendingScanFile = file
            val uri = FileProvider.getUriForFile(this, "${packageName}.fileprovider", file)
            suppressNextAutoLock = true
            takeFullResPhotoLauncher.launch(uri)
        }.onFailure {
            suppressNextAutoLock = false
            evalJs("window.onNativeScanError && window.onNativeScanError('Could not launch camera');")
        }
    }

    private fun scheduleDailyExpiryCheck() {
        val req = PeriodicWorkRequestBuilder<ExpiryCheckWorker>(24, TimeUnit.HOURS).build()
        WorkManager.getInstance(this).enqueueUniquePeriodicWork(
            "private_vault_daily_expiry_check",
            ExistingPeriodicWorkPolicy.KEEP,
            req
        )
    }

    private fun readExifOrientation(filePath: String): Int = runCatching {
        ExifInterface(filePath).getAttributeInt(ExifInterface.TAG_ORIENTATION, ExifInterface.ORIENTATION_NORMAL)
    }.getOrDefault(ExifInterface.ORIENTATION_NORMAL)

    private fun readExifOrientation(bytes: ByteArray): Int = runCatching {
        ByteArrayInputStream(bytes).use {
            ExifInterface(it).getAttributeInt(ExifInterface.TAG_ORIENTATION, ExifInterface.ORIENTATION_NORMAL)
        }
    }.getOrDefault(ExifInterface.ORIENTATION_NORMAL)

    private fun rotateBitmapByExif(src: Bitmap, orientation: Int): Bitmap {
        val degrees = when (orientation) {
            ExifInterface.ORIENTATION_ROTATE_90 -> 90f
            ExifInterface.ORIENTATION_ROTATE_180 -> 180f
            ExifInterface.ORIENTATION_ROTATE_270 -> 270f
            else -> return src
        }
        return rotateBitmap(src, degrees)
    }

    private fun rotateBitmap(src: Bitmap, degrees: Float): Bitmap {
        val m = Matrix().apply { postRotate(degrees) }
        return runCatching { Bitmap.createBitmap(src, 0, 0, src.width, src.height, m, true) }.getOrDefault(src)
    }

    private fun enhanceForCardOcr(src: Bitmap): Bitmap {
        return runCatching {
            val out = Bitmap.createBitmap(src.width, src.height, Bitmap.Config.ARGB_8888)
            val canvas = Canvas(out)
            val contrast = 1.45f
            val brightness = -25f
            val cm = ColorMatrix().apply {
                setSaturation(0f)
                postConcat(ColorMatrix(floatArrayOf(
                    contrast, 0f, 0f, 0f, brightness,
                    0f, contrast, 0f, 0f, brightness,
                    0f, 0f, contrast, 0f, brightness,
                    0f, 0f, 0f, 1f, 0f
                )))
            }
            val paint = Paint().apply { colorFilter = ColorMatrixColorFilter(cm) }
            canvas.drawBitmap(src, 0f, 0f, paint)
            out
        }.getOrDefault(src)
    }

    private fun extractSortedLines(visionText: com.google.mlkit.vision.text.Text): List<String> {
        data class L(val top: Int, val left: Int, val text: String)
        val items = mutableListOf<L>()
        for (block in visionText.textBlocks) {
            for (line in block.lines) {
                val box = line.boundingBox
                val t = line.text.trim()
                if (t.isNotEmpty()) {
                    items.add(L(box?.top ?: 0, box?.left ?: 0, t))
                }
            }
        }
        return items.sortedWith(compareBy<L> { it.top / 20 }.thenBy { it.left }).map { it.text }
    }

    private fun scoreOcrResult(obj: JSONObject): Int {
        var s = 0
        if (obj.optBoolean("luhnValid", false)) s += 100
        if (obj.optString("number").isNotEmpty()) s += 40
        if (obj.optString("expiry").isNotEmpty()) s += 20
        if (obj.optString("holder").isNotEmpty()) s += 15
        if (obj.optString("bank").isNotEmpty()) s += 10
        if (obj.optString("network").isNotEmpty()) s += 10
        return s
    }

    private fun runOfflineOcr(bitmap: Bitmap, recycleWhenDone: Boolean = false) {
        val pass1Img = InputImage.fromBitmap(bitmap, 0)
        ocrRecognizer.process(pass1Img)
            .addOnSuccessListener { vt1 ->
                val res1 = CardOcrParser.parse(vt1.text, extractSortedLines(vt1))
                // If Pass 1 already got a Luhn-valid card number + expiry, return immediately!
                if (res1.optBoolean("luhnValid", false) && res1.optString("expiry").isNotEmpty()) {
                    val quoted = JSONObject.quote(res1.toString())
                    evalJs("window.onNativeOcrAutofill && window.onNativeOcrAutofill($quoted);")
                    if (recycleWhenDone && !bitmap.isRecycled) bitmap.recycle()
                    return@addOnSuccessListener
                }

                // Pass 2: Contrast-enhanced grayscale bitmap (huge boost for shiny/silver embossed cards)
                val enhanced = enhanceForCardOcr(bitmap)
                ocrRecognizer.process(InputImage.fromBitmap(enhanced, 0))
                    .addOnSuccessListener { vt2 ->
                        val res2 = CardOcrParser.parse(vt2.text, extractSortedLines(vt2))
                        var best = if (scoreOcrResult(res2) > scoreOcrResult(res1)) res2 else res1
                        if (enhanced !== bitmap && !enhanced.isRecycled) enhanced.recycle()

                        // If still no valid card number, try Pass 3: 90-degree rotated card
                        if (!best.optBoolean("luhnValid", false) && best.optString("number").isEmpty()) {
                            val rot90 = rotateBitmap(bitmap, 90f)
                            ocrRecognizer.process(InputImage.fromBitmap(rot90, 0))
                                .addOnSuccessListener { vt3 ->
                                    val res3 = CardOcrParser.parse(vt3.text, extractSortedLines(vt3))
                                    if (scoreOcrResult(res3) > scoreOcrResult(best)) best = res3
                                    val quoted = JSONObject.quote(best.toString())
                                    evalJs("window.onNativeOcrAutofill && window.onNativeOcrAutofill($quoted);")
                                }
                                .addOnFailureListener {
                                    val quoted = JSONObject.quote(best.toString())
                                    evalJs("window.onNativeOcrAutofill && window.onNativeOcrAutofill($quoted);")
                                }
                                .addOnCompleteListener {
                                    if (rot90 !== bitmap && !rot90.isRecycled) rot90.recycle()
                                    if (recycleWhenDone && !bitmap.isRecycled) bitmap.recycle()
                                }
                        } else {
                            // Merge best available individual fields across pass 1 & pass 2
                            val merged = JSONObject(best.toString())
                            val other = if (best === res2) res1 else res2
                            for (k in listOf("number", "expiry", "holder", "bank", "network", "title", "ifsc", "accountNumber")) {
                                if (merged.optString(k).isEmpty() && other.optString(k).isNotEmpty()) {
                                    merged.put(k, other.optString(k))
                                }
                            }
                            merged.put("cvv", "")
                            val quoted = JSONObject.quote(merged.toString())
                            evalJs("window.onNativeOcrAutofill && window.onNativeOcrAutofill($quoted);")
                            if (recycleWhenDone && !bitmap.isRecycled) bitmap.recycle()
                        }
                    }
                    .addOnFailureListener {
                        if (enhanced !== bitmap && !enhanced.isRecycled) enhanced.recycle()
                        val quoted = JSONObject.quote(res1.toString())
                        evalJs("window.onNativeOcrAutofill && window.onNativeOcrAutofill($quoted);")
                        if (recycleWhenDone && !bitmap.isRecycled) bitmap.recycle()
                    }
            }
            .addOnFailureListener {
                evalJs("window.onNativeOcrAutofill && window.onNativeOcrAutofill('{}');")
                if (recycleWhenDone && !bitmap.isRecycled) bitmap.recycle()
            }
    }

    private fun isDeviceRooted(): Boolean {
        val paths = arrayOf(
            "/system/bin/su", "/system/xbin/su", "/sbin/su",
            "/system/app/Superuser.apk", "/data/local/xbin/su",
            "/data/local/bin/su", "/system/sd/xbin/su",
            "/system/bin/failsafe/su", "/data/local/su", "/su/bin/su"
        )
        if (paths.any { runCatching { File(it).exists() }.getOrDefault(false) }) return true
        if (Build.TAGS?.contains("test-keys") == true) return true
        val rootPkgs = arrayOf(
            "com.topjohnwu.magisk", "eu.chainfire.supersu",
            "com.koushikdutta.superuser", "com.noshufou.android.su"
        )
        return rootPkgs.any { pkg ->
            runCatching { packageManager.getPackageInfo(pkg, 0); true }.getOrDefault(false)
        }
    }

    private fun runOfflineKeyAttestation(): Triple<Boolean, String, Int> {
        val alias = "pv_attest_probe_v1"
        return try {
            val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            if (ks.containsAlias(alias)) {
                runCatching { ks.deleteEntry(alias) }
            }
            val challenge = ByteArray(16).also { SecureRandom().nextBytes(it) }
            val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
            val builder = KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
            )
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setAttestationChallenge(challenge)
            kpg.initialize(builder.build())
            val kp = kpg.generateKeyPair()
            val chain = ks.getCertificateChain(alias)
            val chainLen = chain?.size ?: 0
            val factory = KeyFactory.getInstance(kp.private.algorithm, "AndroidKeyStore")
            val keyInfo = factory.getKeySpec(kp.private, KeyInfo::class.java)
            val level = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                when (keyInfo.securityLevel) {
                    KeyProperties.SECURITY_LEVEL_STRONGBOX -> "StrongBox"
                    KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "TEE"
                    else -> "Software"
                }
            } else {
                @Suppress("DEPRECATION")
                if (keyInfo.isInsideSecureHardware) "TEE" else "Software"
            }
            val ok = chainLen >= 2 && (level == "StrongBox" || level == "TEE")
            runCatching { ks.deleteEntry(alias) }
            Triple(ok, level, chainLen)
        } catch (_: Throwable) {
            Triple(false, "Unavailable", 0)
        }
    }

    private fun buildIntegrityJson(refreshAttestation: Boolean = false): String {
        val rooted = isDeviceRooted()
        val usbDebug = runCatching {
            Settings.Global.getInt(contentResolver, Settings.Global.ADB_ENABLED, 0) == 1
        }.getOrDefault(false)
        val devOpts = runCatching {
            Settings.Global.getInt(contentResolver, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1
        }.getOrDefault(false)
        val debugger = Debug.isDebuggerConnected() || Debug.waitingForDebugger()
        val km = getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
        val deviceSecure = runCatching { km?.isDeviceSecure == true }.getOrDefault(true)
        val now = SystemClock.elapsedRealtime()
        if (refreshAttestation && (lastAttestationMs == 0L || now - lastAttestationMs > 5L * 60L * 1000L)) {
            cachedAttestation = runOfflineKeyAttestation()
            lastAttestationMs = now
        }
        val (attestOk, attestLevel, attestChainLen) = cachedAttestation
        val obj = JSONObject().apply {
            put("isRooted", rooted)
            put("usbDebugging", usbDebug)
            put("devOptions", devOpts)
            put("debuggerAttached", debugger)
            put("overlayProtection", true)
            put("hideOverlayApi", Build.VERSION.SDK_INT >= Build.VERSION_CODES.S)
            put("deviceSecure", deviceSecure)
            put("keyAttestationOk", attestOk)
            put("attestLevel", attestLevel)
            put("attestCertCount", attestChainLen)
        }
        return obj.toString()
    }

    private fun pushIntegrityStatus() {
        ioExecutor.execute {
            val quoted = JSONObject.quote(buildIntegrityJson(refreshAttestation = true))
            evalJs("window.onNativeIntegrityCheck && window.onNativeIntegrityCheck($quoted);")
        }
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            val ch = NotificationChannel(
                notifChannelId,
                "Expiry & Security Reminders",
                NotificationManager.IMPORTANCE_DEFAULT
            ).apply {
                description = "Offline reminders for document renewals and backups"
                lockscreenVisibility = NotificationCompat.VISIBILITY_PRIVATE
            }
            nm.createNotificationChannel(ch)
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleSharedIntent(intent)
    }

    private fun handleSharedIntent(intent: Intent?) {
        if (intent?.action != Intent.ACTION_SEND) return
        val uri = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
        } else {
            @Suppress("DEPRECATION")
            intent.getParcelableExtra(Intent.EXTRA_STREAM)
        } ?: return
        // Clear ACTION_SEND so subsequent onPageFinished events cannot duplicate imports
        intent.action = null
        setIntent(Intent(this, MainActivity::class.java))
        val fileName = queryFileName(uri) ?: "Shared_Item"
        val mime = contentResolver.getType(uri) ?: "application/octet-stream"
        ioExecutor.execute {
            val result = runCatching {
                val maxBytes = 25L * 1024L * 1024L // 25 MB safety limit
                val safeId = "att_${System.currentTimeMillis()}_${java.util.UUID.randomUUID().toString().take(8)}"
                val encDest = File(attachmentsDir, "$safeId.enc")
                val sizeBytes = contentResolver.openInputStream(uri)?.use { stream ->
                    CryptoHelper.encryptStreamToFile(stream, encDest)
                } ?: error("Unable to open shared stream")
                if (sizeBytes <= 0L || sizeBytes > maxBytes) {
                    CryptoHelper.shredFile(encDest)
                    error("Unsupported or oversized file")
                }
                // Verify file is readable before reporting success
                if (!encDest.exists() || encDest.length() <= 28L) {
                    CryptoHelper.shredFile(encDest)
                    error("Verification failed")
                }
                JSONObject().apply {
                    put("ok", true)
                    put("attachId", safeId)
                    put("name", fileName)
                    put("mime", mime)
                    put("sizeBytes", sizeBytes)
                }
            }.getOrElse { err ->
                JSONObject().apply {
                    put("ok", false)
                    put("error", err.message ?: "Failed to import shared file")
                }
            }
            val quoted = JSONObject.quote(result.toString())
            evalJs("window.onNativeShareIntakeVerified && window.onNativeShareIntakeVerified($quoted);")
        }
    }

    private fun isSafeAttachId(attachId: String): Boolean {
        return Regex("""^att_[A-Za-z0-9_-]{4,80}$""").matches(attachId)
    }

    private fun queryFileName(uri: Uri): String? {
        contentResolver.query(uri, null, null, null, null)?.use { c ->
            val idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
            if (idx >= 0 && c.moveToFirst()) return c.getString(idx)
        }
        return null
    }

    private fun syncSystemBars(isDark: Boolean) {
        val color = if (isDark) 0xFF09090B.toInt() else 0xFFF7F8FA.toInt()
        if (::rootContainer.isInitialized) rootContainer.setBackgroundColor(color)
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.VANILLA_ICE_CREAM) {
            @Suppress("DEPRECATION")
            window.statusBarColor = color
            @Suppress("DEPRECATION")
            window.navigationBarColor = color
        }
        WindowInsetsControllerCompat(window, window.decorView).apply {
            isAppearanceLightStatusBars = !isDark
            isAppearanceLightNavigationBars = !isDark
        }
    }

    private fun evalJs(script: String) {
        mainHandler.post { webView.evaluateJavascript(script, null) }
    }

    private fun applyScreenshotPolicy(allow: Boolean) {
        if (allow) {
            window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        } else {
            window.setFlags(
                WindowManager.LayoutParams.FLAG_SECURE,
                WindowManager.LayoutParams.FLAG_SECURE
            )
        }
    }

    override fun onResume() {
        super.onResume()
        if (backgroundedElapsedMs > 0L) {
            val elapsedSec = (SystemClock.elapsedRealtime() - backgroundedElapsedMs) / 1000L
            backgroundedElapsedMs = 0L
            if (!suppressNextAutoLock && (autoLockTimeoutSec <= 0 || elapsedSec >= autoLockTimeoutSec)) {
                allowScreenshotsSession = false
                evalJs("window.onAppBackgrounded && window.onAppBackgrounded(true);")
            }
        }
        suppressNextAutoLock = false
        applyScreenshotPolicy(allowScreenshotsSession)
        pushIntegrityStatus()
        if (faceDownEnabled) {
            sensorManager?.getDefaultSensor(Sensor.TYPE_ACCELEROMETER)?.let { acc ->
                sensorManager?.registerListener(this, acc, SensorManager.SENSOR_DELAY_NORMAL)
            }
        }
    }

    override fun onPause() {
        super.onPause()
        // Always protect Android Recents thumbnail even when screenshots are temporarily allowed
        applyScreenshotPolicy(false)
        sensorManager?.unregisterListener(this)
        CryptoHelper.shredDirectory(File(cacheDir, "scans"))
        if (!biometricPromptActive && !suppressNextAutoLock) {
            backgroundedElapsedMs = SystemClock.elapsedRealtime()
            if (autoLockTimeoutSec <= 0) {
                allowScreenshotsSession = false
                evalJs("window.onAppBackgrounded && window.onAppBackgrounded(true);")
            }
        }
    }

    override fun onDestroy() {
        try { unregisterReceiver(screenOffReceiver) } catch (_: Exception) {}
        runCatching { ocrRecognizer.close() }
        CryptoHelper.shredDirectory(File(cacheDir, "scans"), recursive = true)
        ioExecutor.shutdown()
        super.onDestroy()
    }

    override fun onSensorChanged(event: SensorEvent?) {
        if (!faceDownEnabled || event == null) return
        if (event.values[2] < -8.8f) evalJs("window.onFaceDownLock && window.onFaceDownLock();")
    }

    override fun onAccuracyChanged(sensor: Sensor?, accuracy: Int) = Unit

    inner class VaultBridge {
        @JavascriptInterface
        fun saveEncryptedState(jsonPayload: String): Boolean {
            return CryptoHelper.saveAtomicEncrypted(vaultFile, jsonPayload)
        }

        @JavascriptInterface
        fun loadEncryptedState(): String {
            return when (val res = CryptoHelper.loadAtomicEncrypted(vaultFile)) {
                is CryptoHelper.LoadResult.Missing -> ""
                is CryptoHelper.LoadResult.Ok -> {
                    if (res.recoveredFromBackup) {
                        evalJs("window.showToast && window.showToast('Recovered vault from backup copy');")
                    }
                    res.plainText
                }
                is CryptoHelper.LoadResult.Corrupted -> {
                    evalJs("window.onVaultCorrupted && window.onVaultCorrupted();")
                    "__PV_CORRUPTED__"
                }
            }
        }

        @JavascriptInterface
        fun setAutoLockSeconds(seconds: Int) {
            autoLockTimeoutSec = seconds.coerceIn(0, 3600)
        }

        @JavascriptInterface
        fun syncReminderIndex(indexJson: String): Boolean {
            return CryptoHelper.saveAtomicEncrypted(reminderIndexFile, indexJson)
        }

        @JavascriptInterface
        fun openAttachment(attachId: String, mime: String, name: String) {
            if (!isSafeAttachId(attachId)) {
                evalJs("window.onNativeAttachmentLoaded && window.onNativeAttachmentLoaded('{\"ok\":false,\"error\":\"Invalid attachment ID\"}');")
                return
            }
            ioExecutor.execute {
                val res = runCatching {
                    val encFile = File(attachmentsDir, "$attachId.enc")
                    if (!encFile.exists() || !encFile.isFile) error("Encrypted attachment file not found")
                    if (encFile.length() > 16L * 1024L * 1024L) error("Attachment too large for inline preview")
                    val bytes = CryptoHelper.decryptFileToBytes(encFile)
                    val safeMime = mime.ifBlank { "application/octet-stream" }
                    val b64 = Base64.encodeToString(bytes, Base64.NO_WRAP)
                    JSONObject().apply {
                        put("ok", true)
                        put("attachId", attachId)
                        put("name", name.ifBlank { "Encrypted_File" })
                        put("mime", safeMime)
                        put("sizeBytes", bytes.size)
                        put("dataUrl", "data:$safeMime;base64,$b64")
                    }
                }.getOrElse { err ->
                    JSONObject().apply {
                        put("ok", false)
                        put("attachId", attachId)
                        put("error", err.message ?: "Could not decrypt attachment")
                    }
                }
                val quoted = JSONObject.quote(res.toString())
                evalJs("window.onNativeAttachmentLoaded && window.onNativeAttachmentLoaded($quoted);")
            }
        }

        @JavascriptInterface
        fun deleteAttachment(attachId: String): Boolean {
            if (!isSafeAttachId(attachId)) return false
            return CryptoHelper.shredFile(File(attachmentsDir, "$attachId.enc"))
        }

        @JavascriptInterface
        fun readAttachmentBase64(attachId: String): String {
            if (!isSafeAttachId(attachId)) return ""
            return runCatching {
                val encFile = File(attachmentsDir, "$attachId.enc")
                if (!encFile.exists() || !encFile.isFile || encFile.length() > 12L * 1024L * 1024L) {
                    return ""
                }
                val bytes = CryptoHelper.decryptFileToBytes(encFile)
                Base64.encodeToString(bytes, Base64.NO_WRAP)
            }.getOrDefault("")
        }

        @JavascriptInterface
        fun writeAttachmentBase64(attachId: String, b64: String): Boolean {
            if (!isSafeAttachId(attachId) || b64.isBlank()) return false
            return runCatching {
                val maxB64Len = 16 * 1024 * 1024 // ~12 MB decoded
                if (b64.length > maxB64Len) return false
                val bytes = Base64.decode(b64, Base64.NO_WRAP)
                if (bytes.isEmpty() || bytes.size > 12 * 1024 * 1024) return false
                val encDest = File(attachmentsDir, "$attachId.enc")
                ByteArrayInputStream(bytes).use { stream ->
                    CryptoHelper.encryptStreamToFile(stream, encDest) > 0L
                }
            }.getOrDefault(false)
        }

        @JavascriptInterface
        fun clearAllVaultFiles(): Boolean {
            return CryptoHelper.clearVaultData(vaultDir)
        }

        @JavascriptInterface
        fun getStorageSummary(): String = runCatching {
            val attBytes = attachmentsDir.listFiles()?.filter { it.isFile }?.sumOf { it.length() } ?: 0L
            val vaultBytes = if (vaultFile.exists()) vaultFile.length() else 0L
            JSONObject().apply {
                put("vaultBytes", vaultBytes)
                put("attachmentBytes", attBytes)
                put("attachmentCount", attachmentsDir.listFiles()?.count { it.isFile && it.name.endsWith(".enc") } ?: 0)
            }.toString()
        }.getOrDefault("{}")

        @JavascriptInterface
        fun copySensitive(text: String, clearSeconds: Int) {
            mainHandler.post {
                val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                val clip = ClipData.newPlainText("Private Vault", text)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    clip.description.extras = PersistableBundle().apply {
                        putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
                    }
                }
                cm.setPrimaryClip(clip)
                lastCopiedSecretHash = try {
                    java.security.MessageDigest.getInstance("SHA-256")
                        .digest(text.toByteArray(Charsets.UTF_8))
                        .joinToString("") { "%02x".format(it) }
                } catch (_: Exception) { null }
                clipClearRunnable?.let { mainHandler.removeCallbacks(it) }
                clipClearRunnable = Runnable {
                    try {
                        val current = cm.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(this@MainActivity)?.toString()
                        val curHash = current?.let {
                            java.security.MessageDigest.getInstance("SHA-256")
                                .digest(it.toByteArray(Charsets.UTF_8))
                                .joinToString("") { b -> "%02x".format(b) }
                        }
                        if (lastCopiedSecretHash != null && curHash == lastCopiedSecretHash) {
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) cm.clearPrimaryClip()
                            else cm.setPrimaryClip(ClipData.newPlainText("", ""))
                        }
                    } catch (_: Exception) {
                    } finally {
                        lastCopiedSecretHash = null
                    }
                }
                clipClearRunnable?.let { mainHandler.postDelayed(it, (clearSeconds.coerceIn(5, 300) * 1000L)) }
            }
        }

        @JavascriptInterface
        fun hasBiometricEnrolled(): Boolean {
            val bm = BiometricManager.from(this@MainActivity)
            val allowed = BiometricManager.Authenticators.BIOMETRIC_STRONG or
                BiometricManager.Authenticators.BIOMETRIC_WEAK
            return bm.canAuthenticate(allowed) == BiometricManager.BIOMETRIC_SUCCESS
        }

        @JavascriptInterface
        fun authenticateBiometric(reason: String) {
            mainHandler.post {
                val bm = BiometricManager.from(this@MainActivity)
                val allowed = BiometricManager.Authenticators.BIOMETRIC_STRONG or
                    BiometricManager.Authenticators.BIOMETRIC_WEAK
                if (bm.canAuthenticate(allowed) != BiometricManager.BIOMETRIC_SUCCESS) {
                    evalJs("window.onNativeBiometricResult && window.onNativeBiometricResult(false);")
                    return@post
                }
                val executor = ContextCompat.getMainExecutor(this@MainActivity)
                val prompt = BiometricPrompt(
                    this@MainActivity, executor,
                    object : BiometricPrompt.AuthenticationCallback() {
                        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                            biometricPromptActive = false
                            evalJs("window.onNativeBiometricResult && window.onNativeBiometricResult(true);")
                        }
                        override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                            biometricPromptActive = false
                            evalJs("window.onNativeBiometricResult && window.onNativeBiometricResult(false);")
                        }
                    }
                )
                if (biometricPromptActive) return@post
                biometricPromptActive = true
                prompt.authenticate(
                    BiometricPrompt.PromptInfo.Builder()
                        .setTitle("Private Vault")
                        .setSubtitle(reason.ifBlank { "Verify your identity" })
                        .setNegativeButtonText("Cancel")
                        .build()
                )
            }
        }

        @JavascriptInterface
        fun exportKeyFile(suggestedName: String, content: String) {
            mainHandler.post {
                pendingKeyfilePayload = content
                suppressNextAutoLock = true
                createKeyfileLauncher.launch(suggestedName.ifBlank { "PrivateVault-2FA.pvkey" })
            }
        }

        @JavascriptInterface
        fun openKeyFile() {
            mainHandler.post {
                suppressNextAutoLock = true
                openKeyfileLauncher.launch(arrayOf("*/*"))
            }
        }

        @JavascriptInterface
        fun exportBackupFile(suggestedName: String, content: String) {
            mainHandler.post {
                pendingBackupPayload = content
                suppressNextAutoLock = true
                createBackupLauncher.launch(suggestedName.ifBlank { "private-vault.pvault" })
            }
        }

        @JavascriptInterface
        fun openBackupFile() {
            mainHandler.post {
                suppressNextAutoLock = true
                openBackupLauncher.launch(arrayOf("*/*"))
            }
        }

        @JavascriptInterface
        fun sendLocalNotification(title: String, body: String, hideDetails: Boolean) {
            mainHandler.post {
                if (!androidx.core.app.NotificationManagerCompat.from(this@MainActivity).areNotificationsEnabled()) {
                    return@post
                }
                val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
                val text = if (hideDetails) "1 item needs attention. Unlock Private Vault to view." else body
                val notif = NotificationCompat.Builder(this@MainActivity, notifChannelId)
                    .setSmallIcon(R.drawable.ic_launcher_foreground)
                    .setContentTitle(title.ifBlank { "Private Vault" })
                    .setContentText(text)
                    .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
                    .setAutoCancel(true)
                    .build()
                nm.notify((System.currentTimeMillis() and 0x7FFFFFFF).toInt(), notif)
            }
        }

        @JavascriptInterface
        fun setTheme(isDark: Boolean) {
            mainHandler.post { syncSystemBars(isDark) }
        }

        @JavascriptInterface
        fun setFaceDownLock(enabled: Boolean) {
            faceDownEnabled = enabled
        }

        @JavascriptInterface
        fun setAllowScreenshots(allow: Boolean) {
            allowScreenshotsSession = allow
            mainHandler.post { applyScreenshotPolicy(allow) }
        }

        @JavascriptInterface
        fun getDeviceIntegrityStatus(): String = buildIntegrityJson(refreshAttestation = false)

        @JavascriptInterface
        fun shredCache() {
            CryptoHelper.shredDirectory(File(cacheDir, "scans"), recursive = true)
        }

        @JavascriptInterface
        fun openCamera() {
            mainHandler.post {
                val granted = ContextCompat.checkSelfPermission(
                    this@MainActivity, Manifest.permission.CAMERA
                ) == PackageManager.PERMISSION_GRANTED
                if (granted) launchLiveCardScanner()
                else {
                    suppressNextAutoLock = true
                    cameraPermissionLauncher.launch(Manifest.permission.CAMERA)
                }
            }
        }

        @JavascriptInterface
        fun pickScanImage() {
            mainHandler.post {
                suppressNextAutoLock = true
                runCatching { pickImageLauncher.launch("image/*") }
                    .onFailure {
                        suppressNextAutoLock = false
                        evalJs("window.onNativeScanError && window.onNativeScanError('Could not open gallery');")
                    }
            }
        }
    }
}
