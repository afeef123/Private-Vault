package com.privatevault.app

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.io.File
import java.io.FileOutputStream
import java.io.InputStream
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

object CryptoHelper {
    private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
    private const val KEY_ALIAS = "private_vault_master_dek_v1"
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val IV_SIZE = 12
    private const val TAG_BIT_LENGTH = 128

    private val writeLock = Any()

    private fun getOrCreateKey(): SecretKey {
        val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        val existing = keyStore.getKey(KEY_ALIAS, null)
        if (existing is SecretKey) return existing

        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .build()

        generator.init(spec)
        return generator.generateKey()
    }

    fun encryptToBase64(plainText: String): String {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
        val iv = cipher.iv
        val cipherBytes = cipher.doFinal(plainText.toByteArray(Charsets.UTF_8))
        val combined = ByteArray(iv.size + cipherBytes.size)
        System.arraycopy(iv, 0, combined, 0, iv.size)
        System.arraycopy(cipherBytes, 0, combined, iv.size, cipherBytes.size)
        return Base64.encodeToString(combined, Base64.NO_WRAP)
    }

    fun decryptFromBase64(encoded: String): String {
        val combined = Base64.decode(encoded.trim(), Base64.NO_WRAP)
        require(combined.size > IV_SIZE + 16) { "Ciphertext truncated or corrupted" }
        val iv = combined.copyOfRange(0, IV_SIZE)
        val cipherBytes = combined.copyOfRange(IV_SIZE, combined.size)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), GCMParameterSpec(TAG_BIT_LENGTH, iv))
        return String(cipher.doFinal(cipherBytes), Charsets.UTF_8)
    }

    /**
     * Atomic encrypted write with fsync, post-write decrypt verification, and last-known-good (.bak) preservation.
     * Never overwrites the only valid vault copy during an incomplete or failing write.
     */
    fun saveAtomicEncrypted(target: File, plainText: String): Boolean {
        synchronized(writeLock) {
            target.parentFile?.mkdirs()
            val tmpFile = File(target.parentFile, "${target.name}.tmp")
            val bakFile = File(target.parentFile, "${target.name}.bak")
            return try {
                val encrypted = encryptToBase64(plainText)
                FileOutputStream(tmpFile).use { fos ->
                    fos.write(encrypted.toByteArray(Charsets.UTF_8))
                    fos.flush()
                    fos.fd.sync()
                }
                // Verify readability before promoting temp file
                val check = decryptFromBase64(tmpFile.readText(Charsets.UTF_8))
                if (check != plainText) {
                    tmpFile.delete()
                    return false
                }
                // Preserve last-known-good copy
                if (target.exists() && target.length() > 0L) {
                    target.copyTo(bakFile, overwrite = true)
                }
                if (!tmpFile.renameTo(target)) {
                    // Fallback copy + delete if filesystem rejects rename-over-existing
                    tmpFile.copyTo(target, overwrite = true)
                    tmpFile.delete()
                }
                true
            } catch (_: Throwable) {
                runCatching { tmpFile.delete() }
                false
            }
        }
    }

    sealed class LoadResult {
        object Missing : LoadResult()
        data class Ok(val plainText: String, val recoveredFromBackup: Boolean) : LoadResult()
        data class Corrupted(val reason: String) : LoadResult()
    }

    /**
     * Never treats decryption/corruption failure as a brand-new empty vault.
     * Attempts safe fallback to last-known-good (.bak) copy first.
     */
    fun loadAtomicEncrypted(target: File): LoadResult {
        synchronized(writeLock) {
            val bakFile = File(target.parentFile, "${target.name}.bak")
            if (!target.exists() && !bakFile.exists()) return LoadResult.Missing

            if (target.exists()) {
                val primary = runCatching {
                    decryptFromBase64(target.readText(Charsets.UTF_8))
                }.getOrNull()
                if (primary != null) return LoadResult.Ok(primary, recoveredFromBackup = false)
            }

            if (bakFile.exists()) {
                val backup = runCatching {
                    decryptFromBase64(bakFile.readText(Charsets.UTF_8))
                }.getOrNull()
                if (backup != null) {
                    runCatching { bakFile.copyTo(target, overwrite = true) }
                    return LoadResult.Ok(backup, recoveredFromBackup = true)
                }
            }

            return LoadResult.Corrupted("Vault file could not be decrypted or is corrupted")
        }
    }

    /**
     * Encrypts binary attachment stream directly to an isolated encrypted file outside the main JSON state.
     */
    fun encryptStreamToFile(input: InputStream, destFile: File): Long {
        destFile.parentFile?.mkdirs()
        val tmp = File(destFile.parentFile, "${destFile.name}.tmp")
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
        val iv = cipher.iv
        var totalPlainBytes = 0L
        try {
            FileOutputStream(tmp).use { fos ->
                fos.write(iv)
                val buf = ByteArray(8192)
                var read: Int
                while (input.read(buf).also { read = it } != -1) {
                    totalPlainBytes += read
                    val enc = cipher.update(buf, 0, read)
                    if (enc != null && enc.isNotEmpty()) fos.write(enc)
                }
                val finalBytes = cipher.doFinal()
                if (finalBytes != null && finalBytes.isNotEmpty()) fos.write(finalBytes)
                fos.flush()
                fos.fd.sync()
            }
            if (!tmp.renameTo(destFile)) {
                tmp.copyTo(destFile, overwrite = true)
                tmp.delete()
            }
            return totalPlainBytes
        } catch (t: Throwable) {
            runCatching { tmp.delete() }
            throw t
        }
    }

    fun decryptFileToBytes(encFile: File): ByteArray {
        val raw = encFile.readBytes()
        require(raw.size > IV_SIZE + 16) { "Encrypted attachment truncated" }
        val iv = raw.copyOfRange(0, IV_SIZE)
        val body = raw.copyOfRange(IV_SIZE, raw.size)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), GCMParameterSpec(TAG_BIT_LENGTH, iv))
        return cipher.doFinal(body)
    }

    fun shredFile(file: File): Boolean {
        if (!file.exists() || !file.isFile) return false
        return runCatching {
            val random = SecureRandom()
            val len = file.length().coerceAtMost(256_000L).toInt()
            if (len > 0) {
                val junk = ByteArray(len)
                random.nextBytes(junk)
                file.writeBytes(junk)
            }
            file.delete()
        }.getOrDefault(false)
    }

    fun shredDirectory(dir: File) {
        shredDirectory(dir, recursive = false)
    }

    fun shredDirectory(dir: File, recursive: Boolean) {
        if (!dir.exists()) return
        dir.listFiles()?.forEach { entry ->
            if (entry.isFile) {
                shredFile(entry)
            } else if (recursive && entry.isDirectory) {
                shredDirectory(entry, recursive = true)
                runCatching { entry.delete() }
            }
        }
    }

    fun clearVaultData(vaultDir: File): Boolean {
        synchronized(writeLock) {
            return runCatching {
                shredDirectory(File(vaultDir, "attachments"), recursive = true)
                listOf(
                    "vault_store.enc",
                    "vault_store.enc.bak",
                    "vault_store.enc.tmp",
                    "reminder_index.enc",
                    "reminder_index.enc.bak",
                    "reminder_index.enc.tmp"
                ).forEach { name ->
                    shredFile(File(vaultDir, name))
                }
                true
            }.getOrDefault(false)
        }
    }
}
