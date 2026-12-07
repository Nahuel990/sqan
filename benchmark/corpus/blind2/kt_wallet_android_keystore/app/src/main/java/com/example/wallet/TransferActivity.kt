package com.example.wallet

import androidx.appcompat.app.AppCompatActivity
import androidx.biometric.BiometricPrompt
import com.example.wallet.crypto.DeviceKeys

class TransferActivity : AppCompatActivity() {
    fun confirm(payload: ByteArray, prompt: BiometricPrompt, info: BiometricPrompt.PromptInfo) {
        DeviceKeys.ensureSigningKey()
        val sig = DeviceKeys.signTransfer(payload)
        prompt.authenticate(info, BiometricPrompt.CryptoObject(sig))
    }
}
