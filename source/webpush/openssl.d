module webpush.openssl;

import deimos.openssl.engine;

import std.logger : warning;
import std.exception : enforce;

// Function for creating ECDSA signature using OpenSSL
ubyte[] createECDSASignature(const ubyte[] data, const ubyte[] privateKeyBytes) {
    // Create BIGNUM from private key
    auto privKeyBN = BN_new();
    scope(exit) BN_free(privKeyBN);
    
    auto bnResult = BN_bin2bn(privateKeyBytes.ptr, cast(int)privateKeyBytes.length, privKeyBN);
    enforce(bnResult != null, "Error creating BIGNUM from private key");
    // Create EC key for P-256 curve
    auto ecKey = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    scope(exit) EC_KEY_free(ecKey);
    enforce(ecKey != null, "Error creating EC key");
    
    // Set private key
    auto setPrivResult = EC_KEY_set_private_key(ecKey, privKeyBN);
    enforce(setPrivResult == 1, "Error setting private key");
    
    // Create EVP_PKEY
    auto pkey = EVP_PKEY_new();
    scope(exit) EVP_PKEY_free(pkey);
    enforce(pkey != null, "Error creating EVP_PKEY");
    
    auto setECResult = EVP_PKEY_set1_EC_KEY(pkey, ecKey);
    enforce(setECResult == 1, "Error setting EC key in EVP_PKEY");
    
    // Create signature context
    auto mdCtx = EVP_MD_CTX_new();
    scope(exit) EVP_MD_CTX_free(mdCtx);
    enforce(mdCtx != null, "Error creating MD context");
    
    // Initialize signature
    auto initResult = EVP_DigestSignInit(mdCtx, null, EVP_sha256(), null, pkey);
    enforce(initResult == 1, "Error initializing signature");
    
    // Add data for signing
    auto updateResult = EVP_DigestSignUpdate(mdCtx, data.ptr, data.length);
    enforce(updateResult == 1, "Error updating signature data");
    
    // Get signature size
    size_t sigLen = 0;
    auto sizeResult = EVP_DigestSignFinal(mdCtx, null, &sigLen);
    enforce(sizeResult == 1, "Error getting signature size");
    
    // Create signature
    auto signature = new ubyte[sigLen];
    auto finalResult = EVP_DigestSignFinal(mdCtx, signature.ptr, &sigLen);
    enforce(finalResult == 1, "Error creating signature");
    
    // Convert DER format to IEEE P1363 format for JWT
    auto p1363Signature = convertDERtoP1363(signature[0..sigLen]);
    
    return p1363Signature;
}

// Function to convert DER signature to IEEE P1363 format
ubyte[] convertDERtoP1363(ubyte[] derSignature) {
    
    if (derSignature.length < 6) {
        warning("⚠️  DER signature too short");
        return derSignature; // Return as is
    }
    
    // DER format: 30 [len] 02 [r_len] [r_bytes] 02 [s_len] [s_bytes]
    if (derSignature[0] != 0x30) {
        warning("⚠️  Not DER format (no initial 0x30)");
        return derSignature; // Return as is
    }
    
    size_t pos = 2; // Skip 30 [len]
    
    // Read r component
    if (pos >= derSignature.length || derSignature[pos] != 0x02) {
        warning("⚠️  Invalid DER format (no 0x02 for r)");
        return derSignature;
    }
    pos++; // Skip 0x02
    
    if (pos >= derSignature.length) return derSignature;
    ubyte r_len = derSignature[pos++];
    
    if (pos + r_len > derSignature.length) return derSignature;
    ubyte[] r_bytes = derSignature[pos..pos + r_len];
    pos += r_len;
    
    // Read s component  
    if (pos >= derSignature.length || derSignature[pos] != 0x02) {
        warning("⚠️  Invalid DER format (no 0x02 for s)");
        return derSignature;
    }
    pos++; // Skip 0x02
    
    if (pos >= derSignature.length) return derSignature;
    ubyte s_len = derSignature[pos++];
    
    if (pos + s_len > derSignature.length) return derSignature;
    ubyte[] s_bytes = derSignature[pos..pos + s_len];
    
    // Remove leading zeros and pad to 32 bytes
    ubyte[32] r_padded = 0;
    ubyte[32] s_padded = 0;
    
    // For r
    if (r_bytes.length > 0 && r_bytes[0] == 0x00 && r_bytes.length > 1) {
        r_bytes = r_bytes[1..$]; // Remove leading zero
    }
    if (r_bytes.length <= 32) {
        r_padded[32-r_bytes.length..32] = r_bytes[];
    }
    
    // For s
    if (s_bytes.length > 0 && s_bytes[0] == 0x00 && s_bytes.length > 1) {
        s_bytes = s_bytes[1..$]; // Remove leading zero
    }
    if (s_bytes.length <= 32) {
        s_padded[32-s_bytes.length..32] = s_bytes[];
    }
    
    // debug("📊 DER -> P1363: (r:%d bytes) + (s:%d bytes) -> 64 bytes", r_bytes.length, s_bytes.length);
    
    return r_padded[] ~ s_padded[];
}

// Real AES-GCM encryption using OpenSSL
ubyte[] aesGcmEncrypt(ubyte[] key, ubyte[] nonce, ubyte[] plaintext) {
    auto ctx = EVP_CIPHER_CTX_new();
    scope(exit) EVP_CIPHER_CTX_free(ctx);
    enforce(ctx != null, "Failed to create cipher context");
    
    // Initialize AES-128-GCM
    enforce(EVP_EncryptInit_ex(ctx, EVP_aes_128_gcm(), null, null, null) == 1,
            "Failed to initialize AES-GCM");
    
    // Set nonce length (12 bytes for GCM)
    enforce(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, null) == 1,
            "Failed to set IV length");
    
    // Set key and nonce
    enforce(EVP_EncryptInit_ex(ctx, null, null, key.ptr, nonce.ptr) == 1,
            "Failed to set key and IV");
    
    // Encrypt the data
    auto ciphertext = new ubyte[plaintext.length];
    int len;
    enforce(EVP_EncryptUpdate(ctx, ciphertext.ptr, &len, plaintext.ptr, 
                                cast(int)plaintext.length) == 1,
            "Failed to encrypt data");
    
    // Finalize encryption
    int finalLen;
    enforce(EVP_EncryptFinal_ex(ctx, ciphertext.ptr + len, &finalLen) == 1,
            "Failed to finalize encryption");
    
    // Get authentication tag (16 bytes)
    ubyte[16] tag;
    enforce(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag.ptr) == 1,
            "Failed to get authentication tag");
    
    // Append tag to ciphertext
    auto result = ciphertext[0..len + finalLen] ~ tag[];
    
    return result;
}

// Generate ECDH key pair and compute shared secret
struct ECDHResult {
    ubyte[] localPublicKey;  // 65 bytes uncompressed format
    ubyte[] sharedSecret;    // 32 bytes
}

ECDHResult performECDH(ubyte[] clientPublicKey) {
    // Create local key pair
    auto localKey = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    scope(exit) EC_KEY_free(localKey);
    enforce(localKey != null, "Failed to create EC key");
    
    // Generate local key pair
    enforce(EC_KEY_generate_key(localKey) == 1, "Failed to generate key pair");
    
    // Get local public key in uncompressed format
    auto group = EC_KEY_get0_group(localKey);
    auto localPubPoint = EC_KEY_get0_public_key(localKey);
    
    ubyte[65] localPubKeyBytes;
    auto len = EC_POINT_point2oct(group, localPubPoint, 
                                    point_conversion_form_t.POINT_CONVERSION_UNCOMPRESSED,
                                    localPubKeyBytes.ptr, 65, null);
    enforce(len == 65, "Failed to export local public key");
    
    // Convert client public key bytes to EC_POINT
    auto clientPubPoint = EC_POINT_new(group);
    scope(exit) EC_POINT_free(clientPubPoint);
    
    enforce(EC_POINT_oct2point(group, clientPubPoint, 
                                clientPublicKey.ptr, clientPublicKey.length, null) == 1,
            "Failed to parse client public key");
    
    // Compute shared secret
    ubyte[32] sharedSecretBytes;
    auto secretLen = ECDH_compute_key(sharedSecretBytes.ptr, 32, 
                                        clientPubPoint, localKey, null);
    enforce(secretLen == 32, "Failed to compute shared secret");
    
    ECDHResult result;
    result.localPublicKey = localPubKeyBytes.dup;
    result.sharedSecret = sharedSecretBytes.dup;
    return result;
}

// ✅ ECDH with fixed private key for exact comparison with Node.js
ECDHResult performECDHWithFixedKey(ubyte[] clientPublicKey, ubyte[32] fixedPrivateKey) {
    import std.exception : enforce;
    
    // Create local key with fixed private key
    auto localKey = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
    scope(exit) EC_KEY_free(localKey);
    enforce(localKey != null, "Failed to create EC key");
    
    // Set fixed private key
    auto privKeyBN = BN_bin2bn(fixedPrivateKey.ptr, 32, null);
    scope(exit) BN_free(privKeyBN);
    enforce(privKeyBN != null, "Failed to create private key BIGNUM");
    
    enforce(EC_KEY_set_private_key(localKey, privKeyBN) == 1, "Failed to set private key");
    
    // Generate corresponding public key
    auto group = EC_KEY_get0_group(localKey);
    auto pubPoint = EC_POINT_new(group);
    scope(exit) EC_POINT_free(pubPoint);
    
    enforce(EC_POINT_mul(group, pubPoint, privKeyBN, null, null, null) == 1,
            "Failed to compute public key");
    
    enforce(EC_KEY_set_public_key(localKey, pubPoint) == 1, "Failed to set public key");
    
    // Get local public key in uncompressed format
    ubyte[65] localPubKeyBytes;
    auto len = EC_POINT_point2oct(group, pubPoint, 
                                    point_conversion_form_t.POINT_CONVERSION_UNCOMPRESSED,
                                    localPubKeyBytes.ptr, 65, null);
    enforce(len == 65, "Failed to export local public key");
    
    // Convert client public key bytes to EC_POINT
    auto clientPubPoint = EC_POINT_new(group);
    scope(exit) EC_POINT_free(clientPubPoint);
    
    enforce(EC_POINT_oct2point(group, clientPubPoint, 
                                clientPublicKey.ptr, clientPublicKey.length, null) == 1,
            "Failed to parse client public key");
    
    // Compute shared secret
    ubyte[32] sharedSecretBytes;
    auto secretLen = ECDH_compute_key(sharedSecretBytes.ptr, 32, 
                                        clientPubPoint, localKey, null);
    enforce(secretLen == 32, "Failed to compute shared secret");
    
    ECDHResult result;
    result.localPublicKey = localPubKeyBytes.dup;
    result.sharedSecret = sharedSecretBytes.dup;
    return result;
}

// ✅ AES-GCM function for separate encryption as in Node.js http_ece
ubyte[] aesGcmEncryptSeparate(ubyte[] key, ubyte[] nonce, ubyte[] message, ubyte[] padding) {
    auto ctx = EVP_CIPHER_CTX_new();
    scope(exit) EVP_CIPHER_CTX_free(ctx);
    
    // Initialize encryption
    enforce(EVP_EncryptInit_ex(ctx, EVP_aes_128_gcm(), null, null, null) == 1,
            "Failed to initialize AES-GCM");
    
    // Set nonce
    enforce(EVP_EncryptInit_ex(ctx, null, null, key.ptr, nonce.ptr) == 1,
            "Failed to set key and nonce");
    
    ubyte[] result;
    int len;
    ubyte[1024] buffer;
    
    // ✅ EXACTLY LIKE IN NODE.JS: first encrypt message
    enforce(EVP_EncryptUpdate(ctx, buffer.ptr, &len, message.ptr, cast(int)message.length) == 1,
            "Failed to encrypt message");
    result ~= buffer[0..len];
    
    // ✅ THEN encrypt padding separately
    enforce(EVP_EncryptUpdate(ctx, buffer.ptr, &len, padding.ptr, cast(int)padding.length) == 1,
            "Failed to encrypt padding");
    result ~= buffer[0..len];
    
    // Finalize
    enforce(EVP_EncryptFinal_ex(ctx, buffer.ptr, &len) == 1,
            "Failed to finalize encryption");
    result ~= buffer[0..len];
    
    // Get auth tag
    ubyte[16] tag;
    int tagLen = 16;
    enforce(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, tagLen, tag.ptr) == 1,
            "Failed to get auth tag");
    result ~= tag;
    
    return result;
}