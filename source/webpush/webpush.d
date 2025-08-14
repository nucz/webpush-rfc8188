module webpush.webpush;

import std.algorithm : min;
import std.array : join;
import std.conv : to;
import std.datetime.systime : Clock;
import std.digest.sha : SHA256;
import std.digest.hmac : hmac;
import std.exception : enforce;
import std.format : format;
import std.string : replace;
import std.random : uniform;

import vibe.data.json : serializeToJson;

import webpush.openssl;

struct WebpushHeaderKV {
    string key;
    string value;
}

struct WebPushRequest {
    string endpoint;
    WebpushHeaderKV[] headers;
    ubyte[] payload;
}

// Structures for controlled field order in JWT
struct JWTHeader {
    string typ = "JWT";
    string alg = "ES256";
}

struct JWTPayload {
    string aud;
    long exp;
}

// Base64URL encoding (different from regular Base64)
struct Base64URL {
    import std.base64;

    static string encode(ubyte[] data) {
        auto result = Base64.encode(data);
        size_t offset;
        foreach (ref c; result) {
            if (c == '+') {
                c = '-';
            } else if (c == '/') {
                c = '_';
            } else if (c == '=') {
                offset ++;
            }
        }
        return result[0..$ - offset].idup;
    }
    
    static ubyte[] decode(string data) {
        import std.string : indexOf;
        
        // ✅ FIXED: support for both Base64URL and regular Base64
        auto normalizedData = data;
        
        // If contains + or /, then it's regular Base64, don't convert
        if (data.indexOf("+") == -1 && data.indexOf("/") == -1) {
            normalizedData = data.replace("-", "+").replace("_", "/");
        }
        
        // Add padding if needed
        if (normalizedData.length % 4 != 0) {
            char[] padding = new char[4 - normalizedData.length % 4];
            padding[] = '=';
            normalizedData ~= padding;
        }
        
        return Base64.decode(normalizedData);
    }
}

// Real HKDF implementation
ubyte[] hkdfExtract(ubyte[] salt, ubyte[] ikm) {
    if (salt.length == 0) {
        salt = new ubyte[32]; // Zero salt if not provided
    }
    auto prk = hmac!SHA256(ikm, salt);
    return prk.dup;
}

ubyte[] hkdfExpand(ubyte[] prk, ubyte[] info, size_t length) {
    ubyte[] output;
    ubyte counter = 1;
    
    while (output.length < length) {
        auto hmacInput = info ~ [counter];
        auto hmacResult = hmac!SHA256(hmacInput, prk);  // ✅ TRY REVERSE ORDER
        size_t needed = min(hmacResult.length, length - output.length);
        output ~= hmacResult[0..needed].dup;
        counter++;
    }
    return output[0..length];
}

// ✅ RFC 8188 AES-GCM encryption - exact copy of Node.js http_ece algorithm
ubyte[] aesGcmEncryptRFC8188(ubyte[] key, ubyte[] nonce, ubyte[] message, bool isLast) {
    import webpush.openssl : aesGcmEncryptSeparate;
    // ✅ EXACTLY LIKE IN NODE.JS: first message, then padding separately
    ubyte[] paddingBuffer = [isLast ? 0x02 : 0x01]; // delimiter    logInfo("Padding buffer (%d bytes): %(%02x%)", paddingBuffer.length, paddingBuffer);
    // Encrypt message + padding like in Node.js http_ece
    auto result = aesGcmEncryptSeparate(key, nonce, message, paddingBuffer);
    return result;
}

// ✅ RFC 8188 IMPLEMENTATION (aes128gcm) - modern format for browsers
ubyte[] createRFC8188Payload(ubyte[] salt, ubyte[] localPublicKey, ubyte[] encryptedData) {
    ubyte[] payload;
    
    // 1. Salt (16 bytes)
    payload ~= salt;
    
    // 2. Record size (4 bytes, big-endian) - standard value 4096
    uint recordSize = 4096;
    payload ~= [(recordSize >> 24) & 0xFF, (recordSize >> 16) & 0xFF, 
                (recordSize >> 8) & 0xFF, recordSize & 0xFF];
    
    // 3. ID length (1 byte) - length of localPublicKey = 65
    ubyte idlen = cast(ubyte)localPublicKey.length;
    payload ~= [idlen];
    
    // 4. Local public key (usually 65 bytes for P-256)
    payload ~= localPublicKey;
    
    // 5. Encrypted data
    payload ~= encryptedData;

    return payload;
}

string parseOrigin(string endpoint) {
    import std.array : split;
    auto parts = endpoint.split("/");
    enforce(parts.length >= 4, "Invalid endpoint format");

    return parts[0..3].join('/');
}

// Function to create JWT with ECDSA signature
string createJWT(string endpoint, string vapidPrivateKey, ulong timeout) {
    string aud = parseOrigin(endpoint);
    
    // ✅ USE STRUCTURES FOR CONTROLLED FIELD ORDER
    JWTHeader header;
    auto headerJson = serializeToJson(header).toString();
    
    // ✅ USE CURRENT TIME FOR JWT
    auto currentTime = Clock.currTime().toUnixTime();
    
    JWTPayload payload;
    payload.aud = aud;
    payload.exp = currentTime + timeout;
    auto payloadJson = serializeToJson(payload).toString();
    
    auto headerB64 = Base64URL.encode(cast(ubyte[])headerJson);
    auto payloadB64 = Base64URL.encode(cast(ubyte[])payloadJson);
    
    auto signingInput = headerB64 ~ "." ~ payloadB64;
        
    // Decode private key
    auto keyBytes = Base64URL.decode(vapidPrivateKey);
    
    // Create ECDSA signature
    auto signatureBytes = createECDSASignature(cast(ubyte[])signingInput, keyBytes);
    auto signature = Base64URL.encode(signatureBytes);

    return headerB64 ~ "." ~ payloadB64 ~ "." ~ signature;
}


WebPushRequest createWebPushNotificationRequest(
    string endpoint, string jwtToken, string p256dh, string auth, 
    string serverPublicKey, string message) {
    // 1. Decode client keys
    auto clientPublicKey = Base64URL.decode(p256dh);
    auto authSecret = Base64URL.decode(auth);
    
    if (clientPublicKey.length == 64) {
        clientPublicKey = cast(ubyte[])[0x04] ~ clientPublicKey;
    }
    
    // 2. ✅ GENERATE RANDOM SALT (16 bytes)
    ubyte[16] saltBytes;
    foreach (ref b; saltBytes) {
        b = uniform!ubyte;
    }
    
    // 3. ✅ GENERATE RANDOM ECDH KEY
    ubyte[32] randomPrivateKey;
    foreach (ref b; randomPrivateKey) {
        b = uniform!ubyte;
    }
    
    import webpush.openssl : performECDHWithFixedKey;
    auto ecdhResult = performECDHWithFixedKey(clientPublicKey, randomPrivateKey);
    auto localPublicKey = ecdhResult.localPublicKey;
    auto sharedSecret = ecdhResult.sharedSecret;
    
    // Step 1: PRK = HKDF-Extract(auth_secret, ecdh_secret) - as RFC 8188
    auto prk = hkdfExtract(authSecret, sharedSecret);
    
    // Step 2: intermediate = HKDF-Expand(PRK, "WebPush: info" + context, 32)
    auto context = cast(ubyte[])"WebPush: info" ~ cast(ubyte[])[0] ~ 
                   clientPublicKey ~ localPublicKey;
    auto intermediate = hkdfExpand(prk, context, 32);
    
    // Step 3: prk2 = HKDF-Extract(salt, intermediate) - as in Node.js http_ece
    auto prk2 = hkdfExtract(saltBytes, intermediate);
    
    // Step 4: CEK = HKDF-Expand(PRK2, "Content-Encoding: aes128gcm" + 0x00, 16)
    auto cekInfo = cast(ubyte[])"Content-Encoding: aes128gcm" ~ cast(ubyte[])[0];
    auto contentEncryptionKey = hkdfExpand(prk2, cekInfo, 16);
    
    // Step 5: NONCE = HKDF-Expand(PRK2, "Content-Encoding: nonce" + 0x00, 12)
    auto nonceInfo = cast(ubyte[])"Content-Encoding: nonce" ~ cast(ubyte[])[0];
    auto nonce = hkdfExpand(prk2, nonceInfo, 12);
    
    // 5. ✅ RFC 8188 ENCRYPTION - FIXED: use algorithm like in Node.js http_ece
    auto messageBytes = cast(ubyte[])message;
    
    // ✅ FIXED: RFC 8188 encrypts message and padding SEPARATELY like Node.js
    auto encryptedData = aesGcmEncryptRFC8188(contentEncryptionKey, nonce, messageBytes, true);
    
    WebPushRequest req;
    // 6. ✅ CREATE RFC 8188 PAYLOAD
    req.endpoint = endpoint;
    req.payload = createRFC8188Payload(saltBytes, localPublicKey, encryptedData);
    req.headers = [
        WebpushHeaderKV("Authorization", "vapid t=" ~ jwtToken ~ ", k=" ~ serverPublicKey),
        WebpushHeaderKV("Content-Type", "application/octet-stream"),
        WebpushHeaderKV("Content-Encoding", "aes128gcm"),
        WebpushHeaderKV("Content-Length", req.payload.length.to!string),
        // ✅ REMOVED Crypto-Key - not needed in RFC 8188, public key is passed in Authorization
        WebpushHeaderKV("TTL", "2419200"),
        WebpushHeaderKV("Urgency", "normal")
    ];
    return req;
}