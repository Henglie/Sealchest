// JNI 桥：Kotlin NativeBridge ↔ C++ 实现。
// 函数名严格对应 com.henglie.sealchest.crypto.NativeBridge 的 external 声明。
//
// 自检（第一阶段）：一次已知 SHA-256 向量，证明 native 链路通。
// 卷操作（第二阶段）：openVolume / decryptUnits / closeVolume，转调 sc_volume.h
//   门面（其实现封在 veracrypt_core，本文件不碰任何 VeraCrypt 头）。

#include <jni.h>
#include <cstring>
#include <string>
#include "sha256.h"
#include "sc_volume.h"

using sc::Sha256;

namespace {

// 32 字节摘要 → 64 字符小写 hex
std::string toHex(const uint8_t digest[32]) {
    static const char* d = "0123456789abcdef";
    std::string s;
    s.resize(64);
    for (int i = 0; i < 32; ++i) {
        s[i * 2]     = d[(digest[i] >> 4) & 0xf];
        s[i * 2 + 1] = d[digest[i] & 0xf];
    }
    return s;
}

// 不可被编译器优化消除的安全清零（仅清 native 栈缓冲，绝不原地覆写 Java 数组）。
void secureZero(void* ptr, size_t len) {
    volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
    for (size_t i = 0; i < len; ++i) {
        p[i] = 0;
    }
}

// 将 Java 口令 ByteArray 安全拷贝到 native 栈缓冲（长度上限 128B）。
// 用 GetByteArrayRegion 避免 GetByteArrayElements 在 ART pin 场景下原地污染调用方数组。
bool copyPassword(JNIEnv* env, jbyteArray password, uint8_t out[128], jsize* outLen) {
    if (password == nullptr) return false;
    const jsize len = env->GetArrayLength(password);
    if (len < 0 || len > 128) return false;
    if (len > 0) {
        env->GetByteArrayRegion(password, 0, len, reinterpret_cast<jbyte*>(out));
        if (env->ExceptionCheck()) {
            secureZero(out, static_cast<size_t>(len));
            return false;
        }
    }
    *outLen = len;
    return true;
}

}  // namespace

extern "C" {

// 自检：SHA-256("abc") 应为
// ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
JNIEXPORT jboolean JNICALL
Java_com_henglie_sealchest_crypto_NativeBridge_nativeSelfTest(JNIEnv* /*env*/, jobject /*thiz*/) {
    const char* msg = "abc";
    uint8_t out[32];
    Sha256 ctx;
    ctx.update(reinterpret_cast<const uint8_t*>(msg), 3);
    ctx.final(out);
    static const char* expected =
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    return toHex(out) == expected ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jstring JNICALL
Java_com_henglie_sealchest_crypto_NativeBridge_nativeVersion(JNIEnv* env, jobject /*thiz*/) {
    // 接入 VeraCrypt 核心后汇报实际算法集。
    return env->NewStringUTF(
        "sealchest-core 0.2 (VeraCrypt XTS: AES/Serpent/Twofish/Camellia/Kuznyechik; "
        "PRF: SHA256/SHA512/Whirlpool/BLAKE2s/Streebog/Argon2)");
}

// ---------------- 卷操作 ----------------
// 句柄以 jlong 往返 Kotlin，即 sc_volume* 的整数形。

// openVolume(header: ByteArray, password: ByteArray, pim: Int, prf: Int): Long
// 返回 0 表示开卷失败（密码错/格式不符/参数错）；非 0 为卷句柄。
JNIEXPORT jlong JNICALL
Java_com_henglie_sealchest_crypto_NativeBridge_nativeOpenVolume(
    JNIEnv* env, jobject /*thiz*/,
    jbyteArray header, jbyteArray password, jint pim, jint prf) {

    if (header == nullptr || password == nullptr) return 0;
    if (env->GetArrayLength(header) < 512) return 0;

    uint8_t pwBuf[128] = {0};
    jsize pwLen = 0;
    if (!copyPassword(env, password, pwBuf, &pwLen)) return 0;

    uint8_t hdrBuf[512] = {0};
    env->GetByteArrayRegion(header, 0, 512, reinterpret_cast<jbyte*>(hdrBuf));
    if (env->ExceptionCheck()) {
        secureZero(pwBuf, sizeof(pwBuf));
        return 0;
    }

    int err = 0;
    sc_volume* v = sc_volume_open(
        hdrBuf, pwBuf, static_cast<int>(pwLen),
        static_cast<int>(pim), static_cast<int>(prf), &err);

    secureZero(pwBuf, sizeof(pwBuf));
    secureZero(hdrBuf, sizeof(hdrBuf));
    return reinterpret_cast<jlong>(v);
}

// decryptUnits(handle: Long, startUnit: Long, buf: ByteArray, nbrUnits: Int)
// 原地解密 buf 里的 nbrUnits 个 512B 数据单元。buf 长度须 ≥ nbrUnits*512。
JNIEXPORT void JNICALL
Java_com_henglie_sealchest_crypto_NativeBridge_nativeDecryptUnits(
    JNIEnv* env, jobject /*thiz*/,
    jlong handle, jlong startUnit, jbyteArray buf, jint nbrUnits) {

    if (handle == 0 || buf == nullptr || nbrUnits <= 0) return;

    const jlong need = static_cast<jlong>(nbrUnits) * 512;
    if (env->GetArrayLength(buf) < need) return;

    jbyte* p = env->GetByteArrayElements(buf, nullptr);
    if (p == nullptr) return;

    sc_volume_decrypt_units(
        reinterpret_cast<sc_volume*>(handle),
        static_cast<uint64_t>(startUnit),
        reinterpret_cast<uint8_t*>(p),
        static_cast<uint32_t>(nbrUnits));

    // 0 = 回写解密结果到 Java 数组并释放。
    env->ReleaseByteArrayElements(buf, p, 0);
}

// encryptUnits(handle: Long, startUnit: Long, buf: ByteArray, nbrUnits: Int)
// 原地加密 buf 里的 nbrUnits 个 512B 数据单元（明文→密文）。buf 长度须 ≥ nbrUnits*512。
// 写入互通用：上层改好明文扇区后，加密回容器文件。与 nativeDecryptUnits 严格互逆。
JNIEXPORT void JNICALL
Java_com_henglie_sealchest_crypto_NativeBridge_nativeEncryptUnits(
    JNIEnv* env, jobject /*thiz*/,
    jlong handle, jlong startUnit, jbyteArray buf, jint nbrUnits) {

    if (handle == 0 || buf == nullptr || nbrUnits <= 0) return;

    const jlong need = static_cast<jlong>(nbrUnits) * 512;
    if (env->GetArrayLength(buf) < need) return;

    jbyte* p = env->GetByteArrayElements(buf, nullptr);
    if (p == nullptr) return;

    sc_volume_encrypt_units(
        reinterpret_cast<sc_volume*>(handle),
        static_cast<uint64_t>(startUnit),
        reinterpret_cast<uint8_t*>(p),
        static_cast<uint32_t>(nbrUnits));

    // 0 = 回写加密结果到 Java 数组并释放。
    env->ReleaseByteArrayElements(buf, p, 0);
}

// closeVolume(handle: Long)：销毁密钥并释放句柄。
JNIEXPORT void JNICALL
Java_com_henglie_sealchest_crypto_NativeBridge_nativeCloseVolume(
    JNIEnv* /*env*/, jobject /*thiz*/, jlong handle) {
    if (handle != 0) sc_volume_close(reinterpret_cast<sc_volume*>(handle));
}

// --- 开卷后的只读信息 getter ---
JNIEXPORT jint JNICALL
Java_com_henglie_sealchest_crypto_NativeBridge_nativeVolumeEa(
    JNIEnv* /*env*/, jobject /*thiz*/, jlong handle) {
    return handle == 0 ? 0 : sc_volume_ea(reinterpret_cast<sc_volume*>(handle));
}

JNIEXPORT jint JNICALL
Java_com_henglie_sealchest_crypto_NativeBridge_nativeVolumePrf(
    JNIEnv* /*env*/, jobject /*thiz*/, jlong handle) {
    return handle == 0 ? 0 : sc_volume_prf(reinterpret_cast<sc_volume*>(handle));
}

JNIEXPORT jlong JNICALL
Java_com_henglie_sealchest_crypto_NativeBridge_nativeVolumeSize(
    JNIEnv* /*env*/, jobject /*thiz*/, jlong handle) {
    return handle == 0 ? 0
        : static_cast<jlong>(sc_volume_volume_size(reinterpret_cast<sc_volume*>(handle)));
}

JNIEXPORT jlong JNICALL
Java_com_henglie_sealchest_crypto_NativeBridge_nativeEncryptedAreaStart(
    JNIEnv* /*env*/, jobject /*thiz*/, jlong handle) {
    return handle == 0 ? 0
        : static_cast<jlong>(sc_volume_encrypted_area_start(reinterpret_cast<sc_volume*>(handle)));
}

JNIEXPORT jint JNICALL
Java_com_henglie_sealchest_crypto_NativeBridge_nativeVolumeSectorSize(
    JNIEnv* /*env*/, jobject /*thiz*/, jlong handle) {
    return handle == 0 ? 0
        : static_cast<jint>(sc_volume_sector_size(reinterpret_cast<sc_volume*>(handle)));
}

JNIEXPORT jboolean JNICALL
Java_com_henglie_sealchest_crypto_NativeBridge_nativeVolumeIsHidden(
    JNIEnv* /*env*/, jobject /*thiz*/, jlong handle) {
    return (handle != 0 && sc_volume_is_hidden(reinterpret_cast<sc_volume*>(handle)))
        ? JNI_TRUE : JNI_FALSE;
}

// --- B2 创建容器 ---

// seedRandom(entropy: ByteArray)：Kotlin SecureRandom 灌熵入 native 随机池。
// 生成卷头前必须先灌足量；池不足时 createHeaders 明确失败，绝不吐可预测随机。
JNIEXPORT void JNICALL
Java_com_henglie_sealchest_crypto_NativeBridge_nativeSeedRandom(
    JNIEnv* env, jobject /*thiz*/, jbyteArray entropy) {
    if (entropy == nullptr) return;
    jsize len = env->GetArrayLength(entropy);
    if (len <= 0) return;
    jbyte* e = env->GetByteArrayElements(entropy, nullptr);
    if (e == nullptr) return;
    sc_random_seed(reinterpret_cast<const uint8_t*>(e), static_cast<int>(len));
    // 抹除 native 侧熵副本 + 回写清零到 Java 数组（调用方也应 fill(0)）。
    memset(e, 0, static_cast<size_t>(len));
    env->ReleaseByteArrayElements(entropy, e, 0);
}

// addEntropy(sample: ByteArray)：手指滑动采样（坐标+时间戳+压力）混入随机池。
// 对齐桌面 VC 晃鼠标收集熵：额外物理不可预测输入，经 sc_random_add_entropy 混入搅拌池。
JNIEXPORT void JNICALL
Java_com_henglie_sealchest_crypto_NativeBridge_nativeAddEntropy(
    JNIEnv* env, jobject /*thiz*/, jbyteArray sample) {
    if (sample == nullptr) return;
    jsize len = env->GetArrayLength(sample);
    if (len <= 0) return;
    jbyte* s = env->GetByteArrayElements(sample, nullptr);
    if (s == nullptr) return;
    sc_random_add_entropy(reinterpret_cast<const uint8_t*>(s), static_cast<int>(len));
    env->ReleaseByteArrayElements(sample, s, JNI_ABORT);
}

// createHeaders(outPrimary, outBackup, ea, prf, pim, password, volumeSize, encStart): Int
// 生成主头 + 备份头（共享随机主密钥、各用独立随机盐），各写 512B 到 out 数组。
// 返回 0 = 成功，非 0 = VeraCrypt ERR_* 码。password 为 keyfile 混入后的有效密码。
JNIEXPORT jint JNICALL
Java_com_henglie_sealchest_crypto_NativeBridge_nativeCreateHeaders(
    JNIEnv* env, jobject /*thiz*/,
    jbyteArray outPrimary, jbyteArray outBackup,
    jint ea, jint prf, jint pim, jbyteArray password,
    jlong volumeSize, jlong encStart) {

    if (outPrimary == nullptr || outBackup == nullptr || password == nullptr) return -1;
    if (env->GetArrayLength(outPrimary) < 512 || env->GetArrayLength(outBackup) < 512) return -1;

    uint8_t pwBuf[128] = {0};
    jsize plen = 0;
    if (!copyPassword(env, password, pwBuf, &plen)) return -1;

    uint8_t prim[512] = {0};
    uint8_t back[512] = {0};
    int err = sc_volume_create_headers(
        prim, back,
        static_cast<int>(ea), static_cast<int>(prf), static_cast<int>(pim),
        pwBuf, static_cast<int>(plen),
        static_cast<uint64_t>(volumeSize), static_cast<uint64_t>(encStart));

    secureZero(pwBuf, sizeof(pwBuf));
    if (err == 0) {
        env->SetByteArrayRegion(outPrimary, 0, 512, reinterpret_cast<const jbyte*>(prim));
        env->SetByteArrayRegion(outBackup, 0, 512, reinterpret_cast<const jbyte*>(back));
    }
    secureZero(prim, sizeof(prim));
    secureZero(back, sizeof(back));
    return static_cast<jint>(err);
}

// expandHeaders(handle, newVolumeSize, password, outPrimary, outBackup): Int
// X17 卷扩展：复用主密钥 + 原密码 + 原 PRF/PIM，只改 VolumeSize/EncAreaLength，
// 重加密主头 + 备份头各 512B 写入 out。返回 0 = 成功。
JNIEXPORT jint JNICALL
Java_com_henglie_sealchest_crypto_NativeBridge_nativeExpandHeaders(
    JNIEnv* env, jobject /*thiz*/,
    jlong handle, jlong newVolumeSize, jbyteArray password,
    jbyteArray outPrimary, jbyteArray outBackup) {

    if (handle == 0 || password == nullptr || outPrimary == nullptr || outBackup == nullptr) return -1;
    if (env->GetArrayLength(outPrimary) < 512 || env->GetArrayLength(outBackup) < 512) return -1;

    uint8_t pwBuf[128] = {0};
    jsize plen = 0;
    if (!copyPassword(env, password, pwBuf, &plen)) return -1;

    uint8_t prim[512] = {0};
    uint8_t back[512] = {0};
    int err = sc_volume_expand_headers(
        reinterpret_cast<sc_volume*>(handle),
        static_cast<uint64_t>(newVolumeSize),
        pwBuf, static_cast<int>(plen),
        prim, back);

    secureZero(pwBuf, sizeof(pwBuf));
    if (err == 0) {
        env->SetByteArrayRegion(outPrimary, 0, 512, reinterpret_cast<const jbyte*>(prim));
        env->SetByteArrayRegion(outBackup, 0, 512, reinterpret_cast<const jbyte*>(back));
    }
    secureZero(prim, sizeof(prim));
    secureZero(back, sizeof(back));
    return static_cast<jint>(err);
}


// rekeyHeaders(handle, newPrf, newPim, newPassword, outPrimary, outBackup): Int
// B1 改密码/PIM/PRF：复用已开卷句柄的旧主密钥，用新口令重加密主头+备份头，各写 512B 到 out。
// 返回 0=成功，非 0=VeraCrypt ERR_*。newPassword 为 keyfile 混入后的有效密码。
// 调用前须先 nativeSeedRandom 灌足熵（内部取新盐用 RandgetBytes）。
JNIEXPORT jint JNICALL
Java_com_henglie_sealchest_crypto_NativeBridge_nativeRekeyHeaders(
    JNIEnv* env, jobject /*thiz*/,
    jlong handle, jint newPrf, jint newPim, jbyteArray newPassword,
    jbyteArray outPrimary, jbyteArray outBackup) {

    if (handle == 0 || newPassword == nullptr || outPrimary == nullptr || outBackup == nullptr) return -1;
    if (env->GetArrayLength(outPrimary) < 512 || env->GetArrayLength(outBackup) < 512) return -1;

    uint8_t pwBuf[128] = {0};
    jsize plen = 0;
    if (!copyPassword(env, newPassword, pwBuf, &plen)) return -1;

    uint8_t prim[512] = {0};
    uint8_t back[512] = {0};
    int err = sc_volume_rekey_headers(
        reinterpret_cast<sc_volume*>(handle),
        static_cast<int>(newPrf), static_cast<int>(newPim),
        pwBuf, static_cast<int>(plen),
        prim, back);

    secureZero(pwBuf, sizeof(pwBuf));
    if (err == 0) {
        env->SetByteArrayRegion(outPrimary, 0, 512, reinterpret_cast<const jbyte*>(prim));
        env->SetByteArrayRegion(outBackup, 0, 512, reinterpret_cast<const jbyte*>(back));
    }
    secureZero(prim, sizeof(prim));
    secureZero(back, sizeof(back));
    return static_cast<jint>(err);
}

// randomPoolSnapshot(out): Int —— 返回当前随机池的 SHA-512 摘要到 out（仅供 UI 可视化）。
// 修复中危：不再吐池原始 320 字节（可反推主密钥），改为单向 SHA-512 派生 64 字节哈希。
// 只读旁观：不推进读写指针、不消耗熵。返回实际写入字节数（64），out 须 ≥64。
JNIEXPORT jint JNICALL
Java_com_henglie_sealchest_crypto_NativeBridge_nativeRandomPoolSnapshot(
    JNIEnv* env, jobject /*thiz*/, jbyteArray out) {
    if (out == nullptr) return 0;
    jsize len = env->GetArrayLength(out);
    if (len < 64) return 0;
    jbyte* o = env->GetByteArrayElements(out, nullptr);
    if (o == nullptr) return 0;
    int n = sc_random_snapshot_sha512(reinterpret_cast<uint8_t*>(o), static_cast<int>(len));
    env->ReleaseByteArrayElements(out, o, 0);   // 回写 Java 数组
    return static_cast<jint>(n);
}

// createHiddenHeaders(outPrimary, outBackup, ea, prf, pim, password, hostSize, hiddenSize): Int
// C2 生成隐藏卷头（隐藏主头 + 隐藏备份头，独立随机主密钥、各用独立随机盐），各写 512B 到 out。
// 内部按 Format.c 隐藏卷分支算 reservedSize/dataAreaSize/dataOffset，头里 hiddenVolumeSize≠0。
// hostSize = 外层容器总字节数，hiddenSize = 隐藏卷毛尺寸（含保留区）。写盘位置由 Kotlin 负责。
// 返回 0 = 成功，非 0 = VeraCrypt ERR_*（尺寸不够返 ERR_VOL_SIZE_WRONG）。
JNIEXPORT jint JNICALL
Java_com_henglie_sealchest_crypto_NativeBridge_nativeCreateHiddenHeaders(
    JNIEnv* env, jobject /*thiz*/,
    jbyteArray outPrimary, jbyteArray outBackup,
    jint ea, jint prf, jint pim, jbyteArray password,
    jlong hostSize, jlong hiddenSize) {

    if (outPrimary == nullptr || outBackup == nullptr || password == nullptr) return -1;
    if (env->GetArrayLength(outPrimary) < 512 || env->GetArrayLength(outBackup) < 512) return -1;

    uint8_t pwBuf[128] = {0};
    jsize plen = 0;
    if (!copyPassword(env, password, pwBuf, &plen)) return -1;

    uint8_t prim[512] = {0};
    uint8_t back[512] = {0};
    int err = sc_volume_create_hidden_headers(
        prim, back,
        static_cast<int>(ea), static_cast<int>(prf), static_cast<int>(pim),
        pwBuf, static_cast<int>(plen),
        static_cast<uint64_t>(hostSize), static_cast<uint64_t>(hiddenSize));

    secureZero(pwBuf, sizeof(pwBuf));
    if (err == 0) {
        env->SetByteArrayRegion(outPrimary, 0, 512, reinterpret_cast<const jbyte*>(prim));
        env->SetByteArrayRegion(outBackup, 0, 512, reinterpret_cast<const jbyte*>(back));
    }
    secureZero(prim, sizeof(prim));
    secureZero(back, sizeof(back));
    return static_cast<jint>(err);
}

JNIEXPORT jlong JNICALL
Java_com_henglie_sealchest_crypto_NativeBridge_nativeRandomFillOpen(
    JNIEnv* /*env*/, jobject /*thiz*/, jint ea) {
    sc_fill* f = sc_volume_random_fill_open(static_cast<int>(ea));
    return reinterpret_cast<jlong>(f);
}

JNIEXPORT void JNICALL
Java_com_henglie_sealchest_crypto_NativeBridge_nativeRandomFillBlock(
    JNIEnv* env, jobject /*thiz*/,
    jlong handle, jbyteArray buf, jlong startUnit, jint nbrUnits) {
    if (handle == 0 || buf == nullptr || nbrUnits <= 0) return;
    const jlong need = static_cast<jlong>(nbrUnits) * 512;
    if (env->GetArrayLength(buf) < need) return;

    jbyte* p = env->GetByteArrayElements(buf, nullptr);
    if (p == nullptr) return;
    sc_volume_random_fill_block(
        reinterpret_cast<sc_fill*>(handle),
        reinterpret_cast<uint8_t*>(p),
        static_cast<uint64_t>(startUnit),
        static_cast<uint32_t>(nbrUnits));
    env->ReleaseByteArrayElements(buf, p, 0);
}

JNIEXPORT void JNICALL
Java_com_henglie_sealchest_crypto_NativeBridge_nativeRandomFillClose(
    JNIEnv* /*env*/, jobject /*thiz*/, jlong handle) {
    if (handle != 0) sc_volume_random_fill_close(reinterpret_cast<sc_fill*>(handle));
}

}  // extern "C"
