#include <jni.h>
#include <android/log.h>
#include <stdlib.h>
#include <string.h>
#include <stdatomic.h>
#include <unistd.h>
#include <getopt.h>

#include "byedpi/params.h"

#define LOG_TAG "ByeDpiJNI"
#define ALOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define ALOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

#include <stdint.h>

extern int byedpi_main(int argc, char **argv);
extern int64_t byedpi_prepare_start(void);
extern int byedpi_begin_start(int64_t gen);
extern void byedpi_stop_server(void);
extern void byedpi_reset_defaults(void);
extern volatile int g_dns_redirect_port;
extern _Atomic int server_fd;

static atomic_int g_running = 0;

JNIEXPORT jlong JNICALL
Java_tr_zapretdpi_android_engine_ByeDpiNative_nativePrepareStart(JNIEnv *env, jobject thiz) {
    (void)env;
    (void)thiz;
    return (jlong)byedpi_prepare_start();
}

JNIEXPORT jint JNICALL
Java_tr_zapretdpi_android_engine_ByeDpiNative_nativeStart(
        JNIEnv *env,
        jobject thiz,
        jlong generation,
        jobjectArray jargs,
        jint dnsRedirectPort) {
    (void)thiz;

    int expected = 0;
    if (!atomic_compare_exchange_strong(&g_running, &expected, 1)) {
        ALOGE("ByeDPI already running");
        return -2;
    }

    if (!byedpi_begin_start((int64_t)generation)) {
        ALOGI("ByeDPI start generation %lld already cancelled before launch", (long long)generation);
        atomic_store(&g_running, 0);
        return 0;
    }

    jsize len = (*env)->GetArrayLength(env, jargs);
    int argc = (int)len + 1;
    char **argv = calloc((size_t)argc + 1, sizeof(char *));
    if (!argv) {
        atomic_store(&g_running, 0);
        return -3;
    }

    argv[0] = strdup("ciadpi");
    if (!argv[0]) {
        free(argv);
        atomic_store(&g_running, 0);
        return -3;
    }
    for (jsize i = 0; i < len; i++) {
        jstring jstr = (jstring)(*env)->GetObjectArrayElement(env, jargs, i);
        if (jstr) {
            const char *utf = (*env)->GetStringUTFChars(env, jstr, NULL);
            argv[i + 1] = strdup(utf ? utf : "");
            if (utf) (*env)->ReleaseStringUTFChars(env, jstr, utf);
            (*env)->DeleteLocalRef(env, jstr);
        } else {
            argv[i + 1] = strdup("");
        }
        if (!argv[i + 1]) {
            for (jsize k = 0; k <= i; k++) free(argv[k]);
            free(argv);
            atomic_store(&g_running, 0);
            return -3;
        }
    }

    g_dns_redirect_port = (int)dnsRedirectPort;
    byedpi_reset_defaults();
    // Reset BSD/Bionic getopt_long internal static parser state to avoid UAF across repeated calls
    optreset = 1;
    optind = 1;
    opterr = 0;

    ALOGI("Starting ByeDPI v0.17.3 (gen=%lld, argc=%d, dnsRedirectPort=%d)", (long long)generation, argc, (int)dnsRedirectPort);
    int rc = byedpi_main(argc, argv);
    ALOGI("ByeDPI exited with rc=%d", rc);

    for (int i = 0; i < argc; i++) {
        free(argv[i]);
    }
    free(argv);

    g_dns_redirect_port = 0;
    atomic_store(&g_running, 0);
    return (jint)rc;
}

JNIEXPORT void JNICALL
Java_tr_zapretdpi_android_engine_ByeDpiNative_nativeStop(JNIEnv *env, jobject thiz) {
    (void)env;
    (void)thiz;
    ALOGI("Stopping ByeDPI server...");
    byedpi_stop_server();
}

JNIEXPORT jboolean JNICALL
Java_tr_zapretdpi_android_engine_ByeDpiNative_nativeIsRunning(JNIEnv *env, jobject thiz) {
    (void)env;
    (void)thiz;
    // Only report running once listen_socket() has bound and entered start_event_loop()
    return (atomic_load(&g_running) && atomic_load(&server_fd) >= 0) ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jboolean JNICALL
Java_tr_zapretdpi_android_engine_ByeDpiNative_nativeIsBusy(JNIEnv *env, jobject thiz) {
    (void)env;
    (void)thiz;
    // True whenever nativeStart() has not yet exited (including startup bind and teardown cleanup)
    return atomic_load(&g_running) ? JNI_TRUE : JNI_FALSE;
}
