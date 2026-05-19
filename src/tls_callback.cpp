#include "anti_detect.h"
#include <windows.h>

// ---------------------------------------------------------------------------
// TLS Callback Registration
// This file ensures our anti-debug checks run before DllMain.
// ---------------------------------------------------------------------------

#ifdef _MSC_VER

// The TLS callback array lives in the .CRT$XL* section.
// XLB ensures it is called early.
#pragma section(".CRT$XLB", read)
extern "C" {
    __declspec(allocate(".CRT$XLB")) PIMAGE_TLS_CALLBACK tls_callback_func =
        (PIMAGE_TLS_CALLBACK)AntiDetectManager::TlsCallback;
}

#else
// GCC/Clang (MinGW) equivalent
extern "C" {
    PIMAGE_TLS_CALLBACK tls_callback_func __attribute__((section(".CRT$XLB"))) =
        (PIMAGE_TLS_CALLBACK)AntiDetectManager::TlsCallback;
}
#endif

// Reference the callback to force the linker to keep it
extern "C" void ForceTlsCallbackReference() {
    volatile auto ptr = tls_callback_func;
    (void)ptr;
}
