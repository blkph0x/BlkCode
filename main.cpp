#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <avrt.h>
#include <bcrypt.h>
#include <propsys.h>
#include <functiondiscoverykeys_devpkey.h>
#include <endpointvolume.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <conio.h>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <iostream>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "avrt.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "user32.lib")

#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif

namespace cfg {
    constexpr uint32_t kAudioRate = 8000;
    constexpr uint16_t kChannels = 1;
    constexpr uint16_t kBitsPerSample = 16;
    constexpr REFERENCE_TIME kBufferDuration100ns = 200000; // 20 ms

    constexpr int kModemSamplesPerSymbol = 8;          // 1000 baud at 8 kHz
    constexpr int kModemBaud = kAudioRate / kModemSamplesPerSymbol;
    constexpr double kFreq0 = 1000.0;
    constexpr double kFreq1 = 2000.0;
    constexpr double kModemAmplitude = 0.58; // slightly lower to avoid overdriving virtual cables / shared-mode mixers
    constexpr int kSyncBytesCount = 6;
    constexpr uint8_t kSyncBytes[kSyncBytesCount] = { 0x55, 0x55, 0x55, 0x55, 0xD3, 0x91 };
    constexpr int kSyncBits = kSyncBytesCount * 8;

    constexpr int kFrameMs = 100;
    constexpr int kFrameSamples = (kAudioRate * kFrameMs) / 1000; // 800
    constexpr int kFramesPerPacket = 12; // ~1200 ms per encrypted packet; amortizes crypto/framing overhead so TX rate stays below 1000 bps
    constexpr int kStartupFramesPerPacket = 6; // send the first held-TX packet sooner so RX wakes up before a full 12-frame block accumulates
    constexpr int kMinFinalFrames = 4;   // pad very short release bursts to at least 400 ms so they sound less like a single whoop
    constexpr int kLpcOrder = 8;
    constexpr int kEncodedFrameBytes = 6; // voiced+pitch, gain, 8x4-bit LPC

    constexpr uint8_t kProtoVersion = 1;
    constexpr uint8_t kTypeAudio = 1;
    constexpr uint8_t kTypeEot = 2;
    constexpr uint32_t kTagBytes = 16;
    constexpr uint32_t kNonceBytes = 12;
    constexpr uint64_t kPbkdf2Iterations = 100000;
    static const uint8_t kPbkdf2Salt[] = {
        'A','u','d','i','o','M','o','d','e','m','-','A','E','S','-','P','B','K','D','F','2'
    };
}

template<typename T>
void SafeRelease(T*& p) {
    if (p) {
        p->Release();
        p = nullptr;
    }
}

static float clampf(float v, float lo, float hi) {
    return (v < lo) ? lo : ((v > hi) ? hi : v);
}

static int clampi(int v, int lo, int hi) {
    return (v < lo) ? lo : ((v > hi) ? hi : v);
}

static int16_t clamp16(int v) {
    if (v < -32768) return -32768;
    if (v > 32767) return 32767;
    return static_cast<int16_t>(v);
}

static float softClipf(float x) {
    if (x < -3.0f) x = -3.0f;
    if (x > 3.0f) x = 3.0f;
    return x / (1.0f + std::fabs(x));
}

static float absf(float x) { return (x < 0.0f) ? -x : x; }

static std::string fmtDbfs(float linear) {
    if (linear <= 0.000001f) return std::string("-inf dBFS");
    const double db = 20.0 * std::log10(static_cast<double>(linear));
    char buf[64];
    std::snprintf(buf, sizeof(buf), "%.1f dBFS", db);
    return std::string(buf);
}

struct RuntimeMeters {
    std::atomic<int> txInPeakPermille{ 0 };
    std::atomic<int> txInRmsPermille{ 0 };
    std::atomic<int> rxInPeakPermille{ 0 };
    std::atomic<int> rxInRmsPermille{ 0 };
    std::atomic<int> renderPeakPermille{ 0 };
    std::atomic<int> decodedPeakPermille{ 0 };
    std::atomic<uint64_t> txInputClipCount{ 0 };
    std::atomic<uint64_t> rxInputClipCount{ 0 };
    std::atomic<uint64_t> renderClipCount{ 0 };
    std::atomic<uint64_t> syncCandidates{ 0 };
    std::atomic<uint64_t> authFails{ 0 };
    std::atomic<uint64_t> txPackets{ 0 };
    std::atomic<uint64_t> rxPackets{ 0 };
    std::atomic<uint64_t> eotPackets{ 0 };
};

static void setPermille(std::atomic<int>& a, float v) {
    int pv = static_cast<int>(clampf(v, 0.0f, 1.5f) * 1000.0f + 0.5f);
    a.store(pv);
}

static float getPermille(const std::atomic<int>& a) {
    return static_cast<float>(a.load()) / 1000.0f;
}

struct TxSpeechConditionerState {
    float dcY = 0.0f;
    float dcX = 0.0f;
    float env = 0.0f;
    float makeup = 1.6f;
};

static void conditionTxSpeech(std::vector<int16_t>& samples, TxSpeechConditionerState& st) {
    for (size_t i = 0; i < samples.size(); ++i) {
        float x = static_cast<float>(samples[i]) / 32768.0f;
        float y = x - st.dcX + 0.995f * st.dcY;
        st.dcX = x;
        st.dcY = y;
        const float a = absf(y);
        st.env = 0.995f * st.env + 0.005f * a;
        float g = st.makeup;
        if (st.env > 0.18f) {
            const float over = st.env / 0.18f;
            g /= (1.0f + 0.65f * (over - 1.0f));
        }
        float z = softClipf(y * g * 1.35f) * 0.92f;
        samples[i] = clamp16(static_cast<int>(z * 32767.0f));
    }
}

struct RxModemAgcState {
    float gain = 1.0f;
    float dcY = 0.0f;
    float dcX = 0.0f;
};

static void applyRxModemAgc(std::vector<int16_t>& samples, RxModemAgcState& st) {
    if (samples.empty()) return;
    double e = 0.0;
    for (size_t i = 0; i < samples.size(); ++i) {
        const float x = static_cast<float>(samples[i]) / 32768.0f;
        const float y = x - st.dcX + 0.997f * st.dcY;
        st.dcX = x;
        st.dcY = y;
        e += static_cast<double>(y) * static_cast<double>(y);
    }
    const float rms = static_cast<float>(std::sqrt(e / static_cast<double>(samples.size())));
    if (rms > 0.0005f) {
        const float target = 0.22f;
        float desired = target / rms;
        desired = clampf(desired, 0.35f, 3.00f);
        st.gain = 0.97f * st.gain + 0.03f * desired;
    }
    for (size_t i = 0; i < samples.size(); ++i) {
        float x = static_cast<float>(samples[i]) / 32768.0f;
        x = softClipf(x * st.gain * 1.15f) * 0.92f;
        samples[i] = clamp16(static_cast<int>(x * 32767.0f));
    }
}

struct DecodeOutputState {
    float agc = 1.0f;
    float lp = 0.0f;
};

static void postProcessDecoded(std::vector<int16_t>& samples, DecodeOutputState& st) {
    if (samples.empty()) return;
    double e = 0.0;
    for (size_t i = 0; i < samples.size(); ++i) {
        const float x = static_cast<float>(samples[i]) / 32768.0f;
        e += static_cast<double>(x) * static_cast<double>(x);
    }
    const float rms = static_cast<float>(std::sqrt(e / static_cast<double>(samples.size())));
    if (rms > 0.003f) {
        float desired = 0.18f / rms;
        desired = clampf(desired, 0.8f, 4.5f);
        st.agc = 0.95f * st.agc + 0.05f * desired;
    }
    for (size_t i = 0; i < samples.size(); ++i) {
        float x = static_cast<float>(samples[i]) / 32768.0f;
        x *= st.agc;
        st.lp = 0.18f * x + 0.82f * st.lp;
        x = 0.72f * x + 0.28f * st.lp;
        x = softClipf(x * 1.6f) * 0.95f;
        samples[i] = clamp16(static_cast<int>(x * 32767.0f));
    }
}

struct ComInit {
    HRESULT hr;
    ComInit() : hr(CoInitializeEx(nullptr, COINIT_MULTITHREADED)) {}
    ~ComInit() { if (SUCCEEDED(hr)) CoUninitialize(); }
};

static std::string hrHex(HRESULT hr) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "0x%08lX", static_cast<unsigned long>(static_cast<uint32_t>(hr)));
    return std::string(buf);
}

static std::string narrowFromWide(const std::wstring& ws) {
    if (ws.empty()) return std::string();
    const int need = WideCharToMultiByte(CP_UTF8, 0, ws.c_str(), static_cast<int>(ws.size()), nullptr, 0, nullptr, nullptr);
    if (need <= 0) return std::string();
    std::string s(static_cast<size_t>(need), '\0');
    WideCharToMultiByte(CP_UTF8, 0, ws.c_str(), static_cast<int>(ws.size()), &s[0], need, nullptr, nullptr);
    return s;
}

static std::wstring wideFromUtf8(const std::string& s) {
    if (s.empty()) return std::wstring();
    const int need = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    if (need <= 0) return std::wstring();
    std::wstring ws(static_cast<size_t>(need), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), &ws[0], need);
    return ws;
}

static std::wstring toLowerWide(std::wstring s) {
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] >= L'A' && s[i] <= L'Z') s[i] = static_cast<wchar_t>(s[i] - L'A' + L'a');
    }
    return s;
}

static std::wstring trimWide(const std::wstring& s) {
    size_t a = 0;
    while (a < s.size() && (s[a] == L' ' || s[a] == L'\t' || s[a] == L'\r' || s[a] == L'\n')) ++a;
    size_t b = s.size();
    while (b > a && (s[b - 1] == L' ' || s[b - 1] == L'\t' || s[b - 1] == L'\r' || s[b - 1] == L'\n')) --b;
    return s.substr(a, b - a);
}

static std::string trimCopy(const std::string& in) {
    size_t a = 0;
    while (a < in.size() && (in[a] == ' ' || in[a] == '\t' || in[a] == '\r' || in[a] == '\n')) ++a;
    size_t b = in.size();
    while (b > a && (in[b - 1] == ' ' || in[b - 1] == '\t' || in[b - 1] == '\r' || in[b - 1] == '\n')) --b;
    return in.substr(a, b - a);
}

static bool containsIcase(const std::wstring& haystack, const std::wstring& needle) {
    if (needle.empty()) return true;
    const std::wstring h = toLowerWide(haystack);
    const std::wstring n = toLowerWide(needle);
    return h.find(n) != std::wstring::npos;
}

struct DeviceInfo {
    std::wstring id;
    std::wstring name;
};

struct EndpointSettingsInfo {
    uint32_t mixRate = 0;
    uint16_t mixChannels = 0;
    uint16_t mixBits = 0;
    uint16_t mixFormatTag = 0;
    bool hasMixFormat = false;
    bool hasEndpointVolume = false;
    float endpointVolumeScalar = 0.0f;
    BOOL endpointMuted = FALSE;
    bool hasSysFxInfo = false;
    bool sysFxDisabled = false;
};

static std::string mixFormatString(const EndpointSettingsInfo& s) {
    if (!s.hasMixFormat) return std::string("(unknown)");
    char buf[128];
    std::snprintf(buf, sizeof(buf), "%u Hz, %u-bit, %u ch, tag=0x%X",
        static_cast<unsigned>(s.mixRate),
        static_cast<unsigned>(s.mixBits),
        static_cast<unsigned>(s.mixChannels),
        static_cast<unsigned>(s.mixFormatTag));
    return std::string(buf);
}

static void printEndpointGuidance(const char* label, const EndpointSettingsInfo& s) {
    std::cout << label << " mix fmt   : " << mixFormatString(s) << "\n";
    if (s.hasEndpointVolume) {
        std::cout << label << " endpoint  : volume=" << static_cast<int>(s.endpointVolumeScalar * 100.0f + 0.5f)
            << "% mute=" << (s.endpointMuted ? "yes" : "no") << "\n";
    }
    if (s.hasSysFxInfo) {
        std::cout << label << " enhancements: " << (s.sysFxDisabled ? "disabled" : "enabled/unknown path") << "\n";
    }
    if (s.hasMixFormat) {
        if (s.mixRate != cfg::kAudioRate || s.mixChannels != cfg::kChannels || s.mixBits != cfg::kBitsPerSample) {
            std::cout << "Advice      : set " << label << " device Advanced format to 1 channel, 16-bit, 8000 Hz if the driver allows it.\n";
        }
    }
    if (s.hasEndpointVolume && s.endpointMuted) {
        std::cout << "Advice      : unmute the " << label << " endpoint.\n";
    }
    if (s.hasEndpointVolume && s.endpointVolumeScalar > 0.90f) {
        std::cout << "Advice      : lower the " << label << " endpoint level closer to 50-70% to avoid clipping/overdrive.\n";
    }
    if (s.hasEndpointVolume && s.endpointVolumeScalar < 0.20f) {
        std::cout << "Advice      : raise the " << label << " endpoint level closer to 40-70% if the signal is too faint.\n";
    }
    if (s.hasSysFxInfo && !s.sysFxDisabled) {
        std::cout << "Advice      : disable audio enhancements / signal enhancements on the " << label << " device.\n";
    }
}

static bool getDeviceFriendlyName(IMMDevice* device, std::wstring& nameOut, std::string& errOut) {
    nameOut.clear();
    IPropertyStore* store = nullptr;
    PROPVARIANT varName;
    PropVariantInit(&varName);
    HRESULT hr = device->OpenPropertyStore(STGM_READ, &store);
    if (FAILED(hr)) {
        errOut = "OpenPropertyStore failed: " + hrHex(hr);
        return false;
    }
    hr = store->GetValue(PKEY_Device_FriendlyName, &varName);
    if (SUCCEEDED(hr) && varName.vt == VT_LPWSTR && varName.pwszVal) {
        nameOut = varName.pwszVal;
    }
    else {
        errOut = "GetValue(PKEY_Device_FriendlyName) failed: " + hrHex(hr);
    }
    PropVariantClear(&varName);
    SafeRelease(store);
    return !nameOut.empty();
}

static bool enumerateAudioDevices(EDataFlow flow, std::vector<DeviceInfo>& out, std::string& errOut) {
    out.clear();
    IMMDeviceEnumerator* enumerator = nullptr;
    IMMDeviceCollection* collection = nullptr;
    HRESULT hr = CoCreateInstance(__uuidof(MMDeviceEnumerator), nullptr, CLSCTX_ALL,
        __uuidof(IMMDeviceEnumerator), reinterpret_cast<void**>(&enumerator));
    if (FAILED(hr)) {
        errOut = "CoCreateInstance(MMDeviceEnumerator) failed: " + hrHex(hr);
        return false;
    }
    hr = enumerator->EnumAudioEndpoints(flow, DEVICE_STATE_ACTIVE, &collection);
    if (FAILED(hr)) {
        errOut = "EnumAudioEndpoints failed: " + hrHex(hr);
        SafeRelease(enumerator);
        return false;
    }
    UINT count = 0;
    hr = collection->GetCount(&count);
    if (FAILED(hr)) {
        errOut = "IMMDeviceCollection::GetCount failed: " + hrHex(hr);
        SafeRelease(collection);
        SafeRelease(enumerator);
        return false;
    }
    for (UINT i = 0; i < count; ++i) {
        IMMDevice* dev = nullptr;
        LPWSTR id = nullptr;
        hr = collection->Item(i, &dev);
        if (FAILED(hr) || !dev) continue;
        DeviceInfo di;
        hr = dev->GetId(&id);
        if (SUCCEEDED(hr) && id) di.id = id;
        std::wstring name;
        std::string ignored;
        if (getDeviceFriendlyName(dev, name, ignored)) di.name = name;
        if (di.name.empty()) di.name = L"(unnamed device)";
        out.push_back(di);
        if (id) CoTaskMemFree(id);
        SafeRelease(dev);
    }
    SafeRelease(collection);
    SafeRelease(enumerator);
    return true;
}

static void printDeviceList(EDataFlow flow) {
    std::vector<DeviceInfo> devices;
    std::string err;
    if (!enumerateAudioDevices(flow, devices, err)) {
        std::cerr << "Failed to enumerate " << ((flow == eCapture) ? "capture" : "render")
            << " devices: " << err << "\n";
        return;
    }
    std::cout << ((flow == eCapture) ? "Capture" : "Render") << " devices:\n";
    for (size_t i = 0; i < devices.size(); ++i) {
        std::cout << "  [" << i << "] " << narrowFromWide(devices[i].name) << "\n";
    }
}

static bool resolveVirtualKey(const std::string& nameIn, int& vkOut, std::string& normalizedOut) {
    const std::string name = trimCopy(nameIn);
    std::string lower = name;
    for (size_t i = 0; i < lower.size(); ++i) {
        if (lower[i] >= 'A' && lower[i] <= 'Z') lower[i] = static_cast<char>(lower[i] - 'A' + 'a');
    }
    normalizedOut = lower;
    if (lower.empty()) return false;
    if (lower == "none" || lower == "no" || lower == "off" || lower == "rx" || lower == "receive") { vkOut = 0; normalizedOut = "none"; return true; }
    if (lower == "space") { vkOut = VK_SPACE; return true; }
    if (lower == "tab") { vkOut = VK_TAB; return true; }
    if (lower == "enter" || lower == "return") { vkOut = VK_RETURN; return true; }
    if (lower == "shift") { vkOut = VK_SHIFT; return true; }
    if (lower == "ctrl" || lower == "control") { vkOut = VK_CONTROL; return true; }
    if (lower == "alt") { vkOut = VK_MENU; return true; }
    if (lower == "capslock") { vkOut = VK_CAPITAL; return true; }
    if (lower == "scrolllock") { vkOut = VK_SCROLL; return true; }
    if (lower == "pause") { vkOut = VK_PAUSE; return true; }
    if (lower == "insert") { vkOut = VK_INSERT; return true; }
    if (lower == "delete") { vkOut = VK_DELETE; return true; }
    if (lower == "home") { vkOut = VK_HOME; return true; }
    if (lower == "end") { vkOut = VK_END; return true; }
    if (lower == "pgup" || lower == "pageup") { vkOut = VK_PRIOR; return true; }
    if (lower == "pgdn" || lower == "pagedown") { vkOut = VK_NEXT; return true; }
    if (lower == "up") { vkOut = VK_UP; return true; }
    if (lower == "down") { vkOut = VK_DOWN; return true; }
    if (lower == "left") { vkOut = VK_LEFT; return true; }
    if (lower == "right") { vkOut = VK_RIGHT; return true; }
    if (lower == "esc" || lower == "escape") { vkOut = VK_ESCAPE; return true; }
    if (lower.size() == 2 && lower[0] == 'f' && lower[1] >= '1' && lower[1] <= '9') { vkOut = VK_F1 + (lower[1] - '1'); return true; }
    if (lower.size() == 3 && lower[0] == 'f' && lower[1] == '1' && lower[2] >= '0' && lower[2] <= '2') { vkOut = VK_F10 + (lower[2] - '0'); return true; }
    if (lower.size() == 1 && lower[0] >= 'a' && lower[0] <= 'z') { vkOut = static_cast<int>('A' + (lower[0] - 'a')); return true; }
    if (lower.size() == 1 && lower[0] >= '0' && lower[0] <= '9') { vkOut = static_cast<int>(lower[0]); return true; }
    if (lower.size() > 2 && lower[0] == '0' && (lower[1] == 'x' || lower[1] == 'X')) {
        char* endp = nullptr;
        long v = std::strtol(lower.c_str(), &endp, 16);
        if (endp && *endp == '\0' && v >= 0 && v <= 255) { vkOut = static_cast<int>(v); return true; }
    }
    char* endp = nullptr;
    long v = std::strtol(lower.c_str(), &endp, 10);
    if (endp && *endp == '\0' && v >= 0 && v <= 255) { vkOut = static_cast<int>(v); return true; }
    return false;
}

static bool isOurWindowActive() {
    HWND console = GetConsoleWindow();
    if (!console) return true; // fail open so focus detection cannot completely disable PTT
    HWND fg = GetForegroundWindow();
    if (!fg) return true;
    if (fg == console) return true;
    HWND root = GetAncestor(fg, GA_ROOT);
    if (root == console) return true;
    HWND rootOwner = GetAncestor(fg, GA_ROOTOWNER);
    if (rootOwner == console) return true;
    if (IsChild(console, fg)) return true;
    return false;
}

static bool keyDownActiveWindowOnly(int vk) {
    if (vk == 0) return false;
    if (!isOurWindowActive()) return false;
    const SHORT s = GetAsyncKeyState(vk);
    return (s & 0x8000) != 0;
}


struct PttWindowController {
    static const UINT kMsgRefresh = WM_APP + 1;

    int pttVk = VK_SPACE;
    std::string pttName;
    std::atomic<bool> pttHeld{ false };
    std::atomic<bool> escPressed{ false };
    std::atomic<bool> active{ false };
    std::atomic<bool> txState{ false };
    std::atomic<bool> voxState{ false };
    std::atomic<bool> windowReady{ false };
    std::atomic<bool> initOk{ false };
    HWND hwnd = nullptr;
    HANDLE readyEvent = nullptr;
    std::thread uiThread;

    static LRESULT CALLBACK StaticWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
        PttWindowController* self = reinterpret_cast<PttWindowController*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
        if (msg == WM_NCCREATE) {
            CREATESTRUCTW* cs = reinterpret_cast<CREATESTRUCTW*>(lParam);
            self = reinterpret_cast<PttWindowController*>(cs->lpCreateParams);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
        }
        if (self) return self->wndProc(hwnd, msg, wParam, lParam);
        return DefWindowProcW(hwnd, msg, wParam, lParam);
    }

    LRESULT wndProc(HWND h, UINT msg, WPARAM wParam, LPARAM lParam) {
        switch (msg) {
        case WM_SETFOCUS:
            active.store(true);
            InvalidateRect(h, nullptr, TRUE);
            return 0;
        case WM_KILLFOCUS:
            active.store(false);
            pttHeld.store(false);
            InvalidateRect(h, nullptr, TRUE);
            return 0;
        case WM_ACTIVATE:
            if (LOWORD(wParam) == WA_INACTIVE) {
                active.store(false);
                pttHeld.store(false);
            }
            else {
                active.store(true);
            }
            InvalidateRect(h, nullptr, TRUE);
            return 0;
        case WM_KEYDOWN:
        case WM_SYSKEYDOWN:
            if (pttVk != 0 && static_cast<int>(wParam) == pttVk) {
                pttHeld.store(true);
                InvalidateRect(h, nullptr, TRUE);
                return 0;
            }
            if (static_cast<int>(wParam) == VK_ESCAPE) {
                escPressed.store(true);
                return 0;
            }
            break;
        case WM_KEYUP:
        case WM_SYSKEYUP:
            if (pttVk != 0 && static_cast<int>(wParam) == pttVk) {
                pttHeld.store(false);
                InvalidateRect(h, nullptr, TRUE);
                return 0;
            }
            break;
        case WM_CLOSE:
            escPressed.store(true);
            DestroyWindow(h);
            return 0;
        case WM_DESTROY:
            hwnd = nullptr;
            active.store(false);
            pttHeld.store(false);
            PostQuitMessage(0);
            return 0;
        case kMsgRefresh:
            InvalidateRect(h, nullptr, TRUE);
            return 0;
        case WM_PAINT: {
            PAINTSTRUCT ps;
            HDC dc = BeginPaint(h, &ps);
            RECT rc;
            GetClientRect(h, &rc);
            HBRUSH bg = CreateSolidBrush(RGB(24, 24, 24));
            FillRect(dc, &rc, bg);
            DeleteObject(bg);
            SetBkMode(dc, TRANSPARENT);
            SetTextColor(dc, RGB(235, 235, 235));

            RECT textRc = rc;
            textRc.left += 14;
            textRc.top += 12;
            std::wstring text = L"AudioCrypt PTT Window\r\n"
                L"Focus this window for push-to-talk.\r\n"
                L"Hold the configured PTT key to transmit.\r\n"
                L"Press ESC here to quit.\r\n\r\n";
            text += L"PTT key: ";
            text += wideFromUtf8(pttName);
            text += L"\r\nFocus: ";
            text += active.load() ? L"active" : L"inactive";
            text += L"\r\nPTT   : ";
            text += pttHeld.load() ? L"down" : L"up";
            text += L"\r\nTX    : ";
            text += txState.load() ? L"on" : L"off";
            text += L"\r\nVOX   : ";
            text += voxState.load() ? L"open" : L"closed";
            DrawTextW(dc, text.c_str(), -1, &textRc, DT_LEFT | DT_TOP | DT_WORDBREAK);
            EndPaint(h, &ps);
            return 0;
        }
        }
        return DefWindowProcW(h, msg, wParam, lParam);
    }

    bool start(int pttVirtualKey, const std::string& pttNameIn) {
        pttVk = pttVirtualKey;
        pttName = pttNameIn;
        readyEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!readyEvent) return false;
        uiThread = std::thread([this]() {
            const wchar_t* clsName = L"AudioCryptPttWindowClass";
            WNDCLASSEXW wc{};
            wc.cbSize = sizeof(wc);
            wc.lpfnWndProc = StaticWndProc;
            wc.hInstance = GetModuleHandleW(nullptr);
            wc.lpszClassName = clsName;
            wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
            wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
            RegisterClassExW(&wc);

            hwnd = CreateWindowExW(
                0, clsName, L"AudioCrypt PTT",
                WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
                CW_USEDEFAULT, CW_USEDEFAULT, 420, 220,
                nullptr, nullptr, GetModuleHandleW(nullptr), this);

            initOk.store(hwnd != nullptr);
            windowReady.store(true);
            if (readyEvent) SetEvent(readyEvent);
            if (!hwnd) return;

            ShowWindow(hwnd, SW_SHOW);
            UpdateWindow(hwnd);
            SetForegroundWindow(hwnd);
            SetFocus(hwnd);

            MSG msg;
            while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            });
        WaitForSingleObject(readyEvent, 5000);
        CloseHandle(readyEvent);
        readyEvent = nullptr;
        return initOk.load();
    }

    void updateIndicators(bool voxOn, bool txOn) {
        voxState.store(voxOn);
        txState.store(txOn);
        HWND h = hwnd;
        if (h) PostMessageW(h, kMsgRefresh, 0, 0);
    }

    bool isPttDown() const {
        return pttHeld.load();
    }

    bool consumeEscPressed() {
        const bool v = escPressed.load();
        escPressed.store(false);
        return v;
    }

    bool isActive() const {
        return active.load();
    }

    void stop() {
        HWND h = hwnd;
        if (h) {
            PostMessageW(h, WM_CLOSE, 0, 0);
        }
        if (uiThread.joinable()) uiThread.join();
    }

    ~PttWindowController() {
        stop();
    }
};


static void append_u16(std::vector<uint8_t>& out, uint16_t v) {
    out.push_back(static_cast<uint8_t>(v & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
}
static void append_u32(std::vector<uint8_t>& out, uint32_t v) {
    out.push_back(static_cast<uint8_t>(v & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 24) & 0xFF));
}
static void append_u64(std::vector<uint8_t>& out, uint64_t v) {
    for (int i = 0; i < 8; ++i) out.push_back(static_cast<uint8_t>((v >> (i * 8)) & 0xFF));
}
static uint16_t read_u16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
}
static uint32_t read_u32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
        (static_cast<uint32_t>(p[1]) << 8) |
        (static_cast<uint32_t>(p[2]) << 16) |
        (static_cast<uint32_t>(p[3]) << 24);
}
static uint64_t read_u64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= (static_cast<uint64_t>(p[i]) << (i * 8));
    return v;
}

static uint16_t crc16_ccitt(const uint8_t* data, size_t size) {
    uint16_t crc = 0xFFFFu;
    for (size_t i = 0; i < size; ++i) {
        crc ^= static_cast<uint16_t>(data[i]) << 8;
        for (int b = 0; b < 8; ++b) {
            if (crc & 0x8000u) crc = static_cast<uint16_t>((crc << 1) ^ 0x1021u);
            else crc = static_cast<uint16_t>(crc << 1);
        }
    }
    return crc;
}

static uint64_t random_u64() {
    uint64_t v = 0;
    NTSTATUS st = BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(&v), sizeof(v), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (!NT_SUCCESS(st)) {
        LARGE_INTEGER li{};
        QueryPerformanceCounter(&li);
        v = static_cast<uint64_t>(li.QuadPart) ^ static_cast<uint64_t>(GetTickCount64());
    }
    return v;
}

class SampleQueue {
public:
    void push(const int16_t* data, size_t count) {
        std::lock_guard<std::mutex> lock(m_);
        for (size_t i = 0; i < count; ++i) q_.push_back(data[i]);
    }

    void pushVector(const std::vector<int16_t>& v) {
        if (!v.empty()) push(v.data(), v.size());
    }

    void pushRogerBeep() {
        std::vector<int16_t> tone;
        tone.reserve(cfg::kAudioRate / 3);
        const double durationSec = 0.18;
        const size_t n = static_cast<size_t>(cfg::kAudioRate * durationSec);
        for (size_t i = 0; i < n; ++i) {
            const double t = static_cast<double>(i) / static_cast<double>(cfg::kAudioRate);
            const double f = 1150.0 - 300.0 * (t / durationSec);
            double env = 1.0;
            if (t < 0.012) env = t / 0.012;
            if (t > durationSec - 0.02) env = (durationSec - t) / 0.02;
            if (env < 0.0) env = 0.0;
            const double s = std::sin(2.0 * 3.14159265358979323846 * f * t) * env * 0.35;
            tone.push_back(static_cast<int16_t>(s * 32767.0));
        }
        pushVector(tone);
    }

    size_t pop(int16_t* dst, size_t maxCount) {
        std::lock_guard<std::mutex> lock(m_);
        const size_t n = (q_.size() < maxCount) ? q_.size() : maxCount;
        for (size_t i = 0; i < n; ++i) {
            dst[i] = q_.front();
            q_.pop_front();
        }
        return n;
    }

private:
    std::mutex m_;
    std::deque<int16_t> q_;
};

class AesGcm {
public:
    ~AesGcm() { cleanup(); }

    bool init(const std::string& passphrase) {
        cleanup();

        std::vector<uint8_t> keyBytes(32);
        BCRYPT_ALG_HANDLE hPrf = nullptr;
        NTSTATUS st = BCryptOpenAlgorithmProvider(&hPrf, BCRYPT_SHA256_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG);
        if (!NT_SUCCESS(st)) {
            std::cerr << "BCryptOpenAlgorithmProvider(SHA256/HMAC) failed\n";
            return false;
        }
        st = BCryptDeriveKeyPBKDF2(
            hPrf,
            reinterpret_cast<PUCHAR>(const_cast<char*>(passphrase.data())),
            static_cast<ULONG>(passphrase.size()),
            const_cast<PUCHAR>(cfg::kPbkdf2Salt),
            static_cast<ULONG>(sizeof(cfg::kPbkdf2Salt)),
            cfg::kPbkdf2Iterations,
            keyBytes.data(),
            static_cast<ULONG>(keyBytes.size()),
            0);
        BCryptCloseAlgorithmProvider(hPrf, 0);
        if (!NT_SUCCESS(st)) {
            std::cerr << "BCryptDeriveKeyPBKDF2 failed\n";
            return false;
        }

        st = BCryptOpenAlgorithmProvider(&alg_, BCRYPT_AES_ALGORITHM, nullptr, 0);
        if (!NT_SUCCESS(st)) {
            std::cerr << "BCryptOpenAlgorithmProvider(AES) failed\n";
            cleanup();
            return false;
        }

        st = BCryptSetProperty(alg_, BCRYPT_CHAINING_MODE,
            reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)),
            static_cast<ULONG>((wcslen(BCRYPT_CHAIN_MODE_GCM) + 1) * sizeof(wchar_t)), 0);
        if (!NT_SUCCESS(st)) {
            std::cerr << "BCryptSetProperty(GCM) failed\n";
            cleanup();
            return false;
        }

        ULONG objLen = 0, cb = 0;
        st = BCryptGetProperty(alg_, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objLen), sizeof(objLen), &cb, 0);
        if (!NT_SUCCESS(st) || objLen == 0) {
            std::cerr << "BCryptGetProperty(OBJECT_LENGTH) failed\n";
            cleanup();
            return false;
        }
        keyObjectEnc_.resize(objLen);
        keyObjectDec_.resize(objLen);

        st = BCryptGenerateSymmetricKey(alg_, &keyEnc_, keyObjectEnc_.data(), static_cast<ULONG>(keyObjectEnc_.size()),
            keyBytes.data(), static_cast<ULONG>(keyBytes.size()), 0);
        if (!NT_SUCCESS(st)) {
            std::cerr << "BCryptGenerateSymmetricKey(enc) failed\n";
            cleanup();
            return false;
        }
        st = BCryptGenerateSymmetricKey(alg_, &keyDec_, keyObjectDec_.data(), static_cast<ULONG>(keyObjectDec_.size()),
            keyBytes.data(), static_cast<ULONG>(keyBytes.size()), 0);
        if (!NT_SUCCESS(st)) {
            std::cerr << "BCryptGenerateSymmetricKey(dec) failed\n";
            cleanup();
            return false;
        }
        return true;
    }

    bool encrypt(const uint8_t* nonce, const std::vector<uint8_t>& aad,
        const uint8_t* plaintext, size_t plaintextLen,
        std::vector<uint8_t>& ciphertext, uint8_t tag[cfg::kTagBytes]) {
        if (!keyEnc_) return false;
        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
        BCRYPT_INIT_AUTH_MODE_INFO(info);
        info.pbNonce = const_cast<PUCHAR>(nonce);
        info.cbNonce = cfg::kNonceBytes;
        info.pbAuthData = const_cast<PUCHAR>(aad.data());
        info.cbAuthData = static_cast<ULONG>(aad.size());
        info.pbTag = tag;
        info.cbTag = cfg::kTagBytes;

        ULONG outLen = 0;
        ciphertext.resize(plaintextLen);
        NTSTATUS st = BCryptEncrypt(keyEnc_, const_cast<PUCHAR>(plaintext), static_cast<ULONG>(plaintextLen),
            &info, nullptr, 0, ciphertext.data(), static_cast<ULONG>(ciphertext.size()), &outLen, 0);
        if (!NT_SUCCESS(st)) {
            ciphertext.clear();
            return false;
        }
        ciphertext.resize(outLen);
        return true;
    }

    bool decrypt(const uint8_t* nonce, const std::vector<uint8_t>& aad,
        const uint8_t* ciphertext, size_t ciphertextLen,
        const uint8_t tag[cfg::kTagBytes], std::vector<uint8_t>& plaintext) {
        if (!keyDec_) return false;
        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
        BCRYPT_INIT_AUTH_MODE_INFO(info);
        info.pbNonce = const_cast<PUCHAR>(nonce);
        info.cbNonce = cfg::kNonceBytes;
        info.pbAuthData = const_cast<PUCHAR>(aad.data());
        info.cbAuthData = static_cast<ULONG>(aad.size());
        info.pbTag = const_cast<PUCHAR>(tag);
        info.cbTag = cfg::kTagBytes;

        ULONG outLen = 0;
        plaintext.resize(ciphertextLen);
        NTSTATUS st = BCryptDecrypt(keyDec_, const_cast<PUCHAR>(ciphertext), static_cast<ULONG>(ciphertextLen),
            &info, nullptr, 0, plaintext.data(), static_cast<ULONG>(plaintext.size()), &outLen, 0);
        if (!NT_SUCCESS(st)) {
            plaintext.clear();
            return false;
        }
        plaintext.resize(outLen);
        return true;
    }

private:
    void cleanup() {
        if (keyEnc_) { BCryptDestroyKey(keyEnc_); keyEnc_ = nullptr; }
        if (keyDec_) { BCryptDestroyKey(keyDec_); keyDec_ = nullptr; }
        if (alg_) { BCryptCloseAlgorithmProvider(alg_, 0); alg_ = nullptr; }
        keyObjectEnc_.clear();
        keyObjectDec_.clear();
    }

    BCRYPT_ALG_HANDLE alg_ = nullptr;
    BCRYPT_KEY_HANDLE keyEnc_ = nullptr;
    BCRYPT_KEY_HANDLE keyDec_ = nullptr;
    std::vector<uint8_t> keyObjectEnc_;
    std::vector<uint8_t> keyObjectDec_;
};

class WasapiCapture {
public:
    ~WasapiCapture() { close(); }

    bool open(ERole role, const std::wstring& preferredName = std::wstring()) {
        return openInternal(eCapture, role, preferredName);
    }

    void close() {
        if (client_) client_->Stop();
        if (event_) { CloseHandle(event_); event_ = nullptr; }
        SafeRelease(capture_);
        SafeRelease(client_);
        SafeRelease(device_);
        SafeRelease(enumerator_);
        lastError_.clear();
        deviceName_.clear();
    }

    HANDLE eventHandle() const { return event_; }
    const std::string& lastError() const { return lastError_; }
    std::string deviceNameUtf8() const { return narrowFromWide(deviceName_); }
    EndpointSettingsInfo settingsInfo() const { return settings_; }

    bool readPackets(std::vector<int16_t>& out, float* rmsOut = nullptr, float* peakOut = nullptr) {
        out.clear();
        double e = 0.0;
        double p = 0.0;
        size_t samplesSeen = 0;
        if (!capture_) return false;
        while (true) {
            UINT32 packetFrames = 0;
            HRESULT hr = capture_->GetNextPacketSize(&packetFrames);
            if (FAILED(hr)) {
                lastError_ = "IAudioCaptureClient::GetNextPacketSize failed: " + hrHex(hr);
                return false;
            }
            if (packetFrames == 0) break;

            BYTE* data = nullptr;
            DWORD flags = 0;
            hr = capture_->GetBuffer(&data, &packetFrames, &flags, nullptr, nullptr);
            if (FAILED(hr)) {
                lastError_ = "IAudioCaptureClient::GetBuffer failed: " + hrHex(hr);
                return false;
            }

            const size_t old = out.size();
            out.resize(old + packetFrames);
            if (flags & AUDCLNT_BUFFERFLAGS_SILENT) {
                std::memset(out.data() + old, 0, packetFrames * sizeof(int16_t));
            }
            else {
                std::memcpy(out.data() + old, data, packetFrames * sizeof(int16_t));
            }
            capture_->ReleaseBuffer(packetFrames);
        }

        for (size_t i = 0; i < out.size(); ++i) {
            const double s = static_cast<double>(out[i]) / 32768.0;
            const double a = (s < 0.0) ? -s : s;
            if (a > p) p = a;
            e += s * s;
            ++samplesSeen;
        }
        if (rmsOut) *rmsOut = (samplesSeen > 0) ? static_cast<float>(std::sqrt(e / static_cast<double>(samplesSeen))) : 0.0f;
        if (peakOut) *peakOut = static_cast<float>(p);
        return true;
    }

private:
    void queryDeviceSettings() {
        settings_ = EndpointSettingsInfo();
        if (!device_ || !client_) return;
        WAVEFORMATEX* mix = nullptr;
        HRESULT hr = client_->GetMixFormat(&mix);
        if (SUCCEEDED(hr) && mix) {
            settings_.hasMixFormat = true;
            settings_.mixRate = mix->nSamplesPerSec;
            settings_.mixChannels = mix->nChannels;
            settings_.mixBits = mix->wBitsPerSample;
            settings_.mixFormatTag = mix->wFormatTag;
            CoTaskMemFree(mix);
        }
        IAudioEndpointVolume* epv = nullptr;
        hr = device_->Activate(__uuidof(IAudioEndpointVolume), CLSCTX_ALL, nullptr, reinterpret_cast<void**>(&epv));
        if (SUCCEEDED(hr) && epv) {
            settings_.hasEndpointVolume = true;
            epv->GetMasterVolumeLevelScalar(&settings_.endpointVolumeScalar);
            epv->GetMute(&settings_.endpointMuted);
            SafeRelease(epv);
        }
        // SysFx state is not queried here because some VS2019 / Windows SDK combinations
        // do not export PKEY_AudioEndpoint_Disable_SysFx cleanly, which causes a linker error.
        // We keep the diagnostics compile-safe and provide manual guidance instead.
    }

    static WAVEFORMATEX makeFormat() {
        WAVEFORMATEX w{};
        w.wFormatTag = WAVE_FORMAT_PCM;
        w.nChannels = cfg::kChannels;
        w.nSamplesPerSec = cfg::kAudioRate;
        w.wBitsPerSample = cfg::kBitsPerSample;
        w.nBlockAlign = (w.nChannels * w.wBitsPerSample) / 8;
        w.nAvgBytesPerSec = w.nSamplesPerSec * w.nBlockAlign;
        w.cbSize = 0;
        return w;
    }

    bool chooseDevice(EDataFlow flow, ERole role, const std::wstring& preferredName) {
        HRESULT hr = CoCreateInstance(__uuidof(MMDeviceEnumerator), nullptr, CLSCTX_ALL,
            __uuidof(IMMDeviceEnumerator), reinterpret_cast<void**>(&enumerator_));
        if (FAILED(hr)) {
            lastError_ = "CoCreateInstance(MMDeviceEnumerator) failed: " + hrHex(hr);
            return false;
        }

        if (!preferredName.empty()) {
            IMMDeviceCollection* collection = nullptr;
            hr = enumerator_->EnumAudioEndpoints(flow, DEVICE_STATE_ACTIVE, &collection);
            if (FAILED(hr)) {
                lastError_ = "EnumAudioEndpoints failed: " + hrHex(hr);
                return false;
            }
            UINT count = 0;
            hr = collection->GetCount(&count);
            if (FAILED(hr)) {
                lastError_ = "IMMDeviceCollection::GetCount failed: " + hrHex(hr);
                SafeRelease(collection);
                return false;
            }
            const std::wstring pref = trimWide(preferredName);
            for (UINT i = 0; i < count; ++i) {
                IMMDevice* dev = nullptr;
                hr = collection->Item(i, &dev);
                if (FAILED(hr) || !dev) continue;
                std::wstring name;
                std::string ignored;
                getDeviceFriendlyName(dev, name, ignored);
                if (containsIcase(name, pref)) {
                    device_ = dev;
                    deviceName_ = name;
                    SafeRelease(collection);
                    return true;
                }
                SafeRelease(dev);
            }
            SafeRelease(collection);
            lastError_ = std::string("No matching active device found for name filter: ") + narrowFromWide(pref);
            return false;
        }

        hr = enumerator_->GetDefaultAudioEndpoint(flow, role, &device_);
        if (FAILED(hr) && role == eCommunications) hr = enumerator_->GetDefaultAudioEndpoint(flow, eConsole, &device_);
        if (FAILED(hr)) {
            lastError_ = "GetDefaultAudioEndpoint failed: " + hrHex(hr);
            return false;
        }
        std::string ignored;
        getDeviceFriendlyName(device_, deviceName_, ignored);
        return true;
    }

    bool openInternal(EDataFlow flow, ERole role, const std::wstring& preferredName) {
        close();
        if (!chooseDevice(flow, role, preferredName)) return false;

        HRESULT hr = device_->Activate(__uuidof(IAudioClient), CLSCTX_ALL, nullptr, reinterpret_cast<void**>(&client_));
        if (FAILED(hr)) {
            lastError_ = "IMMDevice::Activate(IAudioClient) failed for '" + narrowFromWide(deviceName_) + "': " + hrHex(hr);
            return false;
        }

        format_ = makeFormat();
        queryDeviceSettings();
        const DWORD flags = AUDCLNT_STREAMFLAGS_EVENTCALLBACK |
            AUDCLNT_STREAMFLAGS_NOPERSIST |
            AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM |
            AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY;
        hr = client_->Initialize(AUDCLNT_SHAREMODE_SHARED, flags, cfg::kBufferDuration100ns, 0, &format_, nullptr);
        if (FAILED(hr)) {
            lastError_ = "IAudioClient::Initialize failed for '" + narrowFromWide(deviceName_) + "': " + hrHex(hr);
            return false;
        }

        hr = client_->GetBufferSize(&bufferFrames_);
        if (FAILED(hr)) {
            lastError_ = "IAudioClient::GetBufferSize failed: " + hrHex(hr);
            return false;
        }

        event_ = CreateEventW(nullptr, FALSE, FALSE, nullptr);
        if (!event_) {
            lastError_ = "CreateEventW failed";
            return false;
        }
        hr = client_->SetEventHandle(event_);
        if (FAILED(hr)) {
            lastError_ = "IAudioClient::SetEventHandle failed: " + hrHex(hr);
            return false;
        }

        hr = client_->GetService(__uuidof(IAudioCaptureClient), reinterpret_cast<void**>(&capture_));
        if (FAILED(hr)) {
            lastError_ = "IAudioClient::GetService(IAudioCaptureClient) failed: " + hrHex(hr);
            return false;
        }

        hr = client_->Start();
        if (FAILED(hr)) {
            lastError_ = "IAudioClient::Start failed: " + hrHex(hr);
            return false;
        }
        return true;
    }

    IMMDeviceEnumerator* enumerator_ = nullptr;
    IMMDevice* device_ = nullptr;
    IAudioClient* client_ = nullptr;
    IAudioCaptureClient* capture_ = nullptr;
    HANDLE event_ = nullptr;
    UINT32 bufferFrames_ = 0;
    WAVEFORMATEX format_{};
    std::string lastError_;
    std::wstring deviceName_;
    EndpointSettingsInfo settings_{};
};

class WasapiRender {
public:
    ~WasapiRender() { close(); }

    bool open(ERole role, const std::wstring& preferredName = std::wstring()) {
        return openInternal(eRender, role, preferredName);
    }

    void close() {
        if (client_) client_->Stop();
        if (event_) { CloseHandle(event_); event_ = nullptr; }
        SafeRelease(render_);
        SafeRelease(client_);
        SafeRelease(device_);
        SafeRelease(enumerator_);
        lastError_.clear();
        deviceName_.clear();
    }

    HANDLE eventHandle() const { return event_; }
    const std::string& lastError() const { return lastError_; }
    std::string deviceNameUtf8() const { return narrowFromWide(deviceName_); }
    EndpointSettingsInfo settingsInfo() const { return settings_; }

    bool renderAvailable(SampleQueue& q, RuntimeMeters* meters = nullptr) {
        if (!client_ || !render_) return false;
        UINT32 padding = 0;
        HRESULT hr = client_->GetCurrentPadding(&padding);
        if (FAILED(hr)) {
            lastError_ = "IAudioClient::GetCurrentPadding failed: " + hrHex(hr);
            return false;
        }
        const UINT32 avail = (padding < bufferFrames_) ? (bufferFrames_ - padding) : 0;
        if (avail == 0) return true;

        BYTE* data = nullptr;
        hr = render_->GetBuffer(avail, &data);
        if (FAILED(hr)) {
            lastError_ = "IAudioRenderClient::GetBuffer failed: " + hrHex(hr);
            return false;
        }
        int16_t* samples = reinterpret_cast<int16_t*>(data);
        size_t got = q.pop(samples, avail);
        if (got < avail) std::memset(samples + got, 0, (avail - got) * sizeof(int16_t));
        int peak = 0;
        size_t clipped = 0;
        for (UINT32 i = 0; i < avail; ++i) {
            int v = static_cast<int>(samples[i]);
            int a = (v < 0) ? -v : v;
            if (a > peak) peak = a;
            if (a >= 32760) ++clipped;
        }
        if (meters) {
            setPermille(meters->renderPeakPermille, static_cast<float>(peak) / 32767.0f);
            if (clipped > 0) meters->renderClipCount.fetch_add(static_cast<uint64_t>(clipped));
        }
        static DWORD s_lastWarn = 0;
        const DWORD nowWarn = GetTickCount();
        if ((peak >= 32000 || clipped > (avail / 50 + 1)) && (nowWarn - s_lastWarn > 1000)) {
            s_lastWarn = nowWarn;
            const double peakNorm = static_cast<double>(peak) / 32767.0;
            std::cout << "Warning: render output near clipping peak=" << peakNorm << " clippedSamples=" << clipped << "\n";
        }
        hr = render_->ReleaseBuffer(avail, 0);
        if (FAILED(hr)) lastError_ = "IAudioRenderClient::ReleaseBuffer failed: " + hrHex(hr);
        return SUCCEEDED(hr);
    }

private:
    void queryDeviceSettings() {
        settings_ = EndpointSettingsInfo();
        if (!device_ || !client_) return;
        WAVEFORMATEX* mix = nullptr;
        HRESULT hr = client_->GetMixFormat(&mix);
        if (SUCCEEDED(hr) && mix) {
            settings_.hasMixFormat = true;
            settings_.mixRate = mix->nSamplesPerSec;
            settings_.mixChannels = mix->nChannels;
            settings_.mixBits = mix->wBitsPerSample;
            settings_.mixFormatTag = mix->wFormatTag;
            CoTaskMemFree(mix);
        }
        IAudioEndpointVolume* epv = nullptr;
        hr = device_->Activate(__uuidof(IAudioEndpointVolume), CLSCTX_ALL, nullptr, reinterpret_cast<void**>(&epv));
        if (SUCCEEDED(hr) && epv) {
            settings_.hasEndpointVolume = true;
            epv->GetMasterVolumeLevelScalar(&settings_.endpointVolumeScalar);
            epv->GetMute(&settings_.endpointMuted);
            SafeRelease(epv);
        }
        // SysFx state is not queried here because some VS2019 / Windows SDK combinations
        // do not export PKEY_AudioEndpoint_Disable_SysFx cleanly, which causes a linker error.
        // We keep the diagnostics compile-safe and provide manual guidance instead.
    }

    static WAVEFORMATEX makeFormat() {
        WAVEFORMATEX w{};
        w.wFormatTag = WAVE_FORMAT_PCM;
        w.nChannels = cfg::kChannels;
        w.nSamplesPerSec = cfg::kAudioRate;
        w.wBitsPerSample = cfg::kBitsPerSample;
        w.nBlockAlign = (w.nChannels * w.wBitsPerSample) / 8;
        w.nAvgBytesPerSec = w.nSamplesPerSec * w.nBlockAlign;
        w.cbSize = 0;
        return w;
    }

    bool chooseDevice(EDataFlow flow, ERole role, const std::wstring& preferredName) {
        HRESULT hr = CoCreateInstance(__uuidof(MMDeviceEnumerator), nullptr, CLSCTX_ALL,
            __uuidof(IMMDeviceEnumerator), reinterpret_cast<void**>(&enumerator_));
        if (FAILED(hr)) {
            lastError_ = "CoCreateInstance(MMDeviceEnumerator) failed: " + hrHex(hr);
            return false;
        }

        if (!preferredName.empty()) {
            IMMDeviceCollection* collection = nullptr;
            hr = enumerator_->EnumAudioEndpoints(flow, DEVICE_STATE_ACTIVE, &collection);
            if (FAILED(hr)) {
                lastError_ = "EnumAudioEndpoints failed: " + hrHex(hr);
                return false;
            }
            UINT count = 0;
            hr = collection->GetCount(&count);
            if (FAILED(hr)) {
                lastError_ = "IMMDeviceCollection::GetCount failed: " + hrHex(hr);
                SafeRelease(collection);
                return false;
            }
            const std::wstring pref = trimWide(preferredName);
            for (UINT i = 0; i < count; ++i) {
                IMMDevice* dev = nullptr;
                hr = collection->Item(i, &dev);
                if (FAILED(hr) || !dev) continue;
                std::wstring name;
                std::string ignored;
                getDeviceFriendlyName(dev, name, ignored);
                if (containsIcase(name, pref)) {
                    device_ = dev;
                    deviceName_ = name;
                    SafeRelease(collection);
                    return true;
                }
                SafeRelease(dev);
            }
            SafeRelease(collection);
            lastError_ = std::string("No matching active device found for name filter: ") + narrowFromWide(pref);
            return false;
        }

        hr = enumerator_->GetDefaultAudioEndpoint(flow, role, &device_);
        if (FAILED(hr) && role == eCommunications) hr = enumerator_->GetDefaultAudioEndpoint(flow, eConsole, &device_);
        if (FAILED(hr)) {
            lastError_ = "GetDefaultAudioEndpoint failed: " + hrHex(hr);
            return false;
        }
        std::string ignored;
        getDeviceFriendlyName(device_, deviceName_, ignored);
        return true;
    }

    bool openInternal(EDataFlow flow, ERole role, const std::wstring& preferredName) {
        close();
        if (!chooseDevice(flow, role, preferredName)) return false;

        HRESULT hr = device_->Activate(__uuidof(IAudioClient), CLSCTX_ALL, nullptr, reinterpret_cast<void**>(&client_));
        if (FAILED(hr)) {
            lastError_ = "IMMDevice::Activate(IAudioClient) failed for '" + narrowFromWide(deviceName_) + "': " + hrHex(hr);
            return false;
        }

        format_ = makeFormat();
        queryDeviceSettings();
        const DWORD flags = AUDCLNT_STREAMFLAGS_EVENTCALLBACK |
            AUDCLNT_STREAMFLAGS_NOPERSIST |
            AUDCLNT_STREAMFLAGS_AUTOCONVERTPCM |
            AUDCLNT_STREAMFLAGS_SRC_DEFAULT_QUALITY;
        hr = client_->Initialize(AUDCLNT_SHAREMODE_SHARED, flags, cfg::kBufferDuration100ns, 0, &format_, nullptr);
        if (FAILED(hr)) {
            lastError_ = "IAudioClient::Initialize failed for '" + narrowFromWide(deviceName_) + "': " + hrHex(hr);
            return false;
        }

        hr = client_->GetBufferSize(&bufferFrames_);
        if (FAILED(hr)) {
            lastError_ = "IAudioClient::GetBufferSize failed: " + hrHex(hr);
            return false;
        }

        event_ = CreateEventW(nullptr, FALSE, FALSE, nullptr);
        if (!event_) {
            lastError_ = "CreateEventW failed";
            return false;
        }
        hr = client_->SetEventHandle(event_);
        if (FAILED(hr)) {
            lastError_ = "IAudioClient::SetEventHandle failed: " + hrHex(hr);
            return false;
        }

        hr = client_->GetService(__uuidof(IAudioRenderClient), reinterpret_cast<void**>(&render_));
        if (FAILED(hr)) {
            lastError_ = "IAudioClient::GetService(IAudioRenderClient) failed: " + hrHex(hr);
            return false;
        }

        BYTE* data = nullptr;
        hr = render_->GetBuffer(bufferFrames_, &data);
        if (SUCCEEDED(hr)) {
            std::memset(data, 0, bufferFrames_ * sizeof(int16_t));
            render_->ReleaseBuffer(bufferFrames_, 0);
        }

        hr = client_->Start();
        if (FAILED(hr)) {
            lastError_ = "IAudioClient::Start failed: " + hrHex(hr);
            return false;
        }
        return true;
    }

    IMMDeviceEnumerator* enumerator_ = nullptr;
    IMMDevice* device_ = nullptr;
    IAudioClient* client_ = nullptr;
    IAudioRenderClient* render_ = nullptr;
    HANDLE event_ = nullptr;
    UINT32 bufferFrames_ = 0;
    WAVEFORMATEX format_{};
    std::string lastError_;
    std::wstring deviceName_;
    EndpointSettingsInfo settings_{};
};

class TinyParametricVocoder {

public:
    TinyParametricVocoder() { reset(); }

    void reset() {
        encPrev_ = 0.0f;
        decDeemph_ = 0.0f;
        postFilter_ = 0.0f;
        noiseState_ = 0x12345678u;
        pitchCountdown_ = 0;
        lastVoicedPitch_ = 0;
        prevTailValid_ = false;
        prevDecGain_ = 0.0f;
        prevOutputAgc_ = 1.0f;
        for (int i = 0; i < cfg::kLpcOrder; ++i) {
            synthHist_[i] = 0.0f;
            prevDecA_[i] = 0.0f;
        }
        for (int i = 0; i < kOverlapSamples; ++i) overlapTail_[i] = 0.0f;
    }

    void setDecoderNoiseOnly(bool enabled) { decoderNoiseOnly_ = enabled; }
    bool decoderNoiseOnly() const { return decoderNoiseOnly_; }

    void encodeFrame(const int16_t* pcm, uint8_t out[cfg::kEncodedFrameBytes]) {
        constexpr int N = cfg::kFrameSamples;
        constexpr int P = cfg::kLpcOrder;
        constexpr int analysisWin = 480; // 60 ms
        constexpr int analysisHop = 160; // 20 ms hop => overlapping analysis
        float x[cfg::kFrameSamples];

        double energy = 0.0;
        int zeroCrossings = 0;
        float prev = encPrev_;
        for (int i = 0; i < N; ++i) {
            const float s = static_cast<float>(pcm[i]) / 32768.0f;
            const float hp = s - 0.95f * prev;
            prev = s;
            x[i] = hp;
            energy += static_cast<double>(hp) * static_cast<double>(hp);
            if (i > 0 && ((x[i] >= 0.0f) != (x[i - 1] >= 0.0f))) ++zeroCrossings;
        }
        encPrev_ = prev;

        double r[cfg::kLpcOrder + 1];
        for (int i = 0; i <= P; ++i) r[i] = 0.0;

        int analysisCount = 0;
        for (int start = 0; start + analysisWin <= N; start += analysisHop) {
            float w[analysisWin];
            for (int i = 0; i < analysisWin; ++i) {
                const float hamm = 0.54f - 0.46f * std::cos(2.0f * 3.14159265358979323846f *
                    static_cast<float>(i) /
                    static_cast<float>(analysisWin - 1));
                w[i] = x[start + i] * hamm;
            }
            for (int lag = 0; lag <= P; ++lag) {
                double acc = 0.0;
                for (int n = lag; n < analysisWin; ++n) {
                    acc += static_cast<double>(w[n]) * static_cast<double>(w[n - lag]);
                }
                r[lag] += acc;
            }
            ++analysisCount;
        }
        if (analysisCount <= 0) analysisCount = 1;
        if (r[0] < 1e-9) r[0] = 1e-9;

        float a[cfg::kLpcOrder + 1];
        float aPrev[cfg::kLpcOrder + 1];
        for (int i = 0; i <= P; ++i) {
            a[i] = 0.0f;
            aPrev[i] = 0.0f;
        }

        double err = r[0] * 1.000001;
        for (int i = 1; i <= P; ++i) {
            double acc = r[i];
            for (int j = 1; j < i; ++j) acc -= static_cast<double>(aPrev[j]) * r[i - j];
            float k = static_cast<float>(acc / err);
            k = clampf(k, -0.92f, 0.92f);
            a[i] = k;
            for (int j = 1; j < i; ++j) a[j] = aPrev[j] - k * aPrev[i - j];
            for (int j = 1; j <= i; ++j) aPrev[j] = a[j];
            err *= (1.0 - static_cast<double>(k) * static_cast<double>(k));
            if (err < 1e-8) err = 1e-8;
        }

        float aStable[cfg::kLpcOrder + 1];
        aStable[0] = 1.0f;
        for (int i = 1; i <= P; ++i) {
            const float bw = std::pow(0.94f, static_cast<float>(i));
            aStable[i] = clampf(aPrev[i] * bw, -0.88f, 0.88f);
        }

        int bestLag = 80;
        double bestCorr = -1.0;
        const int minLag = 20;
        const int maxLag = 160;
        for (int lag = minLag; lag <= maxLag; ++lag) {
            double corrSum = 0.0;
            int corrWins = 0;
            for (int start = 0; start + analysisWin <= N; start += analysisHop) {
                double acc = 0.0, e1 = 0.0, e2 = 0.0;
                for (int n = lag; n < analysisWin; ++n) {
                    const double s1 = x[start + n];
                    const double s2 = x[start + n - lag];
                    acc += s1 * s2;
                    e1 += s1 * s1;
                    e2 += s2 * s2;
                }
                const double norm = std::sqrt((e1 + 1e-12) * (e2 + 1e-12));
                if (norm > 0.0) {
                    corrSum += (acc / norm);
                    ++corrWins;
                }
            }
            const double c = (corrWins > 0) ? (corrSum / static_cast<double>(corrWins)) : 0.0;
            if (c > bestCorr) {
                bestCorr = c;
                bestLag = lag;
            }
        }

        const float rms = static_cast<float>(std::sqrt(energy / static_cast<double>(N)));
        const float zcr = static_cast<float>(zeroCrossings) / static_cast<float>(N);
        const bool voiced = (bestCorr > 0.20 && zcr < 0.32f && rms > 0.0015f);

        double residualEnergy = 0.0;
        for (int n = 0; n < N; ++n) {
            double pred = 0.0;
            for (int i = 1; i <= P; ++i) {
                const int idx = n - i;
                if (idx >= 0) pred += static_cast<double>(aStable[i]) * static_cast<double>(x[idx]);
            }
            const double e = static_cast<double>(x[n]) - pred;
            residualEnergy += e * e;
        }
        float residualRms = static_cast<float>(std::sqrt(residualEnergy / static_cast<double>(N)));
        if (!std::isfinite(residualRms)) residualRms = 0.0f;
        residualRms = clampf(residualRms, 0.0001f, 1.0f);

        constexpr float kGainDbMin = -46.0f;
        constexpr float kGainDbMax = 3.0f;
        const float gainDb = clampf(20.0f * std::log10(residualRms), kGainDbMin, kGainDbMax);
        const float gainNorm = (gainDb - kGainDbMin) / (kGainDbMax - kGainDbMin);

        out[0] = static_cast<uint8_t>(((clampi(bestLag - 20, 0, 127) & 0x7F) << 1) | (voiced ? 1 : 0));
        out[1] = static_cast<uint8_t>(clampf(gainNorm, 0.0f, 1.0f) * 255.0f + 0.5f);

        for (int pair = 0; pair < 4; ++pair) {
            uint8_t packed = 0;
            for (int k = 0; k < 2; ++k) {
                const int idx = pair * 2 + k + 1;
                const float coeff = clampf(aStable[idx], -0.88f, 0.88f);
                const float norm = (coeff + 0.88f) / 1.76f;
                const int q = clampi(static_cast<int>(norm * 15.0f + 0.5f), 0, 15);
                if (k == 0) packed = static_cast<uint8_t>(q & 0x0F);
                else packed |= static_cast<uint8_t>((q & 0x0F) << 4);
            }
            out[2 + pair] = packed;
        }
    }

    void decodeFrame(const uint8_t in[cfg::kEncodedFrameBytes], int16_t* pcmOut) {
        constexpr int N = cfg::kFrameSamples;
        constexpr int P = cfg::kLpcOrder;
        constexpr float kGainDbMin = -46.0f;
        constexpr float kGainDbMax = 3.0f;

        const bool voiced = (in[0] & 1u) != 0;
        const int pitchRaw = 20 + ((in[0] >> 1) & 0x7F);
        const float gainNorm = static_cast<float>(in[1]) / 255.0f;
        const float gainDb = kGainDbMin + gainNorm * (kGainDbMax - kGainDbMin);
        const float targetGain = std::pow(10.0f, gainDb / 20.0f);

        float targetA[cfg::kLpcOrder];
        for (int pair = 0; pair < 4; ++pair) {
            const uint8_t packed = in[2 + pair];
            const int q0 = packed & 0x0F;
            const int q1 = (packed >> 4) & 0x0F;
            targetA[pair * 2 + 0] = clampf((static_cast<float>(q0) / 15.0f) * 1.76f - 0.88f, -0.88f, 0.88f);
            targetA[pair * 2 + 1] = clampf((static_cast<float>(q1) / 15.0f) * 1.76f - 0.88f, -0.88f, 0.88f);
        }
        for (int i = 0; i < P; ++i) {
            const float bw = std::pow(0.97f, static_cast<float>(i + 1));
            targetA[i] = clampf(targetA[i] * bw, -0.86f, 0.86f);
        }

        if (targetGain < 0.0045f) {
            pitchCountdown_ = 0;
            lastVoicedPitch_ = 0;
            for (int n = 0; n < N; ++n) {
                postFilter_ *= 0.88f;
                overlapTail_[n % kOverlapSamples] = postFilter_;
                pcmOut[n] = static_cast<int16_t>(clampf(postFilter_, -1.0f, 1.0f) * 32767.0f);
            }
            prevDecGain_ = 0.0f;
            prevOutputAgc_ = 1.0f;
            for (int i = 0; i < P; ++i) prevDecA_[i] = 0.0f;
            return;
        }

        int pitchUse = pitchRaw;
        if (voiced) {
            if (lastVoicedPitch_ > 0) pitchUse = (2 * lastVoicedPitch_ + pitchRaw) / 3;
            lastVoicedPitch_ = pitchUse;
        }
        else {
            lastVoicedPitch_ = 0;
            pitchCountdown_ = 0;
        }

        float currentOut[cfg::kFrameSamples];
        const float gainStart = prevDecGain_;
        const float gainEnd = targetGain;

        for (int n = 0; n < N; ++n) {
            const float t = static_cast<float>(n) / static_cast<float>(N - 1);
            const float g = gainStart + (gainEnd - gainStart) * t;

            float exc = 0.0f;
            if (decoderNoiseOnly_) {
                exc = whiteNoise() * g * 0.32f;
            }
            else if (voiced) {
                if (pitchCountdown_ <= 0) {
                    exc = g * 1.20f;
                    pitchCountdown_ = std::max(20, pitchUse);
                }
                --pitchCountdown_;
                exc += whiteNoise() * g * 0.045f;
            }
            else {
                exc = whiteNoise() * g * 0.11f;
            }

            float y = exc;
            for (int i = 0; i < P; ++i) {
                const float ai = prevDecA_[i] + (targetA[i] - prevDecA_[i]) * t;
                y += ai * synthHist_[i];
            }
            y = clampf(y, -1.05f, 1.05f);

            for (int i = P - 1; i > 0; --i) synthHist_[i] = synthHist_[i - 1];
            synthHist_[0] = y;

            decDeemph_ = y + 0.72f * decDeemph_;
            const float out = clampf(decDeemph_, -1.0f, 1.0f);
            const float postAlpha = voiced ? 0.26f : 0.12f;
            postFilter_ += postAlpha * (out - postFilter_);
            currentOut[n] = clampf(postFilter_, -1.0f, 1.0f);
        }

        if (prevTailValid_) {
            for (int n = 0; n < kOverlapSamples && n < N; ++n) {
                const float a = static_cast<float>(n) / static_cast<float>(kOverlapSamples - 1);
                currentOut[n] = overlapTail_[n] * (1.0f - a) + currentOut[n] * a;
            }
        }

        float frameEnergy = 0.0f;
        for (int n = 0; n < N; ++n) frameEnergy += currentOut[n] * currentOut[n];
        const float frameRms = std::sqrt(frameEnergy / static_cast<float>(N) + 1e-9f);
        const float targetRms = voiced ? 0.16f : 0.10f;
        float frameBoost = (frameRms > 0.0008f) ? (targetRms / frameRms) : 1.0f;
        frameBoost = clampf(frameBoost, 0.8f, 3.4f);

        for (int n = 0; n < N; ++n) {
            const float t = static_cast<float>(n) / static_cast<float>(N - 1);
            const float gOut = prevOutputAgc_ + (frameBoost - prevOutputAgc_) * t;
            const float boosted = std::tanh(currentOut[n] * gOut * 1.35f);
            pcmOut[n] = static_cast<int16_t>(clampf(boosted, -1.0f, 1.0f) * 32767.0f);
        }

        for (int i = 0; i < kOverlapSamples; ++i) {
            overlapTail_[i] = currentOut[N - kOverlapSamples + i];
        }
        prevTailValid_ = true;
        prevOutputAgc_ = frameBoost;
        prevDecGain_ = targetGain;
        for (int i = 0; i < P; ++i) prevDecA_[i] = targetA[i];
    }

private:
    static constexpr int kOverlapSamples = 160; // 20 ms output crossfade

    float whiteNoise() {
        noiseState_ = 1664525u * noiseState_ + 1013904223u;
        const uint32_t bits = (noiseState_ >> 9) | 0x3F800000u;
        float f = 0.0f;
        std::memcpy(&f, &bits, sizeof(f));
        return (f - 1.5f) * 2.0f;
    }

    float encPrev_ = 0.0f;
    float decDeemph_ = 0.0f;
    float postFilter_ = 0.0f;
    uint32_t noiseState_ = 0x12345678u;
    int pitchCountdown_ = 0;
    int lastVoicedPitch_ = 0;
    bool decoderNoiseOnly_ = false;
    bool prevTailValid_ = false;
    float prevDecGain_ = 0.0f;
    float prevOutputAgc_ = 1.0f;
    float prevDecA_[cfg::kLpcOrder]{};
    float overlapTail_[kOverlapSamples]{};
    float synthHist_[cfg::kLpcOrder]{};
};

struct PacketHeaderFields {
    uint8_t version;
    uint8_t type;
    uint64_t sessionId;
    uint32_t seq;
    uint16_t frameCount;
};

static void makeNonce(uint64_t sessionId, uint32_t seq, uint8_t out[cfg::kNonceBytes]) {
    for (int i = 0; i < 8; ++i) out[i] = static_cast<uint8_t>((sessionId >> (i * 8)) & 0xFF);
    for (int i = 0; i < 4; ++i) out[8 + i] = static_cast<uint8_t>((seq >> (i * 8)) & 0xFF);
}

static std::vector<uint8_t> buildHeaderBytes(const PacketHeaderFields& f) {
    std::vector<uint8_t> h;
    h.reserve(1 + 1 + 8 + 4 + 2);
    h.push_back(f.version);
    h.push_back(f.type);
    append_u64(h, f.sessionId);
    append_u32(h, f.seq);
    append_u16(h, f.frameCount);
    return h;
}

static std::vector<uint8_t> makeEncryptedPayload(AesGcm& aes, const PacketHeaderFields& f,
    const uint8_t* plain, size_t plainLen) {
    std::vector<uint8_t> header = buildHeaderBytes(f);
    uint8_t nonce[cfg::kNonceBytes];
    makeNonce(f.sessionId, f.seq, nonce);
    uint8_t tag[cfg::kTagBytes];
    std::vector<uint8_t> ciphertext;
    if (!aes.encrypt(nonce, header, plainLen ? plain : nullptr, plainLen, ciphertext, tag)) {
        return std::vector<uint8_t>();
    }
    std::vector<uint8_t> payload;
    payload.reserve(header.size() + ciphertext.size() + cfg::kTagBytes);
    payload.insert(payload.end(), header.begin(), header.end());
    payload.insert(payload.end(), ciphertext.begin(), ciphertext.end());
    payload.insert(payload.end(), tag, tag + cfg::kTagBytes);
    return payload;
}

static bool parseEncryptedPayload(AesGcm& aes, const std::vector<uint8_t>& payload,
    PacketHeaderFields& f, std::vector<uint8_t>& plaintext) {
    const size_t headerSize = 1 + 1 + 8 + 4 + 2;
    if (payload.size() < headerSize + cfg::kTagBytes) return false;

    f.version = payload[0];
    f.type = payload[1];
    f.sessionId = read_u64(&payload[2]);
    f.seq = read_u32(&payload[10]);
    f.frameCount = read_u16(&payload[14]);
    if (f.version != cfg::kProtoVersion) return false;

    std::vector<uint8_t> header(payload.begin(), payload.begin() + static_cast<std::ptrdiff_t>(headerSize));
    const size_t cipherLen = payload.size() - headerSize - cfg::kTagBytes;
    const uint8_t* cipher = payload.data() + headerSize;
    const uint8_t* tag = payload.data() + headerSize + cipherLen;
    uint8_t nonce[cfg::kNonceBytes];
    makeNonce(f.sessionId, f.seq, nonce);
    return aes.decrypt(nonce, header, cipher, cipherLen, tag, plaintext);
}

class Afsk1000Modulator {
public:
    Afsk1000Modulator() { reset(); }

    void reset() { phase_ = 0.0; }

    void enqueuePacketAudio(const std::vector<uint8_t>& modemPayload, SampleQueue& outQueue) {
        std::vector<int16_t> pcm;
        appendPacketPcm(modemPayload, pcm);
        outQueue.pushVector(pcm);
    }

private:
    void appendBitPcm(int bit, std::vector<int16_t>& out) {
        const double f = bit ? cfg::kFreq1 : cfg::kFreq0;
        const double phaseInc = (2.0 * 3.14159265358979323846 * f) / static_cast<double>(cfg::kAudioRate);
        for (int i = 0; i < cfg::kModemSamplesPerSymbol; ++i) {
            const double s = std::sin(phase_) * cfg::kModemAmplitude;
            out.push_back(static_cast<int16_t>(s * 32767.0));
            phase_ += phaseInc;
            if (phase_ > 2.0 * 3.14159265358979323846) phase_ -= 2.0 * 3.14159265358979323846;
        }
    }

    void appendByteBits(uint8_t b, std::vector<int16_t>& out) {
        for (int i = 0; i < 8; ++i) appendBitPcm((b >> i) & 1, out);
    }

    void appendPacketPcm(const std::vector<uint8_t>& modemPayload, std::vector<int16_t>& out) {
        out.reserve(out.size() + 256 + modemPayload.size() * cfg::kModemSamplesPerSymbol * 8);
        for (int i = 0; i < cfg::kSyncBytesCount; ++i) appendByteBits(cfg::kSyncBytes[i], out);
        const uint16_t len = static_cast<uint16_t>(modemPayload.size());
        appendByteBits(static_cast<uint8_t>(len & 0xFF), out);
        appendByteBits(static_cast<uint8_t>((len >> 8) & 0xFF), out);
        for (size_t i = 0; i < modemPayload.size(); ++i) appendByteBits(modemPayload[i], out);
        const uint16_t crc = crc16_ccitt(modemPayload.data(), modemPayload.size());
        appendByteBits(static_cast<uint8_t>(crc & 0xFF), out);
        appendByteBits(static_cast<uint8_t>((crc >> 8) & 0xFF), out);
    }

    double phase_ = 0.0;
};

class Afsk1000Demodulator {
public:
    Afsk1000Demodulator() {
        initRefs();
        reset();
    }

    void reset() {
        sampleIndex_ = 0;
        ringFill_ = 0;
        ringPos_ = 0;
        locked_ = false;
        lockedOffset_ = 0;
        for (int i = 0; i < cfg::kModemSamplesPerSymbol; ++i) streams_[i].reset();
        for (int i = 0; i < cfg::kModemSamplesPerSymbol; ++i) ring_[i] = 0.0f;
    }

    void processSamples(const int16_t* samples, size_t count, std::vector< std::vector<uint8_t> >& packetsOut) {
        const int sps = cfg::kModemSamplesPerSymbol;
        for (size_t i = 0; i < count; ++i) {
            ring_[ringPos_] = static_cast<float>(samples[i]) / 32768.0f;
            ringPos_ = (ringPos_ + 1) % sps;
            if (ringFill_ < sps) ++ringFill_;
            if (ringFill_ == sps) {
                const int offset = static_cast<int>((sampleIndex_ + 1) % static_cast<uint64_t>(sps)); // stream whose symbol just ended
                std::vector<float> sym(static_cast<size_t>(sps));
                for (int k = 0; k < sps; ++k) sym[static_cast<size_t>(k)] = ring_[(ringPos_ + k) % sps];
                const int bit = demodBit(sym.data());
                if (locked_) {
                    if (offset == lockedOffset_) {
                        if (streams_[lockedOffset_].consumeLockedBit(static_cast<uint8_t>(bit), packetsOut)) {
                            locked_ = false;
                            for (int s = 0; s < sps; ++s) if (s != lockedOffset_) streams_[s].searchHistoryTrim();
                        }
                    }
                    else {
                        streams_[offset].appendHistoryBit(static_cast<uint8_t>(bit));
                        streams_[offset].searchHistoryTrim();
                    }
                }
                else {
                    streams_[offset].appendHistoryBit(static_cast<uint8_t>(bit));
                    if (streams_[offset].tryAcquire()) {
                        locked_ = true;
                        lockedOffset_ = offset;
                    }
                }
            }
            ++sampleIndex_;
        }
    }

private:
    struct StreamState {
        std::deque<uint8_t> history;
        bool rxing = false;
        uint16_t length = 0;
        size_t bitsNeeded = 0;
        std::vector<uint8_t> bitBuf;

        void reset() {
            history.clear();
            rxing = false;
            length = 0;
            bitsNeeded = 0;
            bitBuf.clear();
        }

        void appendHistoryBit(uint8_t b) {
            history.push_back(b);
            if (history.size() > 160) history.pop_front();
        }

        void searchHistoryTrim() {
            if (history.size() > 64) {
                while (history.size() > 64) history.pop_front();
            }
        }

        bool tryAcquire() {
            if (history.size() < static_cast<size_t>(cfg::kSyncBits)) return false;
            const size_t start = history.size() - cfg::kSyncBits;
            int errors = 0;
            for (int byteIndex = 0; byteIndex < 6; ++byteIndex) {
                for (int bit = 0; bit < 8; ++bit) {
                    const uint8_t want = static_cast<uint8_t>((cfg::kSyncBytes[byteIndex] >> bit) & 1u);
                    const uint8_t got = history[start + byteIndex * 8 + bit];
                    if (want != got) ++errors;
                }
            }
            if (errors <= 6) {
                rxing = true;
                length = 0;
                bitsNeeded = 16;
                bitBuf.clear();
                history.clear();
                return true;
            }
            return false;
        }

        bool consumeLockedBit(uint8_t bit, std::vector< std::vector<uint8_t> >& packetsOut) {
            if (!rxing) return false;
            bitBuf.push_back(bit);
            if (bitBuf.size() < bitsNeeded) return false;

            if (bitsNeeded == 16) {
                uint16_t len = 0;
                for (int i = 0; i < 16; ++i) len |= static_cast<uint16_t>(bitBuf[static_cast<size_t>(i)]) << i;
                bitBuf.clear();
                if (len == 0 || len > 1024) {
                    rxing = false;
                    return true;
                }
                length = len;
                bitsNeeded = static_cast<size_t>(length + 2) * 8; // payload + crc16
                return false;
            }

            std::vector<uint8_t> bytes(static_cast<size_t>(length) + 2);
            for (size_t i = 0; i < bytes.size(); ++i) {
                uint8_t b = 0;
                for (int j = 0; j < 8; ++j) b |= static_cast<uint8_t>(bitBuf[i * 8 + static_cast<size_t>(j)] << j);
                bytes[i] = b;
            }
            bitBuf.clear();
            rxing = false;

            const uint16_t gotCrc = static_cast<uint16_t>(bytes[static_cast<size_t>(length)]) |
                (static_cast<uint16_t>(bytes[static_cast<size_t>(length) + 1]) << 8);
            const uint16_t calc = crc16_ccitt(bytes.data(), length);
            if (gotCrc == calc) {
                packetsOut.push_back(std::vector<uint8_t>(bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(length)));
            }
            return true;
        }
    };

    static void initRefs() {
        static bool done = false;
        if (done) return;
        done = true;
        for (int i = 0; i < cfg::kModemSamplesPerSymbol; ++i) {
            const double t = static_cast<double>(i) / static_cast<double>(cfg::kAudioRate);
            ref0Cos_[i] = static_cast<float>(std::cos(2.0 * 3.14159265358979323846 * cfg::kFreq0 * t));
            ref0Sin_[i] = static_cast<float>(std::sin(2.0 * 3.14159265358979323846 * cfg::kFreq0 * t));
            ref1Cos_[i] = static_cast<float>(std::cos(2.0 * 3.14159265358979323846 * cfg::kFreq1 * t));
            ref1Sin_[i] = static_cast<float>(std::sin(2.0 * 3.14159265358979323846 * cfg::kFreq1 * t));
        }
    }

    static int demodBit(const float* sym) {
        float i0 = 0.0f, q0 = 0.0f, i1 = 0.0f, q1 = 0.0f;
        for (int n = 0; n < cfg::kModemSamplesPerSymbol; ++n) {
            i0 += sym[n] * ref0Cos_[n];
            q0 += sym[n] * ref0Sin_[n];
            i1 += sym[n] * ref1Cos_[n];
            q1 += sym[n] * ref1Sin_[n];
        }
        const float e0 = i0 * i0 + q0 * q0;
        const float e1 = i1 * i1 + q1 * q1;
        return (e1 > e0) ? 1 : 0;
    }

    static float ref0Cos_[cfg::kModemSamplesPerSymbol];
    static float ref0Sin_[cfg::kModemSamplesPerSymbol];
    static float ref1Cos_[cfg::kModemSamplesPerSymbol];
    static float ref1Sin_[cfg::kModemSamplesPerSymbol];

    StreamState streams_[cfg::kModemSamplesPerSymbol];
    float ring_[cfg::kModemSamplesPerSymbol]{};
    uint64_t sampleIndex_ = 0;
    int ringFill_ = 0;
    int ringPos_ = 0;
    bool locked_ = false;
    int lockedOffset_ = 0;
};

float Afsk1000Demodulator::ref0Cos_[cfg::kModemSamplesPerSymbol];
float Afsk1000Demodulator::ref0Sin_[cfg::kModemSamplesPerSymbol];
float Afsk1000Demodulator::ref1Cos_[cfg::kModemSamplesPerSymbol];
float Afsk1000Demodulator::ref1Sin_[cfg::kModemSamplesPerSymbol];

struct Args {
    std::string key;
    bool communications = false;
    bool listDevices = false;
    bool vox = false;
    float voxThreshold = 0.020f;
    int voxHangMs = 900;
    int pttVk = VK_SPACE;
    std::string pttName = "space";
    std::wstring captureFilter;
    std::wstring renderFilter;
    bool rxOnly = false;
    bool decoderNoiseOnly = false;
};

static bool parseArgs(int argc, char** argv, Args& a) {
    a = Args();
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if ((arg == "--key" || arg == "-k") && i + 1 < argc) {
            a.key = argv[++i];
        }
        else if (arg.rfind("--key=", 0) == 0) {
            a.key = arg.substr(6);
        }
        else if (arg == "--communications") {
            a.communications = true;
        }
        else if (arg == "--rx-only") {
            a.rxOnly = true;
            a.pttVk = 0;
            a.pttName = "none";
        }
        else if (arg == "--decoder-noise-only" || arg == "--force-unvoiced") {
            a.decoderNoiseOnly = true;
        }
        else if (arg == "--list-devices") {
            a.listDevices = true;
        }
        else if ((arg == "--capture-device" || arg == "--capture") && i + 1 < argc) {
            a.captureFilter = wideFromUtf8(argv[++i]);
        }
        else if (arg.rfind("--capture-device=", 0) == 0) {
            a.captureFilter = wideFromUtf8(arg.substr(17));
        }
        else if ((arg == "--render-device" || arg == "--render") && i + 1 < argc) {
            a.renderFilter = wideFromUtf8(argv[++i]);
        }
        else if (arg.rfind("--render-device=", 0) == 0) {
            a.renderFilter = wideFromUtf8(arg.substr(16));
        }
        else if (arg == "--vox") {
            a.vox = true;
        }
        else if ((arg == "--vox-threshold") && i + 1 < argc) {
            a.voxThreshold = static_cast<float>(std::atof(argv[++i]));
        }
        else if (arg.rfind("--vox-threshold=", 0) == 0) {
            a.voxThreshold = static_cast<float>(std::atof(arg.substr(16).c_str()));
        }
        else if ((arg == "--vox-hang-ms") && i + 1 < argc) {
            a.voxHangMs = std::atoi(argv[++i]);
        }
        else if (arg.rfind("--vox-hang-ms=", 0) == 0) {
            a.voxHangMs = std::atoi(arg.substr(14).c_str());
        }
        else if ((arg == "--ptt") && i + 1 < argc) {
            if (!resolveVirtualKey(argv[++i], a.pttVk, a.pttName)) {
                std::cerr << "Unknown PTT key name.\n";
                return false;
            }
        }
        else if (arg.rfind("--ptt=", 0) == 0) {
            if (!resolveVirtualKey(arg.substr(6), a.pttVk, a.pttName)) {
                std::cerr << "Unknown PTT key name.\n";
                return false;
            }
        }
        else if (arg == "--help" || arg == "-h" || arg == "/?") {
            return false;
        }
        else {
            std::cerr << "Unknown argument: " << arg << "\n";
            return false;
        }
    }

    a.voxThreshold = clampf(a.voxThreshold, 0.001f, 0.500f);
    a.voxHangMs = clampi(a.voxHangMs, 100, 5000);
    return true;
}

static void trimInPlace(std::string& s) {
    s = trimCopy(s);
}

static bool promptForMissingArgs(Args& a) {
    if (a.key.empty()) {
        std::cout << "Enter shared key/passphrase: ";
        std::getline(std::cin, a.key);
        trimInPlace(a.key);
        if (a.key.empty()) {
            std::cerr << "No key entered.\n";
            return false;
        }
    }
    return true;
}

static void printUsage() {
    std::cout << "AudioCrypt Modem - native Windows C++ single-file encrypted audio modem\n"
        << "Build:\n"
        << "  cl /std:c++20 /EHsc /W4 /DUNICODE /DWIN32_LEAN_AND_MEAN audio_crypt_modem_diagnostics_stable.cpp ole32.lib avrt.lib bcrypt.lib\n\n"
        << "Usage:\n"
        << "  audio_crypt_modem_diagnostics_stable.exe --key YourSharedPassphrase [options]\n"
        << "  audio_crypt_modem_diagnostics_stable.exe --communications   (prompts for key)\n"
        << "  audio_crypt_modem_diagnostics_stable.exe --list-devices\n\n"
        << "Options:\n"
        << "  --communications          use communications default endpoints\n"
        << "  --capture-device NAME     match an active capture device by substring\n"
        << "  --render-device NAME      match an active render device by substring\n"
        << "  --ptt KEY                 push-to-talk key when this app window is active only\n"
        << "                            examples: space, f8, scrolllock, 0x20, 32, none\n"
        << "  --vox                     enable VOX transmit based on mic level\n"
        << "  --vox-threshold X         VOX RMS threshold, default 0.020\n"
        << "  --vox-hang-ms N           keep TX open after speech, default 900 ms\n"
        << "  --decoder-noise-only      force noise-only decoder excitation for testing\n"
        << "  --list-devices            print active capture/render devices and exit\n\n"
        << "Controls:\n"
        << "  PTT only works while this app window is active.\n"
        << "  ESC quits only while this app window is active.\n"
        << "  VOX can run regardless of focus because it is audio-triggered.\n\n"
        << "Routing:\n"
        << "  - App reads the selected/default capture endpoint.\n"
        << "  - App plays modem tones / decoded speech to the selected/default render endpoint.\n"
        << "  - Use Windows sound settings / virtual cables / Discord routing outside the app.\n";
}

int main(int argc, char** argv) {
    Args args;
    if (!parseArgs(argc, argv, args)) {
        printUsage();
        return 1;
    }

    ComInit com;
    if (FAILED(com.hr)) {
        std::cerr << "CoInitializeEx failed: " << hrHex(com.hr) << "\n";
        return 1;
    }

    if (args.listDevices) {
        printDeviceList(eCapture);
        std::cout << "\n";
        printDeviceList(eRender);
        return 0;
    }

    if (!promptForMissingArgs(args)) {
        return 1;
    }

    std::cout << "Parsed args    :";
    for (int i = 1; i < argc; ++i) std::cout << " [" << argv[i] << "]";
    if (argc <= 1) std::cout << " (none)";
    std::cout << "\n";

    AesGcm aes;
    if (!aes.init(args.key)) {
        std::cerr << "AES init failed\n";
        return 1;
    }

    WasapiCapture capture;
    WasapiRender render;
    const ERole role = args.communications ? eCommunications : eConsole;
    if (!capture.open(role, args.captureFilter)) {
        std::cerr << "Failed to open capture device: " << capture.lastError() << "\n";
        if (!args.captureFilter.empty()) {
            std::cerr << "Tip: run with --list-devices and copy a unique part of the capture device name.\n";
        }
        return 1;
    }
    if (!render.open(role, args.renderFilter)) {
        std::cerr << "Failed to open render device: " << render.lastError() << "\n";
        if (!args.renderFilter.empty()) {
            std::cerr << "Tip: run with --list-devices and copy a unique part of the render device name.\n";
        }
        return 1;
    }

    RuntimeMeters meters;
    SampleQueue renderQueue;
    Afsk1000Modulator mod;
    Afsk1000Demodulator demod;
    TinyParametricVocoder encoder;
    TinyParametricVocoder decoder;
    encoder.reset();
    decoder.reset();
    decoder.setDecoderNoiseOnly(args.decoderNoiseOnly);

    std::atomic<bool> running(true);
    std::atomic<bool> txActive(false);
    std::atomic<bool> eotPending(false);
    std::atomic<bool> txSentInitialPacket(false);
    std::atomic<bool> renderHadError(false);
    std::atomic<bool> captureHadError(false);
    std::string renderErrorText;
    std::string captureErrorText;

    const uint64_t sessionId = random_u64();
    uint32_t txSeq = 0;
    uint32_t lastRxSeq = 0xFFFFFFFFu;
    std::atomic<uint64_t> voxHoldUntilMs(0);

    std::thread renderThread([&]() {
        while (running.load()) {
            DWORD wr = WaitForSingleObject(render.eventHandle(), 100);
            if (wr == WAIT_OBJECT_0 || wr == WAIT_TIMEOUT) {
                if (!render.renderAvailable(renderQueue, &meters)) {
                    renderErrorText = render.lastError();
                    renderHadError.store(true);
                    running.store(false);
                    break;
                }
            }
        }
        render.renderAvailable(renderQueue, &meters);
        });

    std::thread captureThread([&]() {
        std::vector<int16_t> captured;
        std::vector<int16_t> txAccum;
        std::vector<uint8_t> encodedBlock;
        TxSpeechConditionerState txCond;
        RxModemAgcState rxAgc;
        DecodeOutputState decOut;
        txAccum.reserve(cfg::kFrameSamples * cfg::kFramesPerPacket);
        encodedBlock.reserve(cfg::kEncodedFrameBytes * cfg::kFramesPerPacket);

        while (running.load()) {
            captured.clear();
            float micRms = 0.0f;
            float micPeak = 0.0f;
            DWORD wr = WaitForSingleObject(capture.eventHandle(), 100);
            const bool waitOk = (wr == WAIT_OBJECT_0 || wr == WAIT_TIMEOUT);
            const bool gotCaptured = waitOk && capture.readPackets(captured, &micRms, &micPeak) && !captured.empty();
            if (waitOk && !gotCaptured && !capture.lastError().empty()) {
                captureErrorText = capture.lastError();
                captureHadError.store(true);
                running.store(false);
                break;
            }

            if (args.vox && micRms >= args.voxThreshold) {
                const uint64_t now = GetTickCount64();
                voxHoldUntilMs.store(now + static_cast<uint64_t>(args.voxHangMs));
            }

            if (gotCaptured) {
                static DWORD s_lastInputWarn = 0;
                const DWORD nowInputWarn = GetTickCount();
                if (micPeak >= 0.98f && (nowInputWarn - s_lastInputWarn > 1000)) {
                    s_lastInputWarn = nowInputWarn;
                    std::cout << (txActive.load() ? "Warning: TX input peak high " : "Warning: RX input peak high ")
                        << micPeak << " (possible clipping / overmodulation)\n";
                }
                if (txActive.load()) {
                    txAccum.insert(txAccum.end(), captured.begin(), captured.end());
                    while (txAccum.size() >= static_cast<size_t>(cfg::kFrameSamples)) {
                        uint8_t frame[cfg::kEncodedFrameBytes];
                        encoder.encodeFrame(txAccum.data(), frame);
                        encodedBlock.insert(encodedBlock.end(), frame, frame + cfg::kEncodedFrameBytes);
                        txAccum.erase(txAccum.begin(), txAccum.begin() + cfg::kFrameSamples);

                        const int sendFrames = txSentInitialPacket.load() ? cfg::kFramesPerPacket : cfg::kStartupFramesPerPacket;
                        const size_t sendBytes = static_cast<size_t>(cfg::kEncodedFrameBytes * sendFrames);
                        if (encodedBlock.size() >= sendBytes) {
                            PacketHeaderFields f;
                            f.version = cfg::kProtoVersion;
                            f.type = cfg::kTypeAudio;
                            f.sessionId = sessionId;
                            f.seq = txSeq++;
                            f.frameCount = static_cast<uint16_t>(sendFrames);
                            std::vector<uint8_t> modemPayload = makeEncryptedPayload(aes, f, encodedBlock.data(), sendBytes);
                            if (!modemPayload.empty()) {
                                mod.enqueuePacketAudio(modemPayload, renderQueue);
                                std::cout << (txSentInitialPacket.load() ? "TX audio packet sent frames=" : "TX startup audio packet sent frames=") << sendFrames << "\n";
                            }
                            if (encodedBlock.size() > sendBytes) {
                                encodedBlock.erase(encodedBlock.begin(), encodedBlock.begin() + static_cast<std::ptrdiff_t>(sendBytes));
                            }
                            else {
                                encodedBlock.clear();
                            }
                            txSentInitialPacket.store(true);
                        }
                    }
                }
                else {
                    applyRxModemAgc(captured, rxAgc);
                    std::vector< std::vector<uint8_t> > packets;
                    demod.processSamples(captured.data(), captured.size(), packets);
                    if (!packets.empty()) {
                        std::cout << "RX modem packet candidate(s): " << packets.size() << "\n";
                    }
                    for (size_t p = 0; p < packets.size(); ++p) {
                        PacketHeaderFields f;
                        std::vector<uint8_t> plain;
                        if (!parseEncryptedPayload(aes, packets[p], f, plain)) {
                            std::cout << "RX packet failed decrypt/auth\n";
                            continue;
                        }
                        if (f.sessionId == sessionId) {
                            std::cout << "RX self packet ignored\n";
                            continue;
                        }
                        if (f.seq == lastRxSeq) {
                            std::cout << "RX duplicate packet ignored seq=" << f.seq << "\n";
                            continue;
                        }
                        lastRxSeq = f.seq;

                        if (f.type == cfg::kTypeAudio) {
                            const size_t need = static_cast<size_t>(f.frameCount) * cfg::kEncodedFrameBytes;
                            if (plain.size() < need) {
                                std::cout << "RX audio packet too short seq=" << f.seq << " need=" << need << " got=" << plain.size() << "\n";
                                continue;
                            }
                            std::vector<int16_t> decoded(static_cast<size_t>(f.frameCount) * cfg::kFrameSamples);
                            for (uint16_t i = 0; i < f.frameCount; ++i) {
                                decoder.decodeFrame(&plain[static_cast<size_t>(i) * cfg::kEncodedFrameBytes],
                                    &decoded[static_cast<size_t>(i) * cfg::kFrameSamples]);
                            }
                            std::cout << "RX audio packet ok seq=" << f.seq << " frames=" << f.frameCount << " samples=" << decoded.size() << "\n";
                            renderQueue.pushVector(decoded);
                        }
                        else if (f.type == cfg::kTypeEot) {
                            std::cout << "RX EOT seq=" << f.seq << "\n";
                            renderQueue.pushRogerBeep();
                        }
                        else {
                            std::cout << "RX unknown packet type=" << static_cast<int>(f.type) << " seq=" << f.seq << "\n";
                        }
                    }
                }
            }

            if (!txActive.load() && eotPending.load()) {
                const bool hadRealAudio = !encodedBlock.empty() || !txAccum.empty();
                while (txAccum.size() >= static_cast<size_t>(cfg::kFrameSamples)) {
                    uint8_t frame[cfg::kEncodedFrameBytes];
                    encoder.encodeFrame(txAccum.data(), frame);
                    encodedBlock.insert(encodedBlock.end(), frame, frame + cfg::kEncodedFrameBytes);
                    txAccum.erase(txAccum.begin(), txAccum.begin() + cfg::kFrameSamples);
                }
                if (!txAccum.empty()) {
                    std::vector<int16_t> pad(cfg::kFrameSamples, 0);
                    for (size_t i = 0; i < txAccum.size() && i < pad.size(); ++i) pad[i] = txAccum[i];
                    uint8_t frame[cfg::kEncodedFrameBytes];
                    encoder.encodeFrame(pad.data(), frame);
                    encodedBlock.insert(encodedBlock.end(), frame, frame + cfg::kEncodedFrameBytes);
                    txAccum.clear();
                }
                if (!encodedBlock.empty()) {
                    uint16_t frameCount = static_cast<uint16_t>(encodedBlock.size() / cfg::kEncodedFrameBytes);
                    if (frameCount < cfg::kMinFinalFrames) {
                        std::vector<uint8_t> lastFrame(cfg::kEncodedFrameBytes, 0);
                        if (frameCount > 0) {
                            std::memcpy(lastFrame.data(), &encodedBlock[(frameCount - 1u) * cfg::kEncodedFrameBytes], cfg::kEncodedFrameBytes);
                        }
                        while (frameCount < cfg::kMinFinalFrames) {
                            encodedBlock.insert(encodedBlock.end(), lastFrame.begin(), lastFrame.end());
                            ++frameCount;
                        }
                    }
                    PacketHeaderFields f;
                    f.version = cfg::kProtoVersion;
                    f.type = cfg::kTypeAudio;
                    f.sessionId = sessionId;
                    f.seq = txSeq++;
                    f.frameCount = frameCount;
                    std::vector<uint8_t> modemPayload = makeEncryptedPayload(aes, f, encodedBlock.data(), encodedBlock.size());
                    if (!modemPayload.empty()) { mod.enqueuePacketAudio(modemPayload, renderQueue); std::cout << "TX final audio packet sent frames=" << frameCount << "\n"; }
                    encodedBlock.clear();
                }
                if (hadRealAudio) {
                    PacketHeaderFields eot;
                    eot.version = cfg::kProtoVersion;
                    eot.type = cfg::kTypeEot;
                    eot.sessionId = sessionId;
                    eot.seq = txSeq++;
                    eot.frameCount = 0;
                    std::vector<uint8_t> modemPayload = makeEncryptedPayload(aes, eot, nullptr, 0);
                    if (!modemPayload.empty()) mod.enqueuePacketAudio(modemPayload, renderQueue);
                }
                eotPending.store(false);
                txSentInitialPacket.store(false);
            }
        }
        });

    SetConsoleTitleW(L"AudioCrypt Modem");

    PttWindowController pttWindow;
    bool pttWindowStarted = false;
    if (args.pttVk != 0) {
        if (!pttWindow.start(args.pttVk, args.pttName)) {
            std::cerr << "Warning: failed to create the dedicated PTT window; keyboard PTT may not work.\n";
        }
        else {
            pttWindowStarted = true;
        }
    }

    {
        const double n = static_cast<double>(cfg::kFramesPerPacket);
        const double onWireBytes = 4.0 + static_cast<double>(cfg::kSyncBytesCount) + 32.0 + 6.0 * n; // sync+len+crc + header+tag + vocoder bytes
        const double onWireMs = (onWireBytes * 8.0 * 1000.0) / static_cast<double>(cfg::kModemBaud);
        const double audioMs = n * cfg::kFrameMs;
        std::cout << "AudioCrypt Modem running at " << cfg::kAudioRate << " Hz, AFSK " << cfg::kModemBaud
            << " baud, continuous streaming TX with ~" << audioMs << " ms encrypted packets (approx on-wire " << onWireMs << " ms).\n"
            << "Modem TX level : " << cfg::kModemAmplitude << " full-scale (kept below 0 dBFS to avoid overdrive)\n"
            << "Capture device: " << capture.deviceNameUtf8() << "\n"
            << "Render device : " << render.deviceNameUtf8() << "\n";
        printEndpointGuidance("Capture", capture.settingsInfo());
        printEndpointGuidance("Render ", render.settingsInfo());
        std::cout << "Advice      : disable AGC / noise suppression / enhancements / communications ducking in Windows, VB Cable, Discord, Messenger, and headset software.\n"
            << "Advice      : keep modem-path devices at mono 16-bit 8000 Hz if possible. Use 50-70% endpoint level as a starting point.\n"
            << "Advice      : if TX input warnings appear, lower mic/VB level. If RX input warnings appear, lower the playback level feeding the receiver.\n"
            << "PTT key       : " << args.pttName;
    }
    if (args.pttVk != 0) std::cout << " (dedicated PTT window only)";
    else std::cout << " (receiver-only / no local TX key)";
    std::cout << "\nVOX           : " << (args.vox ? "on" : "off");
    if (args.vox) std::cout << "  threshold=" << args.voxThreshold << "  hang=" << args.voxHangMs << " ms";
    std::cout << "\nDecoder       : " << (args.decoderNoiseOnly ? "noise-only test" : "balanced voiced/unvoiced");
    if (args.pttVk != 0) {
        std::cout << "\nMode          : tx/rx half-duplex\nA small AudioCrypt PTT window should be open. Focus that window and hold the PTT key there.\n";
    }
    else {
        std::cout << "\nMode          : receiver-only\nReceiver-only mode: no PTT window opened. This instance will stay in RX unless VOX is enabled.\n";
    }

    bool lastWantTx = false;
    bool lastPttDown = false;
    DWORD lastStatusPrint = GetTickCount();
    while (running.load()) {
        if (pttWindowStarted && pttWindow.consumeEscPressed()) {
            running.store(false);
            break;
        }

        const bool pttDown = (args.pttVk != 0 && pttWindowStarted) ? pttWindow.isPttDown() : false;
        if (pttDown != lastPttDown) {
            std::cout << (pttDown ? "PTT down\n" : "PTT up\n");
            lastPttDown = pttDown;
        }
        const bool voxOn = args.vox && (GetTickCount64() < voxHoldUntilMs.load());
        const bool wantTx = pttDown || voxOn;

        if (wantTx && !lastWantTx) {
            txActive.store(true);
            eotPending.store(false);
            std::cout << "TX start" << (pttDown ? " [PTT]" : " [VOX]") << "\n";
        }
        if (!wantTx && lastWantTx) {
            txActive.store(false);
            eotPending.store(true);
            std::cout << "TX stop / flushing final audio then sending EOT\n";
        }
        if (pttWindowStarted) pttWindow.updateIndicators(voxOn, wantTx);
        const DWORD nowStatus = GetTickCount();
        if (nowStatus - lastStatusPrint >= 1000) {
            lastStatusPrint = nowStatus;
            std::cout << "Status       : TXin pk=" << getPermille(meters.txInPeakPermille)
                << " rms=" << getPermille(meters.txInRmsPermille)
                << " clips=" << meters.txInputClipCount.load()
                << " | RXin pk=" << getPermille(meters.rxInPeakPermille)
                << " rms=" << getPermille(meters.rxInRmsPermille)
                << " clips=" << meters.rxInputClipCount.load()
                << " | Dec pk=" << getPermille(meters.decodedPeakPermille)
                << " | Out pk=" << getPermille(meters.renderPeakPermille)
                << " clips=" << meters.renderClipCount.load()
                << " | sync=" << meters.syncCandidates.load()
                << " authFail=" << meters.authFails.load()
                << " txPkts=" << meters.txPackets.load()
                << " rxPkts=" << meters.rxPackets.load()
                << " eot=" << meters.eotPackets.load() << "\n";
        }
        lastWantTx = wantTx;
        Sleep(20);
    }

    txActive.store(false);
    running.store(false);
    if (pttWindowStarted) {
        pttWindow.updateIndicators(false, false);
        pttWindow.stop();
    }
    if (captureThread.joinable()) captureThread.join();
    if (renderThread.joinable()) renderThread.join();

    if (captureHadError.load()) {
        std::cerr << "Capture thread error: " << captureErrorText << "\n";
        return 1;
    }
    if (renderHadError.load()) {
        std::cerr << "Render thread error: " << renderErrorText << "\n";
        return 1;
    }
    return 0;
}
