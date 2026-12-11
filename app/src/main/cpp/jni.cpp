// JNI bridge between the Kotlin launcher and the runtime.
#include <android/log.h>
#include <dlfcn.h>
#include <jni.h>
#include <sys/system_properties.h>
#include <unistd.h>
#include <vulkan/vulkan.h>

#include <atomic>
#include <fstream>
#include <string>
#include <vector>

#include "runtime/common/log.h"
#include "runtime/common/sha256.h"
#include "runtime/core/process.h"
#include "runtime/pe/pe_image.h"

namespace {

std::string jstr(JNIEnv* env, jstring s) {
  if (!s) return {};
  const char* c = env->GetStringUTFChars(s, nullptr);
  std::string r = c;
  env->ReleaseStringUTFChars(s, c);
  return r;
}

std::string esc(const std::string& s) {
  std::string o;
  for (unsigned char c : s) {
    switch (c) {
      case '"': o += "\\\""; break;
      case '\\': o += "\\\\"; break;
      case '\n': o += "\\n"; break;
      case '\r': o += "\\r"; break;
      case '\t': o += "\\t"; break;
      default:
        if (c < 0x20) { char b[8]; snprintf(b, sizeof b, "\\u%04x", c); o += b; }
        else o.push_back(static_cast<char>(c));
    }
  }
  return o;
}

std::string prop(const char* name) {
  char v[PROP_VALUE_MAX] = {};
  __system_property_get(name, v);
  return v;
}

// Java strings are modified UTF-8; guest output may contain arbitrary bytes.
jstring to_jstring(JNIEnv* env, const std::string& s) {
  std::u16string w = aw::utf8_to_utf16(s);
  return env->NewString(reinterpret_cast<const jchar*>(w.data()), static_cast<jsize>(w.size()));
}

std::string sha256_file(const std::string& path) {
  std::ifstream f(path, std::ios::binary);
  aw::Sha256 h;
  std::vector<char> buf(1 << 20);
  while (f) {
    f.read(buf.data(), buf.size());
    h.update(buf.data(), static_cast<size_t>(f.gcount()));
  }
  return aw::Sha256::hex(h.finish());
}

}  // namespace

extern "C" JNIEXPORT jstring JNICALL
Java_io_github_bxiidn_apkwrapper_NativeRuntime_auditExe(JNIEnv* env, jclass, jstring jexe, jstring jgame, jstring jdata) {
  std::string exe = jstr(env, jexe), game = jstr(env, jgame), data = jstr(env, jdata);
  std::string out = "{";
  std::ifstream f(exe, std::ios::binary);
  std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(f)), {});
  std::string err;
  auto img = aw::PeImage::parse(bytes, &err);
  out += "\"sha256\":\"" + aw::Sha256::hex(aw::Sha256::of(bytes.data(), bytes.size())) + "\"";
  if (!img) {
    out += ",\"valid\":false,\"error\":\"" + esc(err) + "\"}";
    return to_jstring(env, out);
  }
  out += ",\"valid\":true,\"arch\":\"" + std::string(img->is64 ? "x64" : "x86") + "\"";
  out += ",\"subsystem\":" + std::to_string(img->subsystem);
  out += ",\"dll\":" + std::string(img->is_dll ? "true" : "false");
  std::vector<aw::PeImportDll> imps;
  if (img->imports(&imps, &err)) {
    out += ",\"importDlls\":[";
    for (size_t i = 0; i < imps.size(); ++i) out += (i ? ",\"" : "\"") + esc(imps[i].dll) + "\"";
    out += "]";
  }
  // Link the image (no code runs) to find imports the runtime cannot provide.
  aw::ProcessOptions o;
  o.exe_host_path = exe;
  o.game_root = game;
  o.save_root = data;
  aw::Process p(o);
  bool loaded = p.load(&err);
  out += ",\"linkOk\":" + std::string(loaded ? "true" : "false");
  if (!loaded) out += ",\"linkError\":\"" + esc(err) + "\"";
  out += ",\"missingImports\":[";
  const auto& miss = p.missing_imports();
  for (size_t i = 0; i < miss.size(); ++i) out += (i ? ",\"" : "\"") + esc(miss[i]) + "\"";
  out += "]}";
  return to_jstring(env, out);
}

extern "C" JNIEXPORT jstring JNICALL
Java_io_github_bxiidn_apkwrapper_NativeRuntime_fileSha256(JNIEnv* env, jclass, jstring path) {
  return to_jstring(env, sha256_file(jstr(env, path)));
}

extern "C" JNIEXPORT jstring JNICALL
Java_io_github_bxiidn_apkwrapper_NativeRuntime_runGame(JNIEnv* env, jclass, jstring jexe, jstring jgame, jstring jdata,
                                                       jobjectArray jargs, jobject listener) {
  jclass lc = env->GetObjectClass(listener);
  jmethodID on_console = env->GetMethodID(lc, "onConsole", "(ILjava/lang/String;)V");
  jmethodID on_log = env->GetMethodID(lc, "onLog", "(ILjava/lang/String;)V");
  aw::ProcessOptions o;
  o.exe_host_path = jstr(env, jexe);
  o.game_root = jstr(env, jgame);
  o.save_root = jstr(env, jdata);
  for (jsize i = 0; jargs && i < env->GetArrayLength(jargs); ++i)
    o.args.push_back(jstr(env, static_cast<jstring>(env->GetObjectArrayElement(jargs, i))));
  // Runs synchronously on the calling (Java worker) thread, so `env` stays valid.
  o.console = [&](int fd, const char* d, size_t n) {
    jstring s = to_jstring(env, std::string(d, n));
    env->CallVoidMethod(listener, on_console, fd, s);
    env->DeleteLocalRef(s);
  };
  aw::set_log_sink([&](aw::LogLevel lv, const std::string& m) {
    __android_log_print(lv >= aw::LogLevel::Error ? ANDROID_LOG_ERROR : lv >= aw::LogLevel::Warn ? ANDROID_LOG_WARN
                                                                                                 : ANDROID_LOG_INFO,
                        "APKWrapper", "%s", m.c_str());
    jstring s = to_jstring(env, m);
    env->CallVoidMethod(listener, on_log, static_cast<int>(lv), s);
    env->DeleteLocalRef(s);
  });
  std::string out = "{";
  {
    aw::Process p(o);
    std::string err;
    if (!p.load(&err)) {
      out += "\"loaded\":false,\"error\":\"" + esc(err) + "\"";
    } else {
      int64_t rc = p.run();
      out += "\"loaded\":true,\"exitCode\":" + std::to_string(rc);
      out += ",\"instructions\":" + std::to_string(p.cpu().insn_count);
      if (rc < 0) {
        const auto& c = p.crash();
        out += ",\"crash\":{\"kind\":\"" + esc(c.kind) + "\",\"message\":\"" + esc(c.message) + "\",\"location\":\"" +
               esc(c.location) + "\",\"disasm\":\"" + esc(c.disasm) + "\",\"registers\":\"" + esc(c.registers) + "\"}";
      }
    }
  }
  aw::set_log_sink(nullptr);
  out += "}";
  return to_jstring(env, out);
}

extern "C" JNIEXPORT jstring JNICALL
Java_io_github_bxiidn_apkwrapper_NativeRuntime_deviceInfo(JNIEnv* env, jclass) {
  std::string o = "{";
  o += "\"pageSize\":" + std::to_string(sysconf(_SC_PAGESIZE));
#if defined(__aarch64__)
  o += ",\"abi\":\"arm64-v8a\"";
#else
  o += ",\"abi\":\"other\"";
#endif
  o += ",\"android\":\"" + esc(prop("ro.build.version.release")) + "\"";
  o += ",\"sdk\":\"" + esc(prop("ro.build.version.sdk")) + "\"";
  o += ",\"device\":\"" + esc(prop("ro.product.model")) + "\"";
  o += ",\"soc\":\"" + esc(prop("ro.soc.model")) + "\"";
  o += ",\"cpus\":" + std::to_string(sysconf(_SC_NPROCESSORS_ONLN));
  o += ",\"ramMB\":" + std::to_string(static_cast<long long>(sysconf(_SC_PHYS_PAGES)) * sysconf(_SC_PAGESIZE) / (1 << 20));
  // Vulkan: probe the system loader/driver without linking against it.
  void* lib = dlopen("libvulkan.so", RTLD_NOW | RTLD_LOCAL);
  if (!lib) {
    o += ",\"vulkan\":{\"available\":false}";
  } else {
    auto gipa = reinterpret_cast<PFN_vkGetInstanceProcAddr>(dlsym(lib, "vkGetInstanceProcAddr"));
    auto enum_ver = gipa ? reinterpret_cast<PFN_vkEnumerateInstanceVersion>(gipa(nullptr, "vkEnumerateInstanceVersion")) : nullptr;
    auto create = gipa ? reinterpret_cast<PFN_vkCreateInstance>(gipa(nullptr, "vkCreateInstance")) : nullptr;
    uint32_t iv = VK_API_VERSION_1_0;
    if (enum_ver) enum_ver(&iv);
    o += ",\"vulkan\":{\"available\":true,\"instanceVersion\":\"" + std::to_string(VK_API_VERSION_MAJOR(iv)) + "." +
         std::to_string(VK_API_VERSION_MINOR(iv)) + "." + std::to_string(VK_API_VERSION_PATCH(iv)) + "\"";
    VkInstance inst = VK_NULL_HANDLE;
    VkApplicationInfo app{VK_STRUCTURE_TYPE_APPLICATION_INFO};
    app.pApplicationName = "APK-Wrapper probe";
    app.apiVersion = VK_API_VERSION_1_1;
    VkInstanceCreateInfo ci{VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO};
    ci.pApplicationInfo = &app;
    if (create && create(&ci, nullptr, &inst) == VK_SUCCESS) {
      auto enum_dev = reinterpret_cast<PFN_vkEnumeratePhysicalDevices>(gipa(inst, "vkEnumeratePhysicalDevices"));
      auto props = reinterpret_cast<PFN_vkGetPhysicalDeviceProperties>(gipa(inst, "vkGetPhysicalDeviceProperties"));
      auto feats = reinterpret_cast<PFN_vkGetPhysicalDeviceFeatures>(gipa(inst, "vkGetPhysicalDeviceFeatures"));
      auto destroy = reinterpret_cast<PFN_vkDestroyInstance>(gipa(inst, "vkDestroyInstance"));
      uint32_t n = 0;
      enum_dev(inst, &n, nullptr);
      std::vector<VkPhysicalDevice> devs(n);
      enum_dev(inst, &n, devs.data());
      o += ",\"devices\":[";
      for (uint32_t i = 0; i < n; ++i) {
        VkPhysicalDeviceProperties p;
        props(devs[i], &p);
        VkPhysicalDeviceFeatures fe;
        feats(devs[i], &fe);
        char drv[32];
        // Qualcomm encodes the driver version as major.minor.patch in VK_MAKE_VERSION form
        snprintf(drv, sizeof drv, "%u.%u.%u", VK_API_VERSION_MAJOR(p.driverVersion), VK_API_VERSION_MINOR(p.driverVersion),
                 VK_API_VERSION_PATCH(p.driverVersion));
        o += std::string(i ? "," : "") + "{\"name\":\"" + esc(p.deviceName) + "\",\"api\":\"" +
             std::to_string(VK_API_VERSION_MAJOR(p.apiVersion)) + "." + std::to_string(VK_API_VERSION_MINOR(p.apiVersion)) +
             "." + std::to_string(VK_API_VERSION_PATCH(p.apiVersion)) + "\",\"driver\":\"" + drv +
             "\",\"vendorId\":" + std::to_string(p.vendorID) + ",\"bcTextures\":" +
             (fe.textureCompressionBC ? "true" : "false") + ",\"geometryShader\":" +
             (fe.geometryShader ? "true" : "false") + "}";
      }
      o += "]";
      destroy(inst, nullptr);
    } else {
      o += ",\"devices\":[],\"instanceError\":true";
    }
    o += "}";
    dlclose(lib);
  }
  o += "}";
  return to_jstring(env, o);
}
