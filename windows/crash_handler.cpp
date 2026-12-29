#include "crash_handler.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <dbghelp.h>
#include <knownfolders.h>
#include <objbase.h>
#include <shlobj.h>
#include <winver.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>
#include <mutex>
#include <string>
#include <vector>

namespace {

constexpr int kMaxBacktraceFrames = 64;
constexpr DWORD kMaxSymbolNameLength = 256;
constexpr int kMaxCrashLogFiles = 20;
constexpr int kMaxAllowedCrashLogFiles = 1000;

std::atomic<bool> g_enabled{false};
std::atomic_flag g_handling = ATOMIC_FLAG_INIT;
std::atomic<const std::wstring*> g_directory{nullptr};
std::atomic<const std::wstring*> g_app_name{nullptr};
std::atomic<const std::wstring*> g_app_info{nullptr};
std::atomic<int> g_max_files{kMaxCrashLogFiles};
LPTOP_LEVEL_EXCEPTION_FILTER g_previous_filter = nullptr;
std::atomic<bool> g_symbols_initialized{false};
bool g_initialized = false;
std::mutex g_configure_mutex;

LONG WINAPI CrashExceptionFilter(EXCEPTION_POINTERS* exception_pointers);

void StoreImmutableString(std::atomic<const std::wstring*>* target,
                          const std::wstring& value) {
  const std::wstring* current = target->load(std::memory_order_acquire);
  if (current != nullptr && *current == value) return;
  const std::wstring* copy = new std::wstring(value);
  target->store(copy, std::memory_order_release);
}

struct VersionTranslation {
  WORD language;
  WORD code_page;
};

static_assert(sizeof(VersionTranslation) == 4,
              "VersionTranslation must match the VS_VERSION_INFO layout");

bool QueryVersionString(const std::wstring& module_path,
                        const wchar_t* key,
                        std::wstring* result) {
  DWORD unused = 0;
  const DWORD size = GetFileVersionInfoSizeW(module_path.c_str(), &unused);
  if (size == 0) return false;
  std::vector<BYTE> data(size);
  if (!GetFileVersionInfoW(module_path.c_str(), 0, size, data.data())) {
    return false;
  }

  std::vector<VersionTranslation> translations;
  void* translation_ptr = nullptr;
  UINT translation_size = 0;
  if (VerQueryValueW(data.data(), L"\\VarFileInfo\\Translation",
                     &translation_ptr, &translation_size) &&
      translation_ptr != nullptr) {
    const size_t count =
        static_cast<size_t>(translation_size) / sizeof(VersionTranslation);
    const VersionTranslation* values =
        static_cast<const VersionTranslation*>(translation_ptr);
    for (size_t i = 0; i < count; ++i) {
      translations.push_back(values[i]);
    }
  }
  if (translations.empty()) {
    translations.push_back({0x0409, 0x04b0});
    translations.push_back({0x0409, 0x04e4});
  }

  for (const VersionTranslation& translation : translations) {
    wchar_t sub_block[128];
    _snwprintf_s(sub_block, sizeof(sub_block) / sizeof(wchar_t), _TRUNCATE,
                 L"\\StringFileInfo\\%04x%04x\\%s",
                 static_cast<unsigned int>(translation.language),
                 static_cast<unsigned int>(translation.code_page), key);
    void* value_ptr = nullptr;
    UINT value_size = 0;
    if (VerQueryValueW(data.data(), sub_block, &value_ptr, &value_size) &&
        value_ptr != nullptr && value_size > 0) {
      *result = std::wstring(static_cast<const wchar_t*>(value_ptr));
      return true;
    }
  }
  return false;
}

std::wstring SanitizeDirectoryComponent(std::wstring value) {
  for (wchar_t& c : value) {
    if (c < 32 || c == L'<' || c == L'>' || c == L':' || c == L'"' ||
        c == L'/' || c == L'\\' || c == L'|' || c == L'?' || c == L'*') {
      c = L'_';
    }
  }
  constexpr size_t kMaxComponentLength = 255;
  if (value.size() > kMaxComponentLength) {
    value.resize(kMaxComponentLength);
  }
  while (!value.empty() &&
         (value.back() == L' ' || value.back() == L'.')) {
    value.pop_back();
  }
  return value;
}

std::wstring GetExecutablePath() {
  std::wstring buffer(MAX_PATH, L'\0');
  while (true) {
    const DWORD length = GetModuleFileNameW(
        nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
    if (length == 0) return std::wstring();
    if (length < static_cast<DWORD>(buffer.size())) {
      buffer.resize(static_cast<size_t>(length));
      return buffer;
    }
    if (buffer.size() >= 32768) {
      buffer.resize(static_cast<size_t>(length));
      return buffer;
    }
    buffer.resize(buffer.size() * 2);
  }
}

std::wstring GetApplicationSubdirectory() {
  const std::wstring module_path = GetExecutablePath();
  std::wstring company_name;
  std::wstring product_name;
  if (!module_path.empty()) {
    QueryVersionString(module_path, L"CompanyName", &company_name);
    QueryVersionString(module_path, L"ProductName", &product_name);
  }
  company_name = SanitizeDirectoryComponent(company_name);
  product_name = SanitizeDirectoryComponent(product_name);
  if (product_name.empty() && !module_path.empty()) {
    const size_t separator = module_path.find_last_of(L"\\/");
    product_name = module_path.substr(
        separator == std::wstring::npos ? 0 : separator + 1);
    const size_t dot = product_name.find_last_of(L'.');
    if (dot != std::wstring::npos && dot > 0) {
      product_name.resize(dot);
    }
    product_name = SanitizeDirectoryComponent(product_name);
  }
  if (product_name.empty()) product_name = L"Application";
  if (company_name.empty()) return product_name;
  return company_name + L"\\" + product_name;
}

std::wstring DefaultDirectory() {
  std::wstring base;
  PWSTR known_folder = nullptr;
  if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_RoamingAppData, 0, nullptr,
                                     &known_folder)) &&
      known_folder != nullptr) {
    base = known_folder;
  }
  if (known_folder != nullptr) {
    CoTaskMemFree(known_folder);
  }
  if (base.empty()) {
    wchar_t buffer[MAX_PATH];
    const DWORD length = GetEnvironmentVariableW(
        L"APPDATA", buffer, static_cast<DWORD>(MAX_PATH));
    if (length > 0 && length < static_cast<DWORD>(MAX_PATH)) {
      base.assign(buffer, length);
    }
  }
  if (!base.empty() && base.back() != L'\\' && base.back() != L'/') {
    base += L"\\";
  }
  return base + GetApplicationSubdirectory() + L"\\crash_logs";
}

bool EnsureDirectoryExists(const std::wstring& path) {
  if (path.empty()) return false;
  const DWORD attributes = GetFileAttributesW(path.c_str());
  if (attributes != INVALID_FILE_ATTRIBUTES) {
    return (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
  }
  if (path.size() == 2 && path[1] == L':') return true;
  const size_t separator = path.find_last_of(L"\\/");
  if (separator != std::wstring::npos && separator > 0) {
    if (!EnsureDirectoryExists(path.substr(0, separator))) return false;
  }
  if (CreateDirectoryW(path.c_str(), nullptr)) return true;
  return GetLastError() == ERROR_ALREADY_EXISTS;
}

void WriteEnabledMarker(const std::wstring& directory) {
  if (!EnsureDirectoryExists(directory)) return;
  const std::wstring marker = directory + L"\\.enabled";
  const HANDLE handle =
      CreateFileW(marker.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                  FILE_ATTRIBUTE_NORMAL, nullptr);
  if (handle == INVALID_HANDLE_VALUE) return;
  DWORD written = 0;
  WriteFile(handle, "1", 1, &written, nullptr);
  CloseHandle(handle);
}

bool IsAsciiDigit(wchar_t c) { return c >= L'0' && c <= L'9'; }

struct CrashLogEntry {
  std::wstring name;
  uint64_t timestamp;
  uint64_t sequence;
};

// crash_YYYYMMDD_HHMMSS_mmm_<lowercase source>[_<digits>].log のみを許可する。
bool ParseCrashLogName(const std::wstring& name,
                       uint64_t* timestamp,
                       uint64_t* sequence) {
  const size_t kPrefixLength = 6;
  const size_t kMinLength =
      kPrefixLength + 8 + 1 + 6 + 1 + 3 + 1 + 1 + 4;
  if (name.size() < kMinLength) return false;
  if (name.compare(0, kPrefixLength, L"crash_") != 0) return false;

  size_t pos = kPrefixLength;
  const size_t date_start = pos;
  for (size_t i = 0; i < 8; ++i) {
    if (!IsAsciiDigit(name[pos + i])) return false;
  }
  pos += 8;
  if (name[pos++] != L'_') return false;
  const size_t time_start = pos;
  for (size_t i = 0; i < 6; ++i) {
    if (!IsAsciiDigit(name[pos + i])) return false;
  }
  pos += 6;
  if (name[pos++] != L'_') return false;
  const size_t millis_start = pos;
  for (size_t i = 0; i < 3; ++i) {
    if (!IsAsciiDigit(name[pos + i])) return false;
  }
  pos += 3;
  if (name[pos++] != L'_') return false;

  const size_t source_start = pos;
  while (pos < name.size() && name[pos] >= L'a' && name[pos] <= L'z') ++pos;
  if (pos == source_start) return false;

  uint64_t seq = 0;
  if (pos < name.size() && name[pos] == L'_') {
    ++pos;
    const size_t digits_start = pos;
    while (pos < name.size() && IsAsciiDigit(name[pos])) {
      const uint64_t digit = static_cast<uint64_t>(name[pos] - L'0');
      if (seq > (std::numeric_limits<uint64_t>::max() - digit) / 10) {
        return false;
      }
      seq = seq * 10 + digit;
      ++pos;
    }
    if (pos == digits_start) return false;
  }
  if (name.size() - pos != 4) return false;
  if (name.compare(pos, 4, L".log") != 0) return false;

  uint64_t ts = 0;
  const size_t date_end = date_start + 8;
  const size_t time_end = time_start + 6;
  const size_t millis_end = millis_start + 3;
  for (size_t i = date_start; i < date_end; ++i) {
    ts = ts * 10 + static_cast<uint64_t>(name[i] - L'0');
  }
  for (size_t i = time_start; i < time_end; ++i) {
    ts = ts * 10 + static_cast<uint64_t>(name[i] - L'0');
  }
  for (size_t i = millis_start; i < millis_end; ++i) {
    ts = ts * 10 + static_cast<uint64_t>(name[i] - L'0');
  }

  *timestamp = ts;
  *sequence = seq;
  return true;
}

void RotateCrashLogs(const std::wstring& directory, int max_files) {
  WIN32_FIND_DATAW data;
  const std::wstring pattern = directory + L"\\*";
  HANDLE find = FindFirstFileW(pattern.c_str(), &data);
  if (find == INVALID_HANDLE_VALUE) return;
  std::vector<CrashLogEntry> entries;
  do {
    const DWORD attributes = data.dwFileAttributes;
    if ((attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) continue;
    if ((attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) continue;
    const std::wstring name(data.cFileName);
    uint64_t timestamp = 0;
    uint64_t sequence = 0;
    if (!ParseCrashLogName(name, &timestamp, &sequence)) continue;
    entries.push_back({name, timestamp, sequence});
  } while (FindNextFileW(find, &data) != FALSE);
  FindClose(find);

  std::sort(entries.begin(), entries.end(),
            [](const CrashLogEntry& a, const CrashLogEntry& b) {
              if (a.timestamp != b.timestamp) {
                return a.timestamp < b.timestamp;
              }
              if (a.sequence != b.sequence) return a.sequence < b.sequence;
              return a.name < b.name;
            });
  const size_t limit = static_cast<size_t>(std::max(
      1, std::min(max_files, kMaxAllowedCrashLogFiles)));
  if (entries.size() <= limit) return;
  const size_t excess = entries.size() - limit;
  for (size_t i = 0; i < excess; ++i) {
    DeleteFileW((directory + L"\\" + entries[i].name).c_str());
  }
}

bool WriteUtf8(HANDLE handle, const std::wstring& text) {
  if (text.empty()) return true;
  const int size = WideCharToMultiByte(CP_UTF8, 0, text.c_str(),
                                       static_cast<int>(text.size()), nullptr,
                                       0, nullptr, nullptr);
  if (size <= 0) return false;
  std::string utf8(static_cast<size_t>(size), '\0');
  WideCharToMultiByte(CP_UTF8, 0, text.c_str(),
                      static_cast<int>(text.size()), utf8.data(), size, nullptr,
                      nullptr);
  DWORD written = 0;
  return WriteFile(handle, utf8.data(), static_cast<DWORD>(utf8.size()),
                   &written, nullptr) != FALSE;
}

std::wstring HexValue(DWORD64 value) {
  wchar_t buffer[32];
  _snwprintf_s(buffer, sizeof(buffer) / sizeof(wchar_t), _TRUNCATE,
               L"0x%llX", static_cast<unsigned long long>(value));
  return buffer;
}

LONG CallPreviousFilter(EXCEPTION_POINTERS* exception_pointers) {
  if (g_previous_filter != nullptr &&
      g_previous_filter != CrashExceptionFilter) {
    return g_previous_filter(exception_pointers);
  }
  return EXCEPTION_CONTINUE_SEARCH;
}

void WriteCrashReport(EXCEPTION_POINTERS* exception_pointers) {
  const std::wstring* directory = g_directory.load(std::memory_order_acquire);
  if (directory == nullptr || directory->empty()) return;
  WriteEnabledMarker(*directory);

  SYSTEMTIME now;
  GetSystemTime(&now);
  wchar_t stamp[32];
  _snwprintf_s(stamp, sizeof(stamp) / sizeof(wchar_t), _TRUNCATE,
               L"%04u%02u%02u_%02u%02u%02u_%03u",
               static_cast<unsigned>(now.wYear),
               static_cast<unsigned>(now.wMonth),
               static_cast<unsigned>(now.wDay),
               static_cast<unsigned>(now.wHour),
               static_cast<unsigned>(now.wMinute),
               static_cast<unsigned>(now.wSecond),
               static_cast<unsigned>(now.wMilliseconds));

  const std::wstring base_name =
      *directory + L"\\crash_" + stamp + L"_windows";
  HANDLE file = INVALID_HANDLE_VALUE;
  for (int seq = 0; seq < 1000; ++seq) {
    std::wstring candidate = base_name;
    if (seq > 0) candidate += L"_" + std::to_wstring(seq);
    candidate += L".log";
    file = CreateFileW(candidate.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                       FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file != INVALID_HANDLE_VALUE) break;
    const DWORD error = GetLastError();
    if (error != ERROR_FILE_EXISTS && error != ERROR_ALREADY_EXISTS) return;
  }
  if (file == INVALID_HANDLE_VALUE) return;

  wchar_t time_text[64];
  _snwprintf_s(time_text, sizeof(time_text) / sizeof(wchar_t), _TRUNCATE,
               L"%04u-%02u-%02u %02u:%02u:%02u.%03u UTC",
               static_cast<unsigned>(now.wYear),
               static_cast<unsigned>(now.wMonth),
               static_cast<unsigned>(now.wDay),
               static_cast<unsigned>(now.wHour),
               static_cast<unsigned>(now.wMinute),
               static_cast<unsigned>(now.wSecond),
               static_cast<unsigned>(now.wMilliseconds));

  const std::wstring* app_name_ptr =
      g_app_name.load(std::memory_order_acquire);
  const wchar_t* app_name =
      (app_name_ptr != nullptr && !app_name_ptr->empty())
          ? app_name_ptr->c_str()
          : L"Application";
  const std::wstring* app_info = g_app_info.load(std::memory_order_acquire);

  std::wstring report;
  report += app_name;
  report += L" Crash Report (Windows native)\n";
  report += L"Time (UTC): ";
  report += time_text;
  report += L"\nSource: windows\n";
  report += L"App: ";
  report += app_name;
  report += L"\nAppInfo: ";
  if (app_info != nullptr) report += *app_info;
  report += L"\nPID: " + std::to_wstring(GetCurrentProcessId());
  report += L"\nThread: " + std::to_wstring(GetCurrentThreadId());
  if (exception_pointers != nullptr &&
      exception_pointers->ExceptionRecord != nullptr) {
    const EXCEPTION_RECORD* record = exception_pointers->ExceptionRecord;
    report += L"\nExceptionCode: " +
              HexValue(static_cast<DWORD64>(record->ExceptionCode));
    report += L"\nExceptionAddress: " +
              HexValue(static_cast<DWORD64>(
                  reinterpret_cast<uintptr_t>(record->ExceptionAddress)));
  }
  report += L"\nBacktrace:\n";
  WriteUtf8(file, report);

  if (exception_pointers != nullptr &&
      exception_pointers->ContextRecord != nullptr) {
    const HANDLE process = GetCurrentProcess();
    const HANDLE thread = GetCurrentThread();
    const bool symbols_initialized =
        g_symbols_initialized.load(std::memory_order_acquire);

    CONTEXT context = *exception_pointers->ContextRecord;
    STACKFRAME64 frame;
    std::memset(&frame, 0, sizeof(frame));
#if defined(_M_AMD64)
    const DWORD machine_type = IMAGE_FILE_MACHINE_AMD64;
    frame.AddrPC.Offset = context.Rip;
    frame.AddrFrame.Offset = context.Rbp;
    frame.AddrStack.Offset = context.Rsp;
#elif defined(_M_ARM64)
    const DWORD machine_type = IMAGE_FILE_MACHINE_ARM64;
    frame.AddrPC.Offset = context.Pc;
    frame.AddrFrame.Offset = context.Fp;
    frame.AddrStack.Offset = context.Sp;
#elif defined(_M_IX86)
    const DWORD machine_type = IMAGE_FILE_MACHINE_I386;
    frame.AddrPC.Offset = context.Eip;
    frame.AddrFrame.Offset = context.Ebp;
    frame.AddrStack.Offset = context.Esp;
#else
#error "Unsupported Windows architecture"
#endif
    frame.AddrPC.Mode = AddrModeFlat;
    frame.AddrFrame.Mode = AddrModeFlat;
    frame.AddrStack.Mode = AddrModeFlat;

    for (int index = 0; index < kMaxBacktraceFrames; ++index) {
      if (!StackWalk64(machine_type, process, thread, &frame, &context, nullptr,
                       SymFunctionTableAccess64, SymGetModuleBase64, nullptr)) {
        break;
      }
      if (frame.AddrPC.Offset == 0) break;

      std::wstring line = L"  #" + std::to_wstring(index) + L" ";
      DWORD64 module_base = 0;
      IMAGEHLP_MODULEW64 module_info;
      std::memset(&module_info, 0, sizeof(module_info));
      module_info.SizeOfStruct =
          static_cast<DWORD>(sizeof(module_info));
      if (symbols_initialized &&
          SymGetModuleInfoW64(process, frame.AddrPC.Offset, &module_info)) {
        module_base = module_info.BaseOfImage;
        line += module_info.ModuleName;
      } else {
        line += L"<module>";
      }
      line += L"+" + HexValue(frame.AddrPC.Offset - module_base);

      if (symbols_initialized) {
        alignas(16) BYTE symbol_buffer[sizeof(SYMBOL_INFOW) +
                                        kMaxSymbolNameLength * sizeof(wchar_t)];
        SYMBOL_INFOW* symbol = reinterpret_cast<SYMBOL_INFOW*>(symbol_buffer);
        std::memset(symbol_buffer, 0, sizeof(symbol_buffer));
        symbol->SizeOfStruct = static_cast<DWORD>(sizeof(SYMBOL_INFOW));
        symbol->MaxNameLen = kMaxSymbolNameLength;
        DWORD64 displacement = 0;
        if (SymFromAddrW(process, frame.AddrPC.Offset, &displacement, symbol)) {
          line += L" ";
          line += symbol->Name;
          line += L"+" + HexValue(displacement);
        }
        IMAGEHLP_LINEW64 source_line;
        std::memset(&source_line, 0, sizeof(source_line));
        source_line.SizeOfStruct = static_cast<DWORD>(sizeof(source_line));
        DWORD line_displacement = 0;
        if (SymGetLineFromAddrW64(process, frame.AddrPC.Offset,
                                  &line_displacement, &source_line) &&
            source_line.FileName != nullptr) {
          line += L" (";
          line += source_line.FileName;
          line += L":" + std::to_wstring(source_line.LineNumber) + L")";
        }
      }
      line += L"\n";
      WriteUtf8(file, line);
    }
  }

  CloseHandle(file);
  RotateCrashLogs(*directory, g_max_files.load(std::memory_order_acquire));
}

LONG WINAPI CrashExceptionFilter(EXCEPTION_POINTERS* exception_pointers) {
  if (!g_enabled.load(std::memory_order_acquire)) {
    return CallPreviousFilter(exception_pointers);
  }
  if (g_handling.test_and_set(std::memory_order_acquire)) {
    return CallPreviousFilter(exception_pointers);
  }
  WriteCrashReport(exception_pointers);
  const LONG result = CallPreviousFilter(exception_pointers);
  g_handling.clear(std::memory_order_release);
  return result;
}

}  // namespace

void crash_handler_initialize() {
  std::lock_guard<std::mutex> lock(g_configure_mutex);
  if (g_initialized) return;
  g_initialized = true;
  const std::wstring directory = DefaultDirectory();
  StoreImmutableString(&g_directory, directory);
  StoreImmutableString(&g_app_name, L"Application");
  StoreImmutableString(&g_app_info, L"");
  g_max_files.store(kMaxCrashLogFiles, std::memory_order_release);
  const std::wstring marker = directory + L"\\.enabled";
  g_enabled.store(GetFileAttributesW(marker.c_str()) != INVALID_FILE_ATTRIBUTES,
                  std::memory_order_release);
  SymSetOptions(SYMOPT_UNDNAME | SYMOPT_DEFERRED_LOADS | SYMOPT_LOAD_LINES);
  g_symbols_initialized.store(
      SymInitialize(GetCurrentProcess(), nullptr, TRUE) != FALSE,
      std::memory_order_release);
  const LPTOP_LEVEL_EXCEPTION_FILTER previous =
      SetUnhandledExceptionFilter(CrashExceptionFilter);
  if (previous != CrashExceptionFilter) {
    g_previous_filter = previous;
  }
}

void crash_handler_shutdown() {
  std::lock_guard<std::mutex> lock(g_configure_mutex);
  if (!g_initialized) return;
  g_initialized = false;
  SetUnhandledExceptionFilter(g_previous_filter);
  g_previous_filter = nullptr;
  if (g_symbols_initialized.exchange(false, std::memory_order_acq_rel)) {
    SymCleanup(GetCurrentProcess());
  }
}

void crash_handler_configure(bool enabled,
                             const std::wstring& directory,
                             const std::wstring& app_name,
                             const std::wstring& app_info,
                             int max_files) {
  std::lock_guard<std::mutex> lock(g_configure_mutex);
  if (!directory.empty()) {
    StoreImmutableString(&g_directory, directory);
  }
  StoreImmutableString(&g_app_name,
                       app_name.empty() ? std::wstring(L"Application")
                                        : app_name);
  StoreImmutableString(&g_app_info, app_info);
  if (max_files > 0) {
    g_max_files.store(
        std::max(1, std::min(max_files, kMaxAllowedCrashLogFiles)),
        std::memory_order_release);
  }
  g_enabled.store(enabled, std::memory_order_release);
  const std::wstring* current =
      g_directory.load(std::memory_order_acquire);
  if (current == nullptr || current->empty()) return;
  if (enabled) {
    WriteEnabledMarker(*current);
    RotateCrashLogs(*current, g_max_files.load(std::memory_order_acquire));
  } else {
    DeleteFileW((*current + L"\\.enabled").c_str());
  }
}
