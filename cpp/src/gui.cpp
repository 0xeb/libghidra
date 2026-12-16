// Copyright (c) 2024-2026 Elias Bachaalany
// SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
// See LICENSE.
#include "libghidra/gui.hpp"
#include "libghidra/http.hpp"

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <future>
#include <map>
#include <random>
#include <stdexcept>
#include <thread>
#include <vector>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <sddl.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace libghidra::client {
namespace {
namespace fs = std::filesystem;
using Properties = std::map<std::string, std::string>;

std::string utf8(const fs::path& path) {
  auto value = path.u8string();
  return {value.begin(), value.end()};
}

fs::path from_utf8(const std::string& value) {
  return fs::path(std::u8string(value.begin(), value.end()));
}

std::string unique_id() {
  std::random_device random;
  std::string id;
  constexpr char hex[] = "0123456789abcdef";
  for (int n = 0; n < 32; ++n) id += hex[random() & 15];
  return id;
}

// Java Properties with UTF-8 Reader/Writer. Keys are fixed ASCII; escape value
// separators and whitespace so tokens, paths, and diagnostics round-trip.
std::string escape(const std::string& value) {
  std::string out;
  for (char c : value) {
    switch (c) {
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      case '\f': out += "\\f"; break;
      case '\\': case '=': case ':': case ' ': case '#': case '!': out += '\\'; [[fallthrough]];
      default: out += c;
    }
  }
  return out;
}
std::string unescape(const std::string& value) {
  std::string out;
  for (std::size_t i = 0; i < value.size(); ++i) {
    char c = value[i];
    if (c == '\\' && i + 1 < value.size()) {
      c = value[++i];
      if (c == 'n') c = '\n'; else if (c == 'r') c = '\r';
      else if (c == 't') c = '\t'; else if (c == 'f') c = '\f';
    }
    out += c;
  }
  return out;
}
void write_properties(const fs::path& path, const Properties& properties) {
  auto temporary = path;
  temporary += ".tmp";
  std::ofstream file(temporary, std::ios::binary);
  file.exceptions(std::ios::badbit | std::ios::failbit);
  for (const auto& [key, value] : properties) file << key << '=' << escape(value) << '\n';
  file.close();
  fs::rename(temporary, path);
}
Properties read_properties(const fs::path& path) {
  Properties values;
  std::ifstream file(path, std::ios::binary);
  std::string line;
  while (std::getline(file, line)) {
    if (!line.empty() && line.back() == '\r') line.pop_back();
    if (line.empty() || line[0] == '#' || line[0] == '!') continue;
    auto at = line.find('=');
    if (at != std::string::npos) values[line.substr(0, at)] = unescape(line.substr(at + 1));
  }
  return values;
}

fs::path private_directory(const std::string& id) {
  auto path = fs::temp_directory_path() / from_utf8("libghidra-gui-" + id);
#ifdef _WIN32
  // Do not inherit a shared TEMP directory's ACL for the bearer token.
  HANDLE token = nullptr;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) throw std::runtime_error("Cannot query launch owner");
  DWORD size = 0;
  GetTokenInformation(token, TokenUser, nullptr, 0, &size);
  std::vector<unsigned char> storage(size);
  bool got = GetTokenInformation(token, TokenUser, storage.data(), size, &size) != 0;
  CloseHandle(token);
  if (!got) throw std::runtime_error("Cannot query launch owner SID");
  LPWSTR sid = nullptr;
  if (!ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(storage.data())->User.Sid, &sid))
    throw std::runtime_error("Cannot format launch owner SID");
  std::wstring acl = L"D:P(A;;FA;;;" + std::wstring(sid) + L")";
  LocalFree(sid);
  PSECURITY_DESCRIPTOR descriptor = nullptr;
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(acl.c_str(), SDDL_REVISION_1, &descriptor, nullptr))
    throw std::runtime_error("Cannot create private launch ACL");
  SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), descriptor, FALSE};
  BOOL created = CreateDirectoryW(path.c_str(), &attributes);
  LocalFree(descriptor);
  if (!created) throw std::runtime_error("Cannot create private GUI launch directory");
#else
  auto pattern = utf8(path) + "-XXXXXX";
  if (!mkdtemp(pattern.data())) throw std::runtime_error("Cannot create private GUI launch directory");
  path = from_utf8(pattern);
#endif
  return path;
}

void launch(const fs::path& script, const fs::path& config, const fs::path& log) {
#ifdef _WIN32
  // Keep the wrapper ASCII and pass paths through a UTF-16 child environment.
  // cmd /c does not recursively expand percent signs from environment values;
  // quotes protect shell metacharacters. This also works without a console/codepage.
  auto validate_path = [](const fs::path& path) {
    if (utf8(path).find_first_of("!\r\n\"") != std::string::npos)
      throw std::runtime_error("Ghidra launch.bat cannot represent !, quotes, or newlines in launch paths");
  };
  validate_path(script);
  validate_path(config);
  auto wrapper = config.parent_path() / "launch.cmd";
  std::ofstream file(wrapper, std::ios::binary);
  file.exceptions(std::ios::badbit | std::ios::failbit);
  file << "@echo off\r\n@setlocal DisableDelayedExpansion\r\n@\"%LIBGHIDRA_GUI_SCRIPT%\" "
          "fg jdk Ghidra \"\" \"\" libghidra.host.LibGhidraGuiLauncher \"%LIBGHIDRA_GUI_CONFIG%\"\r\n";
  file.close();
  auto inherited = GetEnvironmentStringsW();
  if (!inherited) throw std::runtime_error("Cannot read GUI launch environment");
  std::unique_ptr<wchar_t, decltype(&FreeEnvironmentStringsW)> environment_owner(inherited, &FreeEnvironmentStringsW);
  std::vector<std::wstring> entries;
  for (auto current = inherited; *current;) {
    std::wstring entry = current;
    current += entry.size() + 1;
    auto split = entry.find(L'=');
    auto key = entry.substr(0, split);
    if (CompareStringOrdinal(key.c_str(), -1, L"LIBGHIDRA_GUI_SCRIPT", -1, TRUE) == CSTR_EQUAL ||
        CompareStringOrdinal(key.c_str(), -1, L"LIBGHIDRA_GUI_CONFIG", -1, TRUE) == CSTR_EQUAL) continue;
    entries.push_back(std::move(entry));
  }
  entries.push_back(L"LIBGHIDRA_GUI_SCRIPT=" + script.native());
  entries.push_back(L"LIBGHIDRA_GUI_CONFIG=" + config.native());
  std::sort(entries.begin(), entries.end(), [](const auto& left, const auto& right) {
    return CompareStringOrdinal(left.c_str(), -1, right.c_str(), -1, TRUE) == CSTR_LESS_THAN;
  });
  std::vector<wchar_t> environment;
  for (const auto& entry : entries) {
    environment.insert(environment.end(), entry.begin(), entry.end());
    environment.push_back(L'\0');
  }
  environment.push_back(L'\0');
  SECURITY_ATTRIBUTES sa{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
  HANDLE output = CreateFileW(log.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
  HANDLE input = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
  if (output == INVALID_HANDLE_VALUE || input == INVALID_HANDLE_VALUE) {
    if (output != INVALID_HANDLE_VALUE) CloseHandle(output);
    if (input != INVALID_HANDLE_VALUE) CloseHandle(input);
    throw std::runtime_error("Cannot redirect GUI launch output");
  }
  wchar_t system[MAX_PATH];
  GetSystemDirectoryW(system, MAX_PATH);
  std::wstring cmd = std::wstring(system) + L"\\cmd.exe";
  std::wstring command = L"\"" + cmd + L"\" /d /s /c launch.cmd";
  STARTUPINFOEXW si{};
  si.StartupInfo.cb = sizeof(si);
  si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
  si.StartupInfo.hStdInput = input;
  si.StartupInfo.hStdOutput = si.StartupInfo.hStdError = output;
  SIZE_T attribute_size = 0;
  InitializeProcThreadAttributeList(nullptr, 1, 0, &attribute_size);
  std::vector<unsigned char> attributes(attribute_size);
  si.lpAttributeList = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attributes.data());
  HANDLE handles[] = {input, output};
  if (!InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &attribute_size)) {
    CloseHandle(output); CloseHandle(input);
    throw std::runtime_error("Cannot initialize GUI launch handle list");
  }
  if (!UpdateProcThreadAttribute(si.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
      handles, sizeof(handles), nullptr, nullptr)) {
    DeleteProcThreadAttributeList(si.lpAttributeList);
    CloseHandle(output); CloseHandle(input);
    throw std::runtime_error("Cannot restrict GUI launch handles");
  }
  PROCESS_INFORMATION pi{};
  // Break away from any enclosing kill-on-close job. Failure is reported rather
  // than silently creating a GUI whose lifetime depends on the caller.
  // A fixed command in a Unicode working directory avoids cmd expansion of the
  // private wrapper's path. The wrapper quotes and escapes its batch arguments.
  BOOL ok = CreateProcessW(cmd.c_str(), command.data(), nullptr, nullptr, TRUE,
      CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP | CREATE_BREAKAWAY_FROM_JOB | EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT,
      environment.data(), config.parent_path().c_str(), &si.StartupInfo, &pi);
  DWORD error = ok ? ERROR_SUCCESS : GetLastError();
  DeleteProcThreadAttributeList(si.lpAttributeList);
  CloseHandle(output); CloseHandle(input);
  if (!ok) throw std::runtime_error("Cannot launch independent Ghidra GUI (Windows error " + std::to_string(error) + ")");
  CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
#else
  std::vector<std::string> args{utf8(script), "fg", "jdk", "Ghidra", "", "", "libghidra.host.LibGhidraGuiLauncher", utf8(config)};
  std::vector<char*> argv;
  for (auto& arg : args) argv.push_back(arg.data());
  argv.push_back(nullptr);
  int output = open(log.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
  int input = open("/dev/null", O_RDONLY | O_CLOEXEC);
  if (output < 0 || input < 0) {
    if (output >= 0) close(output);
    if (input >= 0) close(input);
    throw std::runtime_error("Cannot redirect GUI launch output");
  }
  long limit = sysconf(_SC_OPEN_MAX);
  if (limit < 0 || limit > (1 << 20)) limit = 1 << 20;
  pid_t child = fork();
  if (child == 0) {
    if (setsid() < 0) _exit(126);
    pid_t detached = fork();
    if (detached < 0) _exit(126);
    if (detached > 0) _exit(0);
    if (dup2(input, 0) < 0 || dup2(output, 1) < 0 || dup2(output, 2) < 0) _exit(126);
    for (int fd = 3; fd < limit; ++fd) close(fd);
    execv(argv[0], argv.data());
    _exit(127);
  }
  close(output); close(input);
  if (child < 0) throw std::runtime_error("Cannot fork Ghidra GUI launcher");
  int status = 0;
  pid_t waited;
  do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
  if (waited < 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0)
    throw std::runtime_error("Cannot detach Ghidra GUI launcher");
#endif
}

bool has_launcher(const fs::path& dist) {
  auto jar = dist / "Ghidra/Extensions/LibGhidraHost/lib/LibGhidraHost.jar";
  std::ifstream file(jar, std::ios::binary);
  std::string bytes{std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
  return bytes.find("libghidra/host/LibGhidraGuiLauncher.class") != std::string::npos;
}
}  // namespace

struct GuiClient::Impl {
  std::unique_ptr<IClient> client;
  std::string url, log;
};
GuiClient::GuiClient(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
GuiClient::GuiClient(GuiClient&&) noexcept = default;
GuiClient& GuiClient::operator=(GuiClient&&) noexcept = default;
GuiClient::~GuiClient() = default;
IClient* GuiClient::operator->() { return impl_->client.get(); }
const IClient* GuiClient::operator->() const { return impl_->client.get(); }
IClient& GuiClient::operator*() { return *impl_->client; }
const IClient& GuiClient::operator*() const { return *impl_->client; }
IClient& GuiClient::client() { return *impl_->client; }
const IClient& GuiClient::client() const { return *impl_->client; }
const std::string& GuiClient::base_url() const { return impl_->url; }
const std::string& GuiClient::log_path() const { return impl_->log; }

GuiClient LaunchGuiProject(GuiProjectOptions options) {
  fs::path directory;
  std::string phase = "configuration";
  try {
    directory = private_directory(unique_id());
    auto log = directory / "gui.log";
    if (options.ghidra_dir.empty()) {
#ifdef _WIN32
      if (auto env = _wgetenv(L"GHIDRA_INSTALL_DIR")) options.ghidra_dir = utf8(fs::path(env));
#else
      if (auto env = std::getenv("GHIDRA_INSTALL_DIR")) options.ghidra_dir = env;
#endif
    }
    if (options.ghidra_dir.empty() || options.project_dir.empty() || options.project_name.empty() || options.program_path.empty())
      throw std::runtime_error("Ghidra distribution, existing project directory/name, and one program are required");
    if (options.port < 0 || options.port > 65535 || options.bind.empty() ||
        options.startup_timeout.count() <= 0 || options.read_timeout.count() <= 0)
      throw std::runtime_error("Invalid bind, RPC port, or timeout");
    if (options.project_name.find_first_of("/\\") != std::string::npos || options.project_name == "." || options.project_name == "..")
      throw std::runtime_error("Project name must be a single project identifier");
    auto dist = fs::canonical(from_utf8(options.ghidra_dir));
    auto project = fs::canonical(from_utf8(options.project_dir)) / from_utf8(options.project_name + ".gpr");
    if (!fs::is_regular_file(project) || !fs::is_directory(project.parent_path() / from_utf8(options.project_name + ".rep")))
      throw std::runtime_error("Existing Ghidra project not found: " + utf8(project));
    if (options.program_path.front() != '/') options.program_path.insert(options.program_path.begin(), '/');
#ifdef _WIN32
    USEROBJECTFLAGS desktop_flags{};
    if (!GetUserObjectInformationW(GetProcessWindowStation(), UOI_FLAGS,
        &desktop_flags, sizeof(desktop_flags), nullptr) || !(desktop_flags.dwFlags & WSF_VISIBLE))
      throw std::runtime_error("No interactive Windows display is available");
    auto script = dist / "support/launch.bat";
#else
    auto script = dist / "support/launch.sh";
#ifndef __APPLE__
    if (!std::getenv("DISPLAY") || !*std::getenv("DISPLAY"))
      throw std::runtime_error("No GUI display is available (DISPLAY is unset)");
#endif
#endif
    if (!fs::is_regular_file(script)) throw std::runtime_error("Ghidra distribution launch script is missing");
#ifndef _WIN32
    if (access(script.c_str(), X_OK) != 0) throw std::runtime_error("Ghidra distribution launch script is not executable");
#endif
    if (!has_launcher(dist)) throw std::runtime_error("Install the current LibGhidraHost extension into this Ghidra distribution (GUI launcher missing)");
    const auto id = unique_id();
    const auto deadline = std::chrono::steady_clock::now() + options.startup_timeout;
    write_properties(directory / "config.properties", {
        {"launch_id", id}, {"project_file", utf8(project)}, {"program_path", options.program_path},
        {"bind", options.bind}, {"port", std::to_string(options.port)}, {"auth_token", options.auth_token},
        {"timeout_ms", std::to_string(std::chrono::duration_cast<std::chrono::milliseconds>(options.startup_timeout).count())}});
    phase = "GUI initialization / project open";
    launch(script, directory / "config.properties", log);
    std::string last_error;
    while (std::chrono::steady_clock::now() < deadline) {
      if (fs::exists(directory / "result.properties")) {
        auto result = read_properties(directory / "result.properties");
        if (result["launch_id"] != id) throw std::runtime_error("Startup record has the wrong launch identifier");
        if (result["state"] == "failed") {
          phase = result["phase"];
          throw std::runtime_error(result["message"]);
        }
        phase = "RPC verification";
        if (result["state"] != "ready" || result["program_path"] != options.program_path || result["program_id"].empty())
          throw std::runtime_error("Invalid GUI readiness record");
        // Never probe an arbitrary endpoint supplied by a corrupt/stale result.
        std::string host = options.bind;
        if (host == "0.0.0.0") host = "127.0.0.1";
        else if (host == "::") host = "::1";
        if (host.find(':') != std::string::npos && host.front() != '[') host = '[' + host + ']';
        std::string prefix = "http://" + host + ':';
        if (!result["url"].starts_with(prefix)) throw std::runtime_error("Readiness endpoint does not match requested bind");
        auto port_text = result["url"].substr(prefix.size());
        if (port_text.empty() || port_text.find_first_not_of("0123456789") != std::string::npos)
          throw std::runtime_error("Invalid readiness port");
        int port = std::stoi(port_text);
        if (port < 1 || port > 65535 || (options.port && options.port != port)) throw std::runtime_error("Readiness port does not match request");
        auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
        // Each of two sequential RPCs may connect, write, and read. Keep their
        // combined worst case within the startup deadline, with retries disabled.
        if (remaining.count() < 12) break;
        HttpClientOptions probe;
        probe.base_url = result["url"]; probe.auth_token = options.auth_token;
        auto budget = std::min(std::chrono::milliseconds(500), remaining / 6);
        probe.connect_timeout = probe.read_timeout = probe.write_timeout = budget;
        // Socket timeouts are per I/O operation; DNS or a trickling response
        // can outlast them. Own all probe state in the worker so even that case
        // cannot extend the factory's absolute startup deadline.
        std::packaged_task<bool()> verify([probe, path = options.program_path, expected = result["program_id"]] {
          auto client = CreateHttpClient(probe);
          auto health = client->GetStatus();
          auto revision = client->GetRevision();
          return health.ok() && health.value->ok && health.value->host_mode == "gui" && revision.ok() &&
              revision.value->program_path == path && std::to_string(revision.value->program_id) == expected;
        });
        auto verified = verify.get_future();
        std::thread worker(std::move(verify));
        if (verified.wait_until(deadline) != std::future_status::ready) {
          worker.detach();
          throw std::runtime_error("Startup timed out during RPC verification");
        }
        worker.join();
        if (verified.get() && std::chrono::steady_clock::now() < deadline) {
          auto impl = std::make_unique<GuiClient::Impl>();
          impl->url = probe.base_url; impl->log = utf8(log);
          probe.read_timeout = options.read_timeout;
          probe.connect_timeout = std::chrono::milliseconds(3000);
          probe.write_timeout = std::chrono::milliseconds(15000);
          impl->client = CreateHttpClient(probe);
          write_properties(directory / "ack", {{"launch_id", id}});
          // Configuration contains credentials; it is no longer needed by Java.
          std::error_code ignored;
          fs::remove(directory / "config.properties", ignored);
          return GuiClient(std::move(impl));
        }
        last_error = "GUI health or active program identity did not match readiness";
      }
      // Fatal JVM/display errors can precede the extension entry point.
      std::ifstream output(log, std::ios::binary);
      std::string diagnostic{std::istreambuf_iterator<char>(output), std::istreambuf_iterator<char>()};
      for (const char* fatal : {"Can't connect to X11", "Unable to open DISPLAY", "ClassNotFoundException: libghidra.host.LibGhidraGuiLauncher",
          "ERROR: Failed to find a supported JDK.", "ERROR: Unable to prompt user for JDK path",
          "ERROR: The 'java' command"}) {
        if (diagnostic.find(fatal) != std::string::npos)
          throw std::runtime_error(std::string("Ghidra startup failed: ") + fatal);
      }
      std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    throw std::runtime_error("Startup timed out" + (last_error.empty() ? std::string{} : ": " + last_error));
  }
  catch (const std::exception& error) {
    if (!directory.empty()) {
      // A late Swing task must never start an orphan RPC host after failure.
      try { write_properties(directory / "cancel", {{"cancelled", "true"}}); } catch (...) {}
    }
    throw std::runtime_error("GUI launch failed during " + phase + ": " + error.what() +
        "; log: " + (directory.empty() ? "unavailable" : utf8(directory / "gui.log")));
  }
}
}  // namespace libghidra::client
