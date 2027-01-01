// OSURP native CoreCLR profiler.
// It changes System.StartupHookProvider.IsSupported in memory before the
// getter can be JIT-compiled. It also records loaded assembly versions and applies
// the IL changes listed in OSURP_IL_PLAN as modules load. No application files or runtimeconfig files are changed.

#define COM_NO_WINDOWS_H
#define NOMINMAX
#include "profiler_defines.h"
#include "cor.h"
#include "corprof.h"

#include <algorithm>
#include <atomic>
#include <codecvt>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <locale>
#include <cstring>
#include <mutex>
#include <new>
#include <string>
#include <unistd.h>
#include <vector>

namespace
{
constexpr GUID CLSID_OSURP_PROFILER = {
    0xa8d4a26e, 0x4f03, 0x4a98, {0xb1, 0xa7, 0x6b, 0x63, 0xd2, 0x98, 0xec, 0x41}
};

std::mutex g_logMutex;

std::string ProcessPath(const char* suffix)
{
    return "/tmp/osurp-profiler-" + std::to_string(static_cast<long long>(getpid())) + suffix;
}

void Log(const char* format, ...)
{
    char message[2048]{};
    va_list args;
    va_start(args, format);
    std::vsnprintf(message, sizeof(message), format, args);
    va_end(args);

    std::lock_guard<std::mutex> lock(g_logMutex);
    FILE* file = std::fopen(ProcessPath(".log").c_str(), "a");
    if (file != nullptr)
    {
        std::fprintf(file, "%s\n", message);
        std::fclose(file);
    }
}

void WriteReadyMarker()
{
    FILE* file = std::fopen(ProcessPath(".ready").c_str(), "w");
    if (file != nullptr)
    {
        std::fprintf(file, "patched System.StartupHookProvider.IsSupported\n");
        std::fclose(file);
    }
}

bool IsCoreLibraryModule(const WCHAR* modulePath)
{
    if (modulePath == nullptr)
        return false;

    const std::u16string path(modulePath);
    return path.find(u"System.Private.CoreLib.dll") != std::u16string::npos;
}

// ------------------------------- IL patches -------------------------------
struct Variant
{
    std::vector<std::string> versions;
    std::vector<std::string> mvids;
};

struct IlOperation
{
    std::string id;
    bool replace = false;
    size_t matches = 1;
    std::vector<BYTE> pattern, mask, data;
    std::string valueKind; // void, int, or float
    int64_t integer = 0;
    double number = 0;
    std::vector<Variant> variants;
};

struct IlMethod
{
    std::string key, assembly, type, method;
    int parameterCount = -1;
    std::vector<Variant> variants;
    bool explicitVariant = false;
    std::vector<IlOperation> operations;
};

struct IlPlan
{
    bool dryRun = false;
    std::vector<IlMethod> methods;
};

struct MethodInfo
{
    mdMethodDef token = 0;
    BYTE returnType = 0;
};

template <typename T>
struct ComPtr
{
    T* value = nullptr;
    ComPtr() = default;
    ComPtr(const ComPtr&) = delete;
    ComPtr& operator=(const ComPtr&) = delete;
    ~ComPtr() { if (value != nullptr) value->Release(); }
};

void AppendLine(const char* suffix, const std::string& line)
{
    std::lock_guard<std::mutex> lock(g_logMutex);
    std::ofstream file(ProcessPath(suffix), std::ios::app);
    if (!line.empty())
        file << line << '\n';
}

void Check(HRESULT hr, const char* message)
{
    if (SUCCEEDED(hr))
        return;
    char code[16]{};
    std::snprintf(code, sizeof(code), "0x%08x", static_cast<unsigned int>(hr));
    throw std::runtime_error(std::string(message) + " (" + code + ")");
}

using Utf8 = std::wstring_convert<std::codecvt_utf8_utf16<char16_t>, char16_t>;

std::string Narrow(const std::u16string& text)
{
    return Utf8("?").to_bytes(text);
}

std::string FormatGuid(const GUID& guid)
{
    char text[40]{};
    std::snprintf(text, sizeof(text), "%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
        static_cast<unsigned int>(guid.Data1), guid.Data2, guid.Data3, guid.Data4[0], guid.Data4[1],
        guid.Data4[2], guid.Data4[3], guid.Data4[4], guid.Data4[5], guid.Data4[6], guid.Data4[7]);
    return text;
}

std::vector<std::string> Split(const std::string& text, char separator)
{
    std::vector<std::string> parts;
    size_t start = 0;
    for (;;)
    {
        const size_t end = text.find(separator, start);
        parts.push_back(text.substr(start, end - start));
        if (end == std::string::npos)
            return parts;
        start = end + 1;
    }
}

std::vector<BYTE> ParseHex(const std::string& text)
{
    std::vector<BYTE> bytes;
    for (size_t i = 0; i + 1 < text.size(); i += 2)
        bytes.push_back(static_cast<BYTE>(std::stoul(text.substr(i, 2), nullptr, 16)));
    return bytes;
}

// The plan is generated and validated by managed.render_il_plan(). Lines:
//   D                                               dry run
//   M key assembly type method parameter-count explicit-variant
//   O id return (void|int|float) integer f64-bits   operation on the last method
//   O id replace matches pattern mask data
//   V versions mvids                                condition on the last M or O
IlPlan LoadPlan(const char* path)
{
    IlPlan plan;
    if (path == nullptr || *path == '\0')
        return plan;
    std::ifstream file(path);
    if (!file)
    {
        Log("ERROR: could not open IL plan %s", path);
        return plan;
    }
    try
    {
        std::string line;
        while (std::getline(file, line))
        {
            const std::vector<std::string> f = Split(line, '\t');
            if (f[0] == "D")
                plan.dryRun = true;
            else if (f[0] == "M")
            {
                IlMethod method;
                method.key = f.at(1);
                method.assembly = f.at(2);
                method.type = f.at(3);
                method.method = f.at(4);
                method.parameterCount = std::stoi(f.at(5));
                method.explicitVariant = f.at(6) == "1";
                plan.methods.push_back(method);
            }
            else if (f[0] == "O")
            {
                IlOperation operation;
                operation.id = f.at(1);
                operation.replace = f.at(2) == "replace";
                if (operation.replace)
                {
                    operation.matches = std::stoul(f.at(3));
                    operation.pattern = ParseHex(f.at(4));
                    operation.mask = ParseHex(f.at(5));
                    operation.data = ParseHex(f.at(6));
                }
                else
                {
                    operation.valueKind = f.at(3);
                    operation.integer = std::stoll(f.at(4));
                    const uint64_t bits = std::stoull(f.at(5), nullptr, 16);
                    std::memcpy(&operation.number, &bits, sizeof(bits));
                }
                plan.methods.at(plan.methods.size() - 1).operations.push_back(operation);
            }
            else if (f[0] == "V")
            {
                Variant variant;
                if (!f.at(1).empty()) variant.versions = Split(f[1], ',');
                if (!f.at(2).empty()) variant.mvids = Split(f[2], ',');
                IlMethod& method = plan.methods.at(plan.methods.size() - 1);
                (method.operations.empty() ? method.variants : method.operations.back().variants).push_back(variant);
            }
        }
    }
    catch (const std::exception& error)
    {
        Log("ERROR: malformed IL plan: %s", error.what());
        return IlPlan{};
    }
    Log("loaded IL plan with %zu method(s)", plan.methods.size());
    return plan;
}

bool GlobMatches(const char* pattern, const char* text)
{
    if (*pattern == '\0')
        return *text == '\0';
    if (*pattern == '*')
        return GlobMatches(pattern + 1, text) || (*text != '\0' && GlobMatches(pattern, text + 1));
    return *pattern == *text && GlobMatches(pattern + 1, text + 1);
}

bool VariantsMatch(const std::vector<Variant>& variants, const std::string& version, const std::string& mvid)
{
    return variants.empty() || std::any_of(variants.begin(), variants.end(), [&](const Variant& variant) {
        return (variant.versions.empty() ||
                std::any_of(variant.versions.begin(), variant.versions.end(), [&](const std::string& pattern) {
                    return GlobMatches(pattern.c_str(), version.c_str());
                })) &&
               (variant.mvids.empty() ||
                std::find(variant.mvids.begin(), variant.mvids.end(), mvid) != variant.mvids.end());
    });
}

// Find the single non-abstract method with this name. Nested types are written
// Outer+Inner.
MethodInfo FindMethod(IMetaDataImport* metadata, const IlMethod& target)
{
    mdTypeDef type = mdTokenNil;
    for (const std::string& part : Split(target.type, '+'))
    {
        const std::u16string wide = Utf8().from_bytes(part);
        mdTypeDef inner = 0;
        Check(metadata->FindTypeDefByName(wide.c_str(), type, &inner), "type not found");
        type = inner;
    }

    MethodInfo result;
    int found = 0;
    HCORENUM enumerator = nullptr;
    mdMethodDef token = 0;
    ULONG fetched = 0;
    while (metadata->EnumMethods(&enumerator, type, &token, 1, &fetched) == S_OK && fetched == 1)
    {
        WCHAR name[1024]{};
        ULONG nameLength = 0, signatureSize = 0, rva = 0;
        DWORD attributes = 0, implementationFlags = 0;
        mdTypeDef declaringType = 0;
        PCCOR_SIGNATURE signature = nullptr;
        if (FAILED(metadata->GetMethodProps(
                token, &declaringType, name, static_cast<ULONG>(std::size(name)), &nameLength, &attributes,
                &signature, &signatureSize, &rva, &implementationFlags)) ||
            rva == 0 || signatureSize < 3 || Narrow(name) != target.method)
            continue;
        const BYTE convention = *signature++;
        if ((convention & IMAGE_CEE_CS_CALLCONV_GENERIC) != 0)
            CorSigUncompressData(signature);
        const int parameters = static_cast<int>(CorSigUncompressData(signature));
        if (target.parameterCount >= 0 && parameters != target.parameterCount)
            continue;
        ++found;
        result.token = token;
        result.returnType = *signature;
    }
    if (enumerator != nullptr)
        metadata->CloseEnum(enumerator);
    if (found != 1)
        throw std::runtime_error(
            "expected one method with IL, found " + std::to_string(found) +
            (found > 1 ? "; set parameter_count" : ""));
    return result;
}

std::pair<size_t, size_t> IlCodeRange(const std::vector<BYTE>& body)
{
    size_t start = 0, length = 0;
    if (!body.empty() && (body[0] & 3) == 2)
    {
        start = 1;
        length = body[0] >> 2;
    }
    else if (body.size() >= 12 && (body[0] & 3) == 3)
    {
        uint32_t codeSize = 0;
        std::memcpy(&codeSize, &body[4], sizeof(codeSize));
        start = static_cast<size_t>(body[1] >> 4) * 4;
        length = codeSize;
    }
    if (length == 0 || start + length > body.size())
        throw std::runtime_error("malformed IL method body");
    return {start, length};
}

// Length of the instruction at the start of `code` (ECMA-335, partition III).
size_t IlInstructionLength(const BYTE* code, size_t available)
{
    size_t length = 1;
    const BYTE op = code[0];
    if (op == 0xfe)
    {
        const BYTE second = available > 1 ? code[1] : 0xff;
        if (second == 0x06 || second == 0x07 || second == 0x15 || second == 0x16 || second == 0x1c)
            length = 6; // ldftn, ldvirtftn, initobj, constrained., sizeof
        else if (second >= 0x09 && second <= 0x0e)
            length = 4; // wide ldarg/starg/ldloc/stloc
        else if (second == 0x12 || second == 0x19)
            length = 3; // unaligned., no.
        else
            length = 2;
    }
    else if (op == 0x45)
    {
        uint32_t count = 0;
        if (available >= 5)
            std::memcpy(&count, code + 1, sizeof(count));
        length = 5 + static_cast<size_t>(count) * 4;
    }
    else if (op == 0x21 || op == 0x23)
        length = 9; // ldc.i8, ldc.r8
    else if ((op >= 0x0e && op <= 0x13) || op == 0x1f || (op >= 0x2b && op <= 0x37) || op == 0xde)
        length = 2; // short variable, ldc.i4.s, short branch, leave.s
    else if (op == 0x20 || op == 0x22 || (op >= 0x27 && op <= 0x29) || (op >= 0x38 && op <= 0x44) ||
             (op >= 0x6f && op <= 0x75) || op == 0x79 || (op >= 0x7b && op <= 0x81) ||
             op == 0x8c || op == 0x8d || op == 0x8f || (op >= 0xa3 && op <= 0xa5) ||
             op == 0xc2 || op == 0xc6 || op == 0xd0 || op == 0xdd)
        length = 5; // int32, float32, branch target, or metadata token
    if (length > available)
        throw std::runtime_error("could not decode the method's IL");
    return length;
}

void ReplaceIl(std::vector<BYTE>& body, const IlOperation& operation)
{
    const auto [start, length] = IlCodeRange(body);
    std::vector<bool> boundary(length + 1);
    for (size_t offset = 0; offset < length; offset += IlInstructionLength(&body[start + offset], length - offset))
        boundary[offset] = true;
    boundary[length] = true;

    std::vector<size_t> hits;
    const size_t size = operation.pattern.size();
    for (size_t offset = 0; offset + size <= length; ++offset)
    {
        bool equal = boundary[offset] && boundary[offset + size];
        for (size_t i = 0; equal && i < size; ++i)
            equal = (body[start + offset + i] & operation.mask[i]) == (operation.pattern[i] & operation.mask[i]);
        if (equal)
            hits.push_back(offset);
    }
    if (hits.size() != operation.matches)
        throw std::runtime_error(
            "operation " + operation.id + ": expected " + std::to_string(operation.matches) +
            " IL match(es), found " + std::to_string(hits.size()));
    for (size_t i = 1; i < hits.size(); ++i)
        if (hits[i] < hits[i - 1] + size)
            throw std::runtime_error("operation " + operation.id + ": IL matches overlap");
    for (const size_t hit : hits)
        std::copy(operation.data.begin(), operation.data.end(), body.begin() + static_cast<long>(start + hit));
}

std::vector<BYTE> BuildReturnBody(BYTE returnType, const IlOperation& operation)
{
    std::vector<BYTE> code;
    const auto append = [&code](const auto& value) {
        const auto* bytes = reinterpret_cast<const BYTE*>(&value);
        code.insert(code.end(), bytes, bytes + sizeof(value));
    };
    const auto requireInteger = [&](int64_t low, int64_t high) {
        if (operation.valueKind != "int" || operation.integer < low || operation.integer > high)
            throw std::runtime_error("operation " + operation.id + ": value does not fit the method's return type");
        return operation.integer;
    };
    if ((returnType == ELEMENT_TYPE_VOID) != (operation.valueKind == "void"))
        throw std::runtime_error(
            "operation " + operation.id + (returnType == ELEMENT_TYPE_VOID
                ? ": the method returns void, so value must be omitted" : ": the method returns a value"));
    switch (returnType)
    {
    case ELEMENT_TYPE_VOID: break;
    case ELEMENT_TYPE_BOOLEAN: code.push_back(0x20); append(static_cast<int32_t>(requireInteger(0, 1))); break;
    case ELEMENT_TYPE_I1: code.push_back(0x20); append(static_cast<int32_t>(requireInteger(INT8_MIN, INT8_MAX))); break;
    case ELEMENT_TYPE_U1: code.push_back(0x20); append(static_cast<int32_t>(requireInteger(0, UINT8_MAX))); break;
    case ELEMENT_TYPE_I2: code.push_back(0x20); append(static_cast<int32_t>(requireInteger(INT16_MIN, INT16_MAX))); break;
    case ELEMENT_TYPE_CHAR:
    case ELEMENT_TYPE_U2: code.push_back(0x20); append(static_cast<int32_t>(requireInteger(0, UINT16_MAX))); break;
    case ELEMENT_TYPE_I4: code.push_back(0x20); append(static_cast<int32_t>(requireInteger(INT32_MIN, INT32_MAX))); break;
    case ELEMENT_TYPE_U4: code.push_back(0x20); append(static_cast<uint32_t>(requireInteger(0, UINT32_MAX))); break;
    case ELEMENT_TYPE_I8: code.push_back(0x21); append(requireInteger(INT64_MIN, INT64_MAX)); break;
    case ELEMENT_TYPE_U8: code.push_back(0x21); append(requireInteger(0, INT64_MAX)); break;
    case ELEMENT_TYPE_R4: code.push_back(0x22); append(static_cast<float>(operation.number)); break;
    case ELEMENT_TYPE_R8: code.push_back(0x23); append(operation.number); break;
    default:
        throw std::runtime_error(
            "operation " + operation.id + ": il-return supports void, bool, char, integer, and floating-point methods");
    }
    code.push_back(0x2a); // ret
    code.insert(code.begin(), static_cast<BYTE>(code.size() << 2 | 2)); // tiny header
    return code;
}


class OsurpProfiler final : public ICorProfilerCallback10
{
public:
    OsurpProfiler() = default;

    virtual ~OsurpProfiler()
    {
        if (info_ != nullptr)
        {
            info_->Release();
            info_ = nullptr;
        }
    }

    HRESULT STDMETHODCALLTYPE Initialize(IUnknown* profilerInfoUnknown) override
    {
        // PID values are reusable. Remove markers from any previous process
        // incarnation before the launcher begins watching for profiler readiness.
        const std::string logPath = ProcessPath(".log");
        const std::string readyPath = ProcessPath(".ready");
        (void)unlink(logPath.c_str());
        (void)unlink(readyPath.c_str());
        (void)unlink(ProcessPath(".assemblies").c_str());
        (void)unlink(ProcessPath(".il").c_str());

        if (profilerInfoUnknown == nullptr)
            return E_POINTER;

        HRESULT hr = profilerInfoUnknown->QueryInterface(
            __uuidof(ICorProfilerInfo),
            reinterpret_cast<void**>(&info_));
        if (FAILED(hr))
        {
            Log("ERROR: QueryInterface(ICorProfilerInfo) failed: 0x%08x",
                static_cast<unsigned int>(hr));
            return hr;
        }

        ilPlan_ = LoadPlan(std::getenv("OSURP_IL_PLAN"));
        // An existing, possibly empty, status file tells the patcher that any
        // target missing from it was not part of this launch.
        AppendLine(".il", "");
        for (const IlMethod& method : ilPlan_.methods)
            AppendLine(".il", "pending\t" + method.key + "\t");

        // Disable ReadyToRun/NGen images so the target getter is not satisfied
        // from precompiled native code before its IL can be replaced.
        hr = info_->SetEventMask(
            COR_PRF_MONITOR_MODULE_LOADS |
            COR_PRF_DISABLE_ALL_NGEN_IMAGES);
        if (FAILED(hr))
        {
            Log("ERROR: SetEventMask failed: 0x%08x", static_cast<unsigned int>(hr));
            return hr;
        }

        Log("profiler initialized; waiting for System.Private.CoreLib.dll");
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE Shutdown() override
    {
        Log("profiler shutdown");
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE ModuleLoadFinished(ModuleID moduleId, HRESULT status) override
    {
        if (FAILED(status))
            return S_OK;

        if (!patched_.load(std::memory_order_acquire))
            TryPatchStartupHookSwitch(moduleId);
        ProcessModule(moduleId);
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE AppDomainCreationStarted(AppDomainID appDomainId) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE AppDomainCreationFinished(AppDomainID appDomainId, HRESULT hrStatus) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE AppDomainShutdownStarted(AppDomainID appDomainId) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE AppDomainShutdownFinished(AppDomainID appDomainId, HRESULT hrStatus) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE AssemblyLoadStarted(AssemblyID assemblyId) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE AssemblyLoadFinished(AssemblyID assemblyId, HRESULT hrStatus) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE AssemblyUnloadStarted(AssemblyID assemblyId) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE AssemblyUnloadFinished(AssemblyID assemblyId, HRESULT hrStatus) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE ModuleLoadStarted(ModuleID moduleId) override { return S_OK; }

    HRESULT STDMETHODCALLTYPE ModuleUnloadStarted(ModuleID moduleId) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE ModuleUnloadFinished(ModuleID moduleId, HRESULT hrStatus) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE ModuleAttachedToAssembly(ModuleID moduleId, AssemblyID AssemblyId) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE ClassLoadStarted(ClassID classId) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE ClassLoadFinished(ClassID classId, HRESULT hrStatus) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE ClassUnloadStarted(ClassID classId) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE ClassUnloadFinished(ClassID classId, HRESULT hrStatus) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE FunctionUnloadStarted(FunctionID functionId) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE JITCompilationStarted(FunctionID functionId, BOOL fIsSafeToBlock) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE JITCompilationFinished(FunctionID functionId, HRESULT hrStatus, BOOL fIsSafeToBlock) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE JITCachedFunctionSearchStarted(FunctionID functionId, BOOL* pbUseCachedFunction) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE JITCachedFunctionSearchFinished(FunctionID functionId, COR_PRF_JIT_CACHE result) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE JITFunctionPitched(FunctionID functionId) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE JITInlining(FunctionID callerId, FunctionID calleeId, BOOL* pfShouldInline) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE ThreadCreated(ThreadID threadId) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE ThreadDestroyed(ThreadID threadId) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE ThreadAssignedToOSThread(ThreadID managedThreadId, DWORD osThreadId) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE RemotingClientInvocationStarted() override { return S_OK; }
    HRESULT STDMETHODCALLTYPE RemotingClientSendingMessage(GUID* pCookie, BOOL fIsAsync) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE RemotingClientReceivingReply(GUID* pCookie, BOOL fIsAsync) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE RemotingClientInvocationFinished() override { return S_OK; }
    HRESULT STDMETHODCALLTYPE RemotingServerReceivingMessage(GUID* pCookie, BOOL fIsAsync) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE RemotingServerInvocationStarted() override { return S_OK; }
    HRESULT STDMETHODCALLTYPE RemotingServerInvocationReturned() override { return S_OK; }
    HRESULT STDMETHODCALLTYPE RemotingServerSendingReply(GUID* pCookie, BOOL fIsAsync) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE UnmanagedToManagedTransition(FunctionID functionId, COR_PRF_TRANSITION_REASON reason) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE ManagedToUnmanagedTransition(FunctionID functionId, COR_PRF_TRANSITION_REASON reason) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE RuntimeSuspendStarted(COR_PRF_SUSPEND_REASON suspendReason) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE RuntimeSuspendFinished() override { return S_OK; }
    HRESULT STDMETHODCALLTYPE RuntimeSuspendAborted() override { return S_OK; }
    HRESULT STDMETHODCALLTYPE RuntimeResumeStarted() override { return S_OK; }
    HRESULT STDMETHODCALLTYPE RuntimeResumeFinished() override { return S_OK; }
    HRESULT STDMETHODCALLTYPE RuntimeThreadSuspended(ThreadID threadId) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE RuntimeThreadResumed(ThreadID threadId) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE MovedReferences(ULONG cMovedObjectIDRanges, ObjectID oldObjectIDRangeStart[], ObjectID newObjectIDRangeStart[], ULONG cObjectIDRangeLength[]) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE ObjectAllocated(ObjectID objectId, ClassID classId) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE ObjectsAllocatedByClass(ULONG cClassCount, ClassID classIds[], ULONG cObjects[]) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE ObjectReferences(ObjectID objectId, ClassID classId, ULONG cObjectRefs, ObjectID objectRefIds[]) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE RootReferences(ULONG cRootRefs, ObjectID rootRefIds[]) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE ExceptionThrown(ObjectID thrownObjectId) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE ExceptionSearchFunctionEnter(FunctionID functionId) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE ExceptionSearchFunctionLeave() override { return S_OK; }
    HRESULT STDMETHODCALLTYPE ExceptionSearchFilterEnter(FunctionID functionId) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE ExceptionSearchFilterLeave() override { return S_OK; }
    HRESULT STDMETHODCALLTYPE ExceptionSearchCatcherFound(FunctionID functionId) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE ExceptionOSHandlerEnter(UINT_PTR __unused) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE ExceptionOSHandlerLeave(UINT_PTR __unused) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE ExceptionUnwindFunctionEnter(FunctionID functionId) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE ExceptionUnwindFunctionLeave() override { return S_OK; }
    HRESULT STDMETHODCALLTYPE ExceptionUnwindFinallyEnter(FunctionID functionId) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE ExceptionUnwindFinallyLeave() override { return S_OK; }
    HRESULT STDMETHODCALLTYPE ExceptionCatcherEnter(FunctionID functionId, ObjectID objectId) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE ExceptionCatcherLeave() override { return S_OK; }
    HRESULT STDMETHODCALLTYPE COMClassicVTableCreated(ClassID wrappedClassId, REFGUID implementedIID, void* pVTable, ULONG cSlots) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE COMClassicVTableDestroyed(ClassID wrappedClassId, REFGUID implementedIID, void* pVTable) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE ExceptionCLRCatcherFound() override { return S_OK; }
    HRESULT STDMETHODCALLTYPE ExceptionCLRCatcherExecute() override { return S_OK; }
    HRESULT STDMETHODCALLTYPE ThreadNameChanged(ThreadID threadId, ULONG cchName, WCHAR name[]) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE GarbageCollectionStarted(int cGenerations, BOOL generationCollected[], COR_PRF_GC_REASON reason) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE SurvivingReferences(ULONG cSurvivingObjectIDRanges, ObjectID objectIDRangeStart[], ULONG cObjectIDRangeLength[]) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE GarbageCollectionFinished() override { return S_OK; }
    HRESULT STDMETHODCALLTYPE FinalizeableObjectQueued(DWORD finalizerFlags, ObjectID objectID) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE RootReferences2(ULONG cRootRefs, ObjectID rootRefIds[], COR_PRF_GC_ROOT_KIND rootKinds[], COR_PRF_GC_ROOT_FLAGS rootFlags[], UINT_PTR rootIds[]) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE HandleCreated(GCHandleID handleId, ObjectID initialObjectId) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE HandleDestroyed(GCHandleID handleId) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE InitializeForAttach(IUnknown* pEventPipeProfilerInfoUnk, void* pvClientData, UINT cbClientData) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE ProfilerAttachComplete() override { return S_OK; }
    HRESULT STDMETHODCALLTYPE ProfilerDetachSucceeded() override { return S_OK; }
    HRESULT STDMETHODCALLTYPE ReJITCompilationStarted(FunctionID functionId, ReJITID rejitId, BOOL fIsSafeToBlock) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE GetReJITParameters(ModuleID moduleId, mdMethodDef methodId, ICorProfilerFunctionControl* pFunctionControl) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE ReJITCompilationFinished(FunctionID functionId, ReJITID rejitId, HRESULT hrStatus, BOOL fIsSafeToBlock) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE ReJITError(ModuleID moduleId, mdMethodDef methodId, FunctionID functionId, HRESULT hrStatus) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE MovedReferences2(ULONG cMovedObjectIDRanges, ObjectID oldObjectIDRangeStart[], ObjectID newObjectIDRangeStart[], SIZE_T cObjectIDRangeLength[]) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE SurvivingReferences2(ULONG cSurvivingObjectIDRanges, ObjectID objectIDRangeStart[], SIZE_T cObjectIDRangeLength[]) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE ConditionalWeakTableElementReferences(ULONG cRootRefs, ObjectID keyRefIds[], ObjectID valueRefIds[], GCHandleID rootIds[]) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE GetAssemblyReferences(const WCHAR* wszAssemblyPath, ICorProfilerAssemblyReferenceProvider* pAsmRefProvider) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE ModuleInMemorySymbolsUpdated(ModuleID moduleId) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE DynamicMethodJITCompilationStarted(FunctionID functionId, BOOL fIsSafeToBlock, LPCBYTE ilHeader, ULONG cbILHeader) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE DynamicMethodJITCompilationFinished(FunctionID functionId, HRESULT hrStatus, BOOL fIsSafeToBlock) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE DynamicMethodUnloaded(FunctionID functionId) override { return S_OK; }

    HRESULT STDMETHODCALLTYPE EventPipeEventDelivered(
        EVENTPIPE_PROVIDER provider,
        DWORD eventId,
        DWORD eventVersion,
        ULONG cbMetadataBlob,
        LPCBYTE metadataBlob,
        ULONG cbEventData,
        LPCBYTE eventData,
        LPCGUID pActivityId,
        LPCGUID pRelatedActivityId,
        ThreadID eventThread,
        ULONG numStackFrames,
        UINT_PTR stackFrames[]) override
    {
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE EventPipeProviderCreated(EVENTPIPE_PROVIDER provider) override
    {
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppvObject) override
    {
        if (ppvObject == nullptr)
            return E_POINTER;

        *ppvObject = nullptr;
        if (riid == IID_IUnknown ||
            riid == __uuidof(ICorProfilerCallback10) ||
            riid == __uuidof(ICorProfilerCallback9) ||
            riid == __uuidof(ICorProfilerCallback8) ||
            riid == __uuidof(ICorProfilerCallback7) ||
            riid == __uuidof(ICorProfilerCallback6) ||
            riid == __uuidof(ICorProfilerCallback5) ||
            riid == __uuidof(ICorProfilerCallback4) ||
            riid == __uuidof(ICorProfilerCallback3) ||
            riid == __uuidof(ICorProfilerCallback2) ||
            riid == __uuidof(ICorProfilerCallback))
        {
            *ppvObject = static_cast<ICorProfilerCallback10*>(this);
            AddRef();
            return S_OK;
        }

        return E_NOINTERFACE;
    }

    ULONG STDMETHODCALLTYPE AddRef() override
    {
        return refCount_.fetch_add(1, std::memory_order_relaxed) + 1;
    }

    ULONG STDMETHODCALLTYPE Release() override
    {
        const ULONG count = refCount_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (count == 0)
            delete this;
        return count;
    }

private:
    // Record the assembly identity, then apply IL patches declared for it. The
    // module's methods cannot have been compiled yet.
    void ProcessModule(ModuleID moduleId)
    {
        ComPtr<IMetaDataAssemblyImport> assemblyImport;
        ComPtr<IMetaDataImport> metadata;
        mdAssembly assembly = 0;
        WCHAR name[1024]{};
        ULONG nameLength = 0;
        DWORD flags = 0;
        ASSEMBLYMETADATA properties{};
        GUID mvid{};
        if (FAILED(info_->GetModuleMetaData(moduleId, ofRead, IID_IMetaDataAssemblyImport,
                                            reinterpret_cast<IUnknown**>(&assemblyImport.value))) ||
            assemblyImport.value == nullptr ||
            FAILED(info_->GetModuleMetaData(moduleId, ofRead, IID_IMetaDataImport,
                                            reinterpret_cast<IUnknown**>(&metadata.value))) ||
            metadata.value == nullptr ||
            FAILED(assemblyImport.value->GetAssemblyFromScope(&assembly)) ||
            FAILED(assemblyImport.value->GetAssemblyProps(
                assembly, nullptr, nullptr, nullptr, name, static_cast<ULONG>(std::size(name)),
                &nameLength, &properties, &flags)) ||
            FAILED(metadata.value->GetScopeProps(nullptr, 0, nullptr, &mvid)))
            return; // Dynamic and resource-only modules have no such identity.

        const std::string assemblyName = Narrow(name);
        const std::string version =
            std::to_string(properties.usMajorVersion) + "." + std::to_string(properties.usMinorVersion) + "." +
            std::to_string(properties.usBuildNumber) + "." + std::to_string(properties.usRevisionNumber);
        const std::string mvidText = FormatGuid(mvid);

        for (const IlMethod& method : ilPlan_.methods)
        {
            if (method.assembly != assemblyName)
                continue;
            std::string state = "ok";
            std::string message;
            if (!VariantsMatch(method.variants, version, mvidText))
            {
                state = method.explicitVariant ? "skip" : "error";
                message = "not used for " + assemblyName + " " + version + " (MVID " + mvidText + ")";
            }
            else
            {
                try
                {
                    message = PatchMethod(moduleId, metadata.value, method, version, mvidText);
                }
                catch (const std::exception& error)
                {
                    state = "error";
                    message = error.what();
                }
            }
            Log("IL %s: %s: %s", method.key.c_str(), state.c_str(), message.c_str());
            AppendLine(".il", state + "\t" + method.key + "\t" + message);
        }
        AppendLine(".assemblies", assemblyName + "\t" + version + "\t" + mvidText);
    }

    std::string PatchMethod(
        ModuleID moduleId, IMetaDataImport* metadata, const IlMethod& target,
        const std::string& version, const std::string& mvid)
    {
        const MethodInfo method = FindMethod(metadata, target);
        LPCBYTE original = nullptr;
        ULONG size = 0;
        Check(info_->GetILFunctionBody(moduleId, method.token, &original, &size), "could not read the method's IL");
        std::vector<BYTE> body(original, original + size);
        size_t applied = 0;
        for (const IlOperation& operation : target.operations)
        {
            if (!VariantsMatch(operation.variants, version, mvid))
                continue;
            ++applied;
            if (operation.replace)
                ReplaceIl(body, operation);
            else
                body = BuildReturnBody(method.returnType, operation);
        }
        if (applied == 0)
            return "no operation is used for this version";
        if (ilPlan_.dryRun)
            return std::to_string(applied) + " IL operation(s) match; dry run, not applied";

        ComPtr<IMethodMalloc> allocator;
        Check(info_->GetILFunctionBodyAllocator(moduleId, &allocator.value), "no IL allocator for this module");
        auto* memory = static_cast<BYTE*>(allocator.value->Alloc(static_cast<ULONG>(body.size())));
        if (memory == nullptr)
            throw std::runtime_error("could not allocate the new IL body");
        std::copy(body.begin(), body.end(), memory);
        Check(info_->SetILFunctionBody(moduleId, method.token, memory), "the runtime rejected the new IL body");
        return std::to_string(applied) + " IL operation(s) applied";
    }

    void TryPatchStartupHookSwitch(ModuleID moduleId)
    {
        WCHAR modulePath[2048]{};
        ULONG pathLength = 0;
        LPCBYTE baseAddress = nullptr;
        AssemblyID assemblyId = 0;

        HRESULT hr = info_->GetModuleInfo(
            moduleId, &baseAddress, static_cast<ULONG>(std::size(modulePath)),
            &pathLength, modulePath, &assemblyId);
        if (FAILED(hr))
        {
            Log("GetModuleInfo failed for ModuleID %p: 0x%08x",
                reinterpret_cast<void*>(moduleId), static_cast<unsigned int>(hr));
            return;
        }

        if (!IsCoreLibraryModule(modulePath))
            return;

        std::lock_guard<std::mutex> patchLock(patchMutex_);
        if (patched_.load(std::memory_order_acquire))
            return;

        Log("found CoreLib module: System.Private.CoreLib.dll");

        IMetaDataImport* metadata = nullptr;
        hr = info_->GetModuleMetaData(
            moduleId, ofRead, IID_IMetaDataImport,
            reinterpret_cast<IUnknown**>(&metadata));
        if (FAILED(hr) || metadata == nullptr)
        {
            Log("ERROR: GetModuleMetaData(IMetaDataImport) failed: 0x%08x",
                static_cast<unsigned int>(hr));
            return;
        }

        mdTypeDef providerType = 0;
        hr = metadata->FindTypeDefByName(
            u"System.StartupHookProvider", mdTokenNil, &providerType);
        if (FAILED(hr))
        {
            Log("ERROR: System.StartupHookProvider TypeDef not found: 0x%08x",
                static_cast<unsigned int>(hr));
            metadata->Release();
            return;
        }

        HCORENUM methodEnumerator = nullptr;
        mdMethodDef methods[32]{};
        ULONG fetched = 0;
        mdMethodDef targetMethod = 0;
        bool signatureValid = false;

        do
        {
            fetched = 0;
            hr = metadata->EnumMethods(
                &methodEnumerator, providerType, methods,
                static_cast<ULONG>(std::size(methods)), &fetched);
            if (FAILED(hr))
                break;

            for (ULONG i = 0; i < fetched; ++i)
            {
                WCHAR methodName[256]{};
                ULONG methodNameLength = 0;
                DWORD attributes = 0;
                PCCOR_SIGNATURE signature = nullptr;
                ULONG signatureSize = 0;
                ULONG rva = 0;
                DWORD implementationFlags = 0;
                mdTypeDef declaringType = 0;

                hr = metadata->GetMethodProps(
                    methods[i], &declaringType, methodName,
                    static_cast<ULONG>(std::size(methodName)),
                    &methodNameLength, &attributes, &signature,
                    &signatureSize, &rva, &implementationFlags);
                if (FAILED(hr))
                    continue;

                if (std::u16string(methodName) != u"get_IsSupported")
                    continue;

                // static bool get_IsSupported(), encoded as:
                // DEFAULT calling convention, zero parameters, BOOLEAN result.
                signatureValid =
                    (attributes & mdStatic) != 0 &&
                    signature != nullptr &&
                    signatureSize == 3 &&
                    signature[0] == IMAGE_CEE_CS_CALLCONV_DEFAULT &&
                    signature[1] == 0 &&
                    signature[2] == ELEMENT_TYPE_BOOLEAN;

                targetMethod = methods[i];
                break;
            }
        } while (fetched == std::size(methods));

        if (methodEnumerator != nullptr)
            metadata->CloseEnum(methodEnumerator);

        if (targetMethod == 0)
        {
            Log("ERROR: System.StartupHookProvider.get_IsSupported was not found");
            metadata->Release();
            return;
        }

        if (!signatureValid)
        {
            Log("ERROR: get_IsSupported did not have the expected static bool () signature");
            metadata->Release();
            return;
        }

        IMethodMalloc* allocator = nullptr;
        hr = info_->GetILFunctionBodyAllocator(moduleId, &allocator);
        if (FAILED(hr) || allocator == nullptr)
        {
            Log("ERROR: GetILFunctionBodyAllocator failed: 0x%08x",
                static_cast<unsigned int>(hr));
            metadata->Release();
            return;
        }

        // Tiny IL method body: 1-byte header (2-byte code), ldc.i4.1, ret.
        auto* body = static_cast<BYTE*>(allocator->Alloc(3));
        if (body == nullptr)
        {
            Log("ERROR: profiler IL allocator returned null");
            allocator->Release();
            metadata->Release();
            return;
        }
        body[0] = 0x0a;
        body[1] = 0x17;
        body[2] = 0x2a;

        hr = info_->SetILFunctionBody(moduleId, targetMethod, body);
        allocator->Release();
        metadata->Release();

        if (FAILED(hr))
        {
            Log("ERROR: SetILFunctionBody(get_IsSupported) failed: 0x%08x",
                static_cast<unsigned int>(hr));
            return;
        }

        patched_.store(true, std::memory_order_release);
        Log("patched System.StartupHookProvider.get_IsSupported: return true");
        WriteReadyMarker();
    }

    std::atomic<ULONG> refCount_{0};
    std::atomic<bool> patched_{false};
    std::mutex patchMutex_;
    ICorProfilerInfo* info_ = nullptr;
    IlPlan ilPlan_;
};

class ProfilerClassFactory final : public IClassFactory
{
public:
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppvObject) override
    {
        if (ppvObject == nullptr)
            return E_POINTER;

        *ppvObject = nullptr;
        if (riid == IID_IUnknown || riid == IID_IClassFactory)
        {
            *ppvObject = static_cast<IClassFactory*>(this);
            AddRef();
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    ULONG STDMETHODCALLTYPE AddRef() override
    {
        return refCount_.fetch_add(1, std::memory_order_relaxed) + 1;
    }

    ULONG STDMETHODCALLTYPE Release() override
    {
        const ULONG count = refCount_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (count == 0)
            delete this;
        return count;
    }

    HRESULT STDMETHODCALLTYPE CreateInstance(
        IUnknown* outer, REFIID riid, void** ppvObject) override
    {
        if (outer != nullptr)
            return E_FAIL;
        auto* profiler = new (std::nothrow) OsurpProfiler();
        if (profiler == nullptr)
            return E_OUTOFMEMORY;
        return profiler->QueryInterface(riid, ppvObject);
    }

    HRESULT STDMETHODCALLTYPE LockServer(BOOL) override
    {
        return S_OK;
    }

private:
    std::atomic<ULONG> refCount_{1};
};
} // namespace

extern "C" __attribute__((visibility("default")))
HRESULT STDMETHODCALLTYPE DllGetClassObject(
    REFCLSID classId, REFIID interfaceId, void** ppvObject)
{
    if (ppvObject == nullptr)
        return E_POINTER;
    *ppvObject = nullptr;

    if (classId != CLSID_OSURP_PROFILER)
        return E_FAIL;

    auto* factory = new (std::nothrow) ProfilerClassFactory();
    if (factory == nullptr)
        return E_OUTOFMEMORY;

    const HRESULT hr = factory->QueryInterface(interfaceId, ppvObject);
    factory->Release();
    return hr;
}

extern "C" __attribute__((visibility("default")))
HRESULT STDMETHODCALLTYPE DllCanUnloadNow()
{
    return S_FALSE;
}
