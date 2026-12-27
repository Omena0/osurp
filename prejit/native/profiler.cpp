// OSURP native CoreCLR profiler.
// It changes System.StartupHookProvider.IsSupported in memory before the
// getter can be JIT-compiled. No application files or runtimeconfig files are changed.

#define COM_NO_WINDOWS_H
#define NOMINMAX
#include "profiler_defines.h"
#include "cor.h"
#include "corprof.h"

#include <atomic>
#include <cstdarg>
#include <cstdio>
#include <iterator>
#include <cstring>
#include <mutex>
#include <new>
#include <string>
#include <unistd.h>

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
        if (FAILED(status) || patched_.load(std::memory_order_acquire))
            return S_OK;

        TryPatchStartupHookSwitch(moduleId);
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
