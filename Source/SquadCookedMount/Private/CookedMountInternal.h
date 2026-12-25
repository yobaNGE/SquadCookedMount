#pragma once

#include "SquadCookedMount.h"

#include "AssetRegistry/AssetRegistryModule.h"
#include "Async/UniqueLock.h"
#include "AssetRegistry/AssetRegistryState.h"
#include "AssetRegistry/IAssetRegistry.h"
#include "AssetRegistry/AssetData.h"
#include "AssetRegistry/AssetIdentifier.h"
#include "AssetRegistry/ARFilter.h"
#include "CookedMountLog.h"
#include "Editor/BlueprintActions.h"
#include "Containers/Ticker.h"
#include "EdGraphSchema_K2.h"
#include "Editor.h"
#include "Engine/Blueprint.h"
#include "Engine/BlueprintGeneratedClass.h"
#include "Engine/AssetManager.h"
#include "GenericPlatform/GenericPlatformFile.h"
#include "Hash/CityHash.h"
#include "HAL/FileManager.h"
#include "HAL/PlatformFileManager.h"
#include "HAL/PlatformTime.h"
#include "HAL/PlatformTLS.h"
#include "HAL/IConsoleManager.h"
#include "HAL/PlatformMisc.h"
#include "HAL/PlatformMemory.h"
#include "IO/IoChunkId.h"
#include "IO/IoContainerHeader.h"
#include "IO/IoDispatcher.h"
#include "IO/IoDispatcherBackend.h"
#include "IO/IoStatus.h"
#include "IO/PackageId.h"
#include "Interfaces/IPluginManager.h"
#include "IPlatformFilePak.h"
#include "Misc/App.h"
#include "Misc/AES.h"
#include "Misc/Compression.h"
#include "Misc/CommandLine.h"
#include "Misc/CoreDelegates.h"
#include "Misc/Crc.h"
#include "Misc/ConfigCacheIni.h"
#include "Misc/FileHelper.h"
#include "Misc/FeedbackContext.h"
#include "Misc/PackageName.h"
#include "Misc/Paths.h"
#include "Misc/ScopeLock.h"
#include "Misc/ScopeExit.h"
#include "Modules/ModuleManager.h"
#include "Serialization/AsyncLoading2.h"
#include "Serialization/AsyncLoadingEvents.h"
#include "Serialization/ArchiveReplaceObjectRef.h"
#include "Serialization/ArchiveUObject.h"
#include "Serialization/BufferArchive.h"
#include "Serialization/MemoryReader.h"
#include "ShaderCodeArchive.h"
#include "ShaderCompilerCore.h"
#include "DataDrivenShaderPlatformInfo.h"
#include "Serialization/PackageStore.h"
#include "UObject/Class.h"
#include "UObject/LinkerLoad.h"
#include "UObject/UObjectGlobals.h"
#include "UObject/UObjectThreadContext.h"
#include "Misc/OutputDeviceRedirector.h"
#include "UObject/Package.h"
#include "UObject/Script.h"
#include "UObject/UObjectHash.h"
#include "UObject/UObjectIterator.h"
#include "UObject/StrongObjectPtr.h"
#include "UObject/UnrealType.h"
#include "Materials/MaterialInterface.h"
#include "ShaderCodeLibrary.h"
#include "RHI.h"

namespace SquadCookedMount
{
    inline constexpr const TCHAR* CookedModsFolderName = TEXT("CookedMods");
    class FFindAssetRegistryVisitor final : public IPlatformFile::FDirectoryVisitor
    {
    public:
        TArray<FString> Matches;

        virtual bool Visit(const TCHAR* FilenameOrDirectory, bool bIsDirectory) override
        {
            if (!bIsDirectory)
            {
                const FString Path(FilenameOrDirectory);

                if (Path.EndsWith(TEXT("AssetRegistry.bin"), ESearchCase::IgnoreCase) ||
                    Path.EndsWith(TEXT("DevelopmentAssetRegistry.bin"), ESearchCase::IgnoreCase))
                {
                    Matches.AddUnique(Path);
                }
            }
            return true;
        }
    };
    struct FDiagnosticZenHeaderView
    {
        FNameMap NameMap;
        FName PackageName;
        TArrayView<const uint64> ImportedPublicExportHashes;
        TArrayView<const FPackageObjectIndex> ImportMap;
        TArrayView<const FExportMapEntry> ExportMap;
        TArrayView<const FDependencyBundleHeader> DependencyBundleHeaders;
        TArrayView<const FDependencyBundleEntry> DependencyBundleEntries;
        int32 CellExportCount = 0;
        bool bHasDependencyBundles = false;
        TArray<FName> ImportedPackageNames;
    };

    // ---------------------------------------------------------------------
    // Generic editor-only UFunction SuperStruct package-data overlay.
    // ---------------------------------------------------------------------
    // The backend owns only package-data chunks that were patched in memory.
    // All other requests fall through to the real IoStore backend. Chunks can
    // be added/replaced from the game thread before an external package load;
    // the dispatcher thread reads them under the same lock.
    class FSCMGenericBlueprintSuperIoOverlayBackend final : public IIoDispatcherBackend
    {
    public:
        virtual void Initialize(
            TSharedRef<const FIoDispatcherBackendContext> InContext) override
        {
            Context = InContext;
        }

        virtual void Shutdown() override
        {
            Context.Reset();
        }

        void AddOrReplaceChunk(const FIoChunkId& ChunkId, TArray<uint8>&& Bytes)
        {
            FScopeLock Lock(&ChunksCriticalSection);
            Chunks.Add(ChunkId, MoveTemp(Bytes));
        }

        int32 NumChunks() const
        {
            FScopeLock Lock(&ChunksCriticalSection);
            return Chunks.Num();
        }

        virtual void ResolveIoRequests(
            FIoRequestList Requests,
            FIoRequestList& OutUnresolved) override
        {
            bool bCompletedAny = false;

            while (FIoRequestImpl* Request = Requests.PopHead())
            {
                bool bOwned = false;
                uint64 Offset = 0;
                uint64 ReadSize = 0;

                {
                    FScopeLock Lock(&ChunksCriticalSection);
                    const TArray<uint8>* Bytes = Chunks.Find(Request->ChunkId);
                    if (!Bytes)
                    {
                        OutUnresolved.AddTail(Request);
                        continue;
                    }

                    bOwned = true;
                    if (!LoggedHits.Contains(Request->ChunkId))
                    {
                        LoggedHits.Add(Request->ChunkId);
                        FString ChunkText;
                        Request->ChunkId.ToString(ChunkText);
                        UE_LOG(
                            LogSquadCookedMount,
                            Verbose,
                            TEXT("SCM_FIX GENERIC_SUPER_OVERLAY_IO_HIT | chunk='%s' | totalBytes=%d"),
                            *ChunkText,
                            Bytes->Num());
                    }

                    Offset = Request->Options.GetOffset();
                    const uint64 TotalSize = static_cast<uint64>(Bytes->Num());
                    if (Offset > TotalSize)
                    {
                        Request->SetLastBackendError(EIoErrorCode::ReadError);
                    }
                    else
                    {
                        const uint64 Available = TotalSize - Offset;
                        const uint64 RequestedSize = Request->Options.GetSize();
                        ReadSize = RequestedSize == ~uint64(0)
                            ? Available
                            : FMath::Min(RequestedSize, Available);

                        Request->CreateBuffer(ReadSize);
                        if (ReadSize > 0)
                        {
                            FMemory::Memcpy(
                                Request->GetBuffer().Data(),
                                Bytes->GetData() + Offset,
                                static_cast<SIZE_T>(ReadSize));
                        }
                    }
                }

                if (bOwned)
                {
                    CompletedRequests.AddTail(Request);
                    bCompletedAny = true;
                }
            }

            if (bCompletedAny && Context.IsValid())
            {
                Context->WakeUpDispatcherThreadDelegate.ExecuteIfBound();
            }
        }

        virtual FIoRequestImpl* GetCompletedIoRequests() override
        {
            FIoRequestImpl* Head = nullptr;
            FIoRequestImpl* Tail = nullptr;

            while (FIoRequestImpl* Request = CompletedRequests.PopHead())
            {
                Request->NextRequest = nullptr;
                if (!Head)
                {
                    Head = Tail = Request;
                }
                else
                {
                    Tail->NextRequest = Request;
                    Tail = Request;
                }
            }
            return Head;
        }

        virtual void CancelIoRequest(FIoRequestImpl* /*Request*/) override {}
        virtual void UpdatePriorityForIoRequest(FIoRequestImpl* /*Request*/) override {}

        virtual bool DoesChunkExist(const FIoChunkId& ChunkId) const override
        {
            FScopeLock Lock(&ChunksCriticalSection);
            return Chunks.Contains(ChunkId);
        }

        virtual TIoStatusOr<uint64> GetSizeForChunk(
            const FIoChunkId& ChunkId) const override
        {
            FScopeLock Lock(&ChunksCriticalSection);
            if (const TArray<uint8>* Bytes = Chunks.Find(ChunkId))
            {
                return static_cast<uint64>(Bytes->Num());
            }
            return FIoStatus(EIoErrorCode::NotFound);
        }

        virtual TIoStatusOr<FIoMappedRegion> OpenMapped(
            const FIoChunkId& /*ChunkId*/,
            const FIoReadOptions& /*Options*/) override
        {
            return FIoStatus(EIoErrorCode::NotFound);
        }

        virtual const TCHAR* GetName() const override
        {
            return TEXT("SquadCookedMountGenericBlueprintSuperOverlay");
        }

    private:
        TSharedPtr<const FIoDispatcherBackendContext> Context;
        mutable FCriticalSection ChunksCriticalSection;
        TMap<FIoChunkId, TArray<uint8>> Chunks;
        TSet<FIoChunkId> LoggedHits;
        FIoRequestList CompletedRequests;
    };
    extern TSet<FPackageId> GSCMExternalPackageIds;
    bool IsCookAgainstFixedBaseEffective();
    FString NormalizeFilename(FString In);
    FString NormalizeDirectory(FString In);
    void AddUniqueCandidate(TArray<FString>& Candidates, const FString& Candidate);
    bool ReadPakEntryBytesPassive(
        FPakFile& PakFile,
        IPlatformFile* LowerLevel,
        const FPakEntry& Entry,
        TArray<uint8>& OutBytes);
    FString ExtractPluginNameFromPakMountPoint(const FString& InMountPoint);
    FString RemoveUtocExtension(const FString& UtocPath);
    bool IsLogicalShaderLibraryOpen(
        const TSet<FString>& OpenedLibraries,
        const FString& LogicalRoot);
    bool ParseDiagnosticZenHeader(
        const TArray<uint8>& Bytes,
        FDiagnosticZenHeaderView& OutHeader,
        FString& OutError);
    bool ReadDiagnosticPackageData(
        const TArray<FString>& PakPaths,
        FPackageId PackageId,
        TArray<uint8>& OutBytes,
        FString& OutSourceUtoc,
        FString& OutError);
    uint64 ComputeLinkerLoadExportHash(
        FLinkerLoad* Linker,
        int32 ExportIndex,
        FString& OutRelativePath);
    uint64 ComputeLiveObjectExportHash(
        UObject* Object,
        UPackage* ExpectedPackage,
        FString& OutRelativePath);
    bool ValidateZenDependencyBundleLayout(
        const FDiagnosticZenHeaderView& Header);
    void AuditZenDependencyBundleForPackageImport(
        const FDiagnosticZenHeaderView& Header,
        const FString& PackageName,
        const FString& ExportName,
        int32 ExportIndex,
        const TCHAR* FieldName,
        FPackageObjectIndex TargetIndex);
    int32 PruneZenDependenciesForLocalImports(
        FDiagnosticZenHeaderView& Header,
        const TSet<int32>& LocalImportIndices);
    int32 RepairStockUFunctionsForEndLoadedPackage(
        UPackage* Package);
    struct FCookZenOwnedEntry
    {
        TArray<FPackageId> ImportedPackageIds;
        TArray<FSHAHash> ShaderMapHashes;
#if WITH_EDITOR
        TArray<FPackageId> OptionalSegmentImportedPackageIds;
        bool bHasOptionalSegment = false;
#endif
    };

    struct FCookZenRedirect
    {
        FName SourcePackageName;
        FPackageId TargetPackageId;
    };

    struct FCookZenContainerSource
    {
        FString UtocPath;
        int32 Order = 0;
        uint32 Sequence = 0;
    };

    struct FCookZenSnapshotEntry
    {
        FCookZenOwnedEntry Data;
        FString SourceUtoc;
        int32 Order = 0;
        uint32 Sequence = 0;
    };

    void AddCookContainerSourcesForPak(
        const FString& PakPath,
        int32 RequestedOrder,
        uint32& InOutSequence,
        TArray<FCookZenContainerSource>& OutSources);
    bool ReadCookContainerHeader(
        const FString& UtocPath,
        FIoContainerHeader& OutHeader,
        FString& OutError);
    bool CopyCookContainerEntries(
        const FCookZenContainerSource& Source,
        const FIoContainerHeader& Header,
        TMap<FPackageId, FCookZenSnapshotEntry>& InOutEntries,
        TMap<FPackageId, TArray<FPackageId>>& InOutOptionalImports,
        TMap<FPackageId, FCookZenRedirect>& InOutRedirects,
        int32& OutNewEntries);
    const TCHAR* DiagPackageStoreStatusToString(EPackageStoreEntryStatus Status);
    const TCHAR* DiagPackageLoaderToString(EPackageLoader Loader);
    bool IsVerboseSCMDiagnosticsEnabled();
    bool IsTargetedProblemPackage(const FString& PackageName);
}
