#include "SquadCookedMount.h"
#include "CookedMountInternal.h"

void FSquadCookedMountModule::OnDiagnosticAsyncLoadPackage(
    FStringView PackageName)
{
#if WITH_EDITOR
    if (bCookCommandletMode || !IsInGameThread() || PackageName.IsEmpty())
    {
        return;
    }

    // UE5.7 broadcasts OnAsyncLoadPackage before creating/enqueuing the async
    // request. Use that pre-request barrier for the same JIT cross-loader
    // preparation as the sync path.
    const FString PackageNameText(PackageName.Len(), PackageName.GetData());
    PrepareCrossLoaderParentsForExternalPackage(
        PackageNameText,
        TEXT("ExternalAsyncLoad"));
#endif
}

void FSquadCookedMountModule::OnDiagnosticSyncLoadPackage(
    const FString& PackageName)
{
#if WITH_EDITOR
    // OnSyncLoadPackage is also before the request enters AsyncLoading2. Keep
    // both entry points on one preflight implementation so child Blueprint
    // loads behave identically for sync and async callers.
    PrepareCrossLoaderParentsForExternalPackage(
        PackageName,
        TEXT("ExternalSyncLoad"));

    if (SquadCookedMount::IsTargetedProblemPackage(PackageName))
    {
        DiagnoseProblemZenPackage(PackageName);
    }

    if (!SquadCookedMount::IsVerboseSCMDiagnosticsEnabled())
    {
        return;
    }

    bool bExternal = false;
    for (const FString& Root : MountedCookedLongRoots)
    {
        if (PackageName.StartsWith(Root, ESearchCase::IgnoreCase))
        {
            bExternal = true;
            break;
        }
    }

    if (!bExternal || DiagnosticLoggedMaterialPackages.Contains(PackageName))
    {
        return;
    }

    const FName PackageFName(*PackageName);
    const FPackageId PackageId = FPackageId::FromName(PackageFName);
    if (!PackageId.IsValid())
    {
        return;
    }

    FPackageStore& PackageStore = FPackageStore::Get();
    FPackageStoreReadScope ReadScope(PackageStore);
    FPackageStoreEntry Entry;
    const EPackageStoreEntryStatus Status =
        PackageStore.GetPackageStoreEntry(PackageId, PackageFName, Entry);

    // Material resources that depend on shared shader code carry shader-map
    // hashes in the package-store entry. Log only those packages so the
    // diagnostic remains focused even for large external mods.
    if (Status != EPackageStoreEntryStatus::Ok || Entry.ShaderMapHashes.IsEmpty())
    {
        return;
    }

    DiagnosticLoggedMaterialPackages.Add(PackageName);
    FString ShaderHashList;
    const int32 ShaderHashLogCount = FMath::Min(Entry.ShaderMapHashes.Num(), 8);
    for (int32 ShaderHashIndex = 0; ShaderHashIndex < ShaderHashLogCount; ++ShaderHashIndex)
    {
        if (!ShaderHashList.IsEmpty())
        {
            ShaderHashList += TEXT(",");
        }
        ShaderHashList += Entry.ShaderMapHashes[ShaderHashIndex].ToString();
    }

    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("SCM_DIAG MATERIAL_PRELOAD | package='%s' | id=0x%016llX | status=%s | loader=%s(%d) | imports=%d | shaderMaps=%d | hashes=[%s]"),
        *PackageName,
        static_cast<unsigned long long>(PackageId.Value()),
        SquadCookedMount::DiagPackageStoreStatusToString(Status),
        SquadCookedMount::DiagPackageLoaderToString(Entry.LoaderType),
        static_cast<int32>(Entry.LoaderType),
        Entry.ImportedPackageIds.Num(),
        Entry.ShaderMapHashes.Num(),
        *ShaderHashList);
#endif
}

void FSquadCookedMountModule::OnDiagnosticEndLoadPackage(
    const FEndLoadPackageContext& Context)
{
#if WITH_EDITOR
    // A1 memory-lifetime fix: AsyncLoading2's LinkerLoad path detaches the
    // completed async package from FLinkerLoad but does not flush the legacy
    // FAsyncArchive precache. In editor builds that cache can retain at least
    // one 1 MiB read block per linker and was measured at multiple GiB.
    //
    // Keep this deliberately narrower than ResetLoaders/DetachLoader:
    // FlushCache() only releases the underlying archive cache and preserves
    // the linker/import/export identity required by the live UFunction bridge.
    struct FAsyncLinkerCacheFlushContextStats
    {
        int32 Considered = 0;
        int32 Flushed = 0;
        int32 NoLinker = 0;
        int32 NotAsyncArchive = 0;
        int32 AsyncRootStillAttached = 0;
        int32 DestroyingLoader = 0;
        int32 PendingObjects = 0;
        int32 OwnerThreadMismatch = 0;
        double FlushSeconds = 0.0;
    } FlushStats;

    static uint64 TotalFlushContexts = 0;
    static uint64 TotalFlushedPackages = 0;
    static uint64 TotalOwnerThreadMismatches = 0;
    static double TotalFlushSeconds = 0.0;

    const bool bRunAsyncLinkerCacheCleanup =
        !bCookCommandletMode && !Context.bSynchronous;
    const uint32 CurrentThreadId = FPlatformTLS::GetCurrentThreadId();

    for (UPackage* LoadedPackage : Context.LoadedPackages)
    {
        if (!LoadedPackage)
        {
            continue;
        }

        const FString PackageName = LoadedPackage->GetName();

        if (bBlueprintActionSubsystemStarted && IsInGameThread())
        {
            SquadCookedMount::QueueActionPackage(LoadedPackage, PackageName);
        }

        // v6.8.10: repair proven failed stock UFunction null-super bytecode at
        // the natural completion point of the stock package itself. UE5.7
        // broadcasts OnEndLoadPackage after marking LoadedPackages end-loaded.
        // External packages are rejected inside the repair scanner.
        SquadCookedMount::RepairStockUFunctionsForEndLoadedPackage(LoadedPackage);

        if (SquadCookedMount::IsTargetedProblemPackage(PackageName))
        {
            DiagnoseLoadedProblemPackage(LoadedPackage);
        }

        if (SquadCookedMount::IsVerboseSCMDiagnosticsEnabled())
        {
            bool bExternal = false;
            for (const FString& Root : MountedCookedLongRoots)
            {
                if (PackageName.StartsWith(Root, ESearchCase::IgnoreCase))
                {
                    bExternal = true;
                    break;
                }
            }
            if (bExternal)
            {
                DiagnoseLoadedExternalMaterials(LoadedPackage);
            }
        }

        if (!bRunAsyncLinkerCacheCleanup)
        {
            continue;
        }

        ++FlushStats.Considered;
        FLinkerLoad* Linker = LoadedPackage->GetLinker();
        if (!Linker)
        {
            ++FlushStats.NoLinker;
            continue;
        }

        // GetAsyncLoader() is non-null only for the legacy FAsyncArchive whose
        // STAT_FAsyncArchiveMem footprint A1 targets. Do not touch text,
        // generic-file, or future LinkerLoad archive implementations here.
        if (!Linker->GetAsyncLoader())
        {
            ++FlushStats.NotAsyncArchive;
            continue;
        }

        if (Linker->AsyncRoot != nullptr)
        {
            ++FlushStats.AsyncRootStillAttached;
            continue;
        }
        if (Linker->IsDestroyingLoader())
        {
            ++FlushStats.DestroyingLoader;
            continue;
        }

        const bool bOwnerThreadMismatch =
            Linker->GetOwnerThreadId() != static_cast<int32>(CurrentThreadId);

        // AsyncLoading2 protects LinkerLoad serialization with this same mutex.
        // Recheck mutable conditions under the lock before flushing. The package
        // is already in OnEndLoadPackage, so pending exports are skipped rather
        // than forced to completion by this memory-lifetime fix.
        UE::TUniqueLock LinkerLock(Linker->Mutex);
        if (Linker->AsyncRoot != nullptr)
        {
            ++FlushStats.AsyncRootStillAttached;
            continue;
        }
        if (Linker->IsDestroyingLoader())
        {
            ++FlushStats.DestroyingLoader;
            continue;
        }
        if (!Linker->GetAsyncLoader())
        {
            ++FlushStats.NotAsyncArchive;
            continue;
        }
        if (Linker->HasAnyObjectsPendingLoad())
        {
            ++FlushStats.PendingObjects;
            continue;
        }

        if (bOwnerThreadMismatch)
        {
            ++FlushStats.OwnerThreadMismatch;
        }

        const double FlushStartSeconds = FPlatformTime::Seconds();
        Linker->FlushCache();
        FlushStats.FlushSeconds += FPlatformTime::Seconds() - FlushStartSeconds;
        ++FlushStats.Flushed;
    }

    if (bRunAsyncLinkerCacheCleanup && FlushStats.Considered > 0)
    {
        ++TotalFlushContexts;
        const uint64 PreviousFlushedPackages = TotalFlushedPackages;
        TotalFlushedPackages += static_cast<uint64>(FlushStats.Flushed);
        TotalOwnerThreadMismatches +=
            static_cast<uint64>(FlushStats.OwnerThreadMismatch);
        TotalFlushSeconds += FlushStats.FlushSeconds;

        const bool bCrossedReportBoundary =
            (PreviousFlushedPackages / 256) != (TotalFlushedPackages / 256);
        const bool bSlowContext = FlushStats.FlushSeconds >= 0.010;
        const bool bReportNormally =
            FlushStats.Flushed > 0 &&
            (TotalFlushedPackages <= 16 || bCrossedReportBoundary || bSlowContext);

        if (bReportNormally || SquadCookedMount::IsVerboseSCMDiagnosticsEnabled())
        {
            UE_LOG(
                LogSquadCookedMount,
                Display,
                TEXT("SCM_FIX ASYNC_LINKER_CACHE_FLUSH | context=%llu | packages=%d | flushed=%d | noLinker=%d | notAsyncArchive=%d | asyncRootAttached=%d | destroying=%d | pendingObjects=%d | ownerThreadMismatch=%d | contextMs=%.3f | totalFlushed=%llu | totalOwnerThreadMismatch=%llu | totalMs=%.3f"),
                static_cast<unsigned long long>(TotalFlushContexts),
                FlushStats.Considered,
                FlushStats.Flushed,
                FlushStats.NoLinker,
                FlushStats.NotAsyncArchive,
                FlushStats.AsyncRootStillAttached,
                FlushStats.DestroyingLoader,
                FlushStats.PendingObjects,
                FlushStats.OwnerThreadMismatch,
                FlushStats.FlushSeconds * 1000.0,
                static_cast<unsigned long long>(TotalFlushedPackages),
                static_cast<unsigned long long>(TotalOwnerThreadMismatches),
                TotalFlushSeconds * 1000.0);
        }
    }
#endif
}
int32 FSquadCookedMountModule::RefreshLoadedLinkerPackagesForZenImports(
    const TArray<FPackageId>* RestrictToPackageIds,
    const TCHAR* Reason)
{
#if WITH_EDITOR
    if (!bCrossLoaderImportIndexReady || bCrossLoaderRefreshInProgress)
    {
        return 0;
    }

    TGuardValue<bool> RefreshGuard(bCrossLoaderRefreshInProgress, true);

    TArray<FPackageId> WorkIds;
    if (RestrictToPackageIds)
    {
        WorkIds = *RestrictToPackageIds;
    }
    else
    {
        WorkIds.Reserve(CrossLoaderParentPackageIds.Num());
        for (const FPackageId PackageId : CrossLoaderParentPackageIds)
        {
            WorkIds.Add(PackageId);
        }
    }

    int32 LoadedCandidates = 0;
    int32 LinkerCandidates = 0;
    int32 AlreadyAttempted = 0;
    int32 AlreadyVerified = 0;
    int32 MarkedUnloaded = 0;
    int32 RefreshedPackages = 0;
    int32 VerifiedPackages = 0;
    int32 FailedRefreshes = 0;
    int32 FailedVerification = 0;
    int32 BusyPackages = 0;
    int32 NameMisses = 0;
    int32 RequiredHashCount = 0;
    int32 ResolvedHashCount = 0;
    int32 LoaderImportHashCount = 0;
    int32 EditorStockSkipped = 0;
    int32 EditorSpecialCandidates = 0;
    int32 EditorSuperOverlayHashSkipped = 0;
    int32 EditorFailedUFunctionHashSkipped = 0;
    int32 EditorSyntheticUFunctionHashSkipped = 0;

    for (const FPackageId PackageId : WorkIds)
    {
        if (!PackageId.IsValid() ||
            !CrossLoaderParentPackageIds.Contains(PackageId))
        {
            continue;
        }

        FName PackageName = NAME_None;
        if (const FName* KnownName = CrossLoaderParentPackageNames.Find(PackageId))
        {
            PackageName = *KnownName;
        }
#if WITH_PACKAGEID_NAME_MAP
        if (PackageName.IsNone())
        {
            PackageName = PackageId.GetName();
        }
#endif
        if (PackageName.IsNone())
        {
            ++NameMisses;
            continue;
        }

        const FString PackageNameText = PackageName.ToString();
        if (PackageNameText.StartsWith(TEXT("/Script/"), ESearchCase::IgnoreCase))
        {
            continue;
        }

        UPackage* Package = FindPackage(nullptr, *PackageNameText);
        if (!Package)
        {
            // Unloaded parents are the safe case: when an external Zen package
            // imports them, AsyncLoading2 owns their LinkerLoad lifecycle from
            // the start and registers their public exports normally.
            continue;
        }
        ++LoadedCandidates;

        FLinkerLoad* Linker = Package->GetLinker();
        if (!Linker)
        {
            continue;
        }
        ++LinkerCandidates;

        if (Package->HasAnyFlags(RF_NeedLoad | RF_NeedPostLoad))
        {
            ++BusyPackages;
            continue;
        }

        const TSet<uint64>* RawRequiredHashes =
            CrossLoaderParentPublicHashes.Find(PackageId);
        if (!RawRequiredHashes || RawRequiredHashes->IsEmpty())
        {
            continue;
        }

        TSet<uint64> EditorFilteredRequiredHashes;
        const TSet<uint64>* RequiredHashes = RawRequiredHashes;
        if (!bCookCommandletMode)
        {
            // Interactive editor owns a mutable required-hash view. Never use
            // the transient LoaderImport pin as a reason to reload a vanilla
            // Blueprint package. In particular, regenerated UFunctions with a
            // live Object + bExportLoadFailed are intentionally *not*
            // registered by forcing their package through MarkAsUnloaded() +
            // LoadPackageAsync. That lifecycle was proven to poison Squad's
            // regenerated Blueprint state across PIE teardown/restart.
            EditorFilteredRequiredHashes = *RawRequiredHashes;

            if (const TSet<uint64>* OverlayHashes =
                    EditorSuperOverlayParentHashes.Find(PackageId))
            {
                for (const uint64 OverlayHash : *OverlayHashes)
                {
                    if (EditorFilteredRequiredHashes.Remove(OverlayHash) > 0)
                    {
                        ++EditorSuperOverlayHashSkipped;
                    }
                }
            }

            int32 FailedUFunctionsSkippedForPackage = 0;
            for (int32 ExportIndex = 0;
                 ExportIndex < Linker->ExportMap.Num() &&
                 !EditorFilteredRequiredHashes.IsEmpty();
                 ++ExportIndex)
            {
                const FObjectExport& Candidate = Linker->ExportMap[ExportIndex];
                if (!Candidate.bExportLoadFailed || !Candidate.Object ||
                    Candidate.Object->IsUnreachable() ||
                    Candidate.Object->GetOutermost() != Package ||
                    !Candidate.Object->IsA<UFunction>())
                {
                    continue;
                }

                FString RelativePath;
                const uint64 CandidateHash =
                    SquadCookedMount::ComputeLinkerLoadExportHash(
                        Linker,
                        ExportIndex,
                        RelativePath);
                if (CandidateHash &&
                    EditorFilteredRequiredHashes.Remove(CandidateHash) > 0)
                {
                    ++FailedUFunctionsSkippedForPackage;
                    ++EditorFailedUFunctionHashSkipped;
                    EditorSuperOverlayParentHashes
                        .FindOrAdd(PackageId)
                        .Add(CandidateHash);
                }
            }

            if (FailedUFunctionsSkippedForPackage > 0)
            {
                UE_LOG(
                    LogSquadCookedMount,
                    Display,
                    TEXT("SCM_FIX LINKER_REINDEX EDITOR_UFUNCTION_SKIP | reason='%s' | package='%s' | id=0x%016llX | failedUFunctionHashes=%d | mutation=NO | owner=GENERIC_SUPER_OVERLAY"),
                    Reason ? Reason : TEXT("<none>"),
                    *PackageNameText,
                    static_cast<unsigned long long>(PackageId.Value()),
                    FailedUFunctionsSkippedForPackage);
            }

            RequiredHashes = &EditorFilteredRequiredHashes;
        }

        if (RequiredHashes->IsEmpty())
        {
            continue;
        }
        RequiredHashCount += RequiredHashes->Num();

        auto VerifyRequiredPublicExports =
            [Linker, RequiredHashes](
                int32& OutResolved,
                int32& OutLoaderImport,
                int32& OutMissingObjects)
            {
                OutResolved = 0;
                OutLoaderImport = 0;
                OutMissingObjects = 0;

                TSet<uint64> Remaining = *RequiredHashes;
                for (int32 ExportIndex = 0;
                     ExportIndex < Linker->ExportMap.Num() && !Remaining.IsEmpty();
                     ++ExportIndex)
                {
                    FString RelativePath;
                    const uint64 Hash =
                        SquadCookedMount::ComputeLinkerLoadExportHash(
                            Linker,
                            ExportIndex,
                            RelativePath);
                    if (!Remaining.Remove(Hash))
                    {
                        continue;
                    }

                    ++OutResolved;
                    UObject* Object = Linker->ExportMap[ExportIndex].Object;
                    if (!Object)
                    {
                        ++OutMissingObjects;
                        continue;
                    }
                    if (Object->HasAnyInternalFlags(EInternalObjectFlags::LoaderImport))
                    {
                        ++OutLoaderImport;
                    }
                }

                return OutResolved == RequiredHashes->Num() &&
                       OutLoaderImport == RequiredHashes->Num() &&
                       OutMissingObjects == 0;
            };

        int32 PreResolved = 0;
        int32 PreLoaderImport = 0;
        int32 PreMissingObjects = 0;
        if (VerifyRequiredPublicExports(
                PreResolved,
                PreLoaderImport,
                PreMissingObjects))
        {
            ++AlreadyVerified;
            ++VerifiedPackages;
            ResolvedHashCount += PreResolved;
            LoaderImportHashCount += PreLoaderImport;
            // No package mutation happened here. Do not consume the one-shot
            // mutation guard: editor Blueprint regeneration can replace an export
            // later in the session, in which case the same live package may then
            // genuinely need the targeted failed/synthetic bridge.
            continue;
        }

        // UE5.7's hybrid LinkerLoad bridge computes a public-export hash for
        // every linker export, but FLinkerLoad::CreateExport() returns nullptr
        // when bExportLoadFailed is set even if editor Blueprint regeneration
        // has left a valid live Export.Object behind. Those are precisely the
        // objects external Zen packages still reference by public hash.
        //
        // Temporarily clear bExportLoadFailed only for an exact, unique
        // required-hash match with a live object in this package. This lets the
        // stock AsyncLoading2 CreateLinkerLoadExports path call
        // StoreGlobalObject(PackageId, Hash, Object). The linker flag is
        // restored in the load completion callback before the request is
        // released; GlobalImportStore keeps the registered mapping. No UObject
        // flags, package data, cooked Zen bytes, or disk files are modified.
        // Build an exact hash view of the current linker table. v6 uses the
        // all-export map not only for required imports but also to anchor the
        // outer chain of live regenerated objects that disappeared from
        // FLinkerLoad::ExportMap.
        const int32 OriginalLinkerExportCount = Linker->ExportMap.Num();
        TMap<uint64, int32> UniqueRequiredHashExports;
        TSet<uint64> AmbiguousRequiredHashes;
        TMap<uint64, int32> UniqueAllHashExports;
        TSet<uint64> AmbiguousAllHashes;
        TSet<uint64> MissingRequiredHashesBeforeSynthetic = *RequiredHashes;
        TMap<UObject*, int32> ObjectToExportIndex;

        for (int32 ExportIndex = 0; ExportIndex < Linker->ExportMap.Num(); ++ExportIndex)
        {
            FObjectExport& ExistingExport = Linker->ExportMap[ExportIndex];
            if (ExistingExport.Object &&
                !ObjectToExportIndex.Contains(ExistingExport.Object))
            {
                ObjectToExportIndex.Add(ExistingExport.Object, ExportIndex);
            }

            FString RelativePath;
            const uint64 Hash =
                SquadCookedMount::ComputeLinkerLoadExportHash(
                    Linker,
                    ExportIndex,
                    RelativePath);
            if (!Hash)
            {
                continue;
            }

            MissingRequiredHashesBeforeSynthetic.Remove(Hash);

            if (!AmbiguousAllHashes.Contains(Hash))
            {
                if (UniqueAllHashExports.Contains(Hash))
                {
                    UniqueAllHashExports.Remove(Hash);
                    AmbiguousAllHashes.Add(Hash);
                }
                else
                {
                    UniqueAllHashExports.Add(Hash, ExportIndex);
                }
            }

            if (!RequiredHashes->Contains(Hash) ||
                AmbiguousRequiredHashes.Contains(Hash))
            {
                continue;
            }

            if (UniqueRequiredHashExports.Contains(Hash))
            {
                UniqueRequiredHashExports.Remove(Hash);
                AmbiguousRequiredHashes.Add(Hash);
                continue;
            }
            UniqueRequiredHashExports.Add(Hash, ExportIndex);
        }

        // Some editor Blueprint regenerations keep the authoritative UObject
        // alive but remove its old disk export from FLinkerLoad::ExportMap.
        // Those objects have linkerIndex=-1 and cannot be reached by the v4
        // bExportLoadFailed bridge. Find only exact, unique live hash matches.
        TMap<uint64, UObject*> UniqueMissingLiveObjects;
        TSet<uint64> AmbiguousMissingLiveHashes;
        if (!MissingRequiredHashesBeforeSynthetic.IsEmpty())
        {
            ForEachObjectWithOuter(
                Package,
                [Package, &MissingRequiredHashesBeforeSynthetic,
                 &UniqueMissingLiveObjects,
                 &AmbiguousMissingLiveHashes](UObject* Object)
                {
                    if (!Object || Object->IsUnreachable() ||
                        Object->GetOutermost() != Package)
                    {
                        return;
                    }

                    FString RelativePath;
                    const uint64 Hash =
                        SquadCookedMount::ComputeLiveObjectExportHash(
                            Object,
                            Package,
                            RelativePath);
                    if (!Hash ||
                        !MissingRequiredHashesBeforeSynthetic.Contains(Hash) ||
                        AmbiguousMissingLiveHashes.Contains(Hash))
                    {
                        return;
                    }

                    if (UniqueMissingLiveObjects.Contains(Hash))
                    {
                        UniqueMissingLiveObjects.Remove(Hash);
                        AmbiguousMissingLiveHashes.Add(Hash);
                        return;
                    }

                    UniqueMissingLiveObjects.Add(Hash, Object);
                },
                /* bIncludeNestedObjects */ true);
        }

        if (!bCookCommandletMode && !UniqueMissingLiveObjects.IsEmpty())
        {
            TArray<uint64> SyntheticFunctionHashesToSkip;
            for (const TPair<uint64, UObject*>& Pair : UniqueMissingLiveObjects)
            {
                if (Pair.Value && Pair.Value->IsA<UFunction>())
                {
                    SyntheticFunctionHashesToSkip.Add(Pair.Key);
                }
            }

            for (const uint64 FunctionHash : SyntheticFunctionHashesToSkip)
            {
                if (EditorFilteredRequiredHashes.Remove(FunctionHash) > 0)
                {
                    ++EditorSyntheticUFunctionHashSkipped;
                }
                MissingRequiredHashesBeforeSynthetic.Remove(FunctionHash);
                UniqueMissingLiveObjects.Remove(FunctionHash);
                EditorSuperOverlayParentHashes
                    .FindOrAdd(PackageId)
                    .Add(FunctionHash);
            }

            if (!SyntheticFunctionHashesToSkip.IsEmpty())
            {
                UE_LOG(
                    LogSquadCookedMount,
                    Display,
                    TEXT("SCM_FIX LINKER_REINDEX EDITOR_SYNTHETIC_UFUNCTION_SKIP | reason='%s' | package='%s' | id=0x%016llX | liveUFunctionHashes=%d | mutation=NO | owner=GENERIC_SUPER_OVERLAY"),
                    Reason ? Reason : TEXT("<none>"),
                    *PackageNameText,
                    static_cast<unsigned long long>(PackageId.Value()),
                    SyntheticFunctionHashesToSkip.Num());
            }

            RequiredHashes = &EditorFilteredRequiredHashes;
            if (RequiredHashes->IsEmpty())
            {
                continue;
            }
        }

        // Interactive editor safety policy (v6.2): do not force an already
        // loaded vanilla package through another full AsyncLoading2/EndLoad
        // lifecycle merely because LoaderImport is not currently pinned.
        //
        // UE5.7 clears LoaderImport pins when package refs are released, while
        // the GlobalImportStore mapping itself remains. Therefore the old
        // pre-check made ordinary, already-correct packages look unregistered
        // and caused v6.1 to MarkAsUnloaded()+LoadPackageAsync 1572 packages.
        // MarkAsUnloaded clears both bHasBeenFullyLoaded and RF_WasLoaded, so
        // that broad pass is a real package re-load lifecycle and can perturb
        // editor/PIE state.
        //
        // In interactive mode only run the expensive hybrid reindex when the
        // exact required hashes prove that stock UE cannot register the object:
        //   1) a unique linker export is bExportLoadFailed but has a valid live
        //      UObject; or
        //   2) the required hash is absent from ExportMap but has one exact live
        //      UObject match (synthetic bridge).
        // Cook commandlets keep the v6.1 behavior unchanged.
        bool bHasRecoverableFailedExport = false;
        for (const TPair<uint64, int32>& Pair : UniqueRequiredHashExports)
        {
            if (!Linker->ExportMap.IsValidIndex(Pair.Value))
            {
                continue;
            }

            const FObjectExport& Candidate = Linker->ExportMap[Pair.Value];
            UObject* CandidateObject = Candidate.Object;
            if (Candidate.bExportLoadFailed && CandidateObject &&
                !CandidateObject->IsUnreachable() &&
                CandidateObject->GetOutermost() == Package)
            {
                bHasRecoverableFailedExport = true;
                break;
            }
        }

        const bool bHasRecoverableSyntheticExport =
            !UniqueMissingLiveObjects.IsEmpty();
        const bool bNeedsInteractiveSpecialBridge =
            bHasRecoverableFailedExport || bHasRecoverableSyntheticExport;

        if (!bCookCommandletMode && !bNeedsInteractiveSpecialBridge)
        {
            ++EditorStockSkipped;
            UE_LOG(
                LogSquadCookedMount,
                VeryVerbose,
                TEXT("SCM_FIX LINKER_REINDEX EDITOR_STOCK_SKIP | reason='%s' | package='%s' | id=0x%016llX | requiredHashes=%d | linkerResolved=%d | loaderPinsNow=%d | missingFromLinker=%d | ambiguousHashes=%d | mutation=NO"),
                Reason ? Reason : TEXT("<none>"),
                *PackageNameText,
                static_cast<unsigned long long>(PackageId.Value()),
                RequiredHashes->Num(),
                PreResolved,
                PreLoaderImport,
                MissingRequiredHashesBeforeSynthetic.Num(),
                AmbiguousRequiredHashes.Num());
            continue;
        }

        if (!bCookCommandletMode)
        {
            ++EditorSpecialCandidates;
        }

        if (const TWeakObjectPtr<UPackage>* PreviousAttempt =
                CrossLoaderRefreshAttempts.Find(PackageId))
        {
            if (PreviousAttempt->Get() == Package)
            {
                // Never mutate the same live editor package twice. This guard
                // applies to both the targeted editor bridge and the unchanged
                // cook path. A later PIE cycle may scan again, but it cannot
                // re-arm a package that was already processed in this process.
                ++AlreadyAttempted;
                continue;
            }
        }

        CrossLoaderRefreshAttempts.Add(PackageId, Package);

        // Append a temporary export chain for each unique live match. The
        // objects are already fully constructed, so FLinkerLoad::CreateExport
        // returns Export.Object immediately and never dereferences the placeholder
        // ClassIndex. OuterIndex is real/synthetic and exists only so UE5.7's
        // stock package-relative public-hash calculation produces the exact
        // cooked hash. The complete synthetic tail is removed in the completion
        // callback after AsyncLoading2 has detached the linker, but before the
        // AsyncPackage request is released.
        TArray<UObject*> SyntheticExportObjects;
        int32 SyntheticRequiredExportCount = 0;
        int32 SyntheticSupportExportCount = 0;
        int32 SyntheticBuildFailures = 0;

        TFunction<int32(UObject*)> EnsureSyntheticExportForLiveObject;
        EnsureSyntheticExportForLiveObject =
            [&](UObject* LiveObject) -> int32
            {
                if (!LiveObject || LiveObject == Package ||
                    LiveObject->IsUnreachable() ||
                    LiveObject->GetOutermost() != Package)
                {
                    return INDEX_NONE;
                }

                if (const int32* ExistingByObject =
                        ObjectToExportIndex.Find(LiveObject))
                {
                    return *ExistingByObject;
                }

                FString LiveRelativePath;
                const uint64 LiveHash =
                    SquadCookedMount::ComputeLiveObjectExportHash(
                        LiveObject,
                        Package,
                        LiveRelativePath);
                if (LiveHash && !AmbiguousAllHashes.Contains(LiveHash))
                {
                    if (const int32* ExistingByHash =
                            UniqueAllHashExports.Find(LiveHash))
                    {
                        ObjectToExportIndex.Add(LiveObject, *ExistingByHash);
                        return *ExistingByHash;
                    }
                }

                UObject* LiveOuter = LiveObject->GetOuter();
                FPackageIndex OuterIndex;
                if (LiveOuter && LiveOuter != Package)
                {
                    const int32 OuterExportIndex =
                        EnsureSyntheticExportForLiveObject(LiveOuter);
                    if (OuterExportIndex == INDEX_NONE)
                    {
                        return INDEX_NONE;
                    }
                    OuterIndex = FPackageIndex::FromExport(OuterExportIndex);
                }
                else if (LiveOuter != Package)
                {
                    return INDEX_NONE;
                }

                // CreateLinkerLoadExports treats a null ClassIndex as a
                // deliberately filtered/missing-class export before it calls
                // CreateExport. For an already-existing Object we only need a
                // valid non-null placeholder; CreateExport returns Object before
                // class resolution. Prefer an import slot, otherwise an
                // original export slot. Never point at the synthetic tail.
                FPackageIndex NonNullClassIndex;
                if (Linker->ImportMap.Num() > 0)
                {
                    NonNullClassIndex = FPackageIndex::FromImport(0);
                }
                else if (OriginalLinkerExportCount > 0)
                {
                    NonNullClassIndex = FPackageIndex::FromExport(0);
                }
                else
                {
                    return INDEX_NONE;
                }

                // Do not call FObjectExport(UObject*, bool) here. Although the
                // UE5.7 header declares it COREUOBJECT_API, some installed
                // SquadEditor import libraries do not expose that constructor
                // symbol to external plugins. Copying an existing export uses
                // the inline copy constructor and keeps this bridge ABI-only.
                if (OriginalLinkerExportCount <= 0)
                {
                    return INDEX_NONE;
                }

                const int32 NewExportIndex = Linker->ExportMap.Num();
                FObjectExport SyntheticExport = Linker->ExportMap[0];

                SyntheticExport.ObjectName = LiveObject->GetFName();
#if WITH_EDITORONLY_DATA
                SyntheticExport.OldClassName = NAME_None;
#endif
                SyntheticExport.OuterIndex = OuterIndex;
                SyntheticExport.ClassIndex = NonNullClassIndex;
                SyntheticExport.ThisIndex =
                    FPackageIndex::FromExport(NewExportIndex);
                SyntheticExport.SuperIndex = FPackageIndex();
                SyntheticExport.TemplateIndex = FPackageIndex();
                SyntheticExport.ObjectFlags = LiveObject->GetMaskedFlags(RF_Load);
                SyntheticExport.SerialSize = 0;
                SyntheticExport.SerialOffset = 0;
                SyntheticExport.ScriptSerializationStartOffset = 0;
                SyntheticExport.ScriptSerializationEndOffset = 0;
                SyntheticExport.Object = LiveObject;
                SyntheticExport.HashNext = INDEX_NONE;
                SyntheticExport.bForcedExport = false;
                SyntheticExport.bNotForClient = false;
                SyntheticExport.bNotForServer = false;
                SyntheticExport.bNotAlwaysLoadedForEditorGame = true;
                SyntheticExport.bIsAsset = false;
                SyntheticExport.bIsInheritedInstance = false;
                SyntheticExport.bGeneratePublicHash = true;
                SyntheticExport.bExportLoadFailed = false;
                SyntheticExport.bWasFiltered = false;
                SyntheticExport.PackageFlags = 0;
                SyntheticExport.FirstExportDependency = -1;
                SyntheticExport.SerializationBeforeSerializationDependencies = 0;
                SyntheticExport.CreateBeforeSerializationDependencies = 0;
                SyntheticExport.SerializationBeforeCreateDependencies = 0;
                SyntheticExport.CreateBeforeCreateDependencies = 0;

                Linker->ExportMap.Add(MoveTemp(SyntheticExport));

                FString SyntheticRelativePath;
                const uint64 SyntheticHash =
                    SquadCookedMount::ComputeLinkerLoadExportHash(
                        Linker,
                        NewExportIndex,
                        SyntheticRelativePath);
                if (!SyntheticHash || SyntheticHash != LiveHash)
                {
                    Linker->ExportMap.Pop(EAllowShrinking::No);
                    return INDEX_NONE;
                }

                ObjectToExportIndex.Add(LiveObject, NewExportIndex);
                if (!AmbiguousAllHashes.Contains(SyntheticHash))
                {
                    if (UniqueAllHashExports.Contains(SyntheticHash))
                    {
                        UniqueAllHashExports.Remove(SyntheticHash);
                        AmbiguousAllHashes.Add(SyntheticHash);
                    }
                    else
                    {
                        UniqueAllHashExports.Add(
                            SyntheticHash,
                            NewExportIndex);
                    }
                }
                SyntheticExportObjects.Add(LiveObject);
                return NewExportIndex;
            };

        for (const TPair<uint64, UObject*>& Pair : UniqueMissingLiveObjects)
        {
            const int32 BeforeCount = Linker->ExportMap.Num();
            const int32 RequiredExportIndex =
                EnsureSyntheticExportForLiveObject(Pair.Value);
            const int32 AddedForChain = Linker->ExportMap.Num() - BeforeCount;

            if (RequiredExportIndex == INDEX_NONE)
            {
                ++SyntheticBuildFailures;
                continue;
            }

            FString SyntheticRelativePath;
            const uint64 RegisteredHash =
                SquadCookedMount::ComputeLinkerLoadExportHash(
                    Linker,
                    RequiredExportIndex,
                    SyntheticRelativePath);
            if (RegisteredHash != Pair.Key)
            {
                ++SyntheticBuildFailures;
                continue;
            }

            ++SyntheticRequiredExportCount;
            if (AddedForChain > 1)
            {
                SyntheticSupportExportCount += AddedForChain - 1;
            }
        }

        const int32 SyntheticExportCount =
            Linker->ExportMap.Num() - OriginalLinkerExportCount;
        if (SyntheticExportCount > 0)
        {
            UE_LOG(
                LogSquadCookedMount,
                Display,
                TEXT("SCM_FIX LINKER_REINDEX SYNTHETIC_EXPORT_BRIDGE_ARMED | reason='%s' | package='%s' | id=0x%016llX | missingRequired=%d | uniqueLive=%d | requiredSynthetic=%d | supportSynthetic=%d | totalAdded=%d | liveAmbiguous=%d | liveAbsent=%d | buildFailures=%d | originalExports=%d"),
                Reason ? Reason : TEXT("<none>"),
                *PackageNameText,
                static_cast<unsigned long long>(PackageId.Value()),
                MissingRequiredHashesBeforeSynthetic.Num(),
                UniqueMissingLiveObjects.Num(),
                SyntheticRequiredExportCount,
                SyntheticSupportExportCount,
                SyntheticExportCount,
                AmbiguousMissingLiveHashes.Num(),
                MissingRequiredHashesBeforeSynthetic.Num() -
                    UniqueMissingLiveObjects.Num() -
                    AmbiguousMissingLiveHashes.Num(),
                SyntheticBuildFailures,
                OriginalLinkerExportCount);
        }

        TArray<int32> TemporarilyClearedLoadFailedExports;
        int32 SkippedFailedExportNoObject = 0;
        int32 SkippedFailedExportUnreachable = 0;
        int32 SkippedFailedExportWrongPackage = 0;
        for (const TPair<uint64, int32>& Pair : UniqueRequiredHashExports)
        {
            FObjectExport& LinkerExport = Linker->ExportMap[Pair.Value];
            if (!LinkerExport.bExportLoadFailed)
            {
                continue;
            }

            UObject* LiveObject = LinkerExport.Object;
            if (!LiveObject)
            {
                ++SkippedFailedExportNoObject;
                continue;
            }
            if (LiveObject->IsUnreachable())
            {
                ++SkippedFailedExportUnreachable;
                continue;
            }
            if (LiveObject->GetOutermost() != Package)
            {
                ++SkippedFailedExportWrongPackage;
                continue;
            }

            LinkerExport.bExportLoadFailed = false;
            TemporarilyClearedLoadFailedExports.Add(Pair.Value);
        }

        if (!TemporarilyClearedLoadFailedExports.IsEmpty())
        {
            UE_LOG(
                LogSquadCookedMount,
                Display,
                TEXT("SCM_FIX LINKER_REINDEX FAILED_EXPORT_BRIDGE_ARMED | reason='%s' | package='%s' | id=0x%016llX | promoted=%d | ambiguous=%d | noObject=%d | unreachable=%d | wrongPackage=%d"),
                Reason ? Reason : TEXT("<none>"),
                *PackageNameText,
                static_cast<unsigned long long>(PackageId.Value()),
                TemporarilyClearedLoadFailedExports.Num(),
                AmbiguousRequiredHashes.Num(),
                SkippedFailedExportNoObject,
                SkippedFailedExportUnreachable,
                SkippedFailedExportWrongPackage);
        }

        const bool bWasFullyLoaded = Package->bHasBeenFullyLoaded != 0;
        const bool bHadWasLoadedFlag = Package->HasAnyFlags(RF_WasLoaded);

        // Public UE5.7 API. Unlike the v2 direct bit write this clears both
        // bHasBeenFullyLoaded and RF_WasLoaded. That prevents the already-loaded
        // shortcut from winning before the hybrid LinkerLoad path gets a chance
        // to call StoreGlobalObject for existing linker exports.
        Package->MarkAsUnloaded();
        ++MarkedUnloaded;

        // Verify while the async package still owns its package ref. UE5.7
        // clears EInternalObjectFlags::LoaderImport when the last package ref
        // is released, so checking it after FlushAsyncLoading would produce a
        // false negative even when StoreGlobalObject populated PublicExportMap.
        bool bCompletionCalled = false;
        bool bCompletionSucceeded = false;
        bool bCompletionSamePackage = false;
        bool bCompletionVerified = false;
        bool bTemporaryFailedFlagsRestored = false;
        bool bSyntheticExportsRestored = SyntheticExportCount == 0;
        bool bSyntheticTailMismatch = false;
        int32 CompletionResolved = 0;
        int32 CompletionLoaderImports = 0;
        int32 CompletionMissingObjects = 0;
        FLinkerLoad* const OriginalLinker = Linker;

        FLoadPackageAsyncDelegate VerificationDelegate =
            FLoadPackageAsyncDelegate::CreateLambda(
                [Package, RequiredHashes, OriginalLinker,
                 TemporarilyClearedLoadFailedExports,
                 OriginalLinkerExportCount, SyntheticExportObjects,
                 SyntheticExportCount,
                 &bCompletionCalled, &bCompletionSucceeded,
                 &bCompletionSamePackage, &bCompletionVerified,
                 &bTemporaryFailedFlagsRestored,
                 &bSyntheticExportsRestored, &bSyntheticTailMismatch,
                 &CompletionResolved, &CompletionLoaderImports,
                 &CompletionMissingObjects](
                    const FName& LoadedPackageName,
                    UPackage* LoadedPackage,
                    EAsyncLoadingResult::Type Result)
                {
                    bCompletionCalled = true;
                    bCompletionSucceeded =
                        Result == EAsyncLoadingResult::Succeeded;
                    bCompletionSamePackage = LoadedPackage == Package;

                    FLinkerLoad* CompletionLinker =
                        LoadedPackage ? LoadedPackage->GetLinker() : nullptr;

                    if (bCompletionSucceeded && bCompletionSamePackage &&
                        CompletionLinker)
                    {
                        TSet<uint64> Remaining = *RequiredHashes;
                        for (int32 ExportIndex = 0;
                             ExportIndex < CompletionLinker->ExportMap.Num() &&
                             !Remaining.IsEmpty();
                             ++ExportIndex)
                        {
                            FString RelativePath;
                            const uint64 Hash =
                                SquadCookedMount::ComputeLinkerLoadExportHash(
                                    CompletionLinker,
                                    ExportIndex,
                                    RelativePath);
                            if (!Remaining.Remove(Hash))
                            {
                                continue;
                            }

                            ++CompletionResolved;
                            UObject* Object =
                                CompletionLinker->ExportMap[ExportIndex].Object;
                            if (!Object)
                            {
                                ++CompletionMissingObjects;
                                continue;
                            }
                            if (Object->HasAnyInternalFlags(
                                    EInternalObjectFlags::LoaderImport))
                            {
                                ++CompletionLoaderImports;
                            }
                        }

                        bCompletionVerified =
                            CompletionResolved == RequiredHashes->Num() &&
                            CompletionLoaderImports == RequiredHashes->Num() &&
                            CompletionMissingObjects == 0;
                    }

                    // Restore editor LinkerLoad metadata before AsyncPackage is
                    // released. The GlobalImportStore mapping written by the
                    // stock hybrid loader is independent from this diagnostic
                    // failure bit and remains available to external Zen imports.
                    if (OriginalLinker)
                    {
                        for (const int32 ExportIndex :
                             TemporarilyClearedLoadFailedExports)
                        {
                            if (OriginalLinker->ExportMap.IsValidIndex(ExportIndex))
                            {
                                OriginalLinker->ExportMap[ExportIndex].bExportLoadFailed = true;
                            }
                        }
                    }
                    bTemporaryFailedFlagsRestored = true;

                    if (OriginalLinker && SyntheticExportCount > 0)
                    {
                        bool bTailMatches =
                            OriginalLinker->ExportMap.Num() ==
                                OriginalLinkerExportCount + SyntheticExportCount &&
                            SyntheticExportObjects.Num() == SyntheticExportCount;
                        if (bTailMatches)
                        {
                            for (int32 SyntheticIndex = 0;
                                 SyntheticIndex < SyntheticExportCount;
                                 ++SyntheticIndex)
                            {
                                const int32 ExportIndex =
                                    OriginalLinkerExportCount + SyntheticIndex;
                                if (!OriginalLinker->ExportMap.IsValidIndex(ExportIndex) ||
                                    OriginalLinker->ExportMap[ExportIndex].Object !=
                                        SyntheticExportObjects[SyntheticIndex])
                                {
                                    bTailMatches = false;
                                    break;
                                }
                            }
                        }

                        if (bTailMatches)
                        {
                            OriginalLinker->ExportMap.SetNum(
                                OriginalLinkerExportCount,
                                EAllowShrinking::No);
                            bSyntheticExportsRestored = true;
                        }
                        else
                        {
                            bSyntheticTailMismatch = true;
                            bCompletionVerified = false;
                        }
                    }
                });

        const int32 RefreshRequestId = LoadPackageAsync(
            PackageNameText,
            MoveTemp(VerificationDelegate));
        if (RefreshRequestId != INDEX_NONE)
        {
            FlushAsyncLoading(RefreshRequestId);
        }

        // If the request could not reach its completion callback, still put
        // LinkerLoad metadata back exactly as we found it. This is deliberately
        // fail-closed: no failed-export promotion is allowed to leak beyond the
        // single reindex attempt.
        if (!bTemporaryFailedFlagsRestored && OriginalLinker)
        {
            for (const int32 ExportIndex : TemporarilyClearedLoadFailedExports)
            {
                if (OriginalLinker->ExportMap.IsValidIndex(ExportIndex))
                {
                    OriginalLinker->ExportMap[ExportIndex].bExportLoadFailed = true;
                }
            }
            bTemporaryFailedFlagsRestored = true;
        }

        if (!bSyntheticExportsRestored && OriginalLinker &&
            SyntheticExportCount > 0)
        {
            bool bTailMatches =
                OriginalLinker->ExportMap.Num() ==
                    OriginalLinkerExportCount + SyntheticExportCount &&
                SyntheticExportObjects.Num() == SyntheticExportCount;
            if (bTailMatches)
            {
                for (int32 SyntheticIndex = 0;
                     SyntheticIndex < SyntheticExportCount;
                     ++SyntheticIndex)
                {
                    const int32 ExportIndex =
                        OriginalLinkerExportCount + SyntheticIndex;
                    if (!OriginalLinker->ExportMap.IsValidIndex(ExportIndex) ||
                        OriginalLinker->ExportMap[ExportIndex].Object !=
                            SyntheticExportObjects[SyntheticIndex])
                    {
                        bTailMatches = false;
                        break;
                    }
                }
            }
            if (bTailMatches)
            {
                OriginalLinker->ExportMap.SetNum(
                    OriginalLinkerExportCount,
                    EAllowShrinking::No);
                bSyntheticExportsRestored = true;
            }
            else
            {
                bSyntheticTailMismatch = true;
            }
        }

        UPackage* RefreshedPackage = FindPackage(nullptr, *PackageNameText);
        const bool bRefreshSucceeded =
            RefreshRequestId != INDEX_NONE &&
            bCompletionCalled &&
            bCompletionSucceeded &&
            bCompletionSamePackage &&
            RefreshedPackage == Package &&
            Package->bHasBeenFullyLoaded != 0 &&
            Package->HasAnyFlags(RF_WasLoaded) &&
            !Package->HasAnyFlags(RF_NeedLoad | RF_NeedPostLoad) &&
            bSyntheticExportsRestored &&
            !bSyntheticTailMismatch;

        if (!bRefreshSucceeded)
        {
            ++FailedRefreshes;
            if (bWasFullyLoaded && !Package->bHasBeenFullyLoaded)
            {
                Package->MarkAsFullyLoaded();
            }
            if (bHadWasLoadedFlag && !Package->HasAnyFlags(RF_WasLoaded))
            {
                Package->SetFlags(RF_WasLoaded);
            }

            UE_LOG(
                LogSquadCookedMount,
                Warning,
                TEXT("SCM_FIX LINKER_REINDEX PACKAGE_FAIL | reason='%s' | package='%s' | id=0x%016llX | request=%d | samePackage=%s | fullyLoaded=%s | wasLoaded=%s | syntheticRestored=%s | syntheticTailMismatch=%s"),
                Reason ? Reason : TEXT("<none>"),
                *PackageNameText,
                static_cast<unsigned long long>(PackageId.Value()),
                RefreshRequestId,
                RefreshedPackage == Package ? TEXT("YES") : TEXT("NO"),
                Package->bHasBeenFullyLoaded ? TEXT("YES") : TEXT("NO"),
                Package->HasAnyFlags(RF_WasLoaded) ? TEXT("YES") : TEXT("NO"),
                bSyntheticExportsRestored ? TEXT("YES") : TEXT("NO"),
                bSyntheticTailMismatch ? TEXT("YES") : TEXT("NO"));
            continue;
        }

        ++RefreshedPackages;

        // Completion-time values were sampled before AsyncPackage->Release(),
        // while LoaderImport pins were still active. They therefore distinguish
        // a real StoreGlobalObject pass from the already-loaded empty-map
        // shortcut that made v2's refreshed=N counter misleading.
        ResolvedHashCount += CompletionResolved;
        LoaderImportHashCount += CompletionLoaderImports;

        if (bCompletionVerified)
        {
            ++VerifiedPackages;
            if (SyntheticExportCount > 0)
            {
                UE_LOG(
                    LogSquadCookedMount,
                    Display,
                    TEXT("SCM_FIX LINKER_REINDEX SYNTHETIC_EXPORT_BRIDGE_VERIFIED | reason='%s' | package='%s' | id=0x%016llX | requiredSynthetic=%d | supportSynthetic=%d | totalAdded=%d | requiredHashes=%d | loaderImports=%d | restored=%s"),
                    Reason ? Reason : TEXT("<none>"),
                    *PackageNameText,
                    static_cast<unsigned long long>(PackageId.Value()),
                    SyntheticRequiredExportCount,
                    SyntheticSupportExportCount,
                    SyntheticExportCount,
                    RequiredHashes->Num(),
                    CompletionLoaderImports,
                    bSyntheticExportsRestored ? TEXT("YES") : TEXT("NO"));
            }
            if (!TemporarilyClearedLoadFailedExports.IsEmpty())
            {
                UE_LOG(
                    LogSquadCookedMount,
                    Display,
                    TEXT("SCM_FIX LINKER_REINDEX FAILED_EXPORT_BRIDGE_VERIFIED | reason='%s' | package='%s' | id=0x%016llX | promoted=%d | requiredHashes=%d | loaderImports=%d | restored=YES"),
                    Reason ? Reason : TEXT("<none>"),
                    *PackageNameText,
                    static_cast<unsigned long long>(PackageId.Value()),
                    TemporarilyClearedLoadFailedExports.Num(),
                    RequiredHashes->Num(),
                    CompletionLoaderImports);
            }
            else
            {
                UE_LOG(
                    LogSquadCookedMount,
                    Verbose,
                    TEXT("SCM_FIX LINKER_REINDEX PACKAGE_VERIFIED | reason='%s' | package='%s' | id=0x%016llX | requiredHashes=%d | loaderImports=%d | linkerExports=%d | phase=COMPLETION"),
                    Reason ? Reason : TEXT("<none>"),
                    *PackageNameText,
                    static_cast<unsigned long long>(PackageId.Value()),
                    RequiredHashes->Num(),
                    CompletionLoaderImports,
                    Package->GetLinker() ? Package->GetLinker()->ExportMap.Num() : 0);
            }
        }
        else
        {
            ++FailedVerification;

            // v6 fallback diagnostic. The synthetic bridge above should have
            // registered every unique live match. Anything still unresolved at
            // this point is ambiguous, genuinely absent, or a synthetic-tail
            // build/restore failure. Re-scan read-only so the log preserves the
            // exact remaining hash state without attempting a second mutation.
            TSet<uint64> MissingRequiredHashes = *RequiredHashes;
            if (OriginalLinker)
            {
                for (int32 ExportIndex = 0;
                     ExportIndex < OriginalLinker->ExportMap.Num() &&
                     !MissingRequiredHashes.IsEmpty();
                     ++ExportIndex)
                {
                    FString RelativePath;
                    const uint64 Hash =
                        SquadCookedMount::ComputeLinkerLoadExportHash(
                            OriginalLinker,
                            ExportIndex,
                            RelativePath);
                    MissingRequiredHashes.Remove(Hash);
                }
            }

            TMap<uint64, UObject*> UniqueLiveHashObjects;
            TMap<uint64, FString> UniqueLiveHashPaths;
            TSet<uint64> AmbiguousLiveHashes;
            if (!MissingRequiredHashes.IsEmpty())
            {
                ForEachObjectWithOuter(
                    Package,
                    [Package, &MissingRequiredHashes,
                     &UniqueLiveHashObjects, &UniqueLiveHashPaths,
                     &AmbiguousLiveHashes](UObject* Object)
                    {
                        if (!Object || Object->IsUnreachable() ||
                            Object->GetOutermost() != Package)
                        {
                            return;
                        }

                        FString RelativePath;
                        const uint64 Hash =
                            SquadCookedMount::ComputeLiveObjectExportHash(
                                Object,
                                Package,
                                RelativePath);
                        if (!Hash || !MissingRequiredHashes.Contains(Hash) ||
                            AmbiguousLiveHashes.Contains(Hash))
                        {
                            return;
                        }

                        if (UniqueLiveHashObjects.Contains(Hash))
                        {
                            UniqueLiveHashObjects.Remove(Hash);
                            UniqueLiveHashPaths.Remove(Hash);
                            AmbiguousLiveHashes.Add(Hash);
                            return;
                        }

                        UniqueLiveHashObjects.Add(Hash, Object);
                        UniqueLiveHashPaths.Add(Hash, MoveTemp(RelativePath));
                    },
                    /* bIncludeNestedObjects */ true);
            }

            int32 LiveMatchedHashes = 0;
            int32 LiveAmbiguousHashes = 0;
            int32 LiveAbsentHashes = 0;
            for (const uint64 MissingHash : MissingRequiredHashes)
            {
                if (UObject* const* LiveObjectPtr =
                        UniqueLiveHashObjects.Find(MissingHash))
                {
                    UObject* LiveObject = *LiveObjectPtr;
                    ++LiveMatchedHashes;
                    const FString* RelativePath =
                        UniqueLiveHashPaths.Find(MissingHash);
                    UE_LOG(
                        LogSquadCookedMount,
                        Display,
                        TEXT("SCM_DIAG LINKER_REINDEX UNRESOLVED_HASH_LIVE_MATCH | package='%s' | id=0x%016llX | hash=0x%016llX | relativePath='%s' | object='%s' | class='%s' | linkerIndex=%d | objectLinker='%s' | flags=0x%08X | internalFlags=0x%08X"),
                        *PackageNameText,
                        static_cast<unsigned long long>(PackageId.Value()),
                        static_cast<unsigned long long>(MissingHash),
                        RelativePath ? **RelativePath : TEXT("<none>"),
                        *LiveObject->GetPathName(),
                        *LiveObject->GetClass()->GetPathName(),
                        LiveObject->GetLinkerIndex(),
                        LiveObject->GetLinker()
                            ? *LiveObject->GetLinker()->GetDebugName()
                            : TEXT("<none>"),
                        static_cast<uint32>(LiveObject->GetFlags()),
                        static_cast<uint32>(LiveObject->GetInternalFlags()));
                }
                else if (AmbiguousLiveHashes.Contains(MissingHash))
                {
                    ++LiveAmbiguousHashes;
                    UE_LOG(
                        LogSquadCookedMount,
                        Warning,
                        TEXT("SCM_DIAG LINKER_REINDEX UNRESOLVED_HASH_LIVE_AMBIGUOUS | package='%s' | id=0x%016llX | hash=0x%016llX"),
                        *PackageNameText,
                        static_cast<unsigned long long>(PackageId.Value()),
                        static_cast<unsigned long long>(MissingHash));
                }
                else
                {
                    ++LiveAbsentHashes;
                    UE_LOG(
                        LogSquadCookedMount,
                        Warning,
                        TEXT("SCM_DIAG LINKER_REINDEX UNRESOLVED_HASH_LIVE_ABSENT | package='%s' | id=0x%016llX | hash=0x%016llX"),
                        *PackageNameText,
                        static_cast<unsigned long long>(PackageId.Value()),
                        static_cast<unsigned long long>(MissingHash));
                }
            }

            UE_LOG(
                LogSquadCookedMount,
                Display,
                TEXT("SCM_DIAG LINKER_REINDEX UNRESOLVED_HASH_SCAN | package='%s' | id=0x%016llX | missingRequired=%d | liveMatched=%d | liveAmbiguous=%d | liveAbsent=%d | mutation=NO"),
                *PackageNameText,
                static_cast<unsigned long long>(PackageId.Value()),
                MissingRequiredHashes.Num(),
                LiveMatchedHashes,
                LiveAmbiguousHashes,
                LiveAbsentHashes);

            UE_LOG(
                LogSquadCookedMount,
                Warning,
                TEXT("SCM_FIX LINKER_REINDEX PACKAGE_UNVERIFIED | reason='%s' | package='%s' | id=0x%016llX | requiredHashes=%d | resolvedHashes=%d | loaderImports=%d | missingObjects=%d | promotedFailedExports=%d | completionCalled=%s | completionResult=%s | retry=NO"),
                Reason ? Reason : TEXT("<none>"),
                *PackageNameText,
                static_cast<unsigned long long>(PackageId.Value()),
                RequiredHashes->Num(),
                CompletionResolved,
                CompletionLoaderImports,
                CompletionMissingObjects,
                TemporarilyClearedLoadFailedExports.Num(),
                bCompletionCalled ? TEXT("YES") : TEXT("NO"),
                bCompletionSucceeded ? TEXT("SUCCEEDED") : TEXT("FAILED"));
        }
    }

    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("SCM_FIX LINKER_REINDEX PASS | reason='%s' | requested=%d | loaded=%d | linker=%d | alreadyAttempted=%d | alreadyVerified=%d | markedUnloaded=%d | refreshed=%d | verified=%d | refreshFailed=%d | verifyFailed=%d | busy=%d | nameMisses=%d | requiredHashes=%d | resolvedHashes=%d | loaderImportHashes=%d | editorStockSkipped=%d | editorSpecialCandidates=%d | editorSuperOverlayHashSkipped=%d | editorFailedUFunctionHashSkipped=%d | editorSyntheticUFunctionHashSkipped=%d | repeatMutation=NO"),
        Reason ? Reason : TEXT("<none>"),
        WorkIds.Num(),
        LoadedCandidates,
        LinkerCandidates,
        AlreadyAttempted,
        AlreadyVerified,
        MarkedUnloaded,
        RefreshedPackages,
        VerifiedPackages,
        FailedRefreshes,
        FailedVerification,
        BusyPackages,
        NameMisses,
        RequiredHashCount,
        ResolvedHashCount,
        LoaderImportHashCount,
        EditorStockSkipped,
        EditorSpecialCandidates,
        EditorSuperOverlayHashSkipped,
        EditorFailedUFunctionHashSkipped,
        EditorSyntheticUFunctionHashSkipped);

    return VerifiedPackages;
#else
    return 0;
#endif
}

void FSquadCookedMountModule::PrepareCrossLoaderParentsForExternalPackage(
    const FString& PackageName,
    const TCHAR* Reason)
{
#if WITH_EDITOR
    if (!bCrossLoaderImportIndexReady || bCrossLoaderRefreshInProgress ||
        PackageName.IsEmpty())
    {
        return;
    }

    const FName PackageFName(*PackageName);
    if (!bCookCommandletMode && IsInGameThread())
    {
        PrepareBlueprintDependencies(PackageFName);
    }
    FPackageId ExternalPackageId;
    if (const FPackageId* KnownId = ExternalPackageNameToId.Find(PackageFName))
    {
        ExternalPackageId = *KnownId;
    }
    else
    {
        ExternalPackageId = FPackageId::FromName(PackageFName);
    }

    const TArray<FPackageId>* Parents =
        ExternalPackageCrossLoaderParents.Find(ExternalPackageId);
    if (!Parents || Parents->IsEmpty())
    {
        return;
    }

    TArray<FPackageId> ParentsToRefresh;
    ParentsToRefresh.Reserve(Parents->Num());
    const TArray<FPackageId>* FunctionSuperParentsForRefresh =
        ExternalPackageStockUFunctionSuperParents.Find(ExternalPackageId);
    for (const FPackageId ParentPackageId : *Parents)
    {
        if (!FunctionSuperParentsForRefresh ||
            !FunctionSuperParentsForRefresh->Contains(ParentPackageId))
        {
            ParentsToRefresh.Add(ParentPackageId);
        }
    }

    if (!ParentsToRefresh.IsEmpty())
    {
        RefreshLoadedLinkerPackagesForZenImports(&ParentsToRefresh, Reason);
    }
#endif
}
