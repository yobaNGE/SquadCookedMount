#include "SquadCookedMount.h"
#include "CookedMountInternal.h"

namespace SquadCookedMount
{
    static UFunction* FindUniqueLiveUFunctionByExportHash(
        UPackage* Package,
        FLinkerLoad* Linker,
        uint64 PublicExportHash,
        int32& OutMatches,
        FString& OutRelativePath,
        bool& OutLinkerExportLoadFailed,
        bool& OutFoundViaLiveObjectFallback)
    {
        OutMatches = 0;
        OutRelativePath.Reset();
        OutLinkerExportLoadFailed = false;
        OutFoundViaLiveObjectFallback = false;
        if (!Package || PublicExportHash == 0)
        {
            return nullptr;
        }

        TSet<UFunction*> Candidates;
        TMap<UFunction*, FString> CandidatePaths;
        TMap<UFunction*, bool> CandidateLoadFailed;
        TSet<UFunction*> LinkerCandidates;

        if (Linker)
        {
            for (int32 ExportIndex = 0; ExportIndex < Linker->ExportMap.Num(); ++ExportIndex)
            {
                FString RelativePath;
                const uint64 CandidateHash = ComputeLinkerLoadExportHash(
                    Linker,
                    ExportIndex,
                    RelativePath);
                if (CandidateHash != PublicExportHash)
                {
                    continue;
                }

                const FObjectExport& Export = Linker->ExportMap[ExportIndex];
                UFunction* Function = Cast<UFunction>(Export.Object);
                if (!Function || Function->IsUnreachable() ||
                    Function->GetOutermost() != Package)
                {
                    continue;
                }

                Candidates.Add(Function);
                LinkerCandidates.Add(Function);
                CandidatePaths.FindOrAdd(Function) = RelativePath;
                CandidateLoadFailed.FindOrAdd(Function) = Export.bExportLoadFailed;
            }
        }

        // Blueprint regeneration can leave the authoritative UFunction alive
        // with linkerIndex=-1. Hash all live package objects using the same
        // package-relative CityHash algorithm and union them with linker hits.
        ForEachObjectWithOuter(
            Package,
            [Package, PublicExportHash, &Candidates, &CandidatePaths](UObject* Object)
            {
                UFunction* Function = Cast<UFunction>(Object);
                if (!Function || Function->IsUnreachable() ||
                    Function->GetOutermost() != Package)
                {
                    return;
                }

                FString RelativePath;
                const uint64 CandidateHash = ComputeLiveObjectExportHash(
                    Function,
                    Package,
                    RelativePath);
                if (CandidateHash != PublicExportHash)
                {
                    return;
                }

                Candidates.Add(Function);
                if (!CandidatePaths.Contains(Function))
                {
                    CandidatePaths.Add(Function, RelativePath);
                }
            },
            /* bIncludeNestedObjects */ true);

        OutMatches = Candidates.Num();
        if (OutMatches != 1)
        {
            return nullptr;
        }

        UFunction* Result = *Candidates.CreateConstIterator();
        if (const FString* Path = CandidatePaths.Find(Result))
        {
            OutRelativePath = *Path;
        }
        if (const bool* bLoadFailed = CandidateLoadFailed.Find(Result))
        {
            OutLinkerExportLoadFailed = *bLoadFailed;
        }
        OutFoundViaLiveObjectFallback = !LinkerCandidates.Contains(Result);
        return Result;
    }

    struct FSCMLiveUFunctionScriptBindingDescriptor
    {
        FPackageId ParentPackageId;
        FName ParentPackageName = NAME_None;
        uint64 PublicExportHash = 0;
    };

    // AddScriptObject is designed for script objects with process lifetime.
    // Blueprint-generated UFunctions are not process-lifetime objects, so keep
    // every bridged real function strongly referenced and refresh the binding
    // after Blueprint compilation/reinstancing.
    static TMap<FPackageObjectIndex, TStrongObjectPtr<UObject>>
        GSCMLiveUFunctionScriptPins;
    static TMap<FPackageObjectIndex, FSCMLiveUFunctionScriptBindingDescriptor>
        GSCMLiveUFunctionScriptBindingDescriptors;
    static TSet<FPackageId> GSCMPreparingGenericSuperOverlayPackages;

    static FString MakeUFunctionBindingKey(
        FPackageId ParentPackageId,
        uint64 ParentPublicExportHash)
    {
        return FString::Printf(
            TEXT("%016llX_%016llX"),
            static_cast<unsigned long long>(ParentPackageId.Value()),
            static_cast<unsigned long long>(ParentPublicExportHash));
    }

    static bool RegisterLiveUFunctionScriptImport(
        UPackage* ParentPackage,
        UFunction* Function,
        uint64 ExpectedPublicExportHash,
        FPackageObjectIndex& OutScriptIndex,
        FString& OutScriptPath,
        const FPackageObjectIndex* ExpectedScriptIndex = nullptr)
    {
        OutScriptIndex = FPackageObjectIndex();
        OutScriptPath.Reset();
        if (!IsInGameThread() || !ParentPackage || !Function ||
            ExpectedPublicExportHash == 0 ||
            Function->IsUnreachable() ||
            Function->GetOutermost() != ParentPackage)
        {
            return false;
        }

        const FString RelativePath = Function->GetPathName(ParentPackage);
        if (RelativePath.IsEmpty())
        {
            return false;
        }

        // AsyncLoading2 hashes script imports from a normalized object path.
        // Register the real regenerated/class-owned UFunction under the same
        // package-relative path, then point the external Zen header at that
        // ScriptImport. This avoids transient-package surrogate UFunctions.
        OutScriptPath = Function->GetPathName();
        OutScriptIndex = FPackageObjectIndex::FromScriptPath(
            FStringView(*OutScriptPath, OutScriptPath.Len()));

        const FString RegistrationPath = FString::Printf(
            TEXT("%s/%s"),
            *ParentPackage->GetName(),
            *RelativePath);
        const FPackageObjectIndex RegistrationIndex =
            FPackageObjectIndex::FromScriptPath(
                FStringView(*RegistrationPath, RegistrationPath.Len()));
        if (!OutScriptIndex.IsScriptImport() ||
            RegistrationIndex != OutScriptIndex ||
            (ExpectedScriptIndex && OutScriptIndex != *ExpectedScriptIndex))
        {
            UE_LOG(
                LogSquadCookedMount,
                Error,
                TEXT("SCM_FIX UFUNCTION_LIVE_SCRIPT_PATH_MISMATCH | function='%s' | relative='%s' | registration='%s' | objectIndex=0x%016llX | registrationIndex=0x%016llX | mutation=NO"),
                *OutScriptPath,
                *RelativePath,
                *RegistrationPath,
                static_cast<unsigned long long>(OutScriptIndex.Value()),
                static_cast<unsigned long long>(RegistrationIndex.Value()));
            OutScriptIndex = FPackageObjectIndex();
            OutScriptPath.Reset();
            return false;
        }

        FString VerifiedRelativePath;
        const uint64 VerifiedPublicHash =
            ComputeLiveObjectExportHash(
                Function,
                ParentPackage,
                VerifiedRelativePath);
        // ComputeLiveObjectExportHash returns the normalized Zen public-export
        // identity (lowercase, '/'-separated). Function->GetPathName(ParentPackage)
        // returns an Unreal object path (for example Class:Function). Comparing
        // those strings directly rejects valid Blueprint UFunctions. Verify the
        // same cooked PublicExportHash that selected this live function instead,
        // and do it before touching AsyncLoading2's ScriptObjects table.
        if (VerifiedPublicHash != ExpectedPublicExportHash)
        {
            UE_LOG(
                LogSquadCookedMount,
                Error,
                TEXT("SCM_FIX UFUNCTION_LIVE_PUBLIC_HASH_MISMATCH | function='%s' | relative='%s' | normalized='%s' | expectedHash=0x%016llX | verifiedHash=0x%016llX | mutation=NO"),
                *OutScriptPath,
                *RelativePath,
                *VerifiedRelativePath,
                static_cast<unsigned long long>(ExpectedPublicExportHash),
                static_cast<unsigned long long>(VerifiedPublicHash));
            return false;
        }

        NotifyRegistrationEvent(
            ParentPackage->GetFName(),
            FName(*RelativePath),
            ENotifyRegistrationType::NRT_NoExportObject,
            ENotifyRegistrationPhase::NRP_Finished,
            nullptr,
            true,
            Function);

        GSCMLiveUFunctionScriptPins.Add(
            OutScriptIndex,
            TStrongObjectPtr<UObject>(Function));
        FSCMLiveUFunctionScriptBindingDescriptor Descriptor;
        Descriptor.ParentPackageId =
            FPackageId::FromName(ParentPackage->GetFName());
        Descriptor.ParentPackageName = ParentPackage->GetFName();
        Descriptor.PublicExportHash = VerifiedPublicHash;
        GSCMLiveUFunctionScriptBindingDescriptors.Add(
            OutScriptIndex,
            MoveTemp(Descriptor));
        return true;
    }

    static TSharedPtr<FSCMGenericBlueprintSuperIoOverlayBackend>
        GSCMGenericBlueprintSuperOverlay;
}

struct FSCMPackageReaders
{
    TMap<FString, TUniquePtr<FIoStoreReader>> Readers;

    FIoStoreReader* GetReader(const FString& Utoc)
    {
        if (TUniquePtr<FIoStoreReader>* Existing = Readers.Find(Utoc))
        {
            return Existing->Get();
        }
        TUniquePtr<FIoStoreReader> NewReader = MakeUnique<FIoStoreReader>();
        TMap<FGuid, FAES::FAESKey> Keys;
        if (!NewReader->Initialize(
                SquadCookedMount::RemoveUtocExtension(Utoc), Keys).IsOk())
        {
            return nullptr;
        }
        FIoStoreReader* Result = NewReader.Get();
        Readers.Add(Utoc, MoveTemp(NewReader));
        return Result;
    }
};

bool FSquadCookedMountModule::PrepareGenericBlueprintSuperOverlayForPackage(
    const FString& PackageName,
    FSCMPackageReaders& Readers)
{
#if WITH_EDITOR
    if (bCookCommandletMode || !bCrossLoaderImportIndexReady ||
        PackageName.IsEmpty() ||
        !IsInGameThread() || !FIoDispatcher::IsInitialized() ||
        MountedPakPaths.IsEmpty())
    {
        return false;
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
    if (!bExternal)
    {
        return false;
    }

    const FName PackageFName(*PackageName);
    FPackageId PackageId = FPackageId::FromName(PackageFName);
    if (const FPackageId* KnownId = ExternalPackageNameToId.Find(PackageFName))
    {
        PackageId = *KnownId;
    }
    if (!PackageId.IsValid())
    {
        return false;
    }

    // The indexed header proves neither local nor recursive SuperIndex work is possible.
    if (ExternalPackageSourceUtocs.Contains(PackageId) &&
        !ExternalPackagesWithSuperImports.Contains(PackageId))
    {
        return false;
    }

    if (SquadCookedMount::GSCMPreparingGenericSuperOverlayPackages.Contains(PackageId))
    {
        return false;
    }
    SquadCookedMount::GSCMPreparingGenericSuperOverlayPackages.Add(PackageId);
    ON_SCOPE_EXIT
    {
        SquadCookedMount::GSCMPreparingGenericSuperOverlayPackages.Remove(PackageId);
    };

    // The package-data chunk has to be replaced before Zen starts creating
    // exports. If the external package is already live, changing the backend
    // now would only affect a future reload and could make diagnostics lie.
    UPackage* ExistingExternalPackage = FindPackage(nullptr, *PackageName);
    if (ExistingExternalPackage &&
        (ExistingExternalPackage->bHasBeenFullyLoaded ||
         ExistingExternalPackage->HasAnyFlags(RF_WasLoaded | RF_LoadCompleted)))
    {
        return false;
    }

    TArray<uint8> PackageData;
    // Read from the same container as the indexed import table, even when PAKs overlap.
    FString SourceUtoc;
    FString ReadError;
    if (const FString* IndexedSource = ExternalPackageSourceUtocs.Find(PackageId))
    {
        SourceUtoc = *IndexedSource;
        FIoStoreReader* Reader = Readers.GetReader(SourceUtoc);
        if (!Reader)
        {
            UE_LOG(LogSquadCookedMount, Warning, TEXT("Cannot open indexed container '%s' for '%s'"), *SourceUtoc, *PackageName);
            return false;
        }
        TIoStatusOr<FIoBuffer> Data = Reader->Read(CreatePackageDataChunkId(PackageId), FIoReadOptions());
        if (!Data.IsOk() || !Data.ValueOrDie().DataSize() || Data.ValueOrDie().DataSize() > MAX_int32)
        {
            UE_LOG(LogSquadCookedMount, Warning, TEXT("Invalid indexed package '%s' in '%s'"), *PackageName, *SourceUtoc);
            return false;
        }
        FIoBuffer Buffer = Data.ConsumeValueOrDie();
        PackageData.Append(Buffer.Data(), static_cast<int32>(Buffer.DataSize()));
    }
    else if (!SquadCookedMount::ReadDiagnosticPackageData(
            MountedPakPaths,
            PackageId,
            PackageData,
            SourceUtoc,
            ReadError))
    {
        UE_LOG(
            LogSquadCookedMount,
            Warning,
            TEXT("SCM_FIX GENERIC_SUPER_OVERLAY_READ_FAIL | package='%s' | id=0x%016llX | error='%s' | mutation=NO"),
            *PackageName,
            static_cast<unsigned long long>(PackageId.Value()),
            *ReadError);
        return false;
    }

    SquadCookedMount::FDiagnosticZenHeaderView Header;
    FString ParseError;
    if (!SquadCookedMount::ParseDiagnosticZenHeader(
            PackageData,
            Header,
            ParseError) || Header.PackageName != PackageFName)
    {
        UE_LOG(
            LogSquadCookedMount,
            Warning,
            TEXT("SCM_FIX GENERIC_SUPER_OVERLAY_PARSE_FAIL | package='%s' | source='%s' | error='%s'"),
            *PackageName,
            *SourceUtoc,
            *ParseError);
        return false;
    }

    TArray<FPackageId> ImportedPackageIds;
    bool bImportedIdsFromIndex = false;
    if (const TArray<FPackageId>* IndexedImportedIds =
            ExternalPackageImportedPackageIds.Find(PackageId))
    {
        ImportedPackageIds = *IndexedImportedIds;
        bImportedIdsFromIndex = !ImportedPackageIds.IsEmpty();
    }

    // Fallback for packages discovered after the initial immutable container scan.
    // Indexed startup targets should never need this path.
    if (ImportedPackageIds.IsEmpty())
    {
        FPackageStore& PackageStore = FPackageStore::Get();
        FPackageStoreReadScope ReadScope(PackageStore);
        FPackageStoreEntry Entry;
        const EPackageStoreEntryStatus Status =
            PackageStore.GetPackageStoreEntry(PackageId, PackageFName, Entry);
        if (Status == EPackageStoreEntryStatus::Ok)
        {
            ImportedPackageIds.Append(
                Entry.ImportedPackageIds.GetData(),
                Entry.ImportedPackageIds.Num());
        }
    }
    if (ImportedPackageIds.IsEmpty())
    {
        UE_LOG(
            LogSquadCookedMount,
            Warning,
            TEXT("SCM_FIX GENERIC_SUPER_OVERLAY_IMPORT_IDS_MISSING | package='%s' | id=0x%016llX | indexedEntry=%s | mutation=NO"),
            *PackageName,
            static_cast<unsigned long long>(PackageId.Value()),
            ExternalPackageImportedPackageIds.Contains(PackageId) ? TEXT("YES_EMPTY") : TEXT("NO"));
        return false;
    }

    FString InspectPackage;
    if (FParse::Value(FCommandLine::Get(), TEXT("SCMInspectPackage="), InspectPackage) &&
        PackageName.Equals(InspectPackage, ESearchCase::IgnoreCase))
    {
        for (const FExportMapEntry& Export : Header.ExportMap)
        {
            FName Parent;
            if (Export.TemplateIndex.IsPackageImport())
            {
                const uint32 Index = Export.TemplateIndex.ToPackageImportRef().GetImportedPackageIndex();
                if (Index < static_cast<uint32>(ImportedPackageIds.Num()))
                {
                    Parent = CrossLoaderParentPackageNames.FindRef(ImportedPackageIds[Index]);
                }
            }
            UE_LOG(LogSquadCookedMount, Display,
                TEXT("ZEN_EXPORT name='%s' template=0x%llX parent='%s' filter=%d size=%llu"),
                *Header.NameMap.GetName(Export.ObjectName).ToString(),
                static_cast<unsigned long long>(Export.TemplateIndex.Value()), *Parent.ToString(),
                static_cast<int32>(Export.FilterFlags), static_cast<unsigned long long>(Export.CookedSerialSize));
        }
    }

    // Stock UFunction SuperStruct parents are first-loaded by the JIT preflight
    // before this function runs. Other stock dependencies remain PackageImports
    // and are handled by the LinkerLoad reindex bridge / AsyncLoading2.

    // Prepare only the external packages that are actual UFunction SuperIndex
    // parents of this package. This is metadata preparation only: it never
    // loads an external parent package and therefore leaves AsyncLoading2's
    // dependency scheduler in charge of external->external load order.
    for (const FExportMapEntry& Export : Header.ExportMap)
    {
        if (!Export.SuperIndex.IsPackageImport())
        {
            continue;
        }
        const FPackageImportReference ImportRef =
            Export.SuperIndex.ToPackageImportRef();
        const uint32 ImportedPackageIndex =
            ImportRef.GetImportedPackageIndex();
        if (ImportedPackageIndex >= static_cast<uint32>(ImportedPackageIds.Num()))
        {
            continue;
        }
        const FPackageId ParentPackageId =
            ImportedPackageIds[ImportedPackageIndex];
        if (!SquadCookedMount::GSCMExternalPackageIds.Contains(ParentPackageId) ||
            ParentPackageId == PackageId)
        {
            continue;
        }

        FName ParentPackageName = NAME_None;
        if (Header.ImportedPackageNames.IsValidIndex(
                static_cast<int32>(ImportedPackageIndex)))
        {
            ParentPackageName =
                Header.ImportedPackageNames[ImportedPackageIndex];
        }
        if (ParentPackageName.IsNone())
        {
            for (const TPair<FName, FPackageId>& Pair : ExternalPackageNameToId)
            {
                if (Pair.Value == ParentPackageId)
                {
                    ParentPackageName = Pair.Key;
                    break;
                }
            }
        }
        if (!ParentPackageName.IsNone())
        {
            PrepareGenericBlueprintSuperOverlayForPackage(
                ParentPackageName.ToString(), Readers);
        }
    }

    // JIT bridge for stock Blueprint UFunctions. The external package is
    // patched only after its exact stock UFunction parents are live. Real
    // regenerated/class-owned UFunctions are registered in AsyncLoading2 as
    // ScriptImports; no transient-package surrogate object is created.
    const FString FunctionClassPath = UFunction::StaticClass()->GetPathName();
    const FPackageObjectIndex FunctionClassIndex =
        FPackageObjectIndex::FromScriptPath(
            FStringView(*FunctionClassPath, FunctionClassPath.Len()));

    TMap<FPackageId, TSet<uint64>> LocalUFunctionSuperHashesByParent;
    for (const FExportMapEntry& Export : Header.ExportMap)
    {
        if (Export.ClassIndex != FunctionClassIndex ||
            !Export.SuperIndex.IsPackageImport())
        {
            continue;
        }

        const FPackageImportReference SuperRef =
            Export.SuperIndex.ToPackageImportRef();
        const uint32 SuperPackageIndex = SuperRef.GetImportedPackageIndex();
        const uint32 SuperHashIndex =
            SuperRef.GetImportedPublicExportHashIndex();
        if (SuperPackageIndex >= static_cast<uint32>(ImportedPackageIds.Num()) ||
            SuperHashIndex >= static_cast<uint32>(Header.ImportedPublicExportHashes.Num()))
        {
            continue;
        }

        const FPackageId ParentPackageId = ImportedPackageIds[SuperPackageIndex];
        const uint64 ParentPublicExportHash =
            Header.ImportedPublicExportHashes[SuperHashIndex];
        if (ParentPackageId.IsValid() && ParentPublicExportHash != 0 &&
            !SquadCookedMount::GSCMExternalPackageIds.Contains(ParentPackageId))
        {
            LocalUFunctionSuperHashesByParent
                .FindOrAdd(ParentPackageId)
                .Add(ParentPublicExportHash);
        }
    }

    struct FLiveUFunctionBinding
    {
        UFunction* Function = nullptr;
        FPackageObjectIndex ScriptIndex;
        FString ScriptPath;
        FString RelativePath;
        bool bLinkerExportLoadFailed = false;
        bool bLiveFallback = false;
    };

    TMap<FString, FLiveUFunctionBinding> LiveUFunctionBindings;
    int32 LiveScriptImports = 0;
    int32 LiveScriptSuperIndices = 0;
    int32 LiveScriptPrunedDependencies = 0;
    int32 LiveScriptMissingTargets = 0;
    int32 LiveScriptAmbiguousTargets = 0;
    int32 LiveScriptRegistrationFailures = 0;

    auto ResolveParentName =
        [this, &Header](uint32 ImportedPackageIndex, FPackageId ParentPackageId)
        {
            FName ParentPackageName = NAME_None;
            if (Header.ImportedPackageNames.IsValidIndex(
                    static_cast<int32>(ImportedPackageIndex)))
            {
                ParentPackageName = Header.ImportedPackageNames[ImportedPackageIndex];
            }
            if (ParentPackageName.IsNone())
            {
                if (const FName* KnownName =
                        CrossLoaderParentPackageNames.Find(ParentPackageId))
                {
                    ParentPackageName = *KnownName;
                }
            }
#if WITH_PACKAGEID_NAME_MAP
            if (ParentPackageName.IsNone())
            {
                ParentPackageName = ParentPackageId.GetName();
            }
#endif
            return ParentPackageName;
        };

    auto ResolveLiveUFunctionBinding =
        [&LiveUFunctionBindings,
         &LiveScriptMissingTargets,
         &LiveScriptAmbiguousTargets,
         &LiveScriptRegistrationFailures](
            FPackageId ParentPackageId,
            FName ParentPackageName,
            uint64 ParentPublicExportHash,
            FLiveUFunctionBinding*& OutBinding)
        {
            OutBinding = nullptr;
            const FString BindingKey = SquadCookedMount::MakeUFunctionBindingKey(
                ParentPackageId,
                ParentPublicExportHash);
            if (FLiveUFunctionBinding* Existing =
                    LiveUFunctionBindings.Find(BindingKey))
            {
                OutBinding = Existing;
                return true;
            }

            if (ParentPackageName.IsNone())
            {
                ++LiveScriptMissingTargets;
                return false;
            }

            UPackage* ParentPackage =
                FindPackage(nullptr, *ParentPackageName.ToString());
            FLinkerLoad* ParentLinker =
                ParentPackage ? ParentPackage->GetLinker() : nullptr;
            if (!ParentPackage)
            {
                ++LiveScriptMissingTargets;
                return false;
            }

            int32 ParentMatches = 0;
            FString ParentRelativePath;
            bool bParentExportLoadFailed = false;
            bool bParentFromLiveFallback = false;
            UFunction* ParentFunction =
                SquadCookedMount::FindUniqueLiveUFunctionByExportHash(
                    ParentPackage,
                    ParentLinker,
                    ParentPublicExportHash,
                    ParentMatches,
                    ParentRelativePath,
                    bParentExportLoadFailed,
                    bParentFromLiveFallback);
            if (ParentMatches != 1 || !ParentFunction)
            {
                if (ParentMatches > 1)
                {
                    ++LiveScriptAmbiguousTargets;
                }
                else
                {
                    ++LiveScriptMissingTargets;
                }
                return false;
            }

            FLiveUFunctionBinding Binding;
            Binding.Function = ParentFunction;
            Binding.RelativePath = ParentRelativePath;
            Binding.bLinkerExportLoadFailed = bParentExportLoadFailed;
            Binding.bLiveFallback = bParentFromLiveFallback;
            if (!SquadCookedMount::RegisterLiveUFunctionScriptImport(
                    ParentPackage,
                    ParentFunction,
                    ParentPublicExportHash,
                    Binding.ScriptIndex,
                    Binding.ScriptPath))
            {
                ++LiveScriptRegistrationFailures;
                return false;
            }

            FLiveUFunctionBinding& Stored =
                LiveUFunctionBindings.Add(BindingKey, MoveTemp(Binding));
            OutBinding = &Stored;
            return true;
        };

    const bool bDependencyLayoutValid =
        SquadCookedMount::ValidateZenDependencyBundleLayout(Header);

    // If an exact UFunction SuperIndex is also present in ImportMap, serialized
    // bytecode can reference the same function through that local import slot.
    // Converting ImportMap to ScriptImport requires removing dependency-bundle
    // entries for that slot because UE5.7 ConditionalCreateImport/
    // ConditionalSerializeImport assert PackageImport. If the dependency layout
    // cannot be validated, refuse the whole overlay instead of creating a
    // partially working function with broken bytecode references.
    bool bSharedUFunctionSuperImport = false;
    for (const FPackageObjectIndex& LocalImport : Header.ImportMap)
    {
        if (!LocalImport.IsPackageImport())
        {
            continue;
        }
        const FPackageImportReference Ref = LocalImport.ToPackageImportRef();
        const uint32 PackageIndex = Ref.GetImportedPackageIndex();
        const uint32 HashIndex = Ref.GetImportedPublicExportHashIndex();
        if (PackageIndex >= static_cast<uint32>(ImportedPackageIds.Num()) ||
            HashIndex >= static_cast<uint32>(Header.ImportedPublicExportHashes.Num()))
        {
            continue;
        }
        const FPackageId ParentPackageId = ImportedPackageIds[PackageIndex];
        const uint64 ParentPublicExportHash =
            Header.ImportedPublicExportHashes[HashIndex];
        const TSet<uint64>* SuperHashes =
            LocalUFunctionSuperHashesByParent.Find(ParentPackageId);
        if (SuperHashes && SuperHashes->Contains(ParentPublicExportHash))
        {
            bSharedUFunctionSuperImport = true;
            break;
        }
    }
    if (bSharedUFunctionSuperImport && !bDependencyLayoutValid)
    {
        UE_LOG(
            LogSquadCookedMount,
            Error,
            TEXT("SCM_FIX UFUNCTION_LIVE_BRIDGE_DEP_LAYOUT_INVALID | package='%s' | sharedSuperImport=YES | mutation=NO"),
            *PackageName);
        return false;
    }

    TSet<int32> LiveScriptLocalImportIndices;

    // Convert only imports proven to refer to a UFunction: either the exact
    // import is a UFunction SuperIndex in this package, or the stock refresh
    // previously classified that exact public hash as a broken UFunction.
    if (bDependencyLayoutValid)
    {
        for (int32 ImportIndex = 0;
             ImportIndex < Header.ImportMap.Num();
             ++ImportIndex)
        {
            const FPackageObjectIndex OriginalIndex = Header.ImportMap[ImportIndex];
            if (!OriginalIndex.IsPackageImport())
            {
                continue;
            }

            const FPackageImportReference ImportRef =
                OriginalIndex.ToPackageImportRef();
            const uint32 ImportedPackageIndex =
                ImportRef.GetImportedPackageIndex();
            const uint32 PublicHashIndex =
                ImportRef.GetImportedPublicExportHashIndex();
            if (ImportedPackageIndex >= static_cast<uint32>(ImportedPackageIds.Num()) ||
                PublicHashIndex >= static_cast<uint32>(Header.ImportedPublicExportHashes.Num()))
            {
                continue;
            }

            const FPackageId ParentPackageId =
                ImportedPackageIds[ImportedPackageIndex];
            const uint64 ParentPublicExportHash =
                Header.ImportedPublicExportHashes[PublicHashIndex];
            if (!ParentPackageId.IsValid() || ParentPublicExportHash == 0 ||
                SquadCookedMount::GSCMExternalPackageIds.Contains(ParentPackageId))
            {
                continue;
            }

            const TSet<uint64>* LocalSuperHashes =
                LocalUFunctionSuperHashesByParent.Find(ParentPackageId);
            const bool bLocalUFunctionSuperUse =
                LocalSuperHashes &&
                LocalSuperHashes->Contains(ParentPublicExportHash);
            if (!bLocalUFunctionSuperUse)
            {
                continue;
            }

            const FName ParentPackageName =
                ResolveParentName(ImportedPackageIndex, ParentPackageId);
            FLiveUFunctionBinding* Binding = nullptr;
            if (!ResolveLiveUFunctionBinding(
                    ParentPackageId,
                    ParentPackageName,
                    ParentPublicExportHash,
                    Binding) ||
                !Binding)
            {
                continue;
            }

            FPackageObjectIndex& MutableImport =
                const_cast<FPackageObjectIndex&>(Header.ImportMap[ImportIndex]);
            MutableImport = Binding->ScriptIndex;
            LiveScriptLocalImportIndices.Add(ImportIndex);
            EditorSuperOverlayParentHashes
                .FindOrAdd(ParentPackageId)
                .Add(ParentPublicExportHash);
            ++LiveScriptImports;

            UE_LOG(
                LogSquadCookedMount,
                Display,
                TEXT("SCM_FIX UFUNCTION_LIVE_SCRIPT_IMPORT | package='%s' | importIndex=%d | original=0x%016llX | parent='%s' | parentId=0x%016llX | publicHash=0x%016llX | target='%s' | scriptIndex=0x%016llX | localSuper=%s | parentLoadFailed=%s | liveFallback=%s"),
                *PackageName,
                ImportIndex,
                static_cast<unsigned long long>(OriginalIndex.Value()),
                *ParentPackageName.ToString(),
                static_cast<unsigned long long>(ParentPackageId.Value()),
                static_cast<unsigned long long>(ParentPublicExportHash),
                *Binding->ScriptPath,
                static_cast<unsigned long long>(Binding->ScriptIndex.Value()),
                bLocalUFunctionSuperUse ? TEXT("YES") : TEXT("NO"),
                Binding->bLinkerExportLoadFailed ? TEXT("YES") : TEXT("NO"),
                Binding->bLiveFallback ? TEXT("YES") : TEXT("NO"));
        }

        LiveScriptPrunedDependencies =
            SquadCookedMount::PruneZenDependenciesForLocalImports(
                Header,
                LiveScriptLocalImportIndices);
    }

    // A UFunction export may use a PackageImport SuperIndex without sharing
    // that exact index through ImportMap. Patch SuperIndex directly to the real
    // live ScriptImport so EventDrivenCreateExport receives a class-owned
    // UFunction and never a transient surrogate or null SuperStruct.
    for (int32 ExportIndex = 0; ExportIndex < Header.ExportMap.Num(); ++ExportIndex)
    {
        const FExportMapEntry& Export = Header.ExportMap[ExportIndex];
        if (Export.ClassIndex != FunctionClassIndex ||
            !Export.SuperIndex.IsPackageImport())
        {
            continue;
        }

        const FPackageImportReference ImportRef =
            Export.SuperIndex.ToPackageImportRef();
        const uint32 ImportedPackageIndex = ImportRef.GetImportedPackageIndex();
        const uint32 PublicHashIndex =
            ImportRef.GetImportedPublicExportHashIndex();
        if (ImportedPackageIndex >= static_cast<uint32>(ImportedPackageIds.Num()) ||
            PublicHashIndex >= static_cast<uint32>(Header.ImportedPublicExportHashes.Num()))
        {
            continue;
        }

        const FPackageId ParentPackageId =
            ImportedPackageIds[ImportedPackageIndex];
        const uint64 ParentPublicExportHash =
            Header.ImportedPublicExportHashes[PublicHashIndex];
        if (!ParentPackageId.IsValid() || ParentPublicExportHash == 0 ||
            SquadCookedMount::GSCMExternalPackageIds.Contains(ParentPackageId))
        {
            continue;
        }

        const FName ParentPackageName =
            ResolveParentName(ImportedPackageIndex, ParentPackageId);
        FLiveUFunctionBinding* Binding = nullptr;
        if (!ResolveLiveUFunctionBinding(
                ParentPackageId,
                ParentPackageName,
                ParentPublicExportHash,
                Binding) ||
            !Binding)
        {
            continue;
        }

        FExportMapEntry& MutableExport =
            const_cast<FExportMapEntry&>(Header.ExportMap[ExportIndex]);
        const uint64 OriginalSuperValue = MutableExport.SuperIndex.Value();
        MutableExport.SuperIndex = Binding->ScriptIndex;
        EditorSuperOverlayParentHashes
            .FindOrAdd(ParentPackageId)
            .Add(ParentPublicExportHash);
        ++LiveScriptSuperIndices;

        UE_LOG(
            LogSquadCookedMount,
            Verbose,
            TEXT("SCM_FIX UFUNCTION_LIVE_SUPER_IMPORT | package='%s' | export='%s' | exportIndex=%d | originalSuper=0x%016llX | parent='%s' | parentId=0x%016llX | parentHash=0x%016llX | target='%s' | scriptIndex=0x%016llX | parentLoadFailed=%s | liveFallback=%s"),
            *PackageName,
            *Header.NameMap.GetName(Export.ObjectName).ToString(),
            ExportIndex,
            static_cast<unsigned long long>(OriginalSuperValue),
            *ParentPackageName.ToString(),
            static_cast<unsigned long long>(ParentPackageId.Value()),
            static_cast<unsigned long long>(ParentPublicExportHash),
            *Binding->ScriptPath,
            static_cast<unsigned long long>(Binding->ScriptIndex.Value()),
            Binding->bLinkerExportLoadFailed ? TEXT("YES") : TEXT("NO"),
            Binding->bLiveFallback ? TEXT("YES") : TEXT("NO"));
    }

    if (LiveScriptSuperIndices == 0 && LiveScriptImports == 0)
    {
        UE_LOG(
            LogSquadCookedMount,
            Warning,
            TEXT("SCM_FIX GENERIC_SUPER_OVERLAY_NO_BINDINGS | package='%s' | id=0x%016llX | importedIds=%d | importedIdSource=%s | localSuperParents=%d | missingTargets=%d | ambiguousTargets=%d | registrationFailures=%d | mutation=NO"),
            *PackageName,
            static_cast<unsigned long long>(PackageId.Value()),
            ImportedPackageIds.Num(),
            bImportedIdsFromIndex ? TEXT("INDEX") : TEXT("PACKAGE_STORE"),
            LocalUFunctionSuperHashesByParent.Num(),
            LiveScriptMissingTargets,
            LiveScriptAmbiguousTargets,
            LiveScriptRegistrationFailures);
        return false;
    }

    const FIoChunkId ChunkId = CreatePackageDataChunkId(PackageId);
    if (!SquadCookedMount::GSCMGenericBlueprintSuperOverlay.IsValid())
    {
        SquadCookedMount::GSCMGenericBlueprintSuperOverlay =
            MakeShared<SquadCookedMount::FSCMGenericBlueprintSuperIoOverlayBackend>();
        SquadCookedMount::GSCMGenericBlueprintSuperOverlay->AddOrReplaceChunk(
            ChunkId,
            MoveTemp(PackageData));
        FIoDispatcher::Get().Mount(
            SquadCookedMount::GSCMGenericBlueprintSuperOverlay.ToSharedRef(),
            1000);
        bGenericBlueprintSuperIoOverlayMounted = true;
    }
    else
    {
        SquadCookedMount::GSCMGenericBlueprintSuperOverlay->AddOrReplaceChunk(
            ChunkId,
            MoveTemp(PackageData));
        bGenericBlueprintSuperIoOverlayMounted = true;
    }

    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("SCM_FIX GENERIC_SUPER_OVERLAY_READY | package='%s' | id=0x%016llX | importedIdSource=%s | liveScriptSuperIndices=%d | liveScriptImports=%d | prunedDependencies=%d | missingTargets=%d | ambiguousTargets=%d | registrationFailures=%d | dependencyLayout=%s | overlayChunks=%d | surrogateUFunctions=NO | diskFilesModified=NO | hardcodedAssets=NO"),
        *PackageName,
        static_cast<unsigned long long>(PackageId.Value()),
        bImportedIdsFromIndex ? TEXT("INDEX") : TEXT("PACKAGE_STORE"),
        LiveScriptSuperIndices,
        LiveScriptImports,
        LiveScriptPrunedDependencies,
        LiveScriptMissingTargets,
        LiveScriptAmbiguousTargets,
        LiveScriptRegistrationFailures,
        bDependencyLayoutValid ? TEXT("VALID") : TEXT("INVALID_FAIL_CLOSED"),
        SquadCookedMount::GSCMGenericBlueprintSuperOverlay->NumChunks());

    return true;
#else
    return false;
#endif
}
void FSquadCookedMountModule::PrepareRequestedBlueprints(const TMap<FName, FPackageId>& Requested)
{
#if WITH_EDITOR
    if (bCookCommandletMode || !bCrossLoaderImportIndexReady ||
        !IsInGameThread() || !FIoDispatcher::IsInitialized())
    {
        return;
    }

    const double PreArmStart = FPlatformTime::Seconds();
    double ParentLoadSeconds = 0.0;

    // FCoreDelegates::OnSyncLoadPackage/GetOnAsyncLoadPackage only observe
    // explicit load requests. Zen dependencies created recursively inside
    // AsyncLoading2 do not pass through those delegates. Pre-arm the narrow
    // set discovered from immutable cooked headers so an external Blueprint is
    // already patched even when it is reached only as a dependency of an
    // editor/source package (for example BP_MI28 through BP_MI28_Child).
    TSet<FPackageId> RequiredParentIds;
    for (const auto& Pair : Requested)
    {
        if (const auto* Parents = ExternalPackageStockUFunctionSuperParents.Find(Pair.Value))
        {
            RequiredParentIds.Append(*Parents);
        }
        if (const auto* Parents = NestedTemplateParents.Find(Pair.Value))
        {
            RequiredParentIds.Append(*Parents);
        }
    }

    TArray<FPackageId> SortedParentIds = RequiredParentIds.Array();
    SortedParentIds.Sort(
        [](const FPackageId& A, const FPackageId& B)
        {
            return A.Value() < B.Value();
        });

    int32 ParentAlreadyLoaded = 0;
    int32 ParentLoadedNow = 0;
    int32 ParentLoadFailed = 0;
    int32 ParentNameMissing = 0;

    // Loading a stock parent can itself broadcast OnSyncLoadPackage. Suppress
    // recursive JIT work while this deterministic parent-first phase runs.
    {
        TGuardValue<bool> ParentLoadGuard(
            bCrossLoaderRefreshInProgress,
            true);

        for (const FPackageId ParentId : SortedParentIds)
        {
            FName ParentName = NAME_None;
            if (const FName* KnownName =
                    CrossLoaderParentPackageNames.Find(ParentId))
            {
                ParentName = *KnownName;
            }
#if WITH_PACKAGEID_NAME_MAP
            if (ParentName.IsNone())
            {
                ParentName = ParentId.GetName();
            }
#endif
            if (ParentName.IsNone())
            {
                ++ParentNameMissing;
                continue;
            }

            const FString ParentNameText = ParentName.ToString();
            if (ParentNameText.StartsWith(
                    TEXT("/Script/"),
                    ESearchCase::IgnoreCase))
            {
                ++ParentAlreadyLoaded;
                continue;
            }

            UPackage* ParentPackage = FindPackage(nullptr, *ParentNameText);
            if (ParentPackage && ParentPackage->bHasBeenFullyLoaded)
            {
                ++ParentAlreadyLoaded;
                continue;
            }

            const double LoadStart = FPlatformTime::Seconds();
            ParentPackage = LoadPackage(nullptr, *ParentNameText, LOAD_None);
            const double LoadSeconds = FPlatformTime::Seconds() - LoadStart;
            ParentLoadSeconds += LoadSeconds;
            if (LoadSeconds >= 0.1 || SquadCookedMount::IsVerboseSCMDiagnosticsEnabled())
            {
                UE_LOG(LogSquadCookedMount, Display,
                    TEXT("PREARM_PARENT package='%s' inclusiveMs=%.2f"), *ParentNameText, LoadSeconds * 1000.0);
            }
            if (ParentPackage)
            {
                ++ParentLoadedNow;
            }
            else
            {
                ++ParentLoadFailed;
                UE_LOG(
                    LogSquadCookedMount,
                    Warning,
                    TEXT("SCM_FIX UFUNCTION_PREARM_PARENT_LOAD_FAIL | parent='%s' | id=0x%016llX"),
                    *ParentNameText,
                    static_cast<unsigned long long>(ParentId.Value()));
            }
        }
    }

    // These parents may have been absent from the initial post-registry pass.
    // Only the existing exact-match, one-shot bridge can repair their missing templates.
    RefreshLoadedLinkerPackagesForZenImports(&SortedParentIds, TEXT("LoadedBlueprintParents"));

    struct FPreArmTarget
    {
        FString PackageName;
        FPackageId PackageId;
    };

    TArray<FPreArmTarget> Targets;
    Targets.Reserve(Requested.Num());
    for (const auto& Pair : Requested)
    {
        if (PreparedBlueprintPackages.Contains(Pair.Value) ||
            !ExternalPackageStockUFunctionSuperParents.Contains(Pair.Value))
        {
            continue;
        }

        FPreArmTarget& Target = Targets.AddDefaulted_GetRef();
        Target.PackageName = Pair.Key.ToString();
        Target.PackageId = Pair.Value;
    }
    Targets.Sort(
        [](const FPreArmTarget& A, const FPreArmTarget& B)
        {
            return A.PackageName < B.PackageName;
        });

    TGuardValue<bool> OverlayGuard(bCrossLoaderRefreshInProgress, true);
    FSCMPackageReaders BatchReaders;
    int32 OverlayPrepared = 0;
    int32 OverlayFailed = 0;
    int32 AlreadyLive = 0;
    for (const FPreArmTarget& Target : Targets)
    {
        if (UPackage* Existing = FindPackage(nullptr, *Target.PackageName))
        {
            if (Existing->bHasBeenFullyLoaded ||
                Existing->HasAnyFlags(RF_WasLoaded | RF_LoadCompleted))
            {
                ++AlreadyLive;
                UE_LOG(
                    LogSquadCookedMount,
                    Warning,
                    TEXT("SCM_FIX UFUNCTION_PREARM_TOO_LATE | package='%s' | id=0x%016llX | mutation=NO"),
                    *Target.PackageName,
                    static_cast<unsigned long long>(Target.PackageId.Value()));
                continue;
            }
        }

        if (PrepareGenericBlueprintSuperOverlayForPackage(
                Target.PackageName,
                BatchReaders))
        {
            PreparedBlueprintPackages.Add(Target.PackageId);
            ++OverlayPrepared;
        }
        else
        {
            ++OverlayFailed;
        }
    }

    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("SCM_FIX UFUNCTION_PREARM_SUMMARY | externalTargets=%d | uniqueStockParents=%d | parentAlreadyLoaded=%d | parentLoadedNow=%d | parentLoadFailed=%d | parentNameMissing=%d | overlaysPrepared=%d | overlaysFailed=%d | alreadyLiveTooLate=%d | parentLoadMs=%.2f | totalMs=%.2f"),
        Targets.Num(),
        SortedParentIds.Num(),
        ParentAlreadyLoaded,
        ParentLoadedNow,
        ParentLoadFailed,
        ParentNameMissing,
        OverlayPrepared,
        OverlayFailed,
        AlreadyLive, ParentLoadSeconds * 1000.0, (FPlatformTime::Seconds() - PreArmStart) * 1000.0);

#endif
}

void FSquadCookedMountModule::RefreshLiveUFunctionScriptBindingsAfterBlueprintCompile()
{
#if WITH_EDITOR
    if (!IsInGameThread() ||
        SquadCookedMount::GSCMLiveUFunctionScriptBindingDescriptors.IsEmpty())
    {
        return;
    }

    TArray<FPackageObjectIndex> ScriptIndices;
    SquadCookedMount::GSCMLiveUFunctionScriptBindingDescriptors.GetKeys(
        ScriptIndices);

    int32 Rebound = 0;
    int32 Unchanged = 0;
    int32 Missing = 0;
    int32 Ambiguous = 0;
    int32 RegistrationFailed = 0;

    for (const FPackageObjectIndex ScriptIndex : ScriptIndices)
    {
        const SquadCookedMount::FSCMLiveUFunctionScriptBindingDescriptor* Descriptor =
            SquadCookedMount::GSCMLiveUFunctionScriptBindingDescriptors.Find(
                ScriptIndex);
        if (!Descriptor || Descriptor->ParentPackageName.IsNone() ||
            Descriptor->PublicExportHash == 0)
        {
            ++Missing;
            continue;
        }

        UPackage* ParentPackage = FindPackage(
            nullptr,
            *Descriptor->ParentPackageName.ToString());
        if (!ParentPackage)
        {
            ++Missing;
            continue;
        }

        int32 Matches = 0;
        FString RelativePath;
        bool bExportLoadFailed = false;
        bool bLiveFallback = false;
        UFunction* Function =
            SquadCookedMount::FindUniqueLiveUFunctionByExportHash(
                ParentPackage,
                ParentPackage->GetLinker(),
                Descriptor->PublicExportHash,
                Matches,
                RelativePath,
                bExportLoadFailed,
                bLiveFallback);
        if (Matches != 1 || !Function)
        {
            if (Matches > 1)
            {
                ++Ambiguous;
            }
            else
            {
                ++Missing;
            }
            continue;
        }

        UObject* Previous = nullptr;
        if (const TStrongObjectPtr<UObject>* ExistingPin =
                SquadCookedMount::GSCMLiveUFunctionScriptPins.Find(ScriptIndex))
        {
            Previous = ExistingPin->Get();
        }
        if (Previous == Function)
        {
            ++Unchanged;
            continue;
        }

        FPackageObjectIndex NewScriptIndex;
        FString ScriptPath;
        if (!SquadCookedMount::RegisterLiveUFunctionScriptImport(
                ParentPackage,
                Function,
                Descriptor->PublicExportHash,
                NewScriptIndex,
                ScriptPath,
                &ScriptIndex))
        {
            ++RegistrationFailed;
            continue;
        }
        ++Rebound;
    }

    if (Rebound > 0 || Missing > 0 || Ambiguous > 0 ||
        RegistrationFailed > 0 || SquadCookedMount::IsVerboseSCMDiagnosticsEnabled())
    {
        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("SCM_FIX UFUNCTION_LIVE_REBIND_AFTER_BLUEPRINT_COMPILE | tracked=%d | rebound=%d | unchanged=%d | missing=%d | ambiguous=%d | registrationFailed=%d"),
            ScriptIndices.Num(),
            Rebound,
            Unchanged,
            Missing,
            Ambiguous,
            RegistrationFailed);
    }
#endif
}
bool FSquadCookedMountModule::PrepareCookCrossLoaderCompatibilityOverlays(
    const TSet<FPackageId>& RepairPackageIds,
    const TMap<FPackageId, FString>& ExpectedSourceUtocs)
{
#if WITH_EDITOR
    if (!bCookCommandletMode || !IsInGameThread() ||
        !FIoDispatcher::IsInitialized() || !bCrossLoaderImportIndexReady)
    {
        return false;
    }

    struct FRequirement
    {
        FPackageId ParentId;
        FName ParentName = NAME_None;
        uint64 Hash = 0;
        bool bFunctionSuper = false;
        bool bTemplate = false;
    };
    struct FHeaderInput
    {
        FPackageId Id;
        FName Name = NAME_None;
        TArray<FPackageId> ImportedIds;
        FString SourceUtoc;
        uint32 HeaderFingerprint = 0;
    };
    struct FLiveBinding
    {
        FPackageObjectIndex ScriptIndex;
        FName PackageName = NAME_None;
        FString RelativePath;
        TStrongObjectPtr<UObject> PinnedObject;
        uint64 PublicHash = 0;
    };

    // Bound cost by the DLC dependency workset. A terminal error is preferable
    // to silently keeping hundreds of thousands of stock Blueprints alive.
    constexpr int32 MaxParentPreloads = 512;
    constexpr int32 MaxScriptBindings = 4096;
    constexpr uint64 MaxStagedBytes = 512ull * 1024ull * 1024ull;
    constexpr uint64 MaxPhysicalIncrease = 3ull * 1024ull * 1024ull * 1024ull;
    const uint64 InitialPhysical = FPlatformMemory::GetStats().UsedPhysical;
    FSCMPackageReaders Readers;
    TMap<FPackageId, FHeaderInput> Headers;
    TMap<FString, FRequirement> Requirements;
    TMap<FString, FLiveBinding> Bindings;
    TMap<FIoChunkId, TArray<uint8>> StagedChunks;
    uint64 StagedBytes = 0;
    int32 ParentsLoaded = 0;
    int32 NormalExports = 0;
    int32 Unresolved = 0;
    int32 PrunedDependencies = 0;

    auto MakeKey = [](FPackageId ParentId, uint64 Hash)
    {
        return FString::Printf(TEXT("%016llX:%016llX"),
            static_cast<unsigned long long>(ParentId.Value()),
            static_cast<unsigned long long>(Hash));
    };

    auto ReadHeader = [](FIoStoreReader& Reader, FPackageId Id,
                         TArray<uint8>& OutBytes, bool bFullChunk) -> bool
    {
        const FIoChunkId ChunkId = CreatePackageDataChunkId(Id);
        TIoStatusOr<FIoBuffer> SummaryResult = Reader.Read(
            ChunkId, FIoReadOptions(0, sizeof(FZenPackageSummary)));
        if (!SummaryResult.IsOk())
        {
            return false;
        }
        FIoBuffer SummaryBuffer = SummaryResult.ConsumeValueOrDie();
        if (SummaryBuffer.DataSize() < sizeof(FZenPackageSummary))
        {
            return false;
        }
        FZenPackageSummary Summary{};
        FMemory::Memcpy(&Summary, SummaryBuffer.Data(),
            sizeof(Summary));
        if (Summary.HeaderSize < sizeof(Summary) ||
            Summary.HeaderSize > (64u * 1024u * 1024u))
        {
            return false;
        }
        TIoStatusOr<FIoBuffer> Result = Reader.Read(
            ChunkId, bFullChunk ? FIoReadOptions() : FIoReadOptions(0, Summary.HeaderSize));
        if (!Result.IsOk())
        {
            return false;
        }
        FIoBuffer Buffer = Result.ConsumeValueOrDie();
        if (Buffer.DataSize() < Summary.HeaderSize ||
            Buffer.DataSize() > static_cast<uint64>(MAX_int32))
        {
            return false;
        }
        OutBytes.SetNumUninitialized(static_cast<int32>(Buffer.DataSize()));
        FMemory::Memcpy(OutBytes.GetData(), Buffer.Data(), Buffer.DataSize());
        return true;
    };

    const FString FunctionPath = UFunction::StaticClass()->GetPathName();
    const FPackageObjectIndex FunctionClassIndex = FPackageObjectIndex::FromScriptPath(
        FStringView(*FunctionPath, FunctionPath.Len()));

    // Pass 1: immutable provenance + exact structural requirements. Header
    // bytes and their PackageStore import-ID arrays are read from the same
    // high-priority owning container, never from independently chosen paks.
    for (const FPackageId ExternalId : RepairPackageIds)
    {
        const FString* Source = ExpectedSourceUtocs.Find(ExternalId);
        const TArray<FPackageId>* ImportedIds =
            ExternalPackageImportedPackageIds.Find(ExternalId);
        const FString* IndexedSource = ExternalPackageSourceUtocs.Find(ExternalId);
        if (!Source || !ImportedIds || !IndexedSource ||
            !Source->Equals(*IndexedSource, ESearchCase::IgnoreCase) ||
            !Readers.GetReader(*Source))
        {
            UE_LOG(LogSquadCookedMount, Error,
                TEXT("SCM_COMPAT SOURCE_MISSING | id=0x%016llX | mutation=NO"),
                static_cast<unsigned long long>(ExternalId.Value()));
            return false;
        }
        TArray<uint8> Data;
        if (!ReadHeader(*Readers.GetReader(*Source), ExternalId, Data, false))
        {
            UE_LOG(LogSquadCookedMount, Error,
                TEXT("SCM_COMPAT HEADER_READ_FAILED | id=0x%016llX | utoc='%s'"),
                static_cast<unsigned long long>(ExternalId.Value()), **Source);
            return false;
        }
        SquadCookedMount::FDiagnosticZenHeaderView Header;
        FString ParseError;
        if (!SquadCookedMount::ParseDiagnosticZenHeader(Data, Header, ParseError) ||
            FPackageId::FromName(Header.PackageName) != ExternalId ||
            !SquadCookedMount::ValidateZenDependencyBundleLayout(Header))
        {
            UE_LOG(LogSquadCookedMount, Error,
                TEXT("SCM_COMPAT SOURCE_OR_LAYOUT_MISMATCH | id=0x%016llX | source='%s' | error='%s' | mutation=NO"),
                static_cast<unsigned long long>(ExternalId.Value()), **Source,
                *ParseError);
            return false;
        }

        // If a consumer has already started loading, its import map was
        // captured by AsyncLoading2; publishing a replacement is too late.
        if (UPackage* Existing = FindPackage(nullptr, *Header.PackageName.ToString()))
        {
            if (Existing->bHasBeenFullyLoaded ||
                Existing->HasAnyFlags(RF_WasLoaded | RF_LoadCompleted))
            {
                UE_LOG(LogSquadCookedMount, Error,
                    TEXT("SCM_COMPAT CONSUMER_ALREADY_LOADED | package='%s' | mutation=NO"),
                    *Header.PackageName.ToString());
                return false;
            }
        }
        FHeaderInput& Input = Headers.FindOrAdd(ExternalId);
        Input.Id = ExternalId;
        Input.Name = Header.PackageName;
        Input.SourceUtoc = *Source;
        Input.ImportedIds = *ImportedIds;
        Input.HeaderFingerprint = FCrc::MemCrc32(Data.GetData(), Data.Num());

        bool bMalformedStructuralRef = false;
        auto AddRequirement = [this, &Header, &Input, &Requirements,
                               &MakeKey, &bMalformedStructuralRef](
            FPackageObjectIndex Index, bool bFunctionSuper, bool bTemplate)
        {
            if (!Index.IsPackageImport())
            {
                return;
            }
            const FPackageImportReference Ref = Index.ToPackageImportRef();
            if (!Input.ImportedIds.IsValidIndex(static_cast<int32>(Ref.GetImportedPackageIndex())) ||
                !Header.ImportedPublicExportHashes.IsValidIndex(
                    static_cast<int32>(Ref.GetImportedPublicExportHashIndex())))
            {
                bMalformedStructuralRef = true;
                return;
            }
            const FPackageId ParentId = Input.ImportedIds[Ref.GetImportedPackageIndex()];
            const uint64 Hash = Header.ImportedPublicExportHashes[
                Ref.GetImportedPublicExportHashIndex()];
            if (!ParentId.IsValid() || Hash == 0)
            {
                bMalformedStructuralRef = true;
                return;
            }
            if (SquadCookedMount::GSCMExternalPackageIds.Contains(ParentId))
            {
                return;
            }
            const FString Key = MakeKey(ParentId, Hash);
            FRequirement& Req = Requirements.FindOrAdd(Key);
            Req.ParentId = ParentId;
            Req.Hash = Hash;
            Req.bFunctionSuper |= bFunctionSuper;
            Req.bTemplate |= bTemplate;
            const uint32 PackageIndex = Ref.GetImportedPackageIndex();
            if (Header.ImportedPackageNames.IsValidIndex(
                    static_cast<int32>(PackageIndex)))
            {
                const FName ClaimedParentName =
                    Header.ImportedPackageNames[PackageIndex];
                if (!Req.ParentName.IsNone() &&
                    !ClaimedParentName.IsNone() &&
                    Req.ParentName != ClaimedParentName)
                {
                    bMalformedStructuralRef = true;
                }
                if (!ClaimedParentName.IsNone())
                {
                    Req.ParentName = ClaimedParentName;
                }
            }
            if (Req.ParentName.IsNone())
            {
                if (const FName* Name = CrossLoaderParentPackageNames.Find(ParentId))
                {
                    Req.ParentName = *Name;
                }
            }
#if WITH_PACKAGEID_NAME_MAP
            if (Req.ParentName.IsNone())
            {
                Req.ParentName = ParentId.GetName();
            }
#endif
        };
        for (const FExportMapEntry& Export : Header.ExportMap)
        {
            // Parent construction metadata only; ordinary serialization imports
            // remain in native PackageImport form unless they share these keys.
            AddRequirement(Export.TemplateIndex, false, true);
            if (Export.ClassIndex == FunctionClassIndex)
            {
                AddRequirement(Export.SuperIndex, true, false);
            }
        }
        if (bMalformedStructuralRef)
        {
            UE_LOG(LogSquadCookedMount, Error,
                TEXT("SCM_COMPAT STRUCTURAL_IMPORT_INVALID | package='%s' | source='%s' | mutation=NO"),
                *Header.PackageName.ToString(), *Input.SourceUtoc);
            return false;
        }
    }

    // Pass 2: load only structural stock parents, exactly once, then resolve
    // identity. Loading 10k parent packages is explicitly prohibited.
    TMap<FPackageId, UPackage*> ParentPackages;
    // Preloading a later parent can trigger GC. Keep already loaded parent
    // UPackage identities stable through all three validation passes; these
    // local references are released on success and on every failure path.
    TMap<FPackageId, TStrongObjectPtr<UPackage>> ParentPackagePins;
    for (const TPair<FString, FRequirement>& Pair : Requirements)
    {
        const FRequirement& Req = Pair.Value;
        if (ParentPackages.Contains(Req.ParentId))
        {
            continue;
        }
        if (Req.ParentName.IsNone() ||
            FPackageId::FromName(Req.ParentName) != Req.ParentId ||
            ParentPackages.Num() >= MaxParentPreloads)
        {
            UE_LOG(LogSquadCookedMount, Error,
                TEXT("SCM_COMPAT PARENT_IDENTITY_OR_BUDGET_FAILED | id=0x%016llX | name='%s' | budget=%d | mutation=NO"),
                static_cast<unsigned long long>(Req.ParentId.Value()),
                *Req.ParentName.ToString(), MaxParentPreloads);
            return false;
        }
        UPackage* Parent = FindPackage(nullptr, *Req.ParentName.ToString());
        if (!Parent || !Parent->bHasBeenFullyLoaded)
        {
            Parent = LoadPackage(nullptr, *Req.ParentName.ToString(), LOAD_None);
            ++ParentsLoaded;
        }
        if (!Parent || Parent->IsUnreachable() ||
            FPackageId::FromName(Parent->GetFName()) != Req.ParentId)
        {
            UE_LOG(LogSquadCookedMount, Error,
                TEXT("SCM_COMPAT PARENT_LOAD_FAILED | parent='%s' | id=0x%016llX | mutation=NO"),
                *Req.ParentName.ToString(),
                static_cast<unsigned long long>(Req.ParentId.Value()));
            return false;
        }
        ParentPackages.Add(Req.ParentId, Parent);
        ParentPackagePins.Add(Req.ParentId, TStrongObjectPtr<UPackage>(Parent));
        const uint64 CurrentPhysical = FPlatformMemory::GetStats().UsedPhysical;
        if (CurrentPhysical > InitialPhysical &&
            CurrentPhysical - InitialPhysical > MaxPhysicalIncrease)
        {
            UE_LOG(LogSquadCookedMount, Error,
                TEXT("SCM_COMPAT PHYSICAL_MEMORY_BUDGET_EXCEEDED | deltaMiB=%llu | budgetMiB=3072 | mutation=NO"),
                static_cast<unsigned long long>(
                    (CurrentPhysical - InitialPhysical) / (1024ull * 1024ull)));
            return false;
        }
    }

    struct FParentIndex
    {
        TSet<uint64> NormalLinkerHashes;
        TMap<uint64, UObject*> UniqueLive;
        TSet<uint64> AmbiguousLive;
    };
    TMap<FPackageId, TSet<uint64>> NeededHashes;
    for (const TPair<FString, FRequirement>& Pair : Requirements)
    {
        NeededHashes.FindOrAdd(Pair.Value.ParentId).Add(Pair.Value.Hash);
    }
    TMap<FPackageId, FParentIndex> ParentIndices;
    for (const TPair<FPackageId, UPackage*>& ParentPair : ParentPackages)
    {
        UPackage* Parent = ParentPair.Value;
        const TSet<uint64>* Needed = NeededHashes.Find(ParentPair.Key);
        if (!Needed)
        {
            continue;
        }
        FParentIndex& Index = ParentIndices.FindOrAdd(ParentPair.Key);
        if (FLinkerLoad* Linker = Parent->GetLinker())
        {
            for (int32 i = 0; i < Linker->ExportMap.Num(); ++i)
            {
                if (Linker->ExportMap[i].bExportLoadFailed)
                {
                    continue;
                }
                FString Path;
                const uint64 Hash =
                    SquadCookedMount::ComputeLinkerLoadExportHash(Linker, i, Path);
                if (Needed->Contains(Hash))
                {
                    Index.NormalLinkerHashes.Add(Hash);
                }
            }
        }
        ForEachObjectWithOuter(Parent,
            [Parent, Needed, &Index](UObject* Object)
            {
                if (!Object || Object->IsUnreachable() ||
                    Object->GetOutermost() != Parent ||
                    Object->HasAnyFlags(RF_NeedLoad | RF_BeingRegenerated | RF_NewerVersionExists))
                {
                    return;
                }
                FString Path;
                const uint64 Hash =
                    SquadCookedMount::ComputeLiveObjectExportHash(Object, Parent, Path);
                if (!Needed->Contains(Hash) || Index.AmbiguousLive.Contains(Hash))
                {
                    return;
                }
                if (Index.UniqueLive.Contains(Hash))
                {
                    Index.UniqueLive.Remove(Hash);
                    Index.AmbiguousLive.Add(Hash);
                }
                else
                {
                    Index.UniqueLive.Add(Hash, Object);
                }
            }, true);
    }

    for (const TPair<FString, FRequirement>& Pair : Requirements)
    {
        const FRequirement& Req = Pair.Value;
        UPackage* Parent = ParentPackages.FindRef(Req.ParentId);
        const FParentIndex* Index = ParentIndices.Find(Req.ParentId);
        if (!Parent || !Index)
        {
            return false;
        }
        if (Index->NormalLinkerHashes.Contains(Req.Hash) && !Req.bFunctionSuper)
        {
            ++NormalExports;
            continue;
        }
        UObject* Candidate = Index->UniqueLive.FindRef(Req.Hash);
        const int32 Matches = Index->AmbiguousLive.Contains(Req.Hash) ? 2 :
            (Candidate ? 1 : 0);

        // A missing *ordinary* linker export remains the engine's responsibility.
        // For a parent UFunction or an unrepresented constructor archetype, the
        // exact live owner and public hash must be proven before any patch.
        if (Matches == 0 && !Req.bFunctionSuper)
        {
            // No normal stock export and no authoritative live template:
            // the child cannot resolve this hash. Abort before publishing.
            UE_LOG(LogSquadCookedMount, Error,
                TEXT("SCM_COMPAT MISSING_STRUCTURAL_PARENT | parent='%s' | hash=0x%016llX | mutation=NO"),
                *Req.ParentName.ToString(),
                static_cast<unsigned long long>(Req.Hash));
            return false;
        }
        if (Matches != 1 || !Candidate ||
            (Req.bFunctionSuper && !Cast<UFunction>(Candidate)) ||
            (!Req.bFunctionSuper && !Candidate->HasAnyFlags(RF_DefaultSubObject | RF_ArchetypeObject)) ||
            Candidate->HasAnyInternalFlags(
                EInternalObjectFlags::AsyncLoadingPhase1 |
                EInternalObjectFlags::AsyncLoadingPhase2))
        {
            UE_LOG(LogSquadCookedMount, Error,
                TEXT("SCM_COMPAT AMBIGUOUS_OR_UNREADY | parent='%s' | hash=0x%016llX | matches=%d | object='%s' | mutation=NO"),
                *Req.ParentName.ToString(),
                static_cast<unsigned long long>(Req.Hash), Matches,
                Candidate ? *Candidate->GetPathName() : TEXT("<null>"));
            return false;
        }
        if (Req.bFunctionSuper &&
            !Cast<UClass>(Candidate->GetOuter()))
        {
            UE_LOG(LogSquadCookedMount, Error,
                TEXT("SCM_COMPAT UFUNCTION_OWNER_INVALID | object='%s' | mutation=NO"),
                *Candidate->GetPathName());
            return false;
        }
        if (Bindings.Num() >= MaxScriptBindings)
        {
            UE_LOG(LogSquadCookedMount, Error,
                TEXT("SCM_COMPAT SCRIPT_BINDING_BUDGET | max=%d | mutation=NO"),
                MaxScriptBindings);
            return false;
        }
        const FString Relative = Candidate->GetPathName(Parent);
        const FString ScriptPath = Candidate->GetPathName();
        const FString RegistrationPath = FString::Printf(
            TEXT("%s/%s"), *Parent->GetName(), *Relative);
        const FPackageObjectIndex ScriptIndex = FPackageObjectIndex::FromScriptPath(
            FStringView(*ScriptPath, ScriptPath.Len()));
        if (!ScriptIndex.IsScriptImport() ||
            ScriptIndex != FPackageObjectIndex::FromScriptPath(
                FStringView(*RegistrationPath, RegistrationPath.Len())))
        {
            UE_LOG(LogSquadCookedMount, Error,
                TEXT("SCM_COMPAT SCRIPT_PATH_MISMATCH | object='%s' | mutation=NO"),
                *ScriptPath);
            return false;
        }
        for (const TPair<FString, FLiveBinding>& Existing : Bindings)
        {
            if (Existing.Value.ScriptIndex == ScriptIndex &&
                Existing.Value.PinnedObject.Get() != Candidate)
            {
                UE_LOG(LogSquadCookedMount, Error,
                    TEXT("SCM_COMPAT SCRIPT_INDEX_COLLISION | object='%s' | mutation=NO"),
                    *ScriptPath);
                return false;
            }
        }
        FLiveBinding& Binding = Bindings.FindOrAdd(Pair.Key);
        Binding.ScriptIndex = ScriptIndex;
        Binding.PackageName = Parent->GetFName();
        Binding.RelativePath = Relative;
        Binding.PublicHash = Req.Hash;
        Binding.PinnedObject = TStrongObjectPtr<UObject>(Candidate);
    }

    // Pass 3: reconstruct exact package-data bytes, rewrite all consumers of
    // every selected identity, prune ScriptImport dependency callbacks and
    // validate the rewritten layout before publishing a single chunk.
    for (const TPair<FPackageId, FHeaderInput>& Pair : Headers)
    {
        const FHeaderInput& Input = Pair.Value;
        FIoStoreReader* Reader = Readers.GetReader(Input.SourceUtoc);
        TArray<uint8> Bytes;
        if (!Reader || !ReadHeader(*Reader, Input.Id, Bytes, true))
        {
            return false;
        }
        SquadCookedMount::FDiagnosticZenHeaderView Header;
        FString Error;
        const FZenPackageSummary* Summary =
            reinterpret_cast<const FZenPackageSummary*>(Bytes.GetData());
        const bool bSnapshotUnchanged =
            Bytes.Num() >= static_cast<int32>(sizeof(FZenPackageSummary)) &&
            Summary->HeaderSize <= static_cast<uint32>(Bytes.Num()) &&
            FCrc::MemCrc32(Bytes.GetData(), Summary->HeaderSize) ==
                Input.HeaderFingerprint;
        if (!bSnapshotUnchanged ||
            !SquadCookedMount::ParseDiagnosticZenHeader(Bytes, Header, Error) ||
            Header.PackageName != Input.Name ||
            !SquadCookedMount::ValidateZenDependencyBundleLayout(Header))
        {
            UE_LOG(LogSquadCookedMount, Error,
                TEXT("SCM_COMPAT HEADER_CHANGED | id=0x%016llX | error='%s' | mutation=NO"),
                static_cast<unsigned long long>(Input.Id.Value()), *Error);
            return false;
        }

        auto ResolveBinding = [&Header, &Input, &Bindings, &MakeKey](
            FPackageObjectIndex Index) -> const FLiveBinding*
        {
            if (!Index.IsPackageImport())
            {
                return nullptr;
            }
            const FPackageImportReference Ref = Index.ToPackageImportRef();
            if (!Input.ImportedIds.IsValidIndex(static_cast<int32>(Ref.GetImportedPackageIndex())) ||
                !Header.ImportedPublicExportHashes.IsValidIndex(
                    static_cast<int32>(Ref.GetImportedPublicExportHashIndex())))
            {
                return nullptr;
            }
            return Bindings.Find(MakeKey(
                Input.ImportedIds[Ref.GetImportedPackageIndex()],
                Header.ImportedPublicExportHashes[
                    Ref.GetImportedPublicExportHashIndex()]));
        };

        int32 Edits = 0;
        for (int32 ExportIndex = 0; ExportIndex < Header.ExportMap.Num(); ++ExportIndex)
        {
            FExportMapEntry& E = const_cast<FExportMapEntry&>(Header.ExportMap[ExportIndex]);
            for (FPackageObjectIndex* Index : {
                    &E.ClassIndex, &E.OuterIndex, &E.SuperIndex, &E.TemplateIndex })
            {
                if (const FLiveBinding* Binding = ResolveBinding(*Index))
                {
                    *Index = Binding->ScriptIndex;
                    ++Edits;
                }
            }
        }
        TSet<int32> ReplacedLocalImports;
        for (int32 i = 0; i < Header.ImportMap.Num(); ++i)
        {
            const FLiveBinding* Binding = ResolveBinding(Header.ImportMap[i]);
            if (Binding)
            {
                FPackageObjectIndex& Index = const_cast<FPackageObjectIndex&>(Header.ImportMap[i]);
                Index = Binding->ScriptIndex;
                ReplacedLocalImports.Add(i);
                ++Edits;
            }
        }
        if (Edits == 0)
        {
            continue;
        }
        PrunedDependencies += SquadCookedMount::PruneZenDependenciesForLocalImports(
            Header, ReplacedLocalImports);
        // Pruning uses fixed-size inline Zen sections: dependency entry slots
        // after the compacted live prefix are zeroed padding. Runtime iterates
        // EntryCount, NOT the entire serialized slot array; validate precisely
        // that prefix and every referenced local import/export index.
        int32 NextEntry = 0;
        bool bDependencyValid = true;
        for (const FDependencyBundleHeader& DepHeader : Header.DependencyBundleHeaders)
        {
            int64 Count = 0;
            for (int32 Command = 0; Command < 2; ++Command)
            {
                for (int32 Dependency = 0; Dependency < 2; ++Dependency)
                {
                    Count += DepHeader.EntryCount[Command][Dependency];
                }
            }
            if (DepHeader.FirstEntryIndex < 0)
            {
                bDependencyValid &= (Count == 0);
                continue;
            }
            if (Count <= 0 || DepHeader.FirstEntryIndex != NextEntry ||
                Count > Header.DependencyBundleEntries.Num() - NextEntry)
            {
                bDependencyValid = false;
                break;
            }
            for (int64 Offset = 0; Offset < Count; ++Offset)
            {
                const FPackageIndex DepIndex =
                    Header.DependencyBundleEntries[NextEntry + Offset].LocalImportOrExportIndex;
                if (DepIndex.IsImport())
                {
                    if (!Header.ImportMap.IsValidIndex(DepIndex.ToImport()) ||
                        Header.ImportMap[DepIndex.ToImport()].IsScriptImport())
                    {
                        bDependencyValid = false;
                    }
                }
                else if (!DepIndex.IsExport() ||
                         DepIndex.ToExport() >= Header.ExportMap.Num() + Header.CellExportCount)
                {
                    bDependencyValid = false;
                }
            }
            NextEntry += static_cast<int32>(Count);
        }
        if (!bDependencyValid)
        {
            UE_LOG(LogSquadCookedMount, Error,
                TEXT("SCM_COMPAT DEPENDENCY_REBUILD_INVALID | package='%s' | mutation=NO"),
                *Input.Name.ToString());
            return false;
        }
        StagedBytes += static_cast<uint64>(Bytes.Num());
        if (StagedBytes > MaxStagedBytes)
        {
            UE_LOG(LogSquadCookedMount, Error,
                TEXT("SCM_COMPAT STAGING_BUDGET_EXCEEDED | bytes=%llu | budget=%llu | mutation=NO"),
                static_cast<unsigned long long>(StagedBytes),
                static_cast<unsigned long long>(MaxStagedBytes));
            return false;
        }
        StagedChunks.Add(CreatePackageDataChunkId(Input.Id), MoveTemp(Bytes));
    }

    if (StagedChunks.IsEmpty())
    {
        UE_LOG(LogSquadCookedMount, Display,
            TEXT("SCM_COMPAT NO_COMPATIBILITY_OVERLAYS | sources=%d | normal=%d | unresolved=%d | mutation=NO"),
            Headers.Num(), NormalExports, Unresolved);
        return true;
    }
    if (SquadCookedMount::GSCMGenericBlueprintSuperOverlay.IsValid())
    {
        UE_LOG(LogSquadCookedMount, Error,
            TEXT("SCM_COMPAT OVERLAY_BACKEND_ALREADY_MOUNTED | mutation=NO"));
        return false;
    }

    // Commit is irreversible: AddScriptObject has no symmetric unregister API.
    // No further fallible preparation work occurs after this point. Strong pins
    // exist before registration and live until commandlet termination.
    for (TPair<FString, FLiveBinding>& Pair : Bindings)
    {
        FLiveBinding& Binding = Pair.Value;
        UObject* Object = Binding.PinnedObject.Get();
        if (!Object || Object->IsUnreachable())
        {
            return false;
        }
    }
    static TMap<FPackageObjectIndex, TStrongObjectPtr<UObject>> CookScriptPins;
    for (TPair<FString, FLiveBinding>& Pair : Bindings)
    {
        FLiveBinding& Binding = Pair.Value;
        NotifyRegistrationEvent(
            Binding.PackageName,
            FName(*Binding.RelativePath),
            ENotifyRegistrationType::NRT_NoExportObject,
            ENotifyRegistrationPhase::NRP_Finished,
            nullptr,
            true,
            Binding.PinnedObject.Get());
        CookScriptPins.Add(Binding.ScriptIndex, MoveTemp(Binding.PinnedObject));
    }
    TSharedPtr<SquadCookedMount::FSCMGenericBlueprintSuperIoOverlayBackend> Backend =
        MakeShared<SquadCookedMount::FSCMGenericBlueprintSuperIoOverlayBackend>();
    const int32 ChunkCount = StagedChunks.Num();
    for (TPair<FIoChunkId, TArray<uint8>>& Pair : StagedChunks)
    {
        Backend->AddOrReplaceChunk(Pair.Key, MoveTemp(Pair.Value));
    }
    SquadCookedMount::GSCMGenericBlueprintSuperOverlay = Backend;
    FIoDispatcher::Get().Mount(Backend.ToSharedRef(), 1000);
    bGenericBlueprintSuperIoOverlayMounted = true;

    UE_LOG(LogSquadCookedMount, Display,
        TEXT("SCM_COMPAT ACTIVE | repairPackages=%d | structuralTargets=%d | normalExports=%d | scriptBindings=%d | stagedHeaders=%d | prunedDependencies=%d | preloadedParents=%d | unresolvedNative=%d | bytes=%llu | syntheticExports=NO | massReindex=NO"),
        Headers.Num(), Requirements.Num(), NormalExports,
        Bindings.Num(), ChunkCount, PrunedDependencies,
        ParentsLoaded, Unresolved,
        static_cast<unsigned long long>(StagedBytes));
    return true;
#else
    return false;
#endif
}
