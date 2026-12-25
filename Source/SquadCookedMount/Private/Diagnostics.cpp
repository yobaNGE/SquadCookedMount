#include "SquadCookedMount.h"
#include "CookedMountInternal.h"

namespace SquadCookedMount
{
    // ---------------------------------------------------------------------
    // v0.3.17r diagnostic helpers
    // ---------------------------------------------------------------------

    bool IsVerboseSCMDiagnosticsEnabled()
    {
        static const bool bEnabled =
            FParse::Param(FCommandLine::Get(), TEXT("SCMDiagnostics"));
        return bEnabled;
    }

    bool IsTargetedProblemPackage(const FString& PackageName)
    {
        static const TArray<FString> Targets = []
        {
            TArray<FString> Result;
            FString Value;
            if (FParse::Value(FCommandLine::Get(), TEXT("SCMDiagPackage="), Value))
            {
                Value.ParseIntoArray(Result, TEXT(","), true);
                for (FString& Item : Result)
                {
                    Item.TrimStartAndEndInline();
                }
                Result.RemoveAll([](const FString& Item) { return Item.IsEmpty(); });
            }
            return Result;
        }();

        for (const FString& Target : Targets)
        {
            if (PackageName.Equals(Target, ESearchCase::IgnoreCase))
            {
                return true;
            }
        }
        return false;
    }

    const TCHAR* DiagPackageStoreStatusToString(EPackageStoreEntryStatus Status)
    {
        switch (Status)
        {
        case EPackageStoreEntryStatus::None: return TEXT("None");
        case EPackageStoreEntryStatus::Missing: return TEXT("Missing");
        case EPackageStoreEntryStatus::NotInstalled: return TEXT("NotInstalled");
        case EPackageStoreEntryStatus::Pending: return TEXT("Pending");
        case EPackageStoreEntryStatus::Ok: return TEXT("Ok");
        default: return TEXT("Unknown");
        }
    }

    const TCHAR* DiagPackageLoaderToString(EPackageLoader Loader)
    {
        switch (Loader)
        {
        case EPackageLoader::Unknown: return TEXT("Unknown");
        case EPackageLoader::LinkerLoad: return TEXT("LinkerLoad");
        case EPackageLoader::Zen: return TEXT("Zen");
        default: return TEXT("Mixed/Unknown");
        }
    }

    static const TCHAR* BoolText(bool bValue)
    {
        return bValue ? TEXT("YES") : TEXT("NO");
    }
}

void FSquadCookedMountModule::DiagnoseProblemZenPackage(
    const FString& PackageName)
{
#if WITH_EDITOR
    if (DiagnosticDumpedProblemPackages.Contains(PackageName))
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
    if (!bExternal || MountedPakPaths.IsEmpty())
    {
        return;
    }

    const FName TargetName(*PackageName);
    const FPackageId TargetId = FPackageId::FromName(TargetName);

    TArray<uint8> PackageData;
    FString SourceUtoc;
    FString Error;
    if (!SquadCookedMount::ReadDiagnosticPackageData(
            MountedPakPaths,
            TargetId,
            PackageData,
            SourceUtoc,
            Error))
    {
        UE_LOG(
            LogSquadCookedMount,
            Warning,
            TEXT("SCM_DIAG BP_HEADER_READ_FAIL | package='%s' | id=0x%016llX | error='%s'"),
            *PackageName,
            static_cast<unsigned long long>(TargetId.Value()),
            *Error);
        return;
    }

    SquadCookedMount::FDiagnosticZenHeaderView Header;
    if (!SquadCookedMount::ParseDiagnosticZenHeader(
            PackageData,
            Header,
            Error))
    {
        UE_LOG(
            LogSquadCookedMount,
            Warning,
            TEXT("SCM_DIAG BP_HEADER_PARSE_FAIL | package='%s' | source='%s' | error='%s'"),
            *PackageName,
            *SourceUtoc,
            *Error);
        return;
    }

    FPackageStore& PackageStore = FPackageStore::Get();
    FPackageStoreReadScope ReadScope(PackageStore);
    FPackageStoreEntry TargetEntry;
    const EPackageStoreEntryStatus TargetStatus =
        PackageStore.GetPackageStoreEntry(TargetId, TargetName, TargetEntry);

    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("SCM_DIAG BP_HEADER | package='%s' | source='%s' | bytes=%d | status=%s | loader=%s(%d) | packageImports=%d | importedNames=%d | importMap=%d | publicHashes=%d | exports=%d"),
        *PackageName,
        *SourceUtoc,
        PackageData.Num(),
        SquadCookedMount::DiagPackageStoreStatusToString(TargetStatus),
        SquadCookedMount::DiagPackageLoaderToString(TargetEntry.LoaderType),
        static_cast<int32>(TargetEntry.LoaderType),
        TargetEntry.ImportedPackageIds.Num(),
        Header.ImportedPackageNames.Num(),
        Header.ImportMap.Num(),
        Header.ImportedPublicExportHashes.Num(),
        Header.ExportMap.Num());

    static const TCHAR* BrokenExportNames[] =
    {
        TEXT("bCan Place Marker"),
        TEXT("bCanRemoveMapMarkerNew"),
        TEXT("OnAltFireWeaponOverride"),
        TEXT("OnFireWeaponOverride"),
        TEXT("ReceiveBeginPlay"),
        TEXT("ReceiveTick"),
        TEXT("UserConstructionScript"),
        TEXT("BlueprintOnFire"),
        TEXT("BlueprintOnZoom"),
        TEXT("OnImpact"),
        TEXT("Server Die"),
        TEXT("Control Drone UI"),
        TEXT("OnServerValidatedItemPlacement"),
        TEXT("DrivetrainComponentDestroyed"),
        TEXT("DrivetrainComponentRepaired"),
        TEXT("Attach CROWS"),
        TEXT("Attach m240"),
        TEXT("NavmeshComponent"),
        TEXT("VehicleArmorTarget"),
        TEXT("VehicleComponentTarget"),
        TEXT("EmergencyRecoveryComponent")
    };

    int32 MatchedBrokenExports = 0;
    for (int32 ExportIndex = 0; ExportIndex < Header.ExportMap.Num(); ++ExportIndex)
    {
        const FExportMapEntry& Export = Header.ExportMap[ExportIndex];
        const FName ExportName = Header.NameMap.GetName(Export.ObjectName);
        const FString ExportNameText = ExportName.ToString();

        bool bInteresting = false;
        for (const TCHAR* BrokenName : BrokenExportNames)
        {
            if (ExportNameText.Equals(BrokenName, ESearchCase::IgnoreCase))
            {
                bInteresting = true;
                break;
            }
        }
        if (!bInteresting)
        {
            continue;
        }

        ++MatchedBrokenExports;
        const FPackageObjectIndex SuperIndex = Export.SuperIndex;
        SquadCookedMount::AuditZenDependencyBundleForPackageImport(
            Header,
            PackageName,
            ExportNameText,
            ExportIndex,
            TEXT("SuperIndex"),
            SuperIndex);
        SquadCookedMount::AuditZenDependencyBundleForPackageImport(
            Header,
            PackageName,
            ExportNameText,
            ExportIndex,
            TEXT("TemplateIndex"),
            Export.TemplateIndex);
        if (!SuperIndex.IsPackageImport())
        {
            UE_LOG(
                LogSquadCookedMount,
                Display,
                TEXT("SCM_DIAG BP_SUPER_IMPORT | package='%s' | export='%s' | exportIndex=%d | superKind=%s | superValue=0x%llX"),
                *PackageName,
                *ExportNameText,
                ExportIndex,
                SuperIndex.IsNull() ? TEXT("Null") :
                    (SuperIndex.IsExport() ? TEXT("Export") :
                    (SuperIndex.IsScriptImport() ? TEXT("ScriptImport") : TEXT("Other"))),
                static_cast<unsigned long long>(SuperIndex.Value()));
            continue;
        }

        const FPackageImportReference ImportRef = SuperIndex.ToPackageImportRef();
        const uint32 ImportedPackageIndex = ImportRef.GetImportedPackageIndex();
        const uint32 PublicHashIndex = ImportRef.GetImportedPublicExportHashIndex();

        const bool bPackageIndexValid =
            ImportedPackageIndex < static_cast<uint32>(TargetEntry.ImportedPackageIds.Num());
        const bool bHashIndexValid =
            PublicHashIndex < static_cast<uint32>(Header.ImportedPublicExportHashes.Num());

        const FPackageId ImportedPackageId = bPackageIndexValid
            ? TargetEntry.ImportedPackageIds[ImportedPackageIndex]
            : FPackageId();
        const uint64 PublicExportHash = bHashIndexValid
            ? Header.ImportedPublicExportHashes[PublicHashIndex]
            : 0;
        FName ImportedPackageName =
            Header.ImportedPackageNames.IsValidIndex(ImportedPackageIndex)
                ? Header.ImportedPackageNames[ImportedPackageIndex]
                : NAME_None;
#if WITH_PACKAGEID_NAME_MAP
        if (ImportedPackageName.IsNone() && ImportedPackageId.IsValid())
        {
            ImportedPackageName = ImportedPackageId.GetName();
        }
#endif

        FPackageStoreEntry ImportedStoreEntry;
        EPackageStoreEntryStatus ImportedStatus = EPackageStoreEntryStatus::Missing;
        if (bPackageIndexValid)
        {
            ImportedStatus = PackageStore.GetPackageStoreEntry(
                ImportedPackageId,
                ImportedPackageName,
                ImportedStoreEntry);
        }

        UPackage* ImportedPackage = nullptr;
        FLinkerLoad* ImportedLinker = nullptr;
        if (!ImportedPackageName.IsNone())
        {
            ImportedPackage = FindPackage(
                nullptr,
                *ImportedPackageName.ToString());
            if (ImportedPackage)
            {
                ImportedLinker = ImportedPackage->GetLinker();
            }
        }

        int32 LinkerHashMatches = 0;
        FString FirstMatchPath;
        UObject* FirstMatchObject = nullptr;
        bool bFirstMatchLoadFailed = false;
        bool bFirstMatchFiltered = false;
        if (ImportedLinker && PublicExportHash != 0)
        {
            for (int32 LinkerExportIndex = 0;
                 LinkerExportIndex < ImportedLinker->ExportMap.Num();
                 ++LinkerExportIndex)
            {
                FString RelativePath;
                const uint64 CandidateHash =
                    SquadCookedMount::ComputeLinkerLoadExportHash(
                        ImportedLinker,
                        LinkerExportIndex,
                        RelativePath);
                if (CandidateHash != PublicExportHash)
                {
                    continue;
                }

                ++LinkerHashMatches;
                if (FirstMatchPath.IsEmpty())
                {
                    const FObjectExport& LinkerExport =
                        ImportedLinker->ExportMap[LinkerExportIndex];
                    FirstMatchPath = RelativePath;
                    FirstMatchObject = LinkerExport.Object;
                    bFirstMatchLoadFailed = LinkerExport.bExportLoadFailed;
                    bFirstMatchFiltered = LinkerExport.bWasFiltered;
                }
            }
        }

        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("SCM_DIAG BP_SUPER_IMPORT | package='%s' | export='%s' | exportIndex=%d | superValue=0x%llX | importedPackageIndex=%u/%d | publicHashIndex=%u/%d | importedId=0x%016llX | importedName='%s' | publicHash=0x%016llX | store=%s/%s(%d) | packageLoaded=%s | linker=%s | preloadedBeforeZen=%s | linkerExports=%d | hashMatches=%d | firstMatch='%s' | firstObject='%s' | firstObjectReady=%s | loadFailed=%s | filtered=%s"),
            *PackageName,
            *ExportNameText,
            ExportIndex,
            static_cast<unsigned long long>(SuperIndex.Value()),
            ImportedPackageIndex,
            TargetEntry.ImportedPackageIds.Num(),
            PublicHashIndex,
            Header.ImportedPublicExportHashes.Num(),
            static_cast<unsigned long long>(ImportedPackageId.Value()),
            ImportedPackageName.IsNone() ? TEXT("<none>") : *ImportedPackageName.ToString(),
            static_cast<unsigned long long>(PublicExportHash),
            SquadCookedMount::DiagPackageStoreStatusToString(ImportedStatus),
            SquadCookedMount::DiagPackageLoaderToString(ImportedStoreEntry.LoaderType),
            static_cast<int32>(ImportedStoreEntry.LoaderType),
            SquadCookedMount::BoolText(ImportedPackage != nullptr),
            SquadCookedMount::BoolText(ImportedLinker != nullptr),
            SquadCookedMount::BoolText(CookPreloadedLinkerPackageIds.Contains(ImportedPackageId)),
            ImportedLinker ? ImportedLinker->ExportMap.Num() : 0,
            LinkerHashMatches,
            FirstMatchPath.IsEmpty() ? TEXT("<none>") : *FirstMatchPath,
            FirstMatchObject ? *FirstMatchObject->GetPathName() : TEXT("<null>"),
            SquadCookedMount::BoolText(
                FirstMatchObject &&
                FirstMatchObject->HasAllFlags(RF_WasLoaded | RF_LoadCompleted)),
            SquadCookedMount::BoolText(bFirstMatchLoadFailed),
            SquadCookedMount::BoolText(bFirstMatchFiltered));
    }

    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("SCM_DIAG BP_HEADER_DONE | package='%s' | matchedKnownBrokenExports=%d"),
        *PackageName,
        MatchedBrokenExports);

    DiagnosticDumpedProblemPackages.Add(PackageName);
#endif
}

void FSquadCookedMountModule::DiagnoseLoadedProblemPackage(UPackage* Package)
{
#if WITH_EDITOR
    if (!Package)
    {
        return;
    }

    const FString PackageName = Package->GetName();
    if (DiagnosticDumpedLoadedProblemPackages.Contains(PackageName))
    {
        return;
    }
    DiagnosticDumpedLoadedProblemPackages.Add(PackageName);

    TArray<UObject*> Objects;
    GetObjectsWithPackage(Package, Objects, true);

    static const TCHAR* Members[] =
    {
        TEXT("bCan Place Marker"),
        TEXT("bCanRemoveMapMarkerNew"),
        TEXT("OnAltFireWeaponOverride"),
        TEXT("OnFireWeaponOverride"),
        TEXT("ReceiveBeginPlay"),
        TEXT("BlueprintOnFire")
    };

    int32 ClassCount = 0;
    for (UObject* Object : Objects)
    {
        UClass* Class = Cast<UClass>(Object);
        if (!Class)
        {
            continue;
        }

        ++ClassCount;
        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("SCM_DIAG BP_CLASS | package='%s' | class='%s' | super='%s' | linkerIndex=%d | flags=0x%08X"),
            *PackageName,
            *Class->GetPathName(),
            Class->GetSuperClass() ? *Class->GetSuperClass()->GetPathName() : TEXT("<null>"),
            Class->GetLinkerIndex(),
            static_cast<uint32>(Class->GetFlags()));

        for (const TCHAR* MemberName : Members)
        {
            const FName MemberFName(MemberName);
            UFunction* Function = Class->FindFunctionByName(MemberFName);
            FProperty* Property = FindFProperty<FProperty>(Class, MemberFName);

            UE_LOG(
                LogSquadCookedMount,
                Display,
                TEXT("SCM_DIAG BP_MEMBER | class='%s' | member='%s' | state=%s | function='%s' | functionOwner='%s' | property='%s' | propertyOwner='%s'"),
                *Class->GetPathName(),
                MemberName,
                (Function || Property) ? TEXT("FOUND") : TEXT("MISSING"),
                Function ? *Function->GetPathName() : TEXT("<none>"),
                Function && Function->GetOuter() ? *Function->GetOuter()->GetPathName() : TEXT("<none>"),
                Property ? *Property->GetName() : TEXT("<none>"),
                Property && Property->GetOwnerStruct() ? *Property->GetOwnerStruct()->GetPathName() : TEXT("<none>"));
        }
    }

    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("SCM_DIAG BP_CLASS_DONE | package='%s' | objects=%d | classes=%d"),
        *PackageName,
        Objects.Num(),
        ClassCount);

    // Repeat the raw Zen-import decode after the package has completed. At
    // this point any LinkerLoad base package pulled in by the Zen dependency
    // should exist, so hash matching can distinguish "package not loaded"
    // from "public export hash absent/mismatched".
    DiagnosticDumpedProblemPackages.Remove(PackageName);
    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("SCM_DIAG BP_POSTLOAD_RECHECK | package='%s'"),
        *PackageName);
    DiagnoseProblemZenPackage(PackageName);
#endif
}

void FSquadCookedMountModule::DiagnoseLoadedExternalMaterials(UPackage* Package)
{
#if WITH_EDITOR
    if (!Package)
    {
        return;
    }

    const FString PackageName = Package->GetName();
    if (DiagnosticDumpedLoadedMaterialPackages.Contains(PackageName))
    {
        return;
    }

    TArray<UObject*> Objects;
    GetObjectsWithPackage(Package, Objects, true);

    int32 Materials = 0;
    int32 Logged = 0;
    for (UObject* Object : Objects)
    {
        UMaterialInterface* Material = Cast<UMaterialInterface>(Object);
        if (!Material)
        {
            continue;
        }

        ++Materials;
        if (Logged < 8)
        {
            ++Logged;
            UE_LOG(
                LogSquadCookedMount,
                Display,
                TEXT("SCM_DIAG MATERIAL_LOADED | package='%s' | object='%s' | class='%s' | linkerIndex=%d | flags=0x%08X"),
                *PackageName,
                *Material->GetPathName(),
                *Material->GetClass()->GetPathName(),
                Material->GetLinkerIndex(),
                static_cast<uint32>(Material->GetFlags()));
        }
    }

    if (Materials <= 0)
    {
        return;
    }

    DiagnosticDumpedLoadedMaterialPackages.Add(PackageName);

    const FName PackageFName(*PackageName);
    const FPackageId PackageId = FPackageId::FromName(PackageFName);
    FPackageStoreEntry Entry;
    EPackageStoreEntryStatus StoreStatus = EPackageStoreEntryStatus::Missing;
    if (PackageId.IsValid())
    {
        FPackageStore& PackageStore = FPackageStore::Get();
        FPackageStoreReadScope ReadScope(PackageStore);
        StoreStatus = PackageStore.GetPackageStoreEntry(PackageId, PackageFName, Entry);
    }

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
        TEXT("SCM_DIAG MATERIAL_LOADED_DONE | package='%s' | id=0x%016llX | materialInterfaces=%d | packageLinker=%s | store=%s/%s(%d) | imports=%d | shaderMaps=%d | hashes=[%s]"),
        *PackageName,
        static_cast<unsigned long long>(PackageId.Value()),
        Materials,
        SquadCookedMount::BoolText(Package->GetLinker() != nullptr),
        SquadCookedMount::DiagPackageStoreStatusToString(StoreStatus),
        SquadCookedMount::DiagPackageLoaderToString(Entry.LoaderType),
        static_cast<int32>(Entry.LoaderType),
        Entry.ImportedPackageIds.Num(),
        Entry.ShaderMapHashes.Num(),
        *ShaderHashList);
#endif
}
void FSquadCookedMountModule::DiagnoseDirectUtoc(
    const FString& ContainerBasePath,
    const FAssetRegistryState& State,
    const FString& LongRoot) const
{
    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("Direct UTOC diagnostic BEGIN | base='%s'"),
        *ContainerBasePath
    );

    FIoStoreReader Reader;
    TMap<FGuid, FAES::FAESKey> DecryptionKeys;

    const FIoStatus InitStatus =
        Reader.Initialize(ContainerBasePath, DecryptionKeys);

    if (!InitStatus.IsOk())
    {
        UE_LOG(
            LogSquadCookedMount,
            Error,
            TEXT("Direct UTOC reader FAILED: %s"),
            *InitStatus.ToString()
        );
        return;
    }

    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("Direct UTOC reader OK | container='%s' | chunks=%d | version=%u | flags=0x%X"),
        *Reader.GetContainerName(),
        Reader.GetChunkCount(),
        Reader.GetVersion(),
        static_cast<uint32>(Reader.GetContainerFlags())
    );

    TMap<EIoChunkType, int32> TypeCounts;

    Reader.EnumerateChunks(
        [&TypeCounts](FIoStoreTocChunkInfo&& Info)
        {
            TypeCounts.FindOrAdd(Info.ChunkType)++;
            return true;
        });

    for (const TPair<EIoChunkType, int32>& Pair : TypeCounts)
    {
        const FString ChunkTypeString = LexToString(Pair.Key);

        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("Direct UTOC chunk type: %s | count=%d"),
            *ChunkTypeString,
            Pair.Value
        );
    }

    TArray<FName> PackageNames;
    State.GetPackageNames(PackageNames);

    int32 Matching = 0;
    int32 DirectFound = 0;
    int32 DirectMissing = 0;
    int32 Details = 0;

    for (const FName PackageName : PackageNames)
    {
        const FString PackageString = PackageName.ToString();

        if (!LongRoot.IsEmpty() &&
            !PackageString.StartsWith(LongRoot, ESearchCase::IgnoreCase))
        {
            continue;
        }

        ++Matching;

        const FPackageId PackageId = FPackageId::FromName(PackageName);
        const FIoChunkId ExpectedChunk = CreatePackageDataChunkId(PackageId);

        TIoStatusOr<FIoStoreTocChunkInfo> Info =
            Reader.GetChunkInfo(ExpectedChunk);

        const bool bFound = Info.IsOk();

        if (bFound)
        {
            ++DirectFound;
        }
        else
        {
            ++DirectMissing;
        }

        if (Details < 12)
        {
            UE_LOG(
                LogSquadCookedMount,
                Display,
                TEXT("Direct UTOC package: %s | expected package-data chunk=%s"),
                *PackageString,
                bFound ? TEXT("FOUND") : TEXT("MISSING")
            );
            ++Details;
        }
    }

    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("Direct UTOC diagnostic END | matching=%d | FOUND=%d | MISSING=%d"),
        Matching,
        DirectFound,
        DirectMissing
    );
}

void FSquadCookedMountModule::DiagnoseMountedIoStoreNames(
    const FString& LongRoot) const
{
    int32 TotalEnumerated = 0;
    int32 Matching = 0;
    int32 Details = 0;

    FPakPlatformFile::ForeachPackageInIostoreWhile(
        [&](FName PackageName)
        {
            ++TotalEnumerated;

            const FString Name = PackageName.ToString();

            if (LongRoot.IsEmpty() ||
                Name.StartsWith(LongRoot, ESearchCase::IgnoreCase))
            {
                ++Matching;

                if (Details < 12)
                {
                    UE_LOG(
                        LogSquadCookedMount,
                        Display,
                        TEXT("Mounted IoStore package name: %s"),
                        *Name
                    );
                    ++Details;
                }
            }

            return true;
        });

    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("Mounted IoStore name diagnostic | total=%d | matching root '%s'=%d"),
        TotalEnumerated,
        *LongRoot,
        Matching
    );
}

void FSquadCookedMountModule::DiagnoseGlobalIoChunks(
    const FAssetRegistryState& State,
    const FString& LongRoot) const
{
    if (!FIoDispatcher::IsInitialized())
    {
        return;
    }

    TArray<FName> PackageNames;
    State.GetPackageNames(PackageNames);

    int32 Matching = 0;
    int32 Found = 0;
    int32 Missing = 0;

    FIoDispatcher& Dispatcher = FIoDispatcher::Get();

    for (const FName PackageName : PackageNames)
    {
        const FString PackageString = PackageName.ToString();

        if (!LongRoot.IsEmpty() &&
            !PackageString.StartsWith(LongRoot, ESearchCase::IgnoreCase))
        {
            continue;
        }

        ++Matching;

        const FIoChunkId ChunkId =
            CreatePackageDataChunkId(FPackageId::FromName(PackageName));

        if (Dispatcher.DoesChunkExist(ChunkId))
        {
            ++Found;
        }
        else
        {
            ++Missing;
        }
    }

    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("GLOBAL IoDispatcher diagnostic END | matching=%d | FOUND=%d | MISSING=%d"),
        Matching,
        Found,
        Missing
    );
}
