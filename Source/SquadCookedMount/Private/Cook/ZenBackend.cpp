#include "SquadCookedMount.h"
#include "CookedMountInternal.h"

namespace SquadCookedMount
{
    /**
     * Immutable, cook-only PackageStore overlay.
     *
     * It intentionally returns Missing for every package outside the selected
     * cooked dependency closure. This lets the stock UE5.7 editor LinkerLoad
     * backend continue to serve the current source DLC and unrelated SDK assets,
     * while the external cooked graph is forced through the already-mounted
     * IoDispatcher containers as Zen packages.
     */
    class FCookSelectiveZenPackageStoreBackend final : public IPackageStoreBackend
    {
    public:
        FCookSelectiveZenPackageStoreBackend(
            TMap<FPackageId, FCookZenOwnedEntry>&& InEntries,
            TMap<FPackageId, FCookZenRedirect>&& InRedirects)
            : Entries(MoveTemp(InEntries))
            , Redirects(MoveTemp(InRedirects))
        {
        }

        virtual EPackageLoader GetSupportedLoaders() override
        {
            return EPackageLoader::Zen;
        }

        virtual void OnMounted(TSharedRef<const FPackageStoreBackendContext>) override
        {
        }

        virtual void BeginRead() override
        {
        }

        virtual void EndRead() override
        {
        }

        virtual EPackageStoreEntryStatus GetPackageStoreEntry(
            FPackageId PackageId,
            FName PackageName,
            FPackageStoreEntry& OutPackageStoreEntry) override
        {
            const FCookZenOwnedEntry* Entry = Entries.Find(PackageId);
            if (!Entry)
            {
                return EPackageStoreEntryStatus::Missing;
            }

            OutPackageStoreEntry = {};
            OutPackageStoreEntry.LoaderType = EPackageLoader::Zen;
            OutPackageStoreEntry.ImportedPackageIds = MakeArrayView(Entry->ImportedPackageIds);
            OutPackageStoreEntry.ShaderMapHashes = MakeArrayView(Entry->ShaderMapHashes);
#if WITH_EDITOR
            OutPackageStoreEntry.OptionalSegmentImportedPackageIds =
                MakeArrayView(Entry->OptionalSegmentImportedPackageIds);
            OutPackageStoreEntry.bHasOptionalSegment = Entry->bHasOptionalSegment;
            OutPackageStoreEntry.bReplaceChunkWithOptional = false;
#endif
            return EPackageStoreEntryStatus::Ok;
        }

        virtual bool GetPackageRedirectInfo(
            FPackageId PackageId,
            FName& OutSourcePackageName,
            FPackageId& OutRedirectedToPackageId) override
        {
            const FCookZenRedirect* Redirect = Redirects.Find(PackageId);
            if (!Redirect)
            {
                return false;
            }

            OutSourcePackageName = Redirect->SourcePackageName;
            OutRedirectedToPackageId = Redirect->TargetPackageId;
            return true;
        }

        int32 NumEntries() const
        {
            return Entries.Num();
        }

        int32 NumRedirects() const
        {
            return Redirects.Num();
        }

    private:
        // Immutable after FPackageStore::Mount. Concurrent reads are safe and
        // every ArrayView returned above remains valid for the backend lifetime.
        TMap<FPackageId, FCookZenOwnedEntry> Entries;
        TMap<FPackageId, FCookZenRedirect> Redirects;
    };

    static FString PakPathToContainerBase(const FString& PakPath)
    {
        FString BasePath = FPaths::ChangeExtension(PakPath, TEXT(""));
        if (BasePath.EndsWith(TEXT(".")))
        {
            BasePath.LeftChopInline(1);
        }
        return BasePath;
    }

    static int32 GetCookContainerOrderForPak(const FString& PakPath, int32 RequestedOrder)
    {
        int32 Result = RequestedOrder;
        FString Stem = FPaths::GetBaseFilename(PakPath);

        // FPakPlatformFile raises patch paks above their base container. Mirror
        // the conventional _<N>_P naming here so the metadata overlay chooses
        // the same representation as IoDispatcher. _P without an explicit
        // number is treated as the first patch level.
        if (Stem.EndsWith(TEXT("_P"), ESearchCase::IgnoreCase))
        {
            Stem.LeftChopInline(2);
            int32 PatchLevel = 1;
            int32 LastUnderscore = INDEX_NONE;
            if (Stem.FindLastChar(TEXT('_'), LastUnderscore) && LastUnderscore + 1 < Stem.Len())
            {
                const FString NumberText = Stem.Mid(LastUnderscore + 1);
                if (NumberText.IsNumeric())
                {
                    PatchLevel = FCString::Atoi(*NumberText) + 1;
                }
            }
            Result += 100 * FMath::Max(1, PatchLevel);
        }

        return Result;
    }

    void AddCookContainerSourcesForPak(
        const FString& PakPath,
        int32 RequestedOrder,
        uint32& InOutSequence,
        TArray<FCookZenContainerSource>& OutSources)
    {
        const FString BasePath = PakPathToContainerBase(PakPath);
        const int32 MainOrder = GetCookContainerOrderForPak(PakPath, RequestedOrder);

        const FString MainUtoc = BasePath + TEXT(".utoc");
        if (IFileManager::Get().FileExists(*MainUtoc))
        {
            FCookZenContainerSource& Source = OutSources.AddDefaulted_GetRef();
            Source.UtocPath = MainUtoc;
            Source.Order = MainOrder;
            Source.Sequence = InOutSequence++;
        }

        // UE5.7 mounts the optional segment container with the SAME PakOrder
        // immediately after the main container. FFilePackageStoreBackend then
        // resolves equal-order containers by later mount sequence first. Mirror
        // that exactly: same order, later sequence.
        const FString OptionalUtoc = BasePath + TEXT(".o.utoc");
        if (IFileManager::Get().FileExists(*OptionalUtoc))
        {
            FCookZenContainerSource& Source = OutSources.AddDefaulted_GetRef();
            Source.UtocPath = OptionalUtoc;
            Source.Order = MainOrder;
            Source.Sequence = InOutSequence++;
        }
    }

    bool ReadCookContainerHeader(
        const FString& UtocPath,
        FIoContainerHeader& OutHeader,
        FString& OutError)
    {
        OutError.Reset();

        FIoStoreReader Reader;
        TMap<FGuid, FAES::FAESKey> DecryptionKeys;
        const FIoStatus InitStatus = Reader.Initialize(
            SquadCookedMount::RemoveUtocExtension(UtocPath),
            DecryptionKeys);

        if (!InitStatus.IsOk())
        {
            OutError = InitStatus.ToString();
            return false;
        }

        FIoChunkId HeaderChunkId;
        bool bFoundHeader = false;
        Reader.EnumerateChunks(
            [&HeaderChunkId, &bFoundHeader](FIoStoreTocChunkInfo&& Info)
            {
                if (Info.ChunkType == EIoChunkType::ContainerHeader)
                {
                    HeaderChunkId = Info.Id;
                    bFoundHeader = true;
                    return false;
                }
                return true;
            });

        if (!bFoundHeader)
        {
            OutError = TEXT("ContainerHeader chunk is missing");
            return false;
        }

        TIoStatusOr<FIoBuffer> ReadResult =
            Reader.Read(HeaderChunkId, FIoReadOptions());
        if (!ReadResult.IsOk())
        {
            OutError = ReadResult.Status().ToString();
            return false;
        }

        FIoBuffer Buffer = ReadResult.ConsumeValueOrDie();
        if (Buffer.DataSize() == 0 || Buffer.DataSize() > static_cast<uint64>(MAX_int32))
        {
            OutError = TEXT("ContainerHeader chunk has an invalid size");
            return false;
        }

        TArray<uint8> Bytes;
        Bytes.SetNumUninitialized(static_cast<int32>(Buffer.DataSize()));
        FMemory::Memcpy(Bytes.GetData(), Buffer.Data(), Buffer.DataSize());

        FMemoryReader Ar(Bytes, true);
        FIoContainerHeader Header;
        Ar << Header;
        if (Ar.IsError() || Ar.IsCriticalError())
        {
            OutError = TEXT("FIoContainerHeader deserialization failed");
            return false;
        }

        OutHeader = MoveTemp(Header);
        return true;
    }

    bool CopyCookContainerEntries(
        const FCookZenContainerSource& Source,
        const FIoContainerHeader& Header,
        TMap<FPackageId, FCookZenSnapshotEntry>& InOutEntries,
        TMap<FPackageId, TArray<FPackageId>>& InOutOptionalImports,
        TMap<FPackageId, FCookZenRedirect>& InOutRedirects,
        int32& OutNewEntries)
    {
        OutNewEntries = 0;

        const int64 RequiredStoreBytes =
            static_cast<int64>(Header.PackageIds.Num()) * sizeof(FFilePackageStoreEntry);
        if (Header.StoreEntries.Num() < RequiredStoreBytes)
        {
            return false;
        }

        const FFilePackageStoreEntry* StoreEntries =
            reinterpret_cast<const FFilePackageStoreEntry*>(Header.StoreEntries.GetData());

        for (int32 Index = 0; Index < Header.PackageIds.Num(); ++Index)
        {
            const FPackageId PackageId = Header.PackageIds[Index];
            if (!PackageId.IsValid() || InOutEntries.Contains(PackageId))
            {
                continue;
            }

            const FFilePackageStoreEntry& StoreEntry = StoreEntries[Index];
            FCookZenSnapshotEntry Snapshot;
            Snapshot.SourceUtoc = Source.UtocPath;
            Snapshot.Order = Source.Order;
            Snapshot.Sequence = Source.Sequence;
            Snapshot.Data.ImportedPackageIds.Append(
                StoreEntry.ImportedPackages.begin(),
                StoreEntry.ImportedPackages.Num());
            Snapshot.Data.ShaderMapHashes.Append(
                StoreEntry.ShaderMapHashes.begin(),
                StoreEntry.ShaderMapHashes.Num());

            InOutEntries.Add(PackageId, MoveTemp(Snapshot));
            ++OutNewEntries;
        }

#if WITH_EDITOR
        const int64 RequiredOptionalBytes =
            static_cast<int64>(Header.OptionalSegmentPackageIds.Num()) * sizeof(FFilePackageStoreEntry);
        if (Header.OptionalSegmentStoreEntries.Num() >= RequiredOptionalBytes)
        {
            const FFilePackageStoreEntry* OptionalEntries =
                reinterpret_cast<const FFilePackageStoreEntry*>(Header.OptionalSegmentStoreEntries.GetData());

            for (int32 Index = 0; Index < Header.OptionalSegmentPackageIds.Num(); ++Index)
            {
                const FPackageId PackageId = Header.OptionalSegmentPackageIds[Index];
                if (!PackageId.IsValid() || InOutOptionalImports.Contains(PackageId))
                {
                    continue;
                }

                const FFilePackageStoreEntry& OptionalEntry = OptionalEntries[Index];
                TArray<FPackageId> Imports;
                Imports.Append(
                    OptionalEntry.ImportedPackages.begin(),
                    OptionalEntry.ImportedPackages.Num());
                InOutOptionalImports.Add(PackageId, MoveTemp(Imports));
            }
        }
#endif

        for (const FIoContainerHeaderPackageRedirect& Redirect : Header.PackageRedirects)
        {
            if (!Redirect.SourcePackageId.IsValid() ||
                !Redirect.TargetPackageId.IsValid() ||
                InOutRedirects.Contains(Redirect.SourcePackageId))
            {
                continue;
            }

            const int32 NameIndex = Redirect.SourcePackageName.GetIndex();
            if (!Header.RedirectsNameMap.IsValidIndex(NameIndex))
            {
                continue;
            }

            const FDisplayNameEntryId NameEntry = Header.RedirectsNameMap[NameIndex];
            FCookZenRedirect RedirectData;
            RedirectData.SourcePackageName =
                NameEntry.ToName(Redirect.SourcePackageName.GetNumber());
            RedirectData.TargetPackageId = Redirect.TargetPackageId;
            InOutRedirects.Add(Redirect.SourcePackageId, MoveTemp(RedirectData));
        }

        return true;
    }
}

using namespace SquadCookedMount;

bool FSquadCookedMountModule::BuildCookEarlyTriggerFromIoStoreMetadata(
    const FAssetRegistryState& ExternalState)
{
    CookEarlyTriggerPackageNames.Reset();

    // This is a read-only scan. DiscoverBaseGameContainersForCook only finds
    // retail .pak/.utoc/.ucas triplets; it does not mount them.
    if (!DiscoverBaseGameContainersForCook())
    {
        UE_LOG(
            LogSquadCookedMount,
            Error,
            TEXT("COOK IoStore trigger graph: retail Squad containers were not found."));
        return false;
    }

    const FString ModsDir =
        FPaths::Combine(FPaths::ProjectDir(), SquadCookedMount::CookedModsFolderName);

    TArray<FString> AllExternalPaks;
    IFileManager::Get().FindFilesRecursive(
        AllExternalPaks,
        *ModsDir,
        TEXT("*.pak"),
        true,
        false,
        false);
    AllExternalPaks.Sort();

    TArray<FString> SelectedExternalPaks;
    for (const FString& PakPath : AllExternalPaks)
    {
        const FString CleanName = FPaths::GetCleanFilename(PakPath);
        if (PakNameFilter.IsEmpty() ||
            CleanName.Contains(PakNameFilter, ESearchCase::IgnoreCase))
        {
            SelectedExternalPaks.Add(PakPath);
        }
    }

    TArray<FCookZenContainerSource> Sources;
    uint32 Sequence = 0;
    for (const FString& PakPath : CookBasePakPaths)
    {
        AddCookContainerSourcesForPak(PakPath, 0, Sequence, Sources);
    }
    for (const FString& PakPath : SelectedExternalPaks)
    {
        AddCookContainerSourcesForPak(PakPath, 100, Sequence, Sources);
    }

    Sources.Sort(
        [](const FCookZenContainerSource& A, const FCookZenContainerSource& B)
        {
            if (A.Order != B.Order)
            {
                return A.Order > B.Order;
            }
            return A.Sequence > B.Sequence;
        });

    if (Sources.IsEmpty())
    {
        UE_LOG(
            LogSquadCookedMount,
            Error,
            TEXT("COOK IoStore trigger graph: no ContainerHeader sources were found."));
        return false;
    }

    TMap<FPackageId, FCookZenSnapshotEntry> AllEntries;
    TMap<FPackageId, TArray<FPackageId>> OptionalImports;
    TMap<FPackageId, FCookZenRedirect> AllRedirects;
    int32 ParsedContainers = 0;
    int32 FailedContainers = 0;
    int32 TotalNewEntries = 0;

    for (const FCookZenContainerSource& Source : Sources)
    {
        FIoContainerHeader Header;
        FString Error;
        if (!ReadCookContainerHeader(Source.UtocPath, Header, Error))
        {
            ++FailedContainers;
            UE_LOG(
                LogSquadCookedMount,
                Warning,
                TEXT("COOK IoStore trigger graph: failed ContainerHeader | order=%d seq=%u | '%s' | %s"),
                Source.Order,
                Source.Sequence,
                *Source.UtocPath,
                *Error);
            continue;
        }

        int32 NewEntries = 0;
        if (!CopyCookContainerEntries(
                Source,
                Header,
                AllEntries,
                OptionalImports,
                AllRedirects,
                NewEntries))
        {
            ++FailedContainers;
            continue;
        }

        ++ParsedContainers;
        TotalNewEntries += NewEntries;
    }

#if WITH_EDITOR
    for (TPair<FPackageId, TArray<FPackageId>>& Pair : OptionalImports)
    {
        if (FCookZenSnapshotEntry* Entry = AllEntries.Find(Pair.Key))
        {
            Entry->Data.OptionalSegmentImportedPackageIds = MoveTemp(Pair.Value);
            Entry->Data.bHasOptionalSegment = true;
        }
    }
#endif

    if (ParsedContainers == 0 || AllEntries.IsEmpty())
    {
        UE_LOG(
            LogSquadCookedMount,
            Error,
            TEXT("COOK IoStore trigger graph: no package-store metadata was reconstructed."));
        return false;
    }

    // OnSyncLoadPackage gives us a package name, while ContainerHeader stores
    // package IDs. Build a generic ID->name map from the cooked mod registry
    // plus the SDK's current registry; do not hardcode any scenario package.
    TMap<FPackageId, FName> KnownNamesById;
    auto AddKnownName = [&KnownNamesById](FName PackageName)
    {
        if (PackageName.IsNone())
        {
            return;
        }
        const FPackageId PackageId = FPackageId::FromName(PackageName);
        if (PackageId.IsValid() && !KnownNamesById.Contains(PackageId))
        {
            KnownNamesById.Add(PackageId, PackageName);
        }
    };

    ExternalState.EnumerateAllAssets(
        [&AddKnownName](const FAssetData& AssetData)
        {
            AddKnownName(AssetData.PackageName);
        });

    FAssetRegistryModule& AssetRegistryModule =
        FModuleManager::LoadModuleChecked<FAssetRegistryModule>(TEXT("AssetRegistry"));
    AssetRegistryModule.Get().EnumerateAllAssets(
        [&AddKnownName](const FAssetData& AssetData)
        {
            AddKnownName(AssetData.PackageName);
            return true;
        });

    TArray<FPackageId> WorkList;
    WorkList.Reserve(CookTargetExternalSeedPackageIds.Num() * 8);
    for (const FPackageId SeedId : CookTargetExternalSeedPackageIds)
    {
        if (SeedId.IsValid())
        {
            WorkList.Add(SeedId);
        }
    }

    TSet<FPackageId> Visited;
    static constexpr int32 MaxTriggerClosureIds = 100000;
    int32 MissingMetadataIds = 0;
    int32 UnmappedClosureIds = 0;
    int32 SkippedEngineOrScript = 0;
    int32 TriggerExternal = 0;
    int32 TriggerGame = 0;
    int32 TriggerOther = 0;

    for (int32 WorkIndex = 0;
         WorkIndex < WorkList.Num() && Visited.Num() < MaxTriggerClosureIds;
         ++WorkIndex)
    {
        const FPackageId PackageId = WorkList[WorkIndex];
        if (!PackageId.IsValid() || Visited.Contains(PackageId))
        {
            continue;
        }
        Visited.Add(PackageId);

        if (const FCookZenRedirect* Redirect = AllRedirects.Find(PackageId))
        {
            if (Redirect->TargetPackageId.IsValid())
            {
                WorkList.Add(Redirect->TargetPackageId);
            }
        }

        const FCookZenSnapshotEntry* Entry = AllEntries.Find(PackageId);
        if (!Entry)
        {
            ++MissingMetadataIds;
            continue;
        }

        for (const FPackageId ImportedId : Entry->Data.ImportedPackageIds)
        {
            if (ImportedId.IsValid())
            {
                WorkList.Add(ImportedId);
            }
        }
#if WITH_EDITOR
        for (const FPackageId ImportedId : Entry->Data.OptionalSegmentImportedPackageIds)
        {
            if (ImportedId.IsValid())
            {
                WorkList.Add(ImportedId);
            }
        }
#endif

        const FName* KnownName = KnownNamesById.Find(PackageId);
        if (!KnownName)
        {
            ++UnmappedClosureIds;
            continue;
        }

        const FString PackageText = KnownName->ToString();
        if (PackageText.StartsWith(TEXT("/Script/"), ESearchCase::IgnoreCase) ||
            PackageText.StartsWith(TEXT("/Engine/"), ESearchCase::IgnoreCase))
        {
            ++SkippedEngineOrScript;
            continue;
        }

        CookEarlyTriggerPackageNames.Add(*KnownName);

        bool bExternal = false;
        for (const FString& Root : CookExternalLongRoots)
        {
            if (PackageText.StartsWith(Root, ESearchCase::IgnoreCase))
            {
                bExternal = true;
                break;
            }
        }

        if (bExternal)
        {
            ++TriggerExternal;
        }
        else if (PackageText.StartsWith(TEXT("/Game/"), ESearchCase::IgnoreCase))
        {
            ++TriggerGame;
        }
        else
        {
            ++TriggerOther;
        }
    }

    if (Visited.Num() >= MaxTriggerClosureIds)
    {
        UE_LOG(
            LogSquadCookedMount,
            Warning,
            TEXT("COOK IoStore trigger graph: closure hit safety cap of %d package IDs."),
            MaxTriggerClosureIds);
    }

    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("COOK IoStore trigger graph READY | seeds=%d | sources=%d parsed=%d failed=%d snapshotEntries=%d discoveredEntries=%d | closureIds=%d mappedTriggers=%d external=%d game=%d other=%d skippedEngineScript=%d unmappedIds=%d missingMetadataIds=%d"),
        CookTargetExternalSeedPackageIds.Num(),
        Sources.Num(),
        ParsedContainers,
        FailedContainers,
        AllEntries.Num(),
        TotalNewEntries,
        Visited.Num(),
        CookEarlyTriggerPackageNames.Num(),
        TriggerExternal,
        TriggerGame,
        TriggerOther,
        SkippedEngineOrScript,
        UnmappedClosureIds,
        MissingMetadataIds);

    if (CookEarlyTriggerPackageNames.IsEmpty())
    {
        UE_LOG(
            LogSquadCookedMount,
            Error,
            TEXT("COOK IoStore trigger graph: no named project/mod packages were resolved from the seed closure."));
        return false;
    }

    return true;
}


bool FSquadCookedMountModule::PrepareCookShaderLibraries()
{
    // CookCommandlet is launched by SquadSDK with -nullrhi. UE 5.7
    // deliberately keeps FShaderCodeLibrary disabled when the process cannot
    // ever render (FApp::CanEverRender() == false). Treat that as the normal
    // cooker path instead of failing the cooked dependency bridge.
    if (!FApp::CanEverRender())
    {
        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("COOK shader gate: runtime ShaderCodeLibrary intentionally skipped because FApp::CanEverRender()=false (expected for -nullrhi); continuing with PackageStore/IoStore dependency bridge."));
        return true;
    }

    if (!EnsureBaseShaderArchives())
    {
        return false;
    }

    if (!FShaderCodeLibrary::IsEnabled())
    {
        if (!StageLooseGlobalShaderLibrary())
        {
            UE_LOG(
                LogSquadCookedMount,
                Error,
                TEXT("COOK shader gate: failed to stage the reconstructed Global shader archive."));
            return false;
        }

        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("COOK shader gate: initializing runtime ShaderCodeLibrary before IoStore package exposure | shaderPlatform=%d"),
            static_cast<int32>(GMaxRHIShaderPlatform));

        FShaderCodeLibrary::InitForRuntime(GMaxRHIShaderPlatform);
    }

    if (!FShaderCodeLibrary::IsEnabled())
    {
        UE_LOG(
            LogSquadCookedMount,
            Error,
            TEXT("COOK shader gate: ShaderCodeLibrary is still disabled after Global bootstrap."));
        return false;
    }

    OpenLooseShaderLibrariesForRoot(TEXT("SquadGame"));

    const bool bSquadGameOpen =
        SquadCookedMount::IsLogicalShaderLibraryOpen(
            OpenedShaderLibraries,
            TEXT("SquadGame"));

    if (bSquadGameOpen)
    {
        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("COOK shader gate | Global bootstrap=READY | SquadGame=OPEN | totalShaders=%u"),
            FShaderCodeLibrary::GetShaderCount());
    }
    else
    {
        UE_LOG(
            LogSquadCookedMount,
            Error,
            TEXT("COOK shader gate | Global bootstrap=READY | SquadGame=MISSING | totalShaders=%u"),
            FShaderCodeLibrary::GetShaderCount());
    }

    return bSquadGameOpen;
}

bool FSquadCookedMountModule::DiscoverBaseGameContainersForCook()
{
    if (!bCookCommandletMode)
    {
        return false;
    }

    const FString ResolvedBasePaksDir = ResolveBaseGamePaksDir();
    if (ResolvedBasePaksDir.IsEmpty())
    {
        return false;
    }

    TArray<FString> BasePakFiles;
    IFileManager::Get().FindFilesRecursive(
        BasePakFiles,
        *ResolvedBasePaksDir,
        TEXT("*.pak"),
        true,
        false,
        false);
    BasePakFiles.Sort();

    CookBasePakPaths.Reset();
    int32 Triplets = 0;

    for (const FString& PakPath : BasePakFiles)
    {
        const FString BasePath = PakPathToContainerBase(PakPath);
        const FString UtocPath = BasePath + TEXT(".utoc");
        const FString UcasPath = BasePath + TEXT(".ucas");
        if (!IFileManager::Get().FileExists(*UtocPath) ||
            !IFileManager::Get().FileExists(*UcasPath))
        {
            continue;
        }

        ++Triplets;
        CookBasePakPaths.Add(PakPath);
    }

    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("COOK retail base discovery | dir='%s' | triplets=%d | mounted=0 (passive header scan only)"),
        *ResolvedBasePaksDir,
        Triplets);

    return Triplets > 0;
}

// v0.3.17t: early retail-Zen probe removed. Retail /Game stays LinkerLoad-only before AssetManager completion.

// Cook-only compatibility adapter for *authoritative* regenerated stock objects.
// The normal package-import path remains owned by AsyncLoading2; this function
// never calls MarkAsUnloaded and never manufactures object lifetime flags.
bool FSquadCookedMountModule::BuildAndMountCookSelectiveZenBackend(
    const FAssetRegistryState& ExternalState)
{
    if (bCookSelectiveZenBackendMounted)
    {
        return true;
    }

    if (!PakPlatformFile || MountedCookedLongRoots.IsEmpty())
    {
        UE_LOG(
            LogSquadCookedMount,
            Error,
            TEXT("COOK selective Zen: missing PakPlatformFile or rooted external cooked mounts."));
        return false;
    }

    TArray<FCookZenContainerSource> Sources;
    uint32 Sequence = 0;

    for (const FString& PakPath : CookBasePakPaths)
    {
        AddCookContainerSourcesForPak(PakPath, 0, Sequence, Sources);
    }
    for (const FString& PakPath : MountedPakPaths)
    {
        AddCookContainerSourcesForPak(PakPath, 100, Sequence, Sources);
    }

    // Passive retail ContainerHeader parsing must not itself make retail
    // packages visible to the commandlet. Keep a reverse map so that, after
    // the dependency closure is known, only the owning retail pak files are
    // actually mounted into IoDispatcher.
    TMap<FString, FString> RetailContainerToPak;
    auto MakeContainerKey = [](const FString& Path)
    {
        FString Key = SquadCookedMount::NormalizeFilename(
            FPaths::ConvertRelativePathToFull(Path));
        Key.ToLowerInline();
        return Key;
    };

    for (const FString& PakPath : CookBasePakPaths)
    {
        const FString BasePath = PakPathToContainerBase(PakPath);
        RetailContainerToPak.Add(
            MakeContainerKey(BasePath + TEXT(".utoc")),
            PakPath);

        const FString OptionalUtoc = BasePath + TEXT(".o.utoc");
        if (IFileManager::Get().FileExists(*OptionalUtoc))
        {
            RetailContainerToPak.Add(
                MakeContainerKey(OptionalUtoc),
                PakPath);
        }
    }

    Sources.Sort(
        [](const FCookZenContainerSource& A, const FCookZenContainerSource& B)
        {
            if (A.Order != B.Order)
            {
                return A.Order > B.Order;
            }
            return A.Sequence > B.Sequence;
        });

    if (Sources.IsEmpty())
    {
        UE_LOG(
            LogSquadCookedMount,
            Error,
            TEXT("COOK selective Zen: no readable IoStore container sources were discovered."));
        return false;
    }

    TMap<FPackageId, FCookZenSnapshotEntry> AllEntries;
    TMap<FPackageId, TArray<FPackageId>> OptionalImports;
    TMap<FPackageId, FCookZenRedirect> AllRedirects;

    int32 ParsedContainers = 0;
    int32 FailedContainers = 0;
    int32 TotalNewEntries = 0;

    for (const FCookZenContainerSource& Source : Sources)
    {
        FIoContainerHeader Header;
        FString Error;
        if (!ReadCookContainerHeader(Source.UtocPath, Header, Error))
        {
            ++FailedContainers;
            UE_LOG(
                LogSquadCookedMount,
                Warning,
                TEXT("COOK selective Zen: failed to read container header | order=%d seq=%u | '%s' | %s"),
                Source.Order,
                Source.Sequence,
                *Source.UtocPath,
                *Error);
            continue;
        }

        int32 NewEntries = 0;
        if (!CopyCookContainerEntries(
                Source,
                Header,
                AllEntries,
                OptionalImports,
                AllRedirects,
                NewEntries))
        {
            ++FailedContainers;
            UE_LOG(
                LogSquadCookedMount,
                Warning,
                TEXT("COOK selective Zen: malformed package-store entry table | '%s'"),
                *Source.UtocPath);
            continue;
        }

        ++ParsedContainers;
        TotalNewEntries += NewEntries;
    }

#if WITH_EDITOR
    for (TPair<FPackageId, TArray<FPackageId>>& Pair : OptionalImports)
    {
        if (FCookZenSnapshotEntry* Entry = AllEntries.Find(Pair.Key))
        {
            Entry->Data.OptionalSegmentImportedPackageIds = MoveTemp(Pair.Value);
            Entry->Data.bHasOptionalSegment = true;
        }
    }
#endif

    if (ParsedContainers == 0 || AllEntries.IsEmpty())
    {
        UE_LOG(
            LogSquadCookedMount,
            Error,
            TEXT("COOK selective Zen: no package metadata could be reconstructed from discovered IoStore ContainerHeaders."));
        return false;
    }

    // Build the read-only identity graph. Never globally rearm stock LinkerLoad
    // exports: MarkAsUnloaded on thousands of stock packages invalidates
    // Blueprint regeneration identities and was not a sound cook repair.
    if (!BuildCrossLoaderImportIndex())
    {
        UE_LOG(LogSquadCookedMount, Error,
            TEXT("SCM_COMPAT CROSS_LOADER_INDEX_UNAVAILABLE | activation=REFUSED"));
        return false;
    }

    TSet<FPackageId> RootPackageIds;
    int32 ExternalAssetPackages = 0;
    ExternalState.EnumerateAllAssets(
        [this, &RootPackageIds, &ExternalAssetPackages](const FAssetData& AssetData)
        {
            if (AssetData.PackageName.IsNone())
            {
                return;
            }

            ++ExternalAssetPackages;
            const FString PackageName = AssetData.PackageName.ToString();
            for (const FString& LongRoot : CookExternalLongRoots)
            {
                if (PackageName.StartsWith(LongRoot, ESearchCase::IgnoreCase))
                {
                    const FPackageId PackageId = FPackageId::FromName(AssetData.PackageName);
                    if (PackageId.IsValid())
                    {
                        RootPackageIds.Add(PackageId);
                    }
                    break;
                }
            }
        });

    // The targeted AssetRegistry graph is used only to arm activation before
    // the first relevant loose/LinkerLoad package can win. Once activated,
    // keep the Zen representation complete for every package in the referenced
    // external cooked root(s). This is required for dynamic/UnexpectedLoad
    // paths that are not serialized as hard imports of the DLC itself.
    if (RootPackageIds.IsEmpty())
    {
        UE_LOG(
            LogSquadCookedMount,
            Error,
            TEXT("COOK selective Zen: external AssetRegistry contains no packages under the targeted cooked roots."));
        return false;
    }

    // Traverse package IDs exactly as they were serialized into the cooked
    // container headers. Package names are not required for imported packages;
    // this avoids accidentally substituting the SDK's loose representation.
    TArray<FPackageId> WorkList;
    WorkList.Reserve(RootPackageIds.Num() * 2);
    for (const FPackageId RootId : RootPackageIds)
    {
        WorkList.Add(RootId);
    }

    TSet<FPackageId> Visited;
    TSet<FPackageId> Closure;
    TSet<FPackageId> EnabledRedirectSources;
    int32 MissingMetadataIds = 0;

    for (int32 WorkIndex = 0; WorkIndex < WorkList.Num(); ++WorkIndex)
    {
        const FPackageId PackageId = WorkList[WorkIndex];
        if (!PackageId.IsValid() || Visited.Contains(PackageId))
        {
            continue;
        }
        Visited.Add(PackageId);

        if (const FCookZenRedirect* Redirect = AllRedirects.Find(PackageId))
        {
            EnabledRedirectSources.Add(PackageId);
            if (Redirect->TargetPackageId.IsValid())
            {
                WorkList.Add(Redirect->TargetPackageId);
            }
        }

        const FCookZenSnapshotEntry* Entry = AllEntries.Find(PackageId);
        if (!Entry)
        {
            ++MissingMetadataIds;
            continue;
        }

        Closure.Add(PackageId);
        for (const FPackageId ImportedId : Entry->Data.ImportedPackageIds)
        {
            if (ImportedId.IsValid())
            {
                WorkList.Add(ImportedId);
            }
        }
#if WITH_EDITOR
        for (const FPackageId ImportedId : Entry->Data.OptionalSegmentImportedPackageIds)
        {
            if (ImportedId.IsValid())
            {
                WorkList.Add(ImportedId);
            }
        }
#endif
    }

    int32 ResolvedRoots = 0;
    int32 MissingRoots = 0;
    for (const FPackageId RootId : RootPackageIds)
    {
        if (Closure.Contains(RootId) || EnabledRedirectSources.Contains(RootId))
        {
            ++ResolvedRoots;
        }
        else
        {
            ++MissingRoots;
        }
    }

    if (ResolvedRoots == 0 || Closure.IsEmpty())
    {
        UE_LOG(
            LogSquadCookedMount,
            Error,
            TEXT("COOK selective Zen: none of the external cooked root packages resolved to IoStore metadata | roots=%d missing=%d."),
            RootPackageIds.Num(),
            MissingRoots);
        return false;
    }

    // Before mounting any retail container or the priority-10 backend, inspect
    // the complete final Zen closure for UPackages that already exist with a
    // legacy LinkerLoad. This is the decisive contamination diagnostic: once a
    // package instance has been created through LinkerLoad, changing
    // FPackageStore priority later cannot retroactively recreate that package
    // as Zen for existing imports.
    TMap<FPackageId, FName> ClosureNamesById;
    auto AddClosureName = [&Closure, &ClosureNamesById](FName PackageName)
    {
        if (PackageName.IsNone())
        {
            return;
        }
        const FPackageId PackageId = FPackageId::FromName(PackageName);
        if (PackageId.IsValid() && Closure.Contains(PackageId) &&
            !ClosureNamesById.Contains(PackageId))
        {
            ClosureNamesById.Add(PackageId, PackageName);
        }
    };

    ExternalState.EnumerateAllAssets(
        [&AddClosureName](const FAssetData& AssetData)
        {
            AddClosureName(AssetData.PackageName);
        });

    if (FModuleManager::Get().IsModuleLoaded(TEXT("AssetRegistry")))
    {
        FAssetRegistryModule& AssetRegistryModule =
            FModuleManager::GetModuleChecked<FAssetRegistryModule>(TEXT("AssetRegistry"));
        AssetRegistryModule.Get().EnumerateAllAssets(
            [&AddClosureName](const FAssetData& AssetData)
            {
                AddClosureName(AssetData.PackageName);
                return true;
            });
    }

    int32 ClosureAlreadyLoaded = 0;
    int32 ClosureWithLinkerLoad = 0;
    int32 LoggedClosureLinkers = 0;
    static constexpr int32 MaxLoggedClosureLinkers = 64;
    TSet<FPackageId> PreloadedLinkerPackageIds;

    for (const TPair<FPackageId, FName>& Pair : ClosureNamesById)
    {
        const FString PackageText = Pair.Value.ToString();
        if (UPackage* ExistingPackage = FindPackage(nullptr, *PackageText))
        {
            ++ClosureAlreadyLoaded;
            if (ExistingPackage->GetLinker())
            {
                ++ClosureWithLinkerLoad;
                PreloadedLinkerPackageIds.Add(Pair.Key);
                if (LoggedClosureLinkers < MaxLoggedClosureLinkers)
                {
                    ++LoggedClosureLinkers;
                    UE_LOG(
                        LogSquadCookedMount,
                        Warning,
                        TEXT("COOK closure preloaded LinkerLoad | package='%s' | packageId=0x%016llX"),
                        *PackageText,
                        static_cast<unsigned long long>(Pair.Key.Value()));
                }
            }
        }
    }

    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("COOK closure pre-activation state | closure=%d | named=%d | unnamed=%d | alreadyLoaded=%d | withLinkerLoad=%d | loggedLinkers=%d"),
        Closure.Num(),
        ClosureNamesById.Num(),
        FMath::Max(0, Closure.Num() - ClosureNamesById.Num()),
        ClosureAlreadyLoaded,
        ClosureWithLinkerLoad,
        LoggedClosureLinkers);

    CookPreloadedLinkerPackageIds = PreloadedLinkerPackageIds;

    // The cooked external packages themselves must use their Zen representation,
    // but their vanilla /Game (and other non-external) imports must NOT be
    // overridden by retail Zen. The loose SDK packages are intentionally left
    // to the stock editor LinkerLoad backend. UE5.7's LinkerLoad support
    // reconstructs package-relative public-export hashes and registers those
    // exports with GlobalImportStore, so mixed Zen-child -> LinkerLoad-parent
    // imports are supported without replacing the entire vanilla dependency
    // graph.
    TSet<FPackageId> ExternalZenPackageIds;
    ExternalZenPackageIds.Reserve(RootPackageIds.Num());

    int32 ExternalRootsWithoutMetadata = 0;
    for (const FPackageId RootId : RootPackageIds)
    {
        if (AllEntries.Contains(RootId))
        {
            ExternalZenPackageIds.Add(RootId);
        }
        else
        {
            ++ExternalRootsWithoutMetadata;
        }
    }

    if (ExternalZenPackageIds.IsEmpty())
    {
        UE_LOG(
            LogSquadCookedMount,
            Error,
            TEXT("COOK selective Zen: external-only package set is empty after IoStore metadata resolution."));
        return false;
    }

    // Keep the serialized ImportedPackageIds on every external entry unchanged.
    // Only package-store ownership is split: external IDs are priority-10 Zen,
    // while every non-external imported ID falls through to the stock editor
    // PackageStore backend (normally LinkerLoad).
    TSet<FPackageId> CrossRootImportedPackageIds;
    for (const FPackageId ExternalId : ExternalZenPackageIds)
    {
        const FCookZenSnapshotEntry* Snapshot = AllEntries.Find(ExternalId);
        if (!Snapshot)
        {
            continue;
        }

        for (const FPackageId ImportedId : Snapshot->Data.ImportedPackageIds)
        {
            if (ImportedId.IsValid() && !ExternalZenPackageIds.Contains(ImportedId))
            {
                CrossRootImportedPackageIds.Add(ImportedId);
            }
        }
#if WITH_EDITOR
        for (const FPackageId ImportedId : Snapshot->Data.OptionalSegmentImportedPackageIds)
        {
            if (ImportedId.IsValid() && !ExternalZenPackageIds.Contains(ImportedId))
            {
                CrossRootImportedPackageIds.Add(ImportedId);
            }
        }
#endif
    }

    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("COOK Zen external-only split | dependencyClosure=%d | externalZen=%d | externalMissingMetadata=%d | crossRootImports=%d | preloadedLinkerInDependencyClosure=%d"),
        Closure.Num(),
        ExternalZenPackageIds.Num(),
        ExternalRootsWithoutMetadata,
        CrossRootImportedPackageIds.Num(),
        PreloadedLinkerPackageIds.Num());

    // Do NOT mount retail Squad PAK/IoStore containers here. External cooked
    // containers were already mounted by MountAllCookedMods. Mounting retail
    // containers would make vanilla /Game payloads available to Zen again and
    // recreate the mixed retail-Zen/SDK-LinkerLoad graph observed in 0.3.17o.
    CookSelectiveZenClosurePackageIds = ExternalZenPackageIds;

    // The visible Zen ownership closure stays broad to preserve unexpected and
    // dynamic imports. Repair is a distinct transitive workset rooted only in
    // the actual DLC target seeds; its source UTOCs come from the exact same
    // snapshot that will populate the priority-10 PackageStore backend.
    TSet<FPackageId> CookRepairIds;
    TArray<FPackageId> RepairQueue;
    for (const FPackageId Seed : CookTargetExternalSeedPackageIds)
    {
        RepairQueue.Add(Seed);
    }
    for (int32 i = 0; i < RepairQueue.Num(); ++i)
    {
        const FPackageId Current = RepairQueue[i];
        if (!ExternalZenPackageIds.Contains(Current) ||
            CookRepairIds.Contains(Current))
        {
            continue;
        }
        CookRepairIds.Add(Current);
        if (const FCookZenSnapshotEntry* Snapshot = AllEntries.Find(Current))
        {
            for (const FPackageId Imported : Snapshot->Data.ImportedPackageIds)
            {
                if (ExternalZenPackageIds.Contains(Imported) &&
                    !CookRepairIds.Contains(Imported))
                {
                    RepairQueue.Add(Imported);
                }
            }
        }
    }
    // The read-only cross-loader index intentionally includes ONLY packages
    // with an external Zen -> loose LinkerLoad import. CookRepairIds, however,
    // is the entire external dependency closure. Missing from the *candidate*
    // index is not evidence of a mismatched PackageStore source; those packages
    // do not require compatibility edits at all.
    TSet<FPackageId> CrossLoaderRepairIds;
    TMap<FPackageId, FString> ExpectedSources;
    int32 NoCrossLoaderImports = 0;
    for (const FPackageId Id : CookRepairIds)
    {
        const FCookZenSnapshotEntry* Snapshot = AllEntries.Find(Id);
        if (!Snapshot)
        {
            UE_LOG(LogSquadCookedMount, Error,
                TEXT("SCM_COMPAT REPAIR_PACKAGE_NOT_IN_SNAPSHOT | id=0x%016llX | mutation=NO"),
                static_cast<unsigned long long>(Id.Value()));
            return false;
        }
        const TArray<FPackageId>* IndexedIds =
            ExternalPackageImportedPackageIds.Find(Id);
        const FString* IndexedSource = ExternalPackageSourceUtocs.Find(Id);
        if (!IndexedIds && !IndexedSource)
        {
            ++NoCrossLoaderImports;
            continue;
        }
        if (!IndexedIds || !IndexedSource ||
            *IndexedIds != Snapshot->Data.ImportedPackageIds ||
            !IndexedSource->Equals(Snapshot->SourceUtoc, ESearchCase::IgnoreCase))
        {
            UE_LOG(LogSquadCookedMount, Error,
                TEXT("SCM_COMPAT IMPORTED_PACKAGE_IDS_SOURCE_MISMATCH | id=0x%016llX | indexed=%d snapshot=%d | indexedUtoc='%s' snapshotUtoc='%s' | mutation=NO"),
                static_cast<unsigned long long>(Id.Value()),
                IndexedIds ? IndexedIds->Num() : -1,
                Snapshot->Data.ImportedPackageIds.Num(),
                IndexedSource ? **IndexedSource : TEXT("<missing>"),
                *Snapshot->SourceUtoc);
            return false;
        }
        CrossLoaderRepairIds.Add(Id);
        ExpectedSources.Add(Id, Snapshot->SourceUtoc);
    }
    UE_LOG(LogSquadCookedMount, Display,
        TEXT("SCM_COMPAT REPAIR_SELECTION | closure=%d | crossLoaderCandidates=%d | stockImportFree=%d | provenanceMatched=YES"),
        CookRepairIds.Num(), CrossLoaderRepairIds.Num(), NoCrossLoaderImports);

    // A DLC with no Zen -> LinkerLoad references needs only the unmodified
    // selective Zen PackageStore backend, not an artificial terminal failure.
    if (!CrossLoaderRepairIds.IsEmpty() &&
        !PrepareCookCrossLoaderCompatibilityOverlays(CrossLoaderRepairIds, ExpectedSources))
    {
        UE_LOG(LogSquadCookedMount, Error,
            TEXT("SCM_COMPAT FAILED_TERMINAL | seeds=%d | repairPackages=%d | crossLoaderCandidates=%d | externalVisible=%d | noRetry=YES"),
            CookTargetExternalSeedPackageIds.Num(), CookRepairIds.Num(),
            CrossLoaderRepairIds.Num(), ExternalZenPackageIds.Num());
        return false;
    }

    TMap<FPackageId, FCookZenOwnedEntry> BackendEntries;
    BackendEntries.Reserve(ExternalZenPackageIds.Num());
    for (const FPackageId PackageId : ExternalZenPackageIds)
    {
        if (const FCookZenSnapshotEntry* Snapshot = AllEntries.Find(PackageId))
        {
            BackendEntries.Add(PackageId, Snapshot->Data);
        }
    }

    TMap<FPackageId, FCookZenRedirect> BackendRedirects;
    BackendRedirects.Reserve(EnabledRedirectSources.Num());
    for (const FPackageId SourceId : EnabledRedirectSources)
    {
        if (!ExternalZenPackageIds.Contains(SourceId))
        {
            continue;
        }
        if (const FCookZenRedirect* Redirect = AllRedirects.Find(SourceId))
        {
            if (ExternalZenPackageIds.Contains(Redirect->TargetPackageId))
            {
                BackendRedirects.Add(SourceId, *Redirect);
            }
        }
    }

    TSharedRef<FCookSelectiveZenPackageStoreBackend> Backend =
        MakeShared<FCookSelectiveZenPackageStoreBackend>(
            MoveTemp(BackendEntries),
            MoveTemp(BackendRedirects));

    // UE5.7 mounts the normal editor LinkerLoad backend at priority +1 and
    // ordinary cooked stores at 0. Priority 10 wins only where this backend
    // returns Ok; every package outside ExternalZenPackageIds returns Missing and
    // therefore falls straight through to stock editor behavior.
    FPackageStore::Get().Mount(Backend, 10);
    bCookSelectiveZenBackendMounted = true;

    // Verify the split against the real PackageStore after mounting priority 10.
    // Every non-external import should be answered by the stock editor backend.
    int32 CrossRootNamed = 0;
    int32 CrossRootLinkerLoad = 0;
    int32 CrossRootZen = 0;
    int32 CrossRootMissing = 0;
    int32 CrossRootUnresolvedNames = 0;
    int32 LoggedCrossRoot = 0;
    static constexpr int32 MaxLoggedCrossRoot = 32;

    // UE 5.7 requires all FPackageStore query calls to execute inside
    // FPackageStoreReadScope; GetPackageStoreEntry() asserts ThreadReadCount otherwise.
    FPackageStore& MountedPackageStore = FPackageStore::Get();
    FPackageStoreReadScope MountedPackageStoreReadScope(MountedPackageStore);

    for (const FPackageId ImportedId : CrossRootImportedPackageIds)
    {
        const FName* ImportedName = ClosureNamesById.Find(ImportedId);
        if (!ImportedName)
        {
            ++CrossRootUnresolvedNames;
            continue;
        }

        ++CrossRootNamed;
        FPackageStoreEntry ImportedEntry;
        const EPackageStoreEntryStatus ImportedStatus =
            MountedPackageStore.GetPackageStoreEntry(
                ImportedId,
                *ImportedName,
                ImportedEntry);

        if (ImportedStatus != EPackageStoreEntryStatus::Ok)
        {
            ++CrossRootMissing;
        }
        else if (ImportedEntry.LoaderType == EPackageLoader::LinkerLoad)
        {
            ++CrossRootLinkerLoad;
        }
        else if (ImportedEntry.LoaderType == EPackageLoader::Zen)
        {
            ++CrossRootZen;
        }

        if (LoggedCrossRoot < MaxLoggedCrossRoot)
        {
            ++LoggedCrossRoot;
            UE_LOG(
                LogSquadCookedMount,
                Display,
                TEXT("COOK external->base PackageStore | import='%s' | id=0x%016llX | status=%s | loader=%s(%d)"),
                *ImportedName->ToString(),
                static_cast<unsigned long long>(ImportedId.Value()),
                DiagPackageStoreStatusToString(ImportedStatus),
                DiagPackageLoaderToString(ImportedEntry.LoaderType),
                static_cast<int32>(ImportedEntry.LoaderType));
        }
    }

    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("COOK external->base PackageStore summary | total=%d | named=%d | unresolvedNames=%d | linkerLoad=%d | zen=%d | missing=%d"),
        CrossRootImportedPackageIds.Num(),
        CrossRootNamed,
        CrossRootUnresolvedNames,
        CrossRootLinkerLoad,
        CrossRootZen,
        CrossRootMissing);

    FString RootList;
    for (const FString& LongRoot : MountedCookedLongRoots)
    {
        if (!RootList.IsEmpty())
        {
            RootList += TEXT(",");
        }
        RootList += LongRoot;
    }

    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("COOK selective Zen backend MOUNTED | priority=10 | roots=[%s] | rootPackages=%d targetedTriggerSeeds=%d assetRows=%d resolvedRoots=%d missingRoots=%d | dependencyClosure=%d externalZenEntries=%d crossRootImports=%d preloadedLinkerInDependencyClosure=%d redirects=%d | retailRequired=0 retailMounted=0 | snapshotEntries=%d discoveredEntries=%d parsedContainers=%d failedContainers=%d unresolvedImportIds=%d"),
        *RootList,
        RootPackageIds.Num(),
        CookTargetExternalSeedPackageIds.Num(),
        ExternalAssetPackages,
        ResolvedRoots,
        MissingRoots,
        Closure.Num(),
        Backend->NumEntries(),
        CrossRootImportedPackageIds.Num(),
        PreloadedLinkerPackageIds.Num(),
        Backend->NumRedirects(),
        AllEntries.Num(),
        TotalNewEntries,
        ParsedContainers,
        FailedContainers,
        MissingMetadataIds);

    return true;
}
