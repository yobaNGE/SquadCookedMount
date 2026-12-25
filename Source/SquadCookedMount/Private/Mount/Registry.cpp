#include "SquadCookedMount.h"
#include "CookedMountInternal.h"

bool FSquadCookedMountModule::RegisterCookedMountPointFromPak(
    FPakFile& PakFile,
    FString& OutLongRoot,
    FString& OutContentPath)
{
    const FString PakMount =
        SquadCookedMount::NormalizeDirectory(PakFile.GetMountPoint());

    const FString PluginName =
        SquadCookedMount::ExtractPluginNameFromPakMountPoint(PakMount);

    if (PluginName.IsEmpty())
    {
        return false;
    }

    OutLongRoot = FString::Printf(TEXT("/%s/"), *PluginName);
    OutContentPath =
        SquadCookedMount::NormalizeDirectory(
            FPaths::Combine(PakMount, TEXT("Content")));

    // If the empty editor-side shell plugin is enabled, PluginManager has
    // already registered /PluginName/ to the real SDK Content directory.
    // Keep that mapping. IoStore package loading uses PackageId/PackageStore
    // and does not require us to replace the editor's physical plugin root.
    if (FPackageName::MountPointExists(OutLongRoot))
    {
        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("Keeping existing editor plugin mount root for %s; cooked UFS fallback would be %s"),
            *OutLongRoot,
            *OutContentPath
        );
    }
    else
    {
        FPackageName::RegisterMountPoint(OutLongRoot, OutContentPath);

        UE_LOG(
            LogSquadCookedMount,
            Warning,
            TEXT("No editor plugin mount root existed; registered cooked fallback: %s -> %s"),
            *OutLongRoot,
            *OutContentPath
        );
    }

    return true;
}

bool FSquadCookedMountModule::ReadFileThroughPak(
    const FString& Filename,
    TArray<uint8>& OutBytes) const
{
    OutBytes.Reset();

    TUniquePtr<IFileHandle> Handle(
        PakPlatformFile ? PakPlatformFile->OpenRead(*Filename, false) : nullptr);

    if (!Handle)
    {
        return false;
    }

    const int64 Size = Handle->Size();
    if (Size <= 0 || Size > MAX_int32)
    {
        return false;
    }

    OutBytes.SetNumUninitialized(static_cast<int32>(Size));

    if (!Handle->Read(OutBytes.GetData(), Size))
    {
        OutBytes.Reset();
        return false;
    }

    return true;
}

bool FSquadCookedMountModule::LoadCookedAssetRegistry(
    FPakFile& PakFile,
    const FString& PakPath,
    const FString& LongRoot,
    const FString& PreferredContentPath)
{
    SquadCookedMount::FFindAssetRegistryVisitor Visitor;
    PakFile.PakVisitPrunedFilenames(Visitor);

    TArray<FString> Candidates;

    for (const FString& Match : Visitor.Matches)
    {
        SquadCookedMount::AddUniqueCandidate(Candidates, Match);

        if (FPaths::IsRelative(Match))
        {
            SquadCookedMount::AddUniqueCandidate(
                Candidates,
                FPaths::Combine(PakFile.GetMountPoint(), Match));
        }
    }

    const FString PakDir = FPaths::GetPath(PakPath);

    SquadCookedMount::AddUniqueCandidate(
        Candidates,
        FPaths::Combine(PakDir, TEXT("AssetRegistry.bin")));
    SquadCookedMount::AddUniqueCandidate(
        Candidates,
        FPaths::Combine(PakDir, TEXT("DevelopmentAssetRegistry.bin")));

    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("AssetRegistry candidates found: %d"),
        Candidates.Num()
    );

    for (const FString& Candidate : Candidates)
    {
        TArray<uint8> Bytes;
        bool bRead = ReadFileThroughPak(Candidate, Bytes);

        if (!bRead && IFileManager::Get().FileExists(*Candidate))
        {
            TUniquePtr<FArchive> LooseReader(
                IFileManager::Get().CreateFileReader(*Candidate));

            if (LooseReader)
            {
                const int64 Size = LooseReader->TotalSize();

                if (Size > 0 && Size <= MAX_int32)
                {
                    Bytes.SetNumUninitialized(static_cast<int32>(Size));
                    LooseReader->Serialize(Bytes.GetData(), Size);
                    bRead = !LooseReader->IsError();
                }
            }
        }

        if (!bRead)
        {
            continue;
        }

        FMemoryReader Reader(Bytes, true);

        FAssetRegistryState State;
        FAssetRegistryLoadOptions LoadOptions;
        FAssetRegistryVersion::Type Version = FAssetRegistryVersion::LatestVersion;

        if (!State.Load(Reader, LoadOptions, &Version))
        {
            continue;
        }

        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("Loaded cooked AssetRegistry: %s | Assets=%d | Packages=%d | Version=%d"),
            *Candidate,
            State.GetNumAssets(),
            State.GetNumPackages(),
            static_cast<int32>(Version)
        );

        if (!IsRunningCommandlet())
        {
            TArray<FName> Names;
            State.GetPackageNames(Names);
            for (FName Name : Names)
            {
                CookedPackageNames.Add(FPackageId::FromName(Name), Name);
            }
        }
        RegisterRootsFromState(State, PreferredContentPath);

        FAssetRegistryModule& AssetRegistryModule =
            FModuleManager::LoadModuleChecked<FAssetRegistryModule>(TEXT("AssetRegistry"));

        AssetRegistryModule.Get().AppendState(
            State,
            FAssetRegistryState::EInitializationMode::OnlyUpdateNew);

        UE_LOG(LogSquadCookedMount, Display, TEXT("Cooked AssetRegistry appended."));

        const int32 RegisteredPrimaryAssets =
            RegisterCookedPrimaryAssets(State, LongRoot);

        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("Late cooked PrimaryAsset registration finished for root '%s' | newly registered=%d"),
            *LongRoot,
            RegisteredPrimaryAssets
        );

        FString ContainerBasePath = FPaths::ChangeExtension(PakPath, TEXT(""));
        if (ContainerBasePath.EndsWith(TEXT(".")))
        {
            ContainerBasePath.LeftChopInline(1);
        }

        DiagnoseDirectUtoc(ContainerBasePath, State, LongRoot);
        DiagnoseMountedIoStoreNames(LongRoot);
        DiagnoseGlobalIoChunks(State, LongRoot);

        return true;
    }

    return false;
}


int32 FSquadCookedMountModule::RegisterCookedPrimaryAssets(
    const FAssetRegistryState& State,
    const FString& LongRoot)
{
    if (!UAssetManager::IsInitialized())
    {
        UE_LOG(
            LogSquadCookedMount,
            Warning,
            TEXT("UAssetManager is not initialized yet; cooked PrimaryAssets for '%s' were not registered."),
            *LongRoot
        );
        return 0;
    }

    UAssetManager& AssetManager = UAssetManager::Get();

    int32 AssetsInRoot = 0;
    int32 PrimaryAssetCandidates = 0;
    int32 AlreadyRegistered = 0;
    int32 NewlyRegistered = 0;
    int32 Failed = 0;
    int32 Logged = 0;

    State.EnumerateAllAssets(
        [&](const FAssetData& AssetData)
        {
            const FString PackageName = AssetData.PackageName.ToString();

            // A cooked mod registry can contain reference/dependency data from
            // other roots. Only register PrimaryAssets physically owned by the
            // mounted mod root so /Game assets cannot be silently replaced.
            if (!LongRoot.IsEmpty() &&
                !PackageName.StartsWith(LongRoot, ESearchCase::IgnoreCase))
            {
                return;
            }

            ++AssetsInRoot;

            // Cooked AssetRegistry data normally stores PrimaryAssetType and
            // PrimaryAssetName tags. GetPrimaryAssetId reads those tags.
            FPrimaryAssetId PrimaryAssetId = AssetData.GetPrimaryAssetId();

            if (!PrimaryAssetId.IsValid())
            {
                // Let the project's AssetManager apply its own extraction
                // rules as a fallback.
                PrimaryAssetId =
                    AssetManager.ExtractPrimaryAssetIdFromData(
                        AssetData,
                        FPrimaryAssetType());
            }

            if (!PrimaryAssetId.IsValid())
            {
                return;
            }

            ++PrimaryAssetCandidates;

            FAssetData ExistingAssetData;
            if (AssetManager.GetPrimaryAssetData(
                    PrimaryAssetId,
                    ExistingAssetData))
            {
                ++AlreadyRegistered;
                return;
            }

            if (!AssetManager.RegisterSpecificPrimaryAsset(
                    PrimaryAssetId,
                    AssetData))
            {
                ++Failed;

                UE_LOG(
                    LogSquadCookedMount,
                    Warning,
                    TEXT("PrimaryAsset registration FAILED | id='%s' | object='%s'"),
                    *PrimaryAssetId.ToString(),
                    *AssetData.GetObjectPathString()
                );
                return;
            }

            // Verify that the same public lookup that previously reported
            // missing NameData can now resolve this id.
            FAssetData VerifyAssetData;
            if (!AssetManager.GetPrimaryAssetData(
                    PrimaryAssetId,
                    VerifyAssetData))
            {
                ++Failed;

                UE_LOG(
                    LogSquadCookedMount,
                    Warning,
                    TEXT("PrimaryAsset registered but verification FAILED | id='%s' | object='%s'"),
                    *PrimaryAssetId.ToString(),
                    *AssetData.GetObjectPathString()
                );
                return;
            }

            ++NewlyRegistered;

            const FString IdString = PrimaryAssetId.ToString();
            const bool bImportantSquadType =
                IdString.Contains(TEXT("Faction"), ESearchCase::IgnoreCase) ||
                IdString.Contains(TEXT("Layer"), ESearchCase::IgnoreCase);

            if (Logged < 16 || bImportantSquadType)
            {
                ++Logged;

                UE_LOG(
                    LogSquadCookedMount,
                    Display,
                    TEXT("Registered cooked PrimaryAsset | id='%s' | object='%s' | bundles=%d"),
                    *IdString,
                    *VerifyAssetData.GetObjectPathString(),
                    VerifyAssetData.TaggedAssetBundles.IsValid()
                        ? VerifyAssetData.TaggedAssetBundles->Bundles.Num()
                        : 0
                );
            }
        },
        UE::AssetRegistry::EEnumerateAssetsFlags::AllowAll);

    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("Cooked PrimaryAsset summary | root='%s' | assets=%d | candidates=%d | registered=%d | already=%d | failed=%d | AssetManager initial scan=%s"),
        *LongRoot,
        AssetsInRoot,
        PrimaryAssetCandidates,
        NewlyRegistered,
        AlreadyRegistered,
        Failed,
        AssetManager.HasInitialScanCompleted() ? TEXT("DONE") : TEXT("NOT_DONE")
    );

    return NewlyRegistered;
}

void FSquadCookedMountModule::RegisterRootsFromState(
    const FAssetRegistryState& State,
    const FString& PreferredContentPath)
{
    TArray<FName> PackageNames;
    State.GetPackageNames(PackageNames);

    TSet<FString> Roots;

    for (const FName PackageName : PackageNames)
    {
        const FString Package = PackageName.ToString();

        if (!Package.StartsWith(TEXT("/")))
        {
            continue;
        }

        const int32 Slash =
            Package.Find(TEXT("/"), ESearchCase::CaseSensitive, ESearchDir::FromStart, 1);

        if (Slash == INDEX_NONE)
        {
            continue;
        }

        const FString Root = Package.Left(Slash + 1);

        if (Root.Equals(TEXT("/Game/"), ESearchCase::IgnoreCase) ||
            Root.Equals(TEXT("/Engine/"), ESearchCase::IgnoreCase) ||
            Root.Equals(TEXT("/Script/"), ESearchCase::IgnoreCase))
        {
            continue;
        }

        Roots.Add(Root);
    }

    FAssetRegistryModule& AssetRegistryModule =
        FModuleManager::LoadModuleChecked<FAssetRegistryModule>(TEXT("AssetRegistry"));

    for (const FString& Root : Roots)
    {
        if (!FPackageName::MountPointExists(Root) &&
            !PreferredContentPath.IsEmpty())
        {
            FPackageName::RegisterMountPoint(Root, PreferredContentPath);

            UE_LOG(
                LogSquadCookedMount,
                Warning,
                TEXT("Registry root had no existing editor mount; using cooked fallback: %s -> %s"),
                *Root,
                *PreferredContentPath
            );
        }
        else
        {
            UE_LOG(
                LogSquadCookedMount,
                VeryVerbose,
                TEXT("Registry root already has an editor mount; leaving it unchanged: %s"),
                *Root
            );
        }

        AssetRegistryModule.Get().AddPath(Root);
    }
}
