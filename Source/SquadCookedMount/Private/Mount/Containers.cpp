#include "SquadCookedMount.h"
#include "CookedMountInternal.h"

namespace SquadCookedMount
{
    bool IsCookAgainstFixedBaseEffective()
    {
        return FParse::Param(FCommandLine::Get(), TEXT("CookAgainstFixedBase"));
    }

    FString NormalizeFilename(FString In)
    {
        FPaths::NormalizeFilename(In);
        return In;
    }

    FString NormalizeDirectory(FString In)
    {
        FPaths::NormalizeDirectoryName(In);
        if (!In.EndsWith(TEXT("/")))
        {
            In += TEXT("/");
        }
        return In;
    }

    void AddUniqueCandidate(TArray<FString>& Candidates, const FString& Candidate)
    {
        if (!Candidate.IsEmpty())
        {
            Candidates.AddUnique(NormalizeFilename(Candidate));
        }
    }

    static bool DecryptPakBuffer(uint8* Data, int64 Size, const FGuid& EncryptionKeyGuid)
    {
        if (Size <= 0)
        {
            return true;
        }

        if (!IsAligned(Size, static_cast<int64>(FAES::AESBlockSize)) ||
            Size > MAX_uint32)
        {
            return false;
        }

        FPakCustomEncryptionDelegate& CustomEncryption =
            FPakPlatformFile::GetPakCustomEncryptionDelegate();
        if (CustomEncryption.IsBound())
        {
            CustomEncryption.Execute(
                Data,
                static_cast<uint32>(Size),
                EncryptionKeyGuid);
            return true;
        }

        FAES::FAESKey Key;
        FPakPlatformFile::GetPakEncryptionKey(Key, EncryptionKeyGuid);
        if (!Key.IsValid())
        {
            return false;
        }

        FAES::DecryptData(Data, static_cast<uint32>(Size), Key);
        return true;
    }

    // Read one UFS entry directly from an FPakFile without mounting the pak in
    // FPakPlatformFile and without touching IoStore/FPackageStore. This mirrors
    // the public pak metadata rules used by FPakPlatformFile for compressed and
    // encrypted entries, but does not call its private CreatePakFileHandle().
    bool ReadPakEntryBytesPassive(
        FPakFile& PakFile,
        IPlatformFile* LowerLevel,
        const FPakEntry& Entry,
        TArray<uint8>& OutBytes)
    {
        OutBytes.Reset();

        if (!LowerLevel || Entry.Offset < 0 || Entry.IsDeleteRecord())
        {
            return false;
        }

        const FPakInfo& Info = PakFile.GetInfo();

        // Verify the payload's serialized entry header against the index entry,
        // matching FPakFileHandle's corruption check before reading the payload.
        {
            FSharedPakReader Reader = PakFile.GetSharedReader(LowerLevel);
            if (!Reader)
            {
                return false;
            }

            Reader->Seek(Entry.Offset);
            FPakEntry PayloadEntry;
            PayloadEntry.Serialize(Reader.GetArchive(), Info.Version);
            if (Reader->IsError() || !Entry.IndexDataEquals(PayloadEntry))
            {
                return false;
            }
        }

        if (Entry.CompressionMethodIndex == 0)
        {
            if (Entry.Size < 0 || Entry.Size > MAX_int32)
            {
                return false;
            }

            const int64 PayloadOffset =
                Entry.Offset + Entry.GetSerializedSize(Info.Version);
            const int64 RawReadSize = Entry.IsEncrypted()
                ? Align(Entry.Size, static_cast<int64>(FAES::AESBlockSize))
                : Entry.Size;

            if (RawReadSize < Entry.Size || RawReadSize > MAX_int32)
            {
                return false;
            }

            TArray<uint8> Raw;
            Raw.SetNumUninitialized(static_cast<int32>(RawReadSize));

            if (RawReadSize > 0)
            {
                FSharedPakReader Reader = PakFile.GetSharedReader(LowerLevel);
                if (!Reader)
                {
                    return false;
                }
                Reader->Seek(PayloadOffset);
                Reader->Serialize(Raw.GetData(), RawReadSize);
                if (Reader->IsError())
                {
                    return false;
                }
            }

            if (Entry.IsEncrypted() &&
                !DecryptPakBuffer(Raw.GetData(), RawReadSize, Info.EncryptionKeyGuid))
            {
                return false;
            }

            OutBytes.SetNumUninitialized(static_cast<int32>(Entry.Size));
            if (Entry.Size > 0)
            {
                FMemory::Memcpy(
                    OutBytes.GetData(),
                    Raw.GetData(),
                    static_cast<SIZE_T>(Entry.Size));
            }
            return true;
        }

        if (Entry.UncompressedSize < 0 ||
            Entry.UncompressedSize > MAX_int32 ||
            Entry.CompressionBlockSize == 0 ||
            Entry.CompressionBlocks.IsEmpty())
        {
            return false;
        }

        const TOptional<FName> CompressionMethodOptional =
            Info.TryGetCompressionMethod(Entry.CompressionMethodIndex);
        if (!CompressionMethodOptional.IsSet() ||
            CompressionMethodOptional.GetValue().IsNone())
        {
            return false;
        }
        const FName CompressionMethod = CompressionMethodOptional.GetValue();

        OutBytes.SetNumUninitialized(static_cast<int32>(Entry.UncompressedSize));
        int64 OutputOffset = 0;

        for (const FPakCompressedBlock& Block : Entry.CompressionBlocks)
        {
            if (Block.CompressedEnd < Block.CompressedStart)
            {
                OutBytes.Reset();
                return false;
            }

            const int64 CompressedSize = Block.CompressedEnd - Block.CompressedStart;
            if (CompressedSize <= 0 || CompressedSize > MAX_int32)
            {
                OutBytes.Reset();
                return false;
            }

            const int64 RawReadSize = Entry.IsEncrypted()
                ? Align(CompressedSize, static_cast<int64>(FAES::AESBlockSize))
                : CompressedSize;
            if (RawReadSize < CompressedSize || RawReadSize > MAX_int32)
            {
                OutBytes.Reset();
                return false;
            }

            const int64 BlockFileOffset =
                Block.CompressedStart +
                (Info.HasRelativeCompressedChunkOffsets() ? Entry.Offset : 0);

            TArray<uint8> Raw;
            Raw.SetNumUninitialized(static_cast<int32>(RawReadSize));
            {
                FSharedPakReader Reader = PakFile.GetSharedReader(LowerLevel);
                if (!Reader)
                {
                    OutBytes.Reset();
                    return false;
                }
                Reader->Seek(BlockFileOffset);
                Reader->Serialize(Raw.GetData(), RawReadSize);
                if (Reader->IsError())
                {
                    OutBytes.Reset();
                    return false;
                }
            }

            if (Entry.IsEncrypted() &&
                !DecryptPakBuffer(Raw.GetData(), RawReadSize, Info.EncryptionKeyGuid))
            {
                OutBytes.Reset();
                return false;
            }

            const int64 Remaining = Entry.UncompressedSize - OutputOffset;
            if (Remaining <= 0)
            {
                OutBytes.Reset();
                return false;
            }

            const int32 DecompressedSize = static_cast<int32>(FMath::Min<int64>(
                static_cast<int64>(Entry.CompressionBlockSize),
                Remaining));

            if (!FCompression::UncompressMemory(
                    CompressionMethod,
                    OutBytes.GetData() + OutputOffset,
                    DecompressedSize,
                    Raw.GetData(),
                    static_cast<int32>(CompressedSize)))
            {
                OutBytes.Reset();
                return false;
            }

            OutputOffset += DecompressedSize;
        }

        if (OutputOffset != Entry.UncompressedSize)
        {
            OutBytes.Reset();
            return false;
        }

        return true;
    }

    FString ExtractPluginNameFromPakMountPoint(const FString& InMountPoint)
    {
        FString MountPoint = NormalizeDirectory(InMountPoint);

        const FString ModsMarker = TEXT("/Plugins/Mods/");
        int32 MarkerIndex =
            MountPoint.Find(ModsMarker, ESearchCase::IgnoreCase, ESearchDir::FromStart);

        int32 StartIndex = INDEX_NONE;

        if (MarkerIndex != INDEX_NONE)
        {
            StartIndex = MarkerIndex + ModsMarker.Len();
        }
        else
        {
            const FString PluginsMarker = TEXT("/Plugins/");
            MarkerIndex =
                MountPoint.Find(PluginsMarker, ESearchCase::IgnoreCase, ESearchDir::FromStart);

            if (MarkerIndex != INDEX_NONE)
            {
                StartIndex = MarkerIndex + PluginsMarker.Len();
            }
        }

        if (StartIndex == INDEX_NONE || StartIndex >= MountPoint.Len())
        {
            return FString();
        }

        FString Remainder = MountPoint.Mid(StartIndex);
        Remainder.RemoveFromEnd(TEXT("/"));

        TArray<FString> Segments;
        Remainder.ParseIntoArray(Segments, TEXT("/"), true);


        return Segments.Num() > 0 ? Segments.Last() : FString();
    }

    FString RemoveUtocExtension(const FString& UtocPath)
    {
        FString Result = NormalizeFilename(UtocPath);
        Result.RemoveFromEnd(TEXT(".utoc"), ESearchCase::IgnoreCase);
        return Result;
    }

    static FString DeriveCompanionLibraryNameFromPakPath(const FString& PakPath)
    {
        const FString Stem = FPaths::GetBaseFilename(PakPath);
        const int32 PakChunkIndex =
            Stem.Find(TEXT("pakchunk"), ESearchCase::IgnoreCase, ESearchDir::FromStart);

        if (PakChunkIndex <= 0)
        {
            return FString();
        }

        return Stem.Left(PakChunkIndex);
    }

    bool IsLogicalShaderLibraryOpen(
        const TSet<FString>& OpenedLibraries,
        const FString& LogicalRoot)
    {
        if (LogicalRoot.IsEmpty())
        {
            return false;
        }

        if (OpenedLibraries.Contains(LogicalRoot))
        {
            return true;
        }

        for (const FString& Opened : OpenedLibraries)
        {
            if (Opened.StartsWith(LogicalRoot, ESearchCase::IgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}

bool FSquadCookedMountModule::PreparePakPlatformFileEarly()
{
    if (bPakPlatformFileInitialized && PakPlatformFile)
    {
        return true;
    }

    if (!FIoDispatcher::IsInitialized())
    {
        UE_LOG(
            LogSquadCookedMount,
            Warning,
            TEXT("EARLY IoStore bootstrap skipped: FIoDispatcher is not initialized yet."));
        return false;
    }

    FPlatformFileManager& PlatformFileManager = FPlatformFileManager::Get();
    IPlatformFile& ActivePlatformFile = PlatformFileManager.GetPlatformFile();

    if (FCString::Stricmp(ActivePlatformFile.GetName(), TEXT("PakFile")) == 0)
    {
        PakPlatformFile = static_cast<FPakPlatformFile*>(&ActivePlatformFile);
        PreviousTopmostPlatformFile = &PlatformFileManager.GetPlatformPhysical();
        bPakPlatformFileInitialized = true;
        bPakPlatformFileActive = true;

        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("EARLY IoStore bootstrap: PakFile is already the active platform file."));
        return true;
    }

    PreviousTopmostPlatformFile = &ActivePlatformFile;

    // IMPORTANT: obtain the wrapper from the manager so its lifetime and
    // shutdown bookkeeping remain owned by FPlatformFileManager.
    IPlatformFile* CreatedOrExistingPak =
        PlatformFileManager.GetPlatformFile(TEXT("PakFile"));

    if (!CreatedOrExistingPak)
    {
        UE_LOG(
            LogSquadCookedMount,
            Error,
            TEXT("EARLY IoStore bootstrap: FPlatformFileManager could not provide PakFile."));
        return false;
    }

    PakPlatformFile = static_cast<FPakPlatformFile*>(CreatedOrExistingPak);

    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("EARLY IoStore bootstrap: initializing manager-owned PakFile over '%s' WITHOUT making it globally active."),
        PreviousTopmostPlatformFile->GetName());

    if (!PakPlatformFile->Initialize(
            PreviousTopmostPlatformFile,
            TEXT("-UseIoStore")))
    {
        UE_LOG(
            LogSquadCookedMount,
            Error,
            TEXT("EARLY IoStore bootstrap: FPakPlatformFile::Initialize failed."));
        PakPlatformFile = nullptr;
        PreviousTopmostPlatformFile = nullptr;
        return false;
    }

    bPakPlatformFileInitialized = true;
    bPakPlatformFileActive = false;

    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("EARLY IoStore backend READY | activePlatform=%s | FIoDispatcher=%s | PackageStore backends=%s"),
        PlatformFileManager.GetPlatformFile().GetName(),
        FIoDispatcher::IsInitialized() ? TEXT("YES") : TEXT("NO"),
        FPackageStore::Get().HasAnyBackendsMounted() ? TEXT("YES") : TEXT("NO"));

    return true;
}

bool FSquadCookedMountModule::PromotePakPlatformFile()
{
    if (bCookCommandletMode)
    {
        UE_LOG(
            LogSquadCookedMount,
            Error,
            TEXT("COOK safety: refusing to promote PakPlatformFile over the commandlet platform-file chain."));
        return false;
    }

    if (!PreparePakPlatformFileEarly())
    {
        return false;
    }

    if (bPakPlatformFileActive)
    {
        return true;
    }

    FPlatformFileManager& PlatformFileManager = FPlatformFileManager::Get();

    UE_LOG(
        LogSquadCookedMount,
        Warning,
        TEXT("Promoting EARLY-prepared PakPlatformFile over '%s' after initial AssetRegistry scan."),
        PlatformFileManager.GetPlatformFile().GetName());

    PlatformFileManager.SetPlatformFile(*PakPlatformFile);
    PakPlatformFile->InitializeAfterSetActive();
    PlatformFileManager.InitializeNewAsyncIO();
    bPakPlatformFileActive = true;

    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("Prepared PakPlatformFile ACTIVE globally. Active=%s | FIoDispatcher=%s | PackageStore backends=%s"),
        PlatformFileManager.GetPlatformFile().GetName(),
        FIoDispatcher::IsInitialized() ? TEXT("YES") : TEXT("NO"),
        FPackageStore::Get().HasAnyBackendsMounted() ? TEXT("YES") : TEXT("NO"));

    return true;
}

void FSquadCookedMountModule::MountAllCookedMods(bool bPostProcess)
{
    const FString ModsDir =
        FPaths::Combine(FPaths::ProjectDir(), SquadCookedMount::CookedModsFolderName);

    TArray<FString> AllPakFiles;
    if (IsRunningCommandlet())
    {
        IFileManager::Get().FindFilesRecursive(
            AllPakFiles, *ModsDir, TEXT("*.pak"), true, false, false);
    }
    else
    {
        AllPakFiles = EditorCookedPakPaths;
    }

    TArray<FString> Selected;

    for (const FString& PakPath : AllPakFiles)
    {
        const FString CleanName = FPaths::GetCleanFilename(PakPath);

        if (PakNameFilter.IsEmpty() ||
            CleanName.Contains(PakNameFilter, ESearchCase::IgnoreCase))
        {
            Selected.Add(PakPath);
        }
    }

    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("CookedMods scan: phase=%s | total PAKs=%d | selected=%d | filter='%s'"),
        bPostProcess ? TEXT("POST") : TEXT("EARLY"),
        AllPakFiles.Num(),
        Selected.Num(),
        *PakNameFilter
    );

    // Interactive EARLY mounting is deliberately two-pass. Rooted primary
    // mod paks open/validate their shader library first; only then are
    // rootless IoStore companion chunks exposed. Do not depend on filesystem
    // enumeration order (e.g. pakchunk0 happening to precede pakchunk22).
    if (!bPostProcess)
    {
        TArray<FString> RootedPrimaryPaks;
        TArray<FString> RootlessCompanionPaks;

        IPlatformFile* ValidationPlatform =
            PreviousTopmostPlatformFile
            ? PreviousTopmostPlatformFile
            : &FPlatformFileManager::Get().GetPlatformPhysical();

        for (const FString& PakPath : Selected)
        {
            TRefCountPtr<FPakFile> ProbePak =
                new FPakFile(ValidationPlatform, *PakPath, false, true);

            if (!ProbePak.IsValid() || !ProbePak->IsValid())
            {
                RootedPrimaryPaks.Add(PakPath);
                continue;
            }

            const FString ProbeMount =
                SquadCookedMount::NormalizeDirectory(
                    ProbePak->GetMountPoint());

            if (ProbeMount.IsEmpty() || ProbeMount == TEXT("/"))
            {
                RootlessCompanionPaks.Add(PakPath);
            }
            else
            {
                RootedPrimaryPaks.Add(PakPath);
            }
        }

        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("EARLY mount ordering | rootedPrimary=%d | rootlessCompanion=%d"),
            RootedPrimaryPaks.Num(),
            RootlessCompanionPaks.Num());

        for (const FString& PakPath : RootedPrimaryPaks)
        {
            MountTriplet(PakPath, /*bPostProcess=*/false);
        }

        for (const FString& PakPath : RootlessCompanionPaks)
        {
            MountTriplet(PakPath, /*bPostProcess=*/false);
        }
        return;
    }

    for (const FString& PakPath : Selected)
    {
        MountTriplet(PakPath, bPostProcess);
    }
}

bool FSquadCookedMountModule::MountTriplet(const FString& PakPath, bool bPostProcess)
{
    FString BasePath = FPaths::ChangeExtension(PakPath, TEXT(""));
    if (BasePath.EndsWith(TEXT(".")))
    {
        BasePath.LeftChopInline(1);
    }

    const FString UtocPath = BasePath + TEXT(".utoc");
    const FString UcasPath = BasePath + TEXT(".ucas");

    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("Candidate: %s | UTOC=%s | UCAS=%s"),
        *PakPath,
        IFileManager::Get().FileExists(*UtocPath) ? TEXT("OK") : TEXT("MISSING"),
        IFileManager::Get().FileExists(*UcasPath) ? TEXT("OK") : TEXT("MISSING")
    );

    if (!IFileManager::Get().FileExists(*UtocPath) ||
        !IFileManager::Get().FileExists(*UcasPath))
    {
        return false;
    }

    IPlatformFile* ValidationPlatform =
        PreviousTopmostPlatformFile
        ? PreviousTopmostPlatformFile
        : &FPlatformFileManager::Get().GetPlatformPhysical();

    TRefCountPtr<FPakFile> PakFile =
        new FPakFile(ValidationPlatform, *PakPath, false, true);

    if (!PakFile.IsValid() || !PakFile->IsValid())
    {
        return false;
    }

    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("PAK index valid | MountPoint=%s | Files=%d"),
        *PakFile->GetMountPoint(),
        PakFile->GetNumFiles()
    );

    FString LongRoot;
    FString PreferredContentPath;
    RegisterCookedMountPointFromPak(*PakFile, LongRoot, PreferredContentPath);

    const bool bAlreadyMounted = MountedPakPaths.Contains(PakPath);

    // EARLY phase safety rule:
    //  - a rooted primary mod container must open its reconstructed shader
    //    library before package exposure;
    //  - rootless pakchunk companions do not own a separate logical shader
    //    library. They may be exposed early only after the primary mod library
    //    (derived from "<ModName>pakchunk...") is already open.
    if (!bPostProcess && !bAlreadyMounted)
    {
        const bool bRequireRuntimeShaderLibrary =
            !bCookCommandletMode || FApp::CanEverRender();

        if (!bRequireRuntimeShaderLibrary)
        {
            UE_LOG(
                LogSquadCookedMount,
                Display,
                TEXT("COOK NullRHI mount gate: runtime shader library is intentionally disabled; allowing cooked IoStore exposure | pak='%s' | root='%s'"),
                *FPaths::GetCleanFilename(PakPath),
                *LongRoot);
        }
        else if (!LongRoot.IsEmpty())
        {
            RebuildShaderArchivesForMod(UtocPath, LongRoot);

            const bool bModShaderReady =
                OpenCookedShaderLibrary(LongRoot, PreferredContentPath);

            if (!bModShaderReady)
            {
                UE_LOG(
                    LogSquadCookedMount,
                    Warning,
                    TEXT("EARLY mount SKIPPED for root='%s': shader library was not available before package exposure. Will retry during POST pass."),
                    *LongRoot);
                return false;
            }

            UE_LOG(
                LogSquadCookedMount,
                Display,
                TEXT("EARLY shader-first gate PASSED | root='%s' | totalShaders=%u"),
                *LongRoot,
                FShaderCodeLibrary::GetShaderCount());
        }
        else
        {
            const FString CompanionLibrary =
                SquadCookedMount::DeriveCompanionLibraryNameFromPakPath(PakPath);

            if (!SquadCookedMount::IsLogicalShaderLibraryOpen(
                    OpenedShaderLibraries,
                    CompanionLibrary))
            {
                UE_LOG(
                    LogSquadCookedMount,
                    Warning,
                    TEXT("EARLY companion mount SKIPPED | pak='%s' | logical='%s' | parent shader library not open yet."),
                    *FPaths::GetCleanFilename(PakPath),
                    *CompanionLibrary);
                return false;
            }

            UE_LOG(
                LogSquadCookedMount,
                Display,
                TEXT("EARLY companion gate PASSED | pak='%s' | logical='%s' | parent shader library already open."),
                *FPaths::GetCleanFilename(PakPath),
                *CompanionLibrary);
        }
    }

    if (!bAlreadyMounted)
    {
        if (!PakPlatformFile)
        {
            UE_LOG(
                LogSquadCookedMount,
                Error,
                TEXT("Cooked mount failed: PakPlatformFile is null for '%s'."),
                *PakPath);
            return false;
        }

        FPakMountArgs MountArgs;
        MountArgs.PakFilename = *PakPath;
        MountArgs.PakOrder = 100;
        MountArgs.Path = nullptr;
        MountArgs.bLoadIndex = true;

        FIoStatus IoMountStatus;

        const bool bMounted =
            PakPlatformFile->Mount(MountArgs, &IoMountStatus, nullptr);

        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("%s Mount result: PAK=%s | associated IoStore=%s"),
            bCookCommandletMode ? TEXT("COOK") : (bPostProcess ? TEXT("LATE") : TEXT("EARLY")),
            bMounted ? TEXT("OK") : TEXT("FAILED"),
            *IoMountStatus.ToString());

        if (!bMounted)
        {
            return false;
        }

        MountedPakPaths.AddUnique(PakPath);
        if (!LongRoot.IsEmpty())
        {
            MountedCookedLongRoots.Add(LongRoot);
        }
        if (!bCookCommandletMode && !LongRoot.IsEmpty())
        {
            SquadCookedMount::AddCookedBlueprintActionRoot(LongRoot);
        }
    }
    else
    {
        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("POST pass: container already EARLY-mounted; skipping duplicate mount | %s"),
            *PakPath);
    }

    if (bCookCommandletMode)
    {
        // Shader libraries were opened before package exposure in the EARLY
        // phase. After the IoDispatcher/PackageStore mount, commandlets still
        // skip global AssetRegistry append, PrimaryAssets and Blueprint editor
        // databases.
        return true;
    }

    if (!bPostProcess)
    {
        // This is intentionally the end of the early phase. Do NOT append the
        // cooked AssetRegistry while the editor's initial registry scan is
        // active, and do not touch editor action databases here.
        return true;
    }

    if (LongRoot.IsEmpty())
    {
        // Rootless pakchunk companions carry additional IoStore packages for
        // the same logical mod. Their primary rooted pak owns the mod
        // AssetRegistry and shader-library identity, so repeating those steps
        // here only re-reads/re-appends the same registry.
        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("POST companion chunk: mount complete; skipping duplicate shader/AssetRegistry post-processing | %s"),
            *FPaths::GetCleanFilename(PakPath));
        return true;
    }

    // Reconstruct the mod's IoStore ShaderCodeLibrary/ShaderCode chunks into
    // the stock loose ShaderArchive v2 format before any later cooked materials load.
    RebuildShaderArchivesForMod(
        UtocPath,
        LongRoot);

    OpenCookedShaderLibrary(
        LongRoot,
        PreferredContentPath);

    LoadCookedAssetRegistry(
        *PakFile,
        PakPath,
        LongRoot,
        PreferredContentPath);

    return true;
}



FString FSquadCookedMountModule::ResolveBaseGamePaksDir() const
{
    if (!BaseGamePaksDir.IsEmpty() &&
        IFileManager::Get().DirectoryExists(*BaseGamePaksDir))
    {
        return SquadCookedMount::NormalizeDirectory(BaseGamePaksDir);
    }

    TArray<FString> Candidates;

    auto AddSteamCandidate =
        [&Candidates](const FString& SteamRoot)
        {
            if (SteamRoot.IsEmpty())
            {
                return;
            }

            Candidates.AddUnique(
                SquadCookedMount::NormalizeDirectory(
                    FPaths::Combine(
                        SteamRoot,
                        TEXT("steamapps/common/Squad/SquadGame/Content/Paks"))));
        };

    const FString ProgramFilesX86 =
        FPlatformMisc::GetEnvironmentVariable(TEXT("ProgramFiles(x86)"));
    const FString ProgramFiles =
        FPlatformMisc::GetEnvironmentVariable(TEXT("ProgramFiles"));

    AddSteamCandidate(
        FPaths::Combine(ProgramFilesX86, TEXT("Steam")));
    AddSteamCandidate(
        FPaths::Combine(ProgramFiles, TEXT("Steam")));

    // Steam's libraryfolders.vdf lets us discover custom D:/E:/... libraries
    // without requiring BaseGamePaksDir in the common case.
    TArray<FString> SteamRoots;
    if (!ProgramFilesX86.IsEmpty())
    {
        SteamRoots.AddUnique(
            FPaths::Combine(ProgramFilesX86, TEXT("Steam")));
    }
    if (!ProgramFiles.IsEmpty())
    {
        SteamRoots.AddUnique(
            FPaths::Combine(ProgramFiles, TEXT("Steam")));
    }

    for (const FString& SteamRoot : SteamRoots)
    {
        FString VdfText;
        const FString VdfPath =
            FPaths::Combine(
                SteamRoot,
                TEXT("steamapps/libraryfolders.vdf"));

        if (!FFileHelper::LoadFileToString(VdfText, *VdfPath))
        {
            continue;
        }

        TArray<FString> Lines;
        VdfText.ParseIntoArrayLines(Lines, false);

        for (const FString& Line : Lines)
        {
            if (!Line.Contains(TEXT("\"path\""), ESearchCase::IgnoreCase))
            {
                continue;
            }

            TArray<FString> Quoted;
            int32 SearchFrom = 0;

            while (SearchFrom < Line.Len())
            {
                const int32 OpenQuote =
                    Line.Find(
                        TEXT("\""),
                        ESearchCase::CaseSensitive,
                        ESearchDir::FromStart,
                        SearchFrom);

                if (OpenQuote == INDEX_NONE)
                {
                    break;
                }

                const int32 CloseQuote =
                    Line.Find(
                        TEXT("\""),
                        ESearchCase::CaseSensitive,
                        ESearchDir::FromStart,
                        OpenQuote + 1);

                if (CloseQuote == INDEX_NONE)
                {
                    break;
                }

                Quoted.Add(
                    Line.Mid(
                        OpenQuote + 1,
                        CloseQuote - OpenQuote - 1));

                SearchFrom = CloseQuote + 1;
            }

            if (Quoted.Num() < 2 ||
                !Quoted[0].Equals(TEXT("path"), ESearchCase::IgnoreCase))
            {
                continue;
            }

            FString LibraryRoot = Quoted[1];
            LibraryRoot.ReplaceInline(TEXT("\\\\"), TEXT("\\"));

            AddSteamCandidate(LibraryRoot);
        }
    }

    for (const FString& Candidate : Candidates)
    {
        if (IFileManager::Get().DirectoryExists(*Candidate))
        {
            return Candidate;
        }
    }

    return FString();
}
