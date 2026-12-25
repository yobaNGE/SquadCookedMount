#include "SquadCookedMount.h"
#include "CookedMountInternal.h"

namespace SquadCookedMount
{
    static FString GetShaderFormatAndPlatform()
    {
        const FName PlatformName =
            FDataDrivenShaderPlatformInfo::GetName(GMaxRHIShaderPlatform);

        const FName ShaderFormatName =
            LegacyShaderPlatformToShaderFormat(GMaxRHIShaderPlatform);

        return ShaderFormatName.ToString() + TEXT("-") + PlatformName.ToString();
    }

    static FString GetLegacyShaderArchiveFilename(const FString& LogicalName)
    {
        return FString::Printf(
            TEXT("ShaderArchive-%s-%s.ushaderbytecode"),
            *LogicalName,
            *GetShaderFormatAndPlatform());
    }

    static bool IsLegacyShaderArchiveV2(const FString& Filename)
    {
        TArray<uint8> Bytes;
        if (!FFileHelper::LoadFileToArray(Bytes, *Filename) ||
            Bytes.Num() < static_cast<int32>(sizeof(uint32)))
        {
            return false;
        }

        uint32 Version = 0;
        FMemory::Memcpy(&Version, Bytes.GetData(), sizeof(Version));
        return Version == 2;
    }

    static FString ParseLogicalShaderLibraryName(const FString& Filename)
    {
        FString Clean = FPaths::GetCleanFilename(Filename);
        const FString Prefix = TEXT("ShaderArchive-");
        const FString Suffix =
            FString::Printf(
                TEXT("-%s.ushaderbytecode"),
                *GetShaderFormatAndPlatform());

        if (!Clean.StartsWith(Prefix, ESearchCase::IgnoreCase) ||
            !Clean.EndsWith(Suffix, ESearchCase::IgnoreCase))
        {
            return FString();
        }

        FString Logical =
            Clean.Mid(Prefix.Len(), Clean.Len() - Prefix.Len() - Suffix.Len());

        return Logical;
    }

    struct FShaderIoStoreReaderSet
    {
        struct FReaderEntry
        {
            FString UtocPath;
            TUniquePtr<FIoStoreReader> Reader;
        };

        TArray<FReaderEntry> Readers;

        bool AddUtoc(const FString& UtocPath)
        {
            FReaderEntry Entry;
            Entry.UtocPath = NormalizeFilename(UtocPath);
            Entry.Reader = MakeUnique<FIoStoreReader>();

            TMap<FGuid, FAES::FAESKey> DecryptionKeys;
            const FIoStatus Status =
                Entry.Reader->Initialize(
                    RemoveUtocExtension(Entry.UtocPath),
                    DecryptionKeys);

            if (!Status.IsOk())
            {
                UE_LOG(
                    LogSquadCookedMount,
                    VeryVerbose,
                    TEXT("Shader rebuild: skip UTOC '%s': %s"),
                    *Entry.UtocPath,
                    *Status.ToString()
                );
                return false;
            }

            Readers.Add(MoveTemp(Entry));
            return true;
        }

        bool ReadChunk(
            const FIoChunkId& ChunkId,
            TArray<uint8>& OutBytes,
            FString* OutSourceUtoc = nullptr) const
        {
            OutBytes.Reset();

            for (const FReaderEntry& Entry : Readers)
            {
                if (!Entry.Reader)
                {
                    continue;
                }

                const TIoStatusOr<FIoStoreTocChunkInfo> InfoResult =
                    Entry.Reader->GetChunkInfo(ChunkId);

                if (!InfoResult.IsOk())
                {
                    continue;
                }

                TIoStatusOr<FIoBuffer> ReadResult =
                    Entry.Reader->Read(ChunkId, FIoReadOptions());

                if (!ReadResult.IsOk())
                {
                    continue;
                }

                FIoBuffer Buffer = ReadResult.ConsumeValueOrDie();

                if (Buffer.DataSize() == 0 ||
                    Buffer.DataSize() > static_cast<uint64>(MAX_int32))
                {
                    return false;
                }

                OutBytes.SetNumUninitialized(
                    static_cast<int32>(Buffer.DataSize()));

                FMemory::Memcpy(
                    OutBytes.GetData(),
                    Buffer.Data(),
                    Buffer.DataSize());

                if (OutSourceUtoc)
                {
                    *OutSourceUtoc = Entry.UtocPath;
                }

                return true;
            }

            return false;
        }
    };

    struct FShaderLibraryCandidate
    {
        FIoChunkId ChunkId;
        FString LogicalName;
        FString SourceUtoc;
    };

    static void DiscoverShaderLibraries(
        const FShaderIoStoreReaderSet& ReaderSet,
        const TArray<FString>& FallbackLogicalNames,
        TArray<FShaderLibraryCandidate>& OutCandidates)
    {
        OutCandidates.Reset();

        const FName ShaderFormatName =
            LegacyShaderPlatformToShaderFormat(GMaxRHIShaderPlatform);

        for (const FShaderIoStoreReaderSet::FReaderEntry& Entry : ReaderSet.Readers)
        {
            if (!Entry.Reader)
            {
                continue;
            }

            Entry.Reader->EnumerateChunks(
                [&OutCandidates, &Entry, &FallbackLogicalNames, ShaderFormatName]
                (FIoStoreTocChunkInfo&& Info)
                {
                    if (Info.ChunkType != EIoChunkType::ShaderCodeLibrary)
                    {
                        return true;
                    }

                    FString LogicalName;

                    if (Info.bHasValidFileName)
                    {
                        LogicalName =
                            ParseLogicalShaderLibraryName(Info.FileName);
                    }

                    if (LogicalName.IsEmpty())
                    {
                        for (const FString& FallbackName : FallbackLogicalNames)
                        {
                            const FIoChunkId Expected =
                                FIoStoreShaderCodeArchive::GetShaderCodeArchiveChunkId(
                                    FallbackName,
                                    ShaderFormatName);

                            if (Expected == Info.Id)
                            {
                                LogicalName = FallbackName;
                                break;
                            }
                        }
                    }

                    FShaderLibraryCandidate Candidate;
                    Candidate.ChunkId = Info.Id;
                    Candidate.LogicalName = LogicalName;
                    Candidate.SourceUtoc = Entry.UtocPath;
                    OutCandidates.Add(MoveTemp(Candidate));

                    return true;
                });
        }
    }

    static bool RebuildLegacyShaderArchive(
        const FShaderIoStoreReaderSet& ReaderSet,
        const FShaderLibraryCandidate& Candidate,
        const FString& OutputDirectory,
        FString& OutFilename)
    {
        OutFilename.Reset();

        if (Candidate.LogicalName.IsEmpty())
        {
            UE_LOG(
                LogSquadCookedMount,
                Warning,
                TEXT("Shader rebuild: ShaderCodeLibrary chunk has no resolvable logical name | source='%s'"),
                *Candidate.SourceUtoc
            );
            return false;
        }

        const FString OutputPath =
            NormalizeFilename(
                FPaths::Combine(
                    OutputDirectory,
                    GetLegacyShaderArchiveFilename(Candidate.LogicalName)));

        const FDateTime SourceTime =
            IFileManager::Get().GetTimeStamp(*Candidate.SourceUtoc);

        const FDateTime OutputTime =
            IFileManager::Get().GetTimeStamp(*OutputPath);

        if (IsLegacyShaderArchiveV2(OutputPath) &&
            OutputTime >= SourceTime)
        {
            OutFilename = OutputPath;

            UE_LOG(
                LogSquadCookedMount,
                Display,
                TEXT("Shader cache HIT | logical='%s' | file='%s'"),
                *Candidate.LogicalName,
                *OutputPath
            );
            return true;
        }

        TArray<uint8> LibraryBytes;
        if (!ReaderSet.ReadChunk(Candidate.ChunkId, LibraryBytes))
        {
            UE_LOG(
                LogSquadCookedMount,
                Warning,
                TEXT("Shader rebuild: failed to read ShaderCodeLibrary chunk | logical='%s'"),
                *Candidate.LogicalName
            );
            return false;
        }

        FMemoryReader LibraryReader(LibraryBytes, true);

        uint32 IoStoreShaderLibraryVersion = 0;
        LibraryReader << IoStoreShaderLibraryVersion;

        if (IoStoreShaderLibraryVersion != 1)
        {
            UE_LOG(
                LogSquadCookedMount,
                Warning,
                TEXT("Shader rebuild: unsupported IoStore shader library version=%u | logical='%s'"),
                IoStoreShaderLibraryVersion,
                *Candidate.LogicalName
            );
            return false;
        }

        FIoStoreShaderCodeArchiveHeader IoHeader;
        LibraryReader << IoHeader;

        if (LibraryReader.IsError() ||
            IoHeader.ShaderEntries.Num() != IoHeader.ShaderHashes.Num() ||
            IoHeader.ShaderMapEntries.Num() != IoHeader.ShaderMapHashes.Num() ||
            IoHeader.ShaderGroupEntries.Num() != IoHeader.ShaderGroupIoHashes.Num())
        {
            UE_LOG(
                LogSquadCookedMount,
                Warning,
                TEXT("Shader rebuild: invalid IoStore shader header | logical='%s' | shaders=%d hashes=%d maps=%d groups=%d groupIds=%d"),
                *Candidate.LogicalName,
                IoHeader.ShaderEntries.Num(),
                IoHeader.ShaderHashes.Num(),
                IoHeader.ShaderMapEntries.Num(),
                IoHeader.ShaderGroupEntries.Num(),
                IoHeader.ShaderGroupIoHashes.Num()
            );
            return false;
        }

        TArray<TArray<uint8>> ShaderCode;
        ShaderCode.SetNum(IoHeader.ShaderEntries.Num());

        int64 TotalUncompressedShaderBytes = 0;

        for (int32 GroupIndex = 0;
             GroupIndex < IoHeader.ShaderGroupEntries.Num();
             ++GroupIndex)
        {
            const FIoStoreShaderGroupEntry& GroupEntry =
                IoHeader.ShaderGroupEntries[GroupIndex];

            if (GroupEntry.ShaderIndicesOffset + GroupEntry.NumShaders >
                static_cast<uint32>(IoHeader.ShaderIndices.Num()))
            {
                UE_LOG(
                    LogSquadCookedMount,
                    Warning,
                    TEXT("Shader rebuild: invalid shader group index range | logical='%s' | group=%d"),
                    *Candidate.LogicalName,
                    GroupIndex
                );
                return false;
            }

            TArray<uint8> GroupStoredBytes;
            FString GroupSourceUtoc;

            if (!ReaderSet.ReadChunk(
                    IoHeader.ShaderGroupIoHashes[GroupIndex],
                    GroupStoredBytes,
                    &GroupSourceUtoc))
            {
                UE_LOG(
                    LogSquadCookedMount,
                    Warning,
                    TEXT("Shader rebuild: missing ShaderCode group chunk | logical='%s' | group=%d"),
                    *Candidate.LogicalName,
                    GroupIndex
                );
                return false;
            }

            TArray<uint8> GroupUncompressedBytes;

            if (GroupStoredBytes.Num() ==
                static_cast<int32>(GroupEntry.UncompressedSize))
            {
                // Some readers/builds can expose an already decompressed group.
                GroupUncompressedBytes = MoveTemp(GroupStoredBytes);
            }
            else if (GroupEntry.IsGroupCompressed())
            {
                if (GroupStoredBytes.Num() !=
                    static_cast<int32>(GroupEntry.CompressedSize))
                {
                    UE_LOG(
                        LogSquadCookedMount,
                        Warning,
                        TEXT("Shader rebuild: compressed group size mismatch | logical='%s' | group=%d | header=%u | read=%d | source='%s'"),
                        *Candidate.LogicalName,
                        GroupIndex,
                        GroupEntry.CompressedSize,
                        GroupStoredBytes.Num(),
                        *GroupSourceUtoc
                    );
                }

                GroupUncompressedBytes.SetNumUninitialized(
                    static_cast<int32>(GroupEntry.UncompressedSize));

                // UE 5.7 UnrealPak groups IoStore shader code with the shader
                // archive's Oodle path. Use the engine's own exported decoder
                // rather than reimplementing retoc's codec probing.
                ShaderCodeArchive::DecompressShaderWithOodle(
                    GroupUncompressedBytes.GetData(),
                    GroupEntry.UncompressedSize,
                    GroupStoredBytes.GetData(),
                    GroupStoredBytes.Num());
            }
            else
            {
                UE_LOG(
                    LogSquadCookedMount,
                    Warning,
                    TEXT("Shader rebuild: uncompressed group has unexpected byte count | logical='%s' | group=%d | expected=%u | read=%d"),
                    *Candidate.LogicalName,
                    GroupIndex,
                    GroupEntry.UncompressedSize,
                    GroupStoredBytes.Num()
                );
                return false;
            }

            if (GroupUncompressedBytes.Num() !=
                static_cast<int32>(GroupEntry.UncompressedSize))
            {
                return false;
            }

            for (uint32 Member = 0;
                 Member < GroupEntry.NumShaders;
                 ++Member)
            {
                const uint32 ShaderIndicesIndex =
                    GroupEntry.ShaderIndicesOffset + Member;

                const uint32 ShaderIndex =
                    IoHeader.ShaderIndices[ShaderIndicesIndex];

                if (ShaderIndex >=
                    static_cast<uint32>(IoHeader.ShaderEntries.Num()))
                {
                    return false;
                }

                const FIoStoreShaderCodeEntry& IoShaderEntry =
                    IoHeader.ShaderEntries[ShaderIndex];

                if (IoShaderEntry.ShaderGroupIndex !=
                    static_cast<uint64>(GroupIndex))
                {
                    UE_LOG(
                        LogSquadCookedMount,
                        Warning,
                        TEXT("Shader rebuild: group ownership mismatch | logical='%s' | shader=%u | expectedGroup=%d | actualGroup=%" UINT64_FMT),
                        *Candidate.LogicalName,
                        ShaderIndex,
                        GroupIndex,
                        static_cast<uint64>(IoShaderEntry.ShaderGroupIndex)
                    );
                    return false;
                }

                const uint64 ShaderSize =
                    IoHeader.GetShaderUncompressedSize(ShaderIndex);

                const uint64 ShaderOffset =
                    IoShaderEntry.UncompressedOffsetInGroup;

                if (ShaderSize == 0 ||
                    ShaderOffset + ShaderSize >
                        static_cast<uint64>(GroupUncompressedBytes.Num()) ||
                    ShaderSize > static_cast<uint64>(MAX_int32))
                {
                    UE_LOG(
                        LogSquadCookedMount,
                        Warning,
                        TEXT("Shader rebuild: invalid shader range | logical='%s' | shader=%u | offset=%" UINT64_FMT " | size=%" UINT64_FMT " | groupSize=%d"),
                        *Candidate.LogicalName,
                        ShaderIndex,
                        static_cast<uint64>(ShaderOffset),
                        static_cast<uint64>(ShaderSize),
                        GroupUncompressedBytes.Num()
                    );
                    return false;
                }

                TArray<uint8>& Dest = ShaderCode[ShaderIndex];
                Dest.SetNumUninitialized(static_cast<int32>(ShaderSize));

                FMemory::Memcpy(
                    Dest.GetData(),
                    GroupUncompressedBytes.GetData() + ShaderOffset,
                    ShaderSize);

                TotalUncompressedShaderBytes += ShaderSize;
            }
        }

        for (int32 ShaderIndex = 0;
             ShaderIndex < ShaderCode.Num();
             ++ShaderIndex)
        {
            if (ShaderCode[ShaderIndex].IsEmpty())
            {
                UE_LOG(
                    LogSquadCookedMount,
                    Warning,
                    TEXT("Shader rebuild: shader %d has no reconstructed code | logical='%s'"),
                    ShaderIndex,
                    *Candidate.LogicalName
                );
                return false;
            }
        }

        FSerializedShaderArchive Legacy;
        Legacy.ShaderMapHashes = IoHeader.ShaderMapHashes;
        Legacy.ShaderHashes = IoHeader.ShaderHashes;
        Legacy.ShaderIndices = IoHeader.ShaderIndices;
        Legacy.ShaderEntries.SetNum(IoHeader.ShaderEntries.Num());
        Legacy.ShaderMapEntries.SetNum(IoHeader.ShaderMapEntries.Num());

        TArray<uint8> FlatShaderCode;
        if (TotalUncompressedShaderBytes > 0 &&
            TotalUncompressedShaderBytes <= MAX_int32)
        {
            FlatShaderCode.Reserve(
                static_cast<int32>(TotalUncompressedShaderBytes));
        }

        for (int32 ShaderIndex = 0;
             ShaderIndex < ShaderCode.Num();
             ++ShaderIndex)
        {
            const int64 Offset = FlatShaderCode.Num();

            const TArray<uint8>& Code = ShaderCode[ShaderIndex];

            FShaderCodeEntry& LegacyEntry =
                Legacy.ShaderEntries[ShaderIndex];

            LegacyEntry.Offset = Offset;
            LegacyEntry.Size = Code.Num();
            LegacyEntry.UncompressedSize = Code.Num();
            LegacyEntry.Frequency =
                static_cast<uint8>(
                    IoHeader.ShaderEntries[ShaderIndex].Frequency);

            FlatShaderCode.Append(Code);
        }

        // Keep the legacy archive simple and robust: every shader referenced
        // by a shader map gets its own preload range. retoc optimizes this by
        // grouping unique shaders, but individual ranges are semantically
        // equivalent and avoid recompressing shader code.
        for (int32 ShaderMapIndex = 0;
             ShaderMapIndex < IoHeader.ShaderMapEntries.Num();
             ++ShaderMapIndex)
        {
            const FIoStoreShaderMapEntry& IoMapEntry =
                IoHeader.ShaderMapEntries[ShaderMapIndex];

            if (IoMapEntry.ShaderIndicesOffset + IoMapEntry.NumShaders >
                static_cast<uint32>(IoHeader.ShaderIndices.Num()))
            {
                return false;
            }

            FShaderMapEntry& LegacyMapEntry =
                Legacy.ShaderMapEntries[ShaderMapIndex];

            LegacyMapEntry.ShaderIndicesOffset =
                IoMapEntry.ShaderIndicesOffset;
            LegacyMapEntry.NumShaders =
                IoMapEntry.NumShaders;
            LegacyMapEntry.FirstPreloadIndex =
                Legacy.PreloadEntries.Num();

            TSet<uint32> SeenShaders;

            for (uint32 I = 0; I < IoMapEntry.NumShaders; ++I)
            {
                const uint32 ShaderIndex =
                    IoHeader.ShaderIndices[
                        IoMapEntry.ShaderIndicesOffset + I];

                if (!Legacy.ShaderEntries.IsValidIndex(
                        static_cast<int32>(ShaderIndex)) ||
                    SeenShaders.Contains(ShaderIndex))
                {
                    continue;
                }

                SeenShaders.Add(ShaderIndex);

                const FShaderCodeEntry& ShaderEntry =
                    Legacy.ShaderEntries[ShaderIndex];

                FFileCachePreloadEntry& Preload =
                    Legacy.PreloadEntries.AddDefaulted_GetRef();

                Preload.Offset =
                    static_cast<int64>(ShaderEntry.Offset);
                Preload.Size =
                    static_cast<int64>(ShaderEntry.Size);
            }

            LegacyMapEntry.NumPreloadEntries =
                Legacy.PreloadEntries.Num() -
                LegacyMapEntry.FirstPreloadIndex;
        }

        IFileManager::Get().MakeDirectory(*OutputDirectory, true);

        FBufferArchive Output;

        uint32 LegacyVersion = 2;
        Output << LegacyVersion;

        // Serialize exactly the six runtime arrays used by the UE 5.7
        // FShaderCodeArchive loose format. This mirrors retoc's to-legacy
        // writer while using Squad's own UE structs/operators.
        Output << Legacy.ShaderMapHashes;
        Output << Legacy.ShaderHashes;
        Output << Legacy.ShaderMapEntries;
        Output << Legacy.ShaderEntries;
        Output << Legacy.PreloadEntries;
        Output << Legacy.ShaderIndices;

        if (!FlatShaderCode.IsEmpty())
        {
            Output.Serialize(
                FlatShaderCode.GetData(),
                FlatShaderCode.Num());
        }

        if (Output.IsError() ||
            !FFileHelper::SaveArrayToFile(Output, *OutputPath))
        {
            UE_LOG(
                LogSquadCookedMount,
                Warning,
                TEXT("Shader rebuild: failed to write '%s'"),
                *OutputPath
            );
            return false;
        }

        OutFilename = OutputPath;

        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("Shader cache BUILT | logical='%s' | shaders=%d | maps=%d | groups=%d | code=%.2f MiB | file='%s'"),
            *Candidate.LogicalName,
            Legacy.ShaderEntries.Num(),
            Legacy.ShaderMapEntries.Num(),
            IoHeader.ShaderGroupEntries.Num(),
            static_cast<double>(FlatShaderCode.Num()) / (1024.0 * 1024.0),
            *OutputPath
        );

        return true;
    }

    static int32 RebuildLibrariesFromReaderSet(
        const FShaderIoStoreReaderSet& ReaderSet,
        const TArray<FString>& DesiredLogicalNames,
        const FString& FallbackRootName,
        const FString& OutputDirectory)
    {
        TArray<FString> FallbackNames = DesiredLogicalNames;

        if (!FallbackRootName.IsEmpty())
        {
            FallbackNames.AddUnique(FallbackRootName);
        }

        TArray<FShaderLibraryCandidate> Candidates;
        DiscoverShaderLibraries(
            ReaderSet,
            FallbackNames,
            Candidates);

        // If a mod container has exactly one unnamed shader library, the
        // plugin mount root is a safe fallback for that library's logical name.
        if (!FallbackRootName.IsEmpty())
        {
            int32 UnnamedCount = 0;
            int32 UnnamedIndex = INDEX_NONE;

            for (int32 I = 0; I < Candidates.Num(); ++I)
            {
                if (Candidates[I].LogicalName.IsEmpty())
                {
                    ++UnnamedCount;
                    UnnamedIndex = I;
                }
            }

            if (UnnamedCount == 1)
            {
                Candidates[UnnamedIndex].LogicalName =
                    FallbackRootName;
            }
        }

        int32 BuiltOrCached = 0;

        for (const FShaderLibraryCandidate& Candidate : Candidates)
        {
            if (Candidate.LogicalName.IsEmpty())
            {
                continue;
            }

            if (!DesiredLogicalNames.IsEmpty() &&
                !DesiredLogicalNames.Contains(Candidate.LogicalName))
            {
                bool bMatchesChunkedDesired = false;

                for (const FString& Desired : DesiredLogicalNames)
                {
                    if (Candidate.LogicalName.StartsWith(
                            Desired + TEXT("_Chunk"),
                            ESearchCase::IgnoreCase))
                    {
                        bMatchesChunkedDesired = true;
                        break;
                    }
                }

                if (!bMatchesChunkedDesired)
                {
                    continue;
                }
            }

            FString OutputFilename;
            if (RebuildLegacyShaderArchive(
                    ReaderSet,
                    Candidate,
                    OutputDirectory,
                    OutputFilename))
            {
                ++BuiltOrCached;
            }
        }

        return BuiltOrCached;
    }
}

bool FSquadCookedMountModule::EnsureBaseShaderArchives()
{
    if (bBaseShaderArchivesPrepared)
    {
        return
            SquadCookedMount::IsLegacyShaderArchiveV2(
                FPaths::Combine(
                    LooseShaderDir,
                    SquadCookedMount::GetLegacyShaderArchiveFilename(
                        TEXT("Global"))));
    }

    bBaseShaderArchivesPrepared = true;

    const FString GlobalOutput =
        FPaths::Combine(
            LooseShaderDir,
            SquadCookedMount::GetLegacyShaderArchiveFilename(
                TEXT("Global")));

    const FString SquadGameOutput =
        FPaths::Combine(
            LooseShaderDir,
            SquadCookedMount::GetLegacyShaderArchiveFilename(
                TEXT("SquadGame")));

    if (SquadCookedMount::IsLegacyShaderArchiveV2(GlobalOutput) &&
        SquadCookedMount::IsLegacyShaderArchiveV2(SquadGameOutput))
    {
        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("Base shader cache already ready | Global='%s' | SquadGame='%s'"),
            *GlobalOutput,
            *SquadGameOutput
        );
        return true;
    }

    const FString ResolvedBasePaksDir =
        ResolveBaseGamePaksDir();

    if (ResolvedBasePaksDir.IsEmpty())
    {
        UE_LOG(
            LogSquadCookedMount,
            Warning,
            TEXT("Automatic base shader rebuild: retail Squad Content/Paks was not found. Set [SquadCookedMount] BaseGamePaksDir=.../SquadGame/Content/Paks in DefaultGame.ini.")
        );
        return false;
    }

    UE_LOG(
        LogSquadCookedMount,
        Display,
        TEXT("Automatic base shader rebuild: scanning '%s'"),
        *ResolvedBasePaksDir
    );

    TArray<FString> UtocFiles;
    IFileManager::Get().FindFilesRecursive(
        UtocFiles,
        *ResolvedBasePaksDir,
        TEXT("*.utoc"),
        true,
        false,
        false);

    SquadCookedMount::FShaderIoStoreReaderSet ReaderSet;

    for (const FString& Utoc : UtocFiles)
    {
        ReaderSet.AddUtoc(Utoc);
    }

    const TArray<FString> DesiredNames =
    {
        TEXT("Global"),
        TEXT("SquadGame")
    };

    const int32 ReadyCount =
        SquadCookedMount::RebuildLibrariesFromReaderSet(
            ReaderSet,
            DesiredNames,
            FString(),
            LooseShaderDir);

    const bool bGlobalReady =
        SquadCookedMount::IsLegacyShaderArchiveV2(GlobalOutput);

    const bool bSquadGameReady =
        SquadCookedMount::IsLegacyShaderArchiveV2(SquadGameOutput);

    if (bGlobalReady)
    {
        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("Automatic base shader rebuild finished | converted/cached=%d | Global=OK | SquadGame=%s"),
            ReadyCount,
            bSquadGameReady ? TEXT("OK") : TEXT("MISSING")
        );
    }
    else
    {
        UE_LOG(
            LogSquadCookedMount,
            Warning,
            TEXT("Automatic base shader rebuild finished | converted/cached=%d | Global=MISSING | SquadGame=%s"),
            ReadyCount,
            bSquadGameReady ? TEXT("OK") : TEXT("MISSING")
        );
    }

    return bGlobalReady;
}

int32 FSquadCookedMountModule::RebuildShaderArchivesForMod(
    const FString& UtocPath,
    const FString& LongRoot)
{
    FString RootName = LongRoot;
    RootName.RemoveFromStart(TEXT("/"));
    RootName.RemoveFromEnd(TEXT("/"));

    if (RootName.IsEmpty())
    {
        return 0;
    }

    const FString UtocDir =
        FPaths::GetPath(UtocPath);

    TArray<FString> SiblingUtocs;
    IFileManager::Get().FindFilesRecursive(
        SiblingUtocs,
        *UtocDir,
        TEXT("*.utoc"),
        true,
        false,
        false);

    SquadCookedMount::FShaderIoStoreReaderSet ReaderSet;

    // Add the current container first, then same-mod sibling chunk containers.
    ReaderSet.AddUtoc(UtocPath);

    for (const FString& Sibling : SiblingUtocs)
    {
        if (FPaths::IsSamePath(Sibling, UtocPath))
        {
            continue;
        }

        const FString Clean =
            FPaths::GetCleanFilename(Sibling);

        if (!Clean.StartsWith(
                RootName,
                ESearchCase::IgnoreCase))
        {
            continue;
        }

        ReaderSet.AddUtoc(Sibling);
    }

    const TArray<FString> DesiredNames =
    {
        RootName
    };

    const int32 Count =
        SquadCookedMount::RebuildLibrariesFromReaderSet(
            ReaderSet,
            DesiredNames,
            RootName,
            LooseShaderDir);

    if (Count > 0)
    {
        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("Automatic mod shader rebuild | root='%s' | converted/cached=%d"),
            *RootName,
            Count
        );
    }

    return Count;
}

bool FSquadCookedMountModule::StageLooseGlobalShaderLibrary()
{
    if (LooseShaderDir.IsEmpty())
    {
        return false;
    }

    TArray<FString> GlobalArchives;
    IFileManager::Get().FindFilesRecursive(
        GlobalArchives,
        *LooseShaderDir,
        TEXT("ShaderArchive-Global-*.ushaderbytecode"),
        true,
        false,
        false);

    if (GlobalArchives.IsEmpty())
    {
        UE_LOG(
            LogSquadCookedMount,
            Warning,
            TEXT("Loose shader bootstrap: no ShaderArchive-Global-*.ushaderbytecode under '%s'."),
            *LooseShaderDir
        );
        return false;
    }

    const FString ProjectContentDir =
        SquadCookedMount::NormalizeDirectory(
            FPaths::ConvertRelativePathToFull(FPaths::ProjectContentDir()));

    IFileManager::Get().MakeDirectory(*ProjectContentDir, true);

    int32 Copied = 0;

    for (const FString& SourcePath : GlobalArchives)
    {
        const FString SourceFull =
            FPaths::ConvertRelativePathToFull(SourcePath);

        if (!SquadCookedMount::IsLegacyShaderArchiveV2(SourceFull))
        {
            UE_LOG(
                LogSquadCookedMount,
                Warning,
                TEXT("Loose shader bootstrap: ignoring non-v2 Global archive '%s'."),
                *SourceFull
            );
            continue;
        }

        const FString DestPath =
            FPaths::Combine(
                ProjectContentDir,
                FPaths::GetCleanFilename(SourceFull));

        if (FPaths::IsSamePath(SourceFull, DestPath))
        {
            ++Copied;
            continue;
        }

        TArray<uint8> Bytes;
        if (!FFileHelper::LoadFileToArray(Bytes, *SourceFull))
        {
            UE_LOG(
                LogSquadCookedMount,
                Warning,
                TEXT("Loose shader bootstrap: failed to read '%s'."),
                *SourceFull
            );
            continue;
        }

        if (!FFileHelper::SaveArrayToFile(Bytes, *DestPath))
        {
            UE_LOG(
                LogSquadCookedMount,
                Warning,
                TEXT("Loose shader bootstrap: failed to stage '%s' -> '%s'."),
                *SourceFull,
                *DestPath
            );
            continue;
        }

        ++Copied;

        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("Loose shader bootstrap: staged Global archive '%s'."),
            *DestPath
        );
    }

    return Copied > 0;
}

int32 FSquadCookedMountModule::OpenLooseShaderLibrariesForRoot(
    const FString& LibraryRootName)
{
    if (LooseShaderDir.IsEmpty() ||
        !FShaderCodeLibrary::IsEnabled())
    {
        return 0;
    }

    TArray<FString> CandidateArchives;
    IFileManager::Get().FindFilesRecursive(
        CandidateArchives,
        *LooseShaderDir,
        TEXT("ShaderArchive-*.ushaderbytecode"),
        true,
        false,
        false);

    const FString ExpectedSuffix =
        FString::Printf(
            TEXT("-%s.ushaderbytecode"),
            *SquadCookedMount::GetShaderFormatAndPlatform());

    int32 Opened = 0;

    for (const FString& ArchivePath : CandidateArchives)
    {
        const FString Filename =
            FPaths::GetCleanFilename(ArchivePath);

        if (!Filename.StartsWith(TEXT("ShaderArchive-")) ||
            !Filename.EndsWith(ExpectedSuffix))
        {
            continue;
        }

        FString LogicalName =
            Filename.Mid(FCString::Strlen(TEXT("ShaderArchive-")));

        LogicalName.LeftChopInline(ExpectedSuffix.Len(), EAllowShrinking::No);

        // Global is only a bootstrap archive. Per-mod calls should open the
        // library/libraries belonging to that mod root, including ChunkN names.
        if (!LogicalName.Contains(
                LibraryRootName,
                ESearchCase::IgnoreCase))
        {
            continue;
        }

        if (OpenedShaderLibraries.Contains(LogicalName))
        {
            continue;
        }

        const FString Directory =
            SquadCookedMount::NormalizeDirectory(
                FPaths::GetPath(
                    FPaths::ConvertRelativePathToFull(ArchivePath)));

        const bool bOpened =
            FShaderCodeLibrary::OpenLibrary(
                LogicalName,
                Directory,
                false);

        if (bOpened)
        {
            OpenedShaderLibraries.Add(LogicalName);
            ++Opened;

            UE_LOG(
                LogSquadCookedMount,
                Display,
                TEXT("Opened loose cooked shader library | logical='%s' | file='%s' | shaders=%u"),
                *LogicalName,
                *ArchivePath,
                FShaderCodeLibrary::GetShaderCount()
            );
        }
        else
        {
            UE_LOG(
                LogSquadCookedMount,
                Warning,
                TEXT("Failed to open loose cooked shader library | logical='%s' | file='%s'"),
                *LogicalName,
                *ArchivePath
            );
        }
    }

    return Opened;
}

bool FSquadCookedMountModule::OpenCookedShaderLibrary(
    const FString& LongRoot,
    const FString& PreferredContentPath)
{
    FString LibraryName = LongRoot;
    LibraryName.RemoveFromStart(TEXT("/"));
    LibraryName.RemoveFromEnd(TEXT("/"));

    if (LibraryName.IsEmpty())
    {
        UE_LOG(
            LogSquadCookedMount,
            Warning,
            TEXT("Shader library: could not derive library name from root '%s'."),
            *LongRoot
        );
        return false;
    }

    if (!FShaderCodeLibrary::IsEnabled())
    {
        // Build Global/SquadGame directly from retail Squad IoStore if needed.
        // This removes the external retoc/manual to-legacy step.
        EnsureBaseShaderArchives();
        StageLooseGlobalShaderLibrary();

        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("ShaderCodeLibrary disabled; calling InitForRuntime after staging loose Global archive(s). platform=%d"),
            static_cast<int32>(GMaxRHIShaderPlatform)
        );

        FShaderCodeLibrary::InitForRuntime(GMaxRHIShaderPlatform);

        if (FShaderCodeLibrary::IsEnabled())
        {
            UE_LOG(
                LogSquadCookedMount,
                Display,
                TEXT("Late FShaderCodeLibrary::InitForRuntime finished | enabled=YES | shaderPlatform=%d"),
                static_cast<int32>(GMaxRHIShaderPlatform)
            );
        }
        else
        {
            UE_LOG(
                LogSquadCookedMount,
                Warning,
                TEXT("Late FShaderCodeLibrary::InitForRuntime finished | enabled=NO | shaderPlatform=%d"),
                static_cast<int32>(GMaxRHIShaderPlatform)
            );
        }
    }

    if (!FShaderCodeLibrary::IsEnabled())
    {
        UE_LOG(
            LogSquadCookedMount,
            Warning,
            TEXT("Shader library '%s': runtime ShaderCodeLibrary remains disabled. A valid same-build Global shader archive could not be reconstructed/opened. Cache='%s'"),
            *LibraryName,
            *LooseShaderDir
        );
        return false;
    }

    // The project shader library is separate from Global and can contain
    // shared shaders referenced by cooked mod materials.
    OpenLooseShaderLibrariesForRoot(TEXT("SquadGame"));

    // First preference: archives reconstructed from IoStore into legacy
    // .ushaderbytecode files. This bypasses the engine's cached early
    // IsRunningWithIoStore=false without changing RenderCore.
    const int32 LooseOpened =
        OpenLooseShaderLibrariesForRoot(LibraryName);

    if (LooseOpened > 0)
    {
        return true;
    }

    // Fallback for projects that already have a normal loose/pak library in
    // the plugin Content directory. Use the actual editor mount path where
    // possible rather than the cooked PAK's relative UFS fallback path.
    FString EditorContentPath = PreferredContentPath;

    if (FPackageName::MountPointExists(LongRoot))
    {
        const FString Resolved =
            FPackageName::LongPackageNameToFilename(LongRoot);

        if (!Resolved.IsEmpty())
        {
            EditorContentPath =
                SquadCookedMount::NormalizeDirectory(
                    FPaths::ConvertRelativePathToFull(Resolved));
        }
    }

    if (OpenedShaderLibraries.Contains(LibraryName))
    {
        return true;
    }

    const bool bOpened =
        FShaderCodeLibrary::OpenLibrary(
            LibraryName,
            EditorContentPath,
            false);

    if (bOpened)
    {
        UE_LOG(
            LogSquadCookedMount,
            Display,
            TEXT("Cooked shader library open | name='%s' | dir='%s' | result=OK | total open shaders=%u"),
            *LibraryName,
            *EditorContentPath,
            FShaderCodeLibrary::GetShaderCount()
        );

        OpenedShaderLibraries.Add(LibraryName);
    }
    else
    {
        UE_LOG(
            LogSquadCookedMount,
            Warning,
            TEXT("Cooked shader library open | name='%s' | dir='%s' | result=FAILED | loose dir='%s'"),
            *LibraryName,
            *EditorContentPath,
            *LooseShaderDir
        );
    }

    return bOpened;
}
